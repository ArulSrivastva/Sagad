"""Stdlib-only MCP 2026-07-28 Streamable HTTP client for Sagad."""

from __future__ import annotations

import base64
import contextvars
import json
import os
import ssl
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator

from .errors import (
    AuthenticationError,
    AwaitingGateError,
    DriverMisconfiguredError,
    ExecutionFailedError,
    HeaderMismatchError,
    LedgerUnavailableError,
    OutcomeUnknownError,
    PolicyDeniedError,
    RunFencedError,
    RunOwnerMismatchError,
    SagadError,
)

MCP_PROTOCOL_VERSION = "2026-07-28"

_active_run_id: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "sagad_active_run_id", default=None
)


def encode_mcp_name(name: str) -> str:
    """Encodes Mcp-Name using RFC-safe base64 sentinel if non-ASCII or control chars appear."""
    if all(32 < ord(ch) < 127 for ch in name):
        return name
    encoded = base64.b64encode(name.encode("utf-8")).decode("ascii")
    return f"=?base64?{encoded}?="


@dataclass(frozen=True)
class ToolResult:
    """Structured result returned by SagadClient.call_tool()."""

    run_id: str
    step_seq: int
    state: str
    extracted: dict[str, Any] = field(default_factory=dict)
    message: str = ""


@dataclass(frozen=True)
class RunContext:
    """Active saga run context yielded by `with client.run(...)`."""

    run_id: str


class SagadClient:
    """Thin zero-dependency HTTP client speaking MCP 2026-07-28 to sagad-gateway."""

    def __init__(
        self,
        gateway_url: str,
        agent_token: str | None = None,
        timeout_sec: float = 30.0,
        ca_cert: str | None = None,
    ) -> None:
        base = gateway_url.rstrip("/")
        if base.endswith("/mcp"):
            self._endpoint = base
        else:
            self._endpoint = f"{base}/mcp"
        self._agent_token = agent_token if agent_token is not None else os.environ.get("SAGAD_AGENT_TOKEN")
        self._timeout_sec = timeout_sec
        effective_ca = ca_cert if ca_cert is not None else os.environ.get("SAGAD_CA_CERT")
        self._ssl_ctx: ssl.SSLContext | None = (
            ssl.create_default_context(cafile=effective_ca) if effective_ca else None
        )
        self._req_id = 0

    @contextmanager
    def run(self, run_id: str | None = None) -> Iterator[RunContext]:
        """Context manager propagating X-Sagad-Run-ID across nested tool calls."""
        rid = run_id if run_id else f"run_{uuid.uuid4().hex[:12]}"
        token = _active_run_id.set(rid)
        try:
            yield RunContext(run_id=rid)
        finally:
            _active_run_id.reset(token)

    def discover(self) -> dict[str, Any]:
        """Calls MCP 2026-07-28 server/discover."""
        return self._rpc("server/discover", None, None, None)

    def list_tools(self) -> list[dict[str, Any]]:
        """Calls MCP 2026-07-28 tools/list."""
        res = self._rpc("tools/list", None, None, None)
        tools = res.get("tools", [])
        return list(tools) if isinstance(tools, list) else []

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        run_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> ToolResult:
        """Calls MCP 2026-07-28 tools/call and maps fail-closed errors to typed exceptions."""
        effective_run_id = run_id or _active_run_id.get()
        call_key = idempotency_key or f"call_{uuid.uuid4().hex}"
        meta: dict[str, Any] = {"io.sagad/callKey": call_key}
        if effective_run_id:
            meta["io.sagad/runId"] = effective_run_id
        params: dict[str, Any] = {"name": name, "arguments": arguments, "_meta": meta}
        res = self._rpc(
            "tools/call",
            params,
            tool_name=name,
            run_id=effective_run_id,
            idempotency_key=call_key,
        )
        # Support both MCP CallToolResult (structuredContent) and flat payloads.
        payload = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else res
        return ToolResult(
            run_id=str(payload.get("run_id", effective_run_id or "")),
            step_seq=int(payload.get("step_seq", 0)),
            state=str(payload.get("state", "")),
            extracted=dict(payload.get("extracted") or {}),
            message=str(payload.get("message", "")),
        )

    def _rpc(
        self,
        method: str,
        params: dict[str, Any] | None,
        tool_name: str | None,
        run_id: str | None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        self._req_id += 1
        envelope: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": method,
        }
        if params is not None:
            envelope["params"] = params

        body = json.dumps(envelope).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            "Mcp-Method": method,
        }
        if tool_name is not None:
            headers["Mcp-Name"] = encode_mcp_name(tool_name)
        if self._agent_token:
            headers["Authorization"] = f"Bearer {self._agent_token}"
        if run_id:
            headers["X-Sagad-Run-ID"] = run_id
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key

        req = urllib.request.Request(self._endpoint, data=body, headers=headers, method="POST")
        raw_text = ""
        status_code = 0
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_sec, context=self._ssl_ctx) as resp:
                status_code = resp.status
                raw_text = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            status_code = exc.code
            raw_text = exc.read().decode("utf-8", errors="replace")

        parsed: dict[str, Any] | None = None
        if raw_text:
            try:
                loaded = json.loads(raw_text)
                if isinstance(loaded, dict):
                    parsed = loaded
            except json.JSONDecodeError:
                parsed = None

        if parsed is not None and "error" in parsed and isinstance(parsed["error"], dict):
            self._raise_rpc_error(parsed["error"])

        if status_code in (401, 403):
            raise AuthenticationError(
                f"HTTP {status_code}: {raw_text.strip() or 'unauthorized'}",
                code=status_code,
            )

        if status_code >= 400:
            raise SagadError(f"HTTP {status_code}: {raw_text.strip()}", code=status_code)

        if parsed is None:
            raise SagadError(f"invalid JSON response from gateway: {raw_text!r}")

        result = parsed.get("result")
        return result if isinstance(result, dict) else {}

    @staticmethod
    def _raise_rpc_error(err: dict[str, Any]) -> None:
        code = int(err.get("code", 0))
        msg = str(err.get("message", "unknown error"))
        data = err.get("data")

        if code == -32001:
            raise LedgerUnavailableError(msg, code=code, data=data)
        if code == -32002:
            rule_id = ""
            reason = str(data) if data is not None else msg
            if isinstance(data, dict):
                rule_id = str(data.get("rule_id", ""))
                reason = str(data.get("reason", msg))
            elif isinstance(data, str) and "POLICY_DENIED:" in data:
                reason = data
            raise PolicyDeniedError(msg, rule_id=rule_id, reason=reason, data=data)
        if code == -32003:
            run_id = ""
            step_seq = 0
            tool_name = ""
            reason = msg
            if isinstance(data, dict):
                run_id = str(data.get("run_id", ""))
                step_seq = int(data.get("step_seq", 0))
                tool_name = str(data.get("tool_name", ""))
                reason = str(data.get("reason", msg))
            raise AwaitingGateError(
                msg,
                run_id=run_id,
                step_seq=step_seq,
                tool_name=tool_name,
                reason=reason,
                data=data,
            )
        if code == -32004:
            raise RunFencedError(msg, code=code, data=data)
        if code == -32005:
            raise RunOwnerMismatchError(msg, code=code, data=data)
        if code == -32006:
            raise DriverMisconfiguredError(msg, code=code, data=data)
        if code == -32007:
            raise ExecutionFailedError(msg, code=code, data=data)
        if code == -32008:
            raise OutcomeUnknownError(msg, code=code, data=data)
        if code == -32020:
            raise HeaderMismatchError(msg, code=code, data=data)
        raise SagadError(msg, code=code, data=data)
