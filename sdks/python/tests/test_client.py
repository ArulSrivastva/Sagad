"""Unit tests for the zero-dependency Sagad Python SDK."""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from sagad import (
    AuthenticationError,
    AwaitingGateError,
    HeaderMismatchError,
    LedgerUnavailableError,
    PolicyDeniedError,
    SagadClient,
    encode_mcp_name,
)


class _RecordingHandler(BaseHTTPRequestHandler):
    last_headers: dict[str, str] = {}
    last_body: dict[str, Any] = {}
    next_status: int = 200
    next_payload: dict[str, Any] | str = {}

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        type(self).last_headers = {k.lower(): v for k, v in self.headers.items()}
        type(self).last_body = json.loads(raw)

        self.send_response(type(self).next_status)
        if isinstance(type(self).next_payload, str):
            data = type(self).next_payload.encode("utf-8")
            self.send_header("Content-Type", "text/plain")
        else:
            data = json.dumps(type(self).next_payload).encode("utf-8")
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class TestSagadClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.client = SagadClient(f"http://127.0.0.1:{cls.port}", agent_token="agent-tok")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_encode_mcp_name(self) -> None:
        self.assertEqual(encode_mcp_name("stripe.refund.create"), "stripe.refund.create")
        encoded = encode_mcp_name("tool/café")
        self.assertTrue(encoded.startswith("=?base64?"))
        self.assertTrue(encoded.endswith("?="))

    def test_discover_and_list_tools(self) -> None:
        _RecordingHandler.next_status = 200
        _RecordingHandler.next_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"protocolVersion": "2026-07-28", "serverInfo": {"name": "sagad"}},
        }
        res = self.client.discover()
        self.assertEqual(res["protocolVersion"], "2026-07-28")
        self.assertEqual(_RecordingHandler.last_headers["mcp-protocol-version"], "2026-07-28")
        self.assertEqual(_RecordingHandler.last_headers["mcp-method"], "server/discover")
        self.assertEqual(_RecordingHandler.last_headers["authorization"], "Bearer agent-tok")

        _RecordingHandler.next_payload = {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {"tools": [{"name": "stripe.customer_balance.credit"}]},
        }
        tools = self.client.list_tools()
        self.assertEqual(len(tools), 1)
        self.assertEqual(_RecordingHandler.last_headers["mcp-method"], "tools/list")

    def test_run_context_propagates_run_id(self) -> None:
        _RecordingHandler.next_status = 200
        _RecordingHandler.next_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "run_id": "run_ctx_1",
                "step_seq": 1,
                "state": "COMMITTED",
                "extracted": {"ending_balance": -4500},
            },
        }
        with self.client.run("run_ctx_1") as ctx:
            self.assertEqual(ctx.run_id, "run_ctx_1")
            out = self.client.call_tool("stripe.customer_balance.credit", {"amount_cents": 4500})
        self.assertEqual(out.state, "COMMITTED")
        self.assertEqual(_RecordingHandler.last_headers["x-sagad-run-id"], "run_ctx_1")
        self.assertEqual(_RecordingHandler.last_headers["mcp-name"], "stripe.customer_balance.credit")
        self.assertEqual(_RecordingHandler.last_body["params"]["_meta"]["io.sagad/runId"], "run_ctx_1")

    def test_error_mapping(self) -> None:
        cases = [
            (503, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "LEDGER_UNAVAILABLE"}}, LedgerUnavailableError),
            (403, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32002, "message": "POLICY_DENIED", "data": {"rule_id": "r1", "reason": "blocked"}}}, PolicyDeniedError),
            (400, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32020, "message": "HeaderMismatch"}}, HeaderMismatchError),
            (401, "unauthorized", AuthenticationError),
            (403, "origin forbidden", AuthenticationError),
        ]
        for status, payload, exc_cls in cases:
            with self.subTest(exc=exc_cls.__name__, status=status):
                _RecordingHandler.next_status = status
                _RecordingHandler.next_payload = payload
                with self.assertRaises(exc_cls):
                    self.client.call_tool("stripe.refund.create", {})

    def test_awaiting_gate_error_fields(self) -> None:
        _RecordingHandler.next_status = 202
        _RecordingHandler.next_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "error": {
                "code": -32003,
                "message": "AWAITING_GATE",
                "data": {
                    "run_id": "run_99",
                    "step_seq": 3,
                    "tool_name": "stripe.refund.create",
                    "reason": "irreversible action",
                },
            },
        }
        with self.assertRaises(AwaitingGateError) as ctx:
            self.client.call_tool("stripe.refund.create", {}, run_id="run_99")
        self.assertEqual(ctx.exception.run_id, "run_99")
        self.assertEqual(ctx.exception.step_seq, 3)
        self.assertEqual(ctx.exception.tool_name, "stripe.refund.create")
        self.assertEqual(ctx.exception.reason, "irreversible action")


if __name__ == "__main__":
    unittest.main()
