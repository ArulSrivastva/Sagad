"""Typed fail-closed exceptions matching Sagad MCP 2026-07-28 JSON-RPC error codes."""

from __future__ import annotations

from typing import Any


class SagadError(Exception):
    """Base exception for all Sagad SDK errors."""

    def __init__(self, message: str, code: int | None = None, data: Any = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.data = data


class LedgerUnavailableError(SagadError):
    """Raised on JSON-RPC -32001 (LEDGER_UNAVAILABLE)."""


class PolicyDeniedError(SagadError):
    """Raised on JSON-RPC -32002 (POLICY_DENIED)."""

    def __init__(self, message: str, rule_id: str = "", reason: str = "", data: Any = None) -> None:
        super().__init__(message, code=-32002, data=data)
        self.rule_id = rule_id
        self.reason = reason


class AwaitingGateError(SagadError):
    """Raised on JSON-RPC -32003 (AWAITING_GATE)."""

    def __init__(
        self,
        message: str,
        run_id: str = "",
        step_seq: int = 0,
        tool_name: str = "",
        reason: str = "",
        data: Any = None,
    ) -> None:
        super().__init__(message, code=-32003, data=data)
        self.run_id = run_id
        self.step_seq = step_seq
        self.tool_name = tool_name
        self.reason = reason


class HeaderMismatchError(SagadError):
    """Raised on JSON-RPC -32020 (HeaderMismatch)."""


class RunFencedError(SagadError):
    """Raised on JSON-RPC -32004 (RUN_FENCED)."""


class RunOwnerMismatchError(SagadError):
    """Raised on JSON-RPC -32005 (RUN_OWNER_MISMATCH)."""


class DriverMisconfiguredError(SagadError):
    """Raised on JSON-RPC -32006 (DRIVER_MISCONFIGURED)."""


class ExecutionFailedError(SagadError):
    """Raised on JSON-RPC -32007 (EXECUTION_FAILED)."""


class OutcomeUnknownError(SagadError):
    """Raised on JSON-RPC -32008 (OUTCOME_UNKNOWN)."""


class AuthenticationError(SagadError):
    """Raised on HTTP 401 or 403 responses without a JSON-RPC error body."""
