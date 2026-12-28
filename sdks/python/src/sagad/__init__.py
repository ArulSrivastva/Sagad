"""Zero-dependency Python SDK for the Sagad transactional MCP gateway."""

from .client import RunContext, SagadClient, ToolResult, encode_mcp_name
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
from .redact import MARKER, scrub_any, scrub_text
from .undoable import AsyncUndoContext, LeftoversReport, SagaRollbackError, UndoContext, undoable

__version__ = "0.3.1"

__all__ = [
    "__version__",
    "SagadClient",
    "RunContext",
    "ToolResult",
    "encode_mcp_name",
    "SagadError",
    "LedgerUnavailableError",
    "PolicyDeniedError",
    "AwaitingGateError",
    "RunFencedError",
    "RunOwnerMismatchError",
    "DriverMisconfiguredError",
    "ExecutionFailedError",
    "OutcomeUnknownError",
    "HeaderMismatchError",
    "AuthenticationError",
    "undoable",
    "UndoContext",
    "AsyncUndoContext",
    "SagaRollbackError",
    "LeftoversReport",
    "MARKER",
    "scrub_text",
    "scrub_any",
]
