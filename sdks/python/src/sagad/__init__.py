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
from .pytest_plugin import RetryVerificationResult, UndoVerificationError, UndoVerificationResult, UndoVerifier
from .readers import postgres_row, stripe_balance
from .writes import LostResponseResult, run_with_lost_response
from .redact import MARKER, scrub_any, scrub_text
from .undoable import (
    AsyncUndoContext,
    LeftoversReport,
    RevertRetryPolicy,
    SagaRollbackError,
    UndoContext,
    run_async_revert_with_retry,
    undoable,
)

__version__ = "0.3.2"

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
    "RevertRetryPolicy",
    "run_async_revert_with_retry",
    "SagaRollbackError",
    "LeftoversReport",
    "MARKER",
    "scrub_text",
    "scrub_any",
    "postgres_row",
    "stripe_balance",
    "LostResponseResult",
    "run_with_lost_response",
    "UndoVerifier",
    "UndoVerificationError",
    "UndoVerificationResult",
    "RetryVerificationResult",
]
