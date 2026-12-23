"""Zero-dependency Python SDK for the Sagad transactional MCP gateway."""

from .client import RunContext, SagadClient, ToolResult, encode_mcp_name
from .errors import (
    AwaitingGateError,
    AuthenticationError,
    HeaderMismatchError,
    LedgerUnavailableError,
    PolicyDeniedError,
    SagadError,
)

__all__ = [
    "SagadClient",
    "RunContext",
    "ToolResult",
    "encode_mcp_name",
    "SagadError",
    "LedgerUnavailableError",
    "PolicyDeniedError",
    "AwaitingGateError",
    "HeaderMismatchError",
    "AuthenticationError",
]
