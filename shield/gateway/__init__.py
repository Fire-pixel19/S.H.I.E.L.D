"""Gateway components: argument validation and MCP Security Proxy (GW-01, GW-02)."""

from shield.gateway.mcp_proxy import (
    McpClientPool,
    McpProxyError,
    McpServerClient,
    StreamableHttpMcpClient,
)
from shield.gateway.validation import (
    ArgumentValidationError,
    ValidatedArguments,
    validate_tool_arguments,
)

__all__ = [
    "ArgumentValidationError",
    "McpClientPool",
    "McpProxyError",
    "McpServerClient",
    "StreamableHttpMcpClient",
    "ValidatedArguments",
    "validate_tool_arguments",
]
