"""Mock Research MCP server over Streamable HTTP — synthetic fixtures only (MCP-04, ADR-010)."""

from __future__ import annotations

import os
from typing import Any

import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from mcp_servers.research import fetch_page_fixture, search_web_fixture


def create_mcp_server() -> FastMCP:
    """Create the offline fixture-only Research FastMCP server."""
    server = FastMCP("research-mcp")

    @server.tool()
    def search_web(query: str = "") -> list[dict[str, str]]:
        """Search offline synthetic web fixtures (zero external egress)."""
        return search_web_fixture(query)

    @server.tool()
    def fetch_page(url: str) -> dict[str, Any]:
        """Fetch an offline synthetic fixture page (zero external egress)."""
        return fetch_page_fixture(url)

    return server


def create_app() -> Starlette:
    """Mount the Streamable HTTP MCP endpoint alongside a /health probe."""
    mcp_server = create_mcp_server()

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "mcp-research"})

    # Keep FastMCP's lifespan so its HTTP session manager starts with the app.
    security = mcp_server.settings.transport_security
    if security is not None:
        security.allowed_hosts.append("mcp-research:8005")
    app = mcp_server.streamable_http_app()
    app.routes.insert(0, Route("/health", endpoint=health, methods=["GET"]))
    return app


def main() -> None:
    host = os.environ.get("MCP_HOST", "127.0.0.1")
    port = int(os.environ.get("MCP_PORT", "8005"))
    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()
