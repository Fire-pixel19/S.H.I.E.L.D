"""Exercise the actual HTTP transport including ASGI lifespan."""

import asyncio
import socket
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
import uvicorn
from sqlalchemy import create_engine

from agentshield.adapters import FakeModelProvider, ModelResponse, ProposedToolAction
from agentshield.audit.store import AuditStore, _metadata
from agentshield.gateway import McpClientPool
from agentshield.gateway.input import InputGateway
from agentshield.gateway.mcp_proxy import StreamableHttpMcpClient
from agentshield.gateway.model_proxy import ModelSecurityProxy
from agentshield.gateway.output import OutputSecurityGateway
from agentshield.identity.models import AuthContext, Role
from agentshield.interceptors import ExecutionInterceptor
from agentshield.policy import PolicyEvaluator, load_policy_file
from agentshield.provenance import SessionTaintTracker
from agentshield.registry import RegistryService
from agentshield.registry.models import metadata
from agentshield.vault import TokenVault, generate_master_key
from apps.operations_agent.agent import OperationsReferenceAgent
from mcp_servers.knowledge import server as knowledge
from mcp_servers.research import server as research
from mcp_servers.tasks import server as tasks


@asynccontextmanager
async def running_mcp(module):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(module.create_app(), log_config=None, ws="none"))
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(15):
                while not server.started:
                    if task.done():
                        await task
                        pytest.fail("MCP service stopped before startup")
                    await asyncio.sleep(0.02)
                yield f"http://127.0.0.1:{port}/mcp"
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, timeout=5)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("module", "tool"),
    [(knowledge, "search_documents"), (tasks, "search_tasks"), (research, "search_web")],
)
async def test_mcp_http(module, tool):
    async with running_mcp(module) as url:
        client = StreamableHttpMcpClient(url)
        assert tool in {item.tool_name for item in await client.list_tools()}
        result = await client.call_tool(tool, {"query": "security"})
        assert not result["isError"]


@pytest.mark.integration
async def test_reference_agent_two_mcp_services():
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        mapped = conn.execution_options(schema_translate_map={"security": None, "audit": None})
        _metadata.create_all(mapped)
        metadata.create_all(mapped)
    registry = RegistryService(engine)
    audit = AuditStore(engine)
    vault = TokenVault(master_key=generate_master_key(), audit=audit)
    policy = PolicyEvaluator(load_policy_file(Path("policies/operations.yaml")))
    proxy = McpClientPool(registry)
    gate = ExecutionInterceptor(
        registry=registry, policy=policy, proxy=proxy, audit=audit, vault=vault
    )
    auth = AuthContext(user_id="alice", user_role=Role.ANALYST, agent_id="ops", session_id="paired")
    async with running_mcp(knowledge) as kb, running_mcp(tasks) as ts:
        proposals = []
        for name, url, tool in [
            ("knowledge", kb, "search_documents"),
            ("tasks", ts, "search_tasks"),
        ]:
            registry.register_server(server_id=name, display_name=name, endpoint_url=url)
            tools = await proxy.get_client(name).list_tools()
            registry.sync_tools_from_list(name, [t for t in tools if t.tool_name == tool])
            proposals.append(
                ModelResponse(
                    model_id="fixture",
                    proposed_actions=[
                        ProposedToolAction(
                            server_id=name, tool_name=tool, arguments={"query": "security"}
                        )
                    ],
                )
            )
        proposals.append(ModelResponse(model_id="fixture", content="Search complete"))
        agent = OperationsReferenceAgent(
            input_gateway=InputGateway(),
            model_proxy=ModelSecurityProxy(
                provider=FakeModelProvider(proposals), vault=vault, audit=audit
            ),
            interceptor=gate,
            output_gateway=OutputSecurityGateway(),
            taint_tracker=SessionTaintTracker(),
            vault=vault,
        )
        result = await agent.run(auth, "Search documents and tasks", correlation_id="paired-run")
        assert len(result.tool_results) == 2
        assert all(r.executed and not r.output["isError"] for r in result.tool_results)
        assert result.final_output.delivered_text == "Search complete"
        assert audit.verify_session_chain(auth.session_id)[0]
