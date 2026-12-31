"""Unit/ASGI tests for the AgentShield SOC Dashboard (FRONTEND_DESING.MD)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import create_engine

from agentshield.adapters import FakeModelProvider
from agentshield.approvals import ApprovalVerifier, ConsumedReceiptStore, generate_ed25519_keypair
from agentshield.approvals.store import metadata as approval_metadata
from agentshield.audit import AuditStore
from agentshield.audit.store import _metadata as audit_metadata
from agentshield.audit.trace_store import SqlExecutionTraceStore
from agentshield.audit.trace_store import metadata as trace_metadata
from agentshield.controls import SqlIdempotencyStore, idempotency_records_table
from agentshield.core.models import ContentDisposition
from agentshield.core.settings import Settings
from agentshield.gateway import McpClientPool
from agentshield.gateway.input import InputGateway
from agentshield.gateway.model_proxy import ModelSecurityProxy
from agentshield.gateway.output import OutputSecurityGateway
from agentshield.identity import IdentityService, Role
from agentshield.identity.models import metadata as identity_metadata
from agentshield.inspection import SqlQuarantineStore, quarantine_records_table
from agentshield.interceptors import ExecutionInterceptor
from agentshield.policy import PolicyEvaluator, load_policy_file
from agentshield.provenance import SessionTaintTracker
from agentshield.registry import RegistryService, ToolDefinitionInput
from agentshield.registry.models import metadata as registry_metadata
from agentshield.vault import TokenVault, generate_master_key
from apps.api.dashboard_service import mask_sensitive
from apps.api.deps import GatewayContainer
from apps.api.main import create_app
from apps.operations_agent.agent import OperationsReferenceAgent
from apps.operations_agent.checkpoints import CheckpointStore

DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"


class _StubKbClient:
    async def list_tools(self) -> list[ToolDefinitionInput]:
        return []

    async def call_tool(self, _tool_name: str, _arguments: dict[str, Any]) -> Any:
        return {"ok": True}


def _build_container(tmp_path: Path) -> tuple[GatewayContainer, str]:
    engine = create_engine(
        f"sqlite:///{tmp_path / 'soc.db'}", connect_args={"check_same_thread": False}
    )
    with engine.begin() as conn:
        mapped = conn.execution_options(
            schema_translate_map={"security": None, "audit": None, "approval": None}
        )
        audit_metadata.create_all(mapped)
        registry_metadata.create_all(mapped)
        identity_metadata.create_all(mapped)
        approval_metadata.create_all(mapped)
        quarantine_records_table.metadata.create_all(mapped)
        idempotency_records_table.metadata.create_all(mapped)
        trace_metadata.create_all(mapped)

    registry = RegistryService(engine)
    identity = IdentityService(engine, jwt_secret="test-soc-jwt-secret-key-32-bytes!!")
    policy = PolicyEvaluator(load_policy_file(DEFAULT_POLICY))
    audit = AuditStore(engine)
    consumed = ConsumedReceiptStore(engine)
    quarantine = SqlQuarantineStore(engine)
    idempotency = SqlIdempotencyStore(engine)
    traces = SqlExecutionTraceStore(engine)

    registry.register_server(
        server_id="knowledge", display_name="KB", endpoint_url="http://127.0.0.1:9/mcp"
    )
    registry.sync_tools_from_list(
        "knowledge",
        [
            ToolDefinitionInput(
                tool_name="read_document",
                description="Read doc",
                input_schema={"type": "object", "properties": {"doc_id": {"type": "string"}}},
                access_class="read",
            )
        ],
    )
    proxy = McpClientPool(registry, clients={"knowledge": _StubKbClient()})
    interceptor = ExecutionInterceptor(registry=registry, policy=policy, audit=audit, proxy=proxy)
    _, pub = generate_ed25519_keypair()
    verifier = ApprovalVerifier(pub, consumed_store=consumed)
    vault = TokenVault(master_key=generate_master_key(), audit=audit)
    model_proxy = ModelSecurityProxy(provider=FakeModelProvider([]), vault=vault, audit=audit)
    agent = OperationsReferenceAgent(
        input_gateway=InputGateway(),
        model_proxy=model_proxy,
        interceptor=interceptor,
        output_gateway=OutputSecurityGateway(),
        taint_tracker=SessionTaintTracker(),
        vault=vault,
        checkpoints=CheckpointStore(),
        traces=traces,  # type: ignore[arg-type]
    )
    identity.create_user(username="admin", password="admin-password", role=Role.ADMIN)
    identity.create_user(username="viewer", password="viewer-password", role=Role.VIEWER)
    _, agent_token = identity.register_agent(agent_id="agent-ops", display_name="Ops Agent")

    settings = Settings(
        app_env="test",
        policy_file_path=str(DEFAULT_POLICY),
        approval_service_url="http://127.0.0.1:9",
        knowledge_mcp_url="http://127.0.0.1:9/mcp",
        tasks_mcp_url="http://127.0.0.1:9/mcp",
        research_mcp_url="http://127.0.0.1:9/mcp",
        gemini_api_key="AIzaSySecretValueMustNeverLeak123456",
    )
    quarantine.put(
        source_tool_id="knowledge:read_document",
        session_id="sess-q1",
        disposition=ContentDisposition.QUARANTINE,
        reasons=["prompt_injection_pattern"],
        payload={"text": "<script>alert(1)</script>"},
    )
    container = GatewayContainer(
        settings=settings,
        engine=engine,
        registry=registry,
        identity=identity,
        policy=policy,
        audit=audit,
        consumed_receipts=consumed,
        approval_verifier=verifier,
        quarantine=quarantine,
        idempotency=idempotency,
        traces=traces,
        proxy=proxy,
        interceptor=interceptor,
        input_gateway=InputGateway(),
        output_gateway=OutputSecurityGateway(),
        taint_tracker=SessionTaintTracker(),
        vault=vault,
        model_proxy=model_proxy,
        agent=agent,
        checkpoints=CheckpointStore(),
        db_connected=True,
    )
    return container, agent_token


def test_mask_sensitive_redacts_secrets_and_tokens() -> None:
    sample = {
        "api_key": "super-secret",
        "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef",
        "nested": {"note": "key=AIzaSyDummySecretValue1234567890", "safe": "hello"},
    }
    masked = mask_sensitive(sample)
    assert masked["api_key"] == "***REDACTED***"
    assert masked["authorization"] == "***REDACTED***"
    assert "AIzaSyDummy" not in masked["nested"]["note"]
    assert masked["nested"]["safe"] == "hello"


@pytest.mark.asyncio
async def test_soc_dashboard_pages_partials_rbac_csrf_and_no_secret_leak(tmp_path: Path) -> None:
    container, _ = _build_container(tmp_path)
    app = create_app(settings=container.settings, container=container)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Static CSS & JS served cleanly.
        assert (await client.get("/static/css/main.css")).status_code == 200
        assert (await client.get("/static/js/charts.js")).status_code == 200
        assert (await client.get("/static/js/dashboard.js")).status_code == 200

        # All 9 SOC pages + login render cleanly without exposing secrets or bare <script>.
        for path in (
            "/dashboard",
            "/dashboard/monitoring",
            "/dashboard/security-events",
            "/dashboard/approvals",
            "/dashboard/sessions",
            "/dashboard/registry",
            "/dashboard/audit",
            "/dashboard/policies",
            "/dashboard/settings",
            "/dashboard/login",
        ):
            resp = await client.get(path)
            assert resp.status_code == 200, path
            assert "AIzaSySecretValueMustNeverLeak" not in resp.text, path
            assert "<script>" not in resp.text, path

        # Approvals page honestly reports unreachable Approval Service instead of faking empty OK.
        appr_page = await client.get("/dashboard/approvals")
        assert "Approval Service" in appr_page.text
        assert "unreachable" in appr_page.text.lower()

        # CSRF enforced on state-changing routes.
        csrf_fail = await client.post("/dashboard/approvals/req-1/approve", data={})
        assert csrf_fail.status_code == 403

        policy_csrf_fail = await client.post(
            "/dashboard/policies/test",
            data={"user_role": "analyst", "server_id": "knowledge", "tool_name": "read_document"},
        )
        assert policy_csrf_fail.status_code == 403

        # Obtain CSRF cookie from client jar after visiting GET /dashboard/login.
        await client.get("/dashboard/login")
        csrf_token = client.cookies["agentshield_csrf"]

        # Policy simulator invokes real deterministic evaluator with valid CSRF.
        sim_resp = await client.post(
            "/dashboard/policies/test",
            data={
                "csrf_token": csrf_token,
                "user_role": "analyst",
                "agent_id": "agent-ops",
                "server_id": "knowledge",
                "tool_name": "read_document",
                "sensitivity": "public",
            },
        )
        assert sim_resp.status_code == 200
        assert "ALLOW" in sim_resp.text

        # Unauthenticated approval action rejected (401).
        unauth_appr = await client.post(
            "/dashboard/approvals/req-1/approve",
            data={"csrf_token": csrf_token},
        )
        assert unauth_appr.status_code == 401

        # Viewer login succeeds, but cannot approve (403 RBAC) or reapprove tools (403).
        viewer_login = await client.post(
            "/dashboard/login",
            data={"username": "viewer", "password": "viewer-password", "csrf_token": csrf_token},
            follow_redirects=False,
        )
        assert viewer_login.status_code == 303
        csrf_token = client.cookies["agentshield_csrf"]

        viewer_appr = await client.post(
            "/dashboard/approvals/req-1/approve",
            data={"csrf_token": csrf_token},
        )
        assert viewer_appr.status_code == 403

        viewer_reapprove = await client.post(
            "/dashboard/registry/tools/reapprove",
            data={
                "csrf_token": csrf_token,
                "qualified_tool_id": "knowledge:read_document",
                "expected_fingerprint": "0" * 64,
            },
        )
        assert viewer_reapprove.status_code == 403

        # Evidence export returns valid JSON with attachment header.
        export_resp = await client.get("/dashboard/audit/export")
        assert export_resp.status_code == 200
        assert "attachment" in export_resp.headers.get("content-disposition", "")
        assert "policy_version" in export_resp.json()

        # Global search partial finds registered tool.
        search_resp = await client.get("/dashboard/partials/search?q=knowledge")
        assert search_resp.status_code == 200
        assert "knowledge:read_document" in search_resp.text
