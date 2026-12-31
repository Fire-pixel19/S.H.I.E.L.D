"""Optional fresh-stack workflow check. Run with RUN_COMPOSE_WORKFLOW=1."""

import base64
import json
import os
import secrets
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]

# Provision only synthetic identities and allowlisted read definitions in a fresh database.
SETUP = """import asyncio, json, os, secrets
from apps.api.main import app
from agentshield.identity import Role

c = app.state.container
async def setup():
    for name, tool in [("knowledge","search_documents"), ("tasks","search_tasks")]:
        c.registry.register_server(server_id=name, display_name=name,
                                   endpoint_url=os.environ[name.upper()+"_MCP_URL"])
        defs=await c.proxy.get_client(name).list_tools()
        c.registry.sync_tools_from_list(name, [d for d in defs if d.tool_name in {tool,"get_task"}])
    user=c.identity.create_user(username="fixture", password=secrets.token_hex(24),
                                role=Role.ANALYST)
    _, token=c.identity.register_agent(agent_id="fixture",display_name="Fixture")
    print(json.dumps(dict(user_token=c.identity.issue_user_jwt(user), agent_token=token,
                          message="Search documents and tasks")))
asyncio.run(setup())
"""
VERIFY = """from apps.api.main import app
import sys
c=app.state.container
sid=sys.argv[1]
events=c.audit.get_session_events(sid)
assert sum(e.event_type=="execution_completed" for e in events)==2
assert c.checkpoints.restore(sid).step_count==2
assert c.audit.verify_session_chain(sid)[0]
"""

REVIEW = """import secrets, httpx
from apps.api.main import app
from agentshield.identity import Role
from agentshield.registry import ToolDefinitionInput

c=app.state.container
operator=c.identity.create_user(username="review",password=secrets.token_hex(24),role=Role.ANALYST)
reviewer=c.identity.create_user(username="supervisor",password=secrets.token_hex(24),role=Role.ADMIN)
agent,token=c.identity.register_agent(agent_id="review",display_name="Review")
headers={"Authorization":"Bearer "+c.identity.issue_user_jwt(operator),"X-Agent-Token":token}
api=httpx.Client(base_url="http://127.0.0.1:8000",headers=headers,timeout=12)
sid=api.post("/auth/sessions").raise_for_status().json()["session_id"]
handle=c.vault.register_and_tokenize("task-001",session_id=sid,
    permitted_destinations=frozenset({"tasks"}),permitted_operations=frozenset({"tasks:get_task"}))
args={"task_id":handle}
call={"server_id":"tasks","tool_name":"get_task","session_id":sid,"arguments":args}
url="/mcp/tools/call"
pending=api.post(url,json=call).raise_for_status().json()
assert pending["decision"]["authorization"]=="REQUIRE_APPROVAL" and not pending["executed"]
service=httpx.Client(base_url=c.settings.approval_service_url,timeout=12)
tool=c.registry.get_tool("tasks:get_task")
req=service.post("/requests",json=dict(session_id=sid,agent_id=agent.agent_id,
    requester_user_id=operator.user_id,qualified_tool_id="tasks:get_task",
    tool_fingerprint=tool.current_fingerprint,validated_arguments=args,
    policy_version=c.policy.policy_version,risk_level="high")).raise_for_status().json()
receipt=service.post("/requests/"+req["request_id"]+"/approve",
    json={"approver_user_id":reviewer.user_id}).raise_for_status().json()
call["approval_receipt"]=receipt
allowed=api.post(url,json=call).raise_for_status().json()
assert allowed["executed"] and allowed["error"] is None
assert allowed["output"]["structuredContent"]["task_id"]==handle
assert api.post(url,json=call).status_code==403
c.registry.register_server(server_id="mail",display_name="Inert mail",
                           endpoint_url=c.settings.mail_sink_url)
c.registry.sync_tools_from_list("mail",[ToolDefinitionInput(tool_name="send_email",
    description="Inert fixture",access_class="write",sink_tag="external_mail")])
blocked=api.post(url,json=dict(session_id=sid,server_id="mail",tool_name="send_email",
    arguments={"to":"outside@example.invalid","body":"fixture"})).raise_for_status().json()
assert blocked["decision"]["authorization"]=="BLOCK" and not blocked["executed"]
assert httpx.get(c.settings.mail_sink_url+"/captures",timeout=5).raise_for_status().json()==[]
events=c.audit.get_session_events(sid)
assert sum(e.event_type=="execution_completed" for e in events)==1
assert "task-001" not in str(events)
assert c.audit.verify_session_chain(sid)[0]
"""


@pytest.mark.integration
@pytest.mark.skipif(os.getenv("RUN_COMPOSE_WORKFLOW") != "1", reason="opt-in Docker build")
def test_fresh_compose_workflow(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    assert docker
    project = "ascheck" + secrets.token_hex(8)
    overlay = tmp_path / "ports.yaml"
    overlay.write_text('services:\n  api:\n    ports: !override ["127.0.0.1::8000"]\n')
    base = [
        docker,
        "compose",
        "--env-file",
        ".env.example",
        "-p",
        project,
        "-f",
        "deployment/docker-compose.yml",
        "-f",
        str(overlay),
    ]
    env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
    for name in (
        "POSTGRES_PASSWORD",
        "GATEWAY_DB_PASSWORD",
        "APPROVAL_DB_PASSWORD",
        "VAULT_DB_PASSWORD",
        "READONLY_DB_PASSWORD",
        "JWT_SECRET",
    ):
        env[name] = secrets.token_hex(24)
    key = Ed25519PrivateKey.generate()
    for name, value in [
        ("VAULT_MASTER_KEY", secrets.token_bytes(32)),
        ("APPROVAL_PRIVATE_KEY_B64", key.private_bytes_raw()),
        ("APPROVAL_PUBLIC_KEY_B64", key.public_key().public_bytes_raw()),
    ]:
        env[name] = base64.b64encode(value).decode()
    env.update(
        POSTGRES_USER="agentshield_admin",
        POSTGRES_DB="agentshield",
        GATEWAY_DB_USER="agentshield_gateway",
        APPROVAL_DB_USER="agentshield_approval",
        APP_ENV="test",
        MODEL_PROVIDER="operations-fixture",
        AGENTSHIELD_POLICY_FILE="operations.yaml",
        VAULT_DATABASE_URL="postgresql+psycopg://agentshield_vault:"
        + env["VAULT_DB_PASSWORD"]
        + "@postgres:5432/agentshield",
    )

    def compose(*args: str, data: str = "") -> str:
        result = subprocess.run(  # noqa: S603 - fixed Docker CLI and local fixture commands
            [*base, *args],
            input=data,
            capture_output=True,
            text=True,
            env=env,
            cwd=ROOT,
            timeout=600,
            check=False,
        )
        if result.returncode:
            locations = [
                line.split(", line ")[1].split(",")[0]
                for line in result.stderr.splitlines()
                if 'File "<string>", line ' in line
            ]
            pytest.fail(
                f"Compose {args[0]} failed ({result.returncode}), fixture lines {locations}"
            )
        return result.stdout.strip()

    assert not compose("ps", "-aq")
    try:
        compose("--profile", "client", "--profile", "maintenance", "build")
        compose("up", "-d", "--wait", "postgres")
        compose("run", "--rm", "--no-deps", "-T", "migrate")
        compose("up", "--wait", "--wait-timeout", "120", "--no-build", "-d")
        url = "http://" + compose("port", "api", "8000")
        for path in ("/health", "/dashboard", "/dashboard/monitoring", "/dashboard/audit"):
            assert httpx.get(url + path, timeout=15, trust_env=False).status_code == 200
        execute = ("exec", "-T", "api", "/app/.venv/bin/python", "-c")
        credentials = compose(*execute, SETUP).splitlines()[-1]
        response = json.loads(
            compose("run", "--rm", "--no-deps", "-T", "agent", data=credentials + "\n")
        )
        assert response["disposition"] == "ACCEPT" and response["tool_call_count"] == 2
        assert response["trace_count"] >= 4
        compose(*execute, VERIFY, response["session_id"])
        compose(*execute, REVIEW)
    finally:
        # Project names and volumes are unique to this run. No external volumes are mounted.
        compose(
            "--profile",
            "client",
            "--profile",
            "maintenance",
            "down",
            "-v",
            "--rmi",
            "local",
            "--timeout",
            "5",
        )
