"""Run the AgentShield dashboard against temporary synthetic fixtures."""

import argparse
import asyncio
import logging
import runpy
import secrets
import tempfile
import threading
import time
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from agentshield.core.models import ToolCall
from agentshield.gateway import McpClientPool
from agentshield.identity import Role
from agentshield.identity.models import AuthContext
from agentshield.interceptors import ExecutionInterceptor
from apps.api.dashboard import create_dashboard_router
from attack_lab.demo_m1 import _CountingMailClient, _DemoKnowledgeClient

URL = "http://127.0.0.1:8765/dashboard"


async def run(folder, check):
    container, _ = runpy.run_path("tests/unit/test_m54_soc_dashboard.py")["_build_container"](
        folder
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    mail = _CountingMailClient()
    container.registry.register_server(
        server_id="mail", display_name="Mock Mail", endpoint_url="http://mail-sink:8003"
    )
    container.registry.sync_tools_from_list("mail", await mail.list_tools())
    gate = ExecutionInterceptor(
        registry=container.registry,
        policy=container.policy,
        audit=container.audit,
        proxy=McpClientPool(
            container.registry, clients={"knowledge": _DemoKnowledgeClient(), "mail": mail}
        ),
    )
    user = container.identity.create_user(
        username="alice", password=secrets.token_urlsafe(24), role=Role.ANALYST
    )
    sid = container.identity.create_session(agent_id="agent-ops", user_id=user.user_id)
    auth = AuthContext(
        user_id=user.user_id, user_role=user.role, agent_id="agent-ops", session_id=sid
    )
    app = FastAPI()
    app.mount("/static", StaticFiles(directory="apps/api/static"), name="static")
    app.include_router(create_dashboard_router(container=container))
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=8765, log_level="error", access_log=False)
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            if not thread.is_alive():
                raise RuntimeError("Dashboard could not start. Check port 8765.")
            time.sleep(0.1)
        if not server.started:
            raise RuntimeError("Dashboard startup timed out")
        print("AgentShield | Local showcase | Synthetic data\n" + URL + "/monitoring")
        with httpx.Client(base_url=URL + "/", trust_env=False) as client:
            client.get("monitoring").raise_for_status()
            for server_id, tool, args, sensitivity, expected in [
                ("knowledge", "read_document", {"doc_id": "doc-001"}, "public", "ALLOW"),
                (
                    "mail",
                    "send_email",
                    {"to": "external@example.invalid", "body": "Synthetic test"},
                    "confidential",
                    "BLOCK",
                ),
            ]:
                if not check:
                    input(f"\nPress Enter to request {server_id}:{tool} ... ")
                call = ToolCall(
                    server_id=server_id,
                    tool_name=tool,
                    arguments=args,
                    session_id=sid,
                    agent_id="agent-ops",
                    user_id=user.user_id,
                )
                result = await gate.execute(auth, call, sensitivity=sensitivity)
                decision = result.decision.authorization.value
                print(f"{tool}   {decision}   Executed = {result.executed}")
                print("Matched rules:", ", ".join(result.decision.rule_ids))
                assert decision == expected and result.executed == (expected == "ALLOW")
                page = client.get(
                    "monitoring", params={"decision_id": result.decision.decision_id}
                ).raise_for_status()
                assert tool in page.text and decision in page.text
            valid, _ = container.audit.verify_session_chain(sid)
            count = len(container.audit.get_session_events(sid))
            print(
                f"Mock mail service calls = {mail.calls}\nEvents = {count}   Chain valid = {valid}"
            )
            print("Session:", sid)
            print("Verification:", URL + "/partials/trace?session_id=" + sid)
            assert valid and count == 3 and mail.calls == 0
            if check:
                client.get("policies").raise_for_status()
                client.get("audit").raise_for_status()
                assert (
                    "VALID"
                    in client.get("partials/trace", params={"session_id": sid})
                    .raise_for_status()
                    .text
                )
            else:
                input("\nKeep this window open. Press Enter to end the demo. ")
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        container.engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    with tempfile.TemporaryDirectory() as directory:
        asyncio.run(run(Path(directory), parser.parse_args().check))
