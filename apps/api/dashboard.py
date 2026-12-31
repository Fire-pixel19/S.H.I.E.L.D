"""AgentShield SOC Operator Dashboard (FastAPI + Jinja2 + HTMX, FRONTEND_DESING.MD)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from agentshield import __version__
from agentshield.approvals.service import ApprovalRequest
from agentshield.audit.trace import ExecutionEvent
from agentshield.core.models import Authorization, ContentDisposition, DecisionRecord, ToolCall
from agentshield.identity import AuthenticationError, Role, UserPrincipal
from agentshield.policy import EvaluationContext
from agentshield.registry import RegistryError
from agentshield.registry.drift import reapprove_tool_version
from agentshield.registry.models import McpServerRecord, ToolRecord
from apps.api.dashboard_service import (
    ServiceHealthStatus,
    check_all_services,
    compute_overview_metrics,
    fetch_approval_requests,
    generate_csrf_token,
    infer_security_category,
    mask_sensitive,
    read_policy_yaml,
    sanitize_evidence_payload,
    submit_approval_action,
    verify_csrf_token,
)

if TYPE_CHECKING:
    from apps.api.deps import GatewayContainer

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_AUTH_COOKIE = "agentshield_jwt"
_CSRF_COOKIE = "agentshield_csrf"

templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))


def _ensure_csrf(request: Request) -> tuple[str, bool]:
    existing = request.cookies.get(_CSRF_COOKIE)
    if existing and len(existing) >= 16:
        return existing, False
    return generate_csrf_token(), True


def _set_csrf_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=_CSRF_COOKIE,
        value=token,
        httponly=True,
        samesite="strict",
        secure=False,  # Local HTTP dev; set True behind TLS reverse proxy.
        path="/",
    )


def _current_user(request: Request, container: GatewayContainer | None) -> UserPrincipal | None:
    if container is None:
        return None
    raw_token: str | None = request.cookies.get(_AUTH_COOKIE)
    if not raw_token:
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.lower().startswith("bearer "):
            raw_token = auth_header.split(" ", maxsplit=1)[1].strip()
    if not raw_token:
        return None
    try:
        return container.identity.verify_user_jwt(raw_token)
    except AuthenticationError:
        return None


def _submitted_csrf(request: Request, form_csrf: str | None) -> str | None:
    return form_csrf or request.headers.get("X-CSRF-Token")


def _base_context(
    *,
    request: Request | None,
    container: GatewayContainer | None,
    active_nav: str,
    csrf_token: str,
    current_user: UserPrincipal | None = None,
    pending_approval_count: int = 0,
) -> dict[str, Any]:
    return {
        "request": request,
        "version": __version__,
        "active_nav": active_nav,
        "db_connected": container.db_connected if container is not None else False,
        "current_user": current_user,
        "csrf_token": csrf_token,
        "pending_approval_count": pending_approval_count,
    }


def _severity_for(decision: DecisionRecord) -> str:
    if decision.disposition == ContentDisposition.REJECT:
        return "CRITICAL"
    if decision.authorization == Authorization.BLOCK:
        return "HIGH"
    if decision.disposition == ContentDisposition.QUARANTINE:
        return "HIGH"
    if decision.authorization == Authorization.REQUIRE_APPROVAL:
        return "MEDIUM"
    if decision.disposition == ContentDisposition.RESTRICT:
        return "LOW"
    return "INFO"


def render_dashboard_page(
    *,
    approvals: list[ApprovalRequest],
    trace_events: list[ExecutionEvent],
    decisions: list[DecisionRecord] | None = None,
    servers: list[McpServerRecord] | None = None,
    tools: list[ToolRecord] | None = None,
    session_ids: list[str] | None = None,
    policy_version: str = "unconfigured",
    db_connected: bool = False,
) -> str:
    """Render an auto-escaped SOC dashboard overview page (kept compatible with unit tests)."""
    decision_list = decisions or []
    server_list = servers or []
    tool_list = tools or []
    _ = session_ids
    metrics = compute_overview_metrics(
        decisions=decision_list,
        quarantine_records=[],
        sessions=[],
        pending_approvals=sum(1 for a in approvals if a.status == "pending"),
        audit_event_count=len(trace_events),
    )
    now = datetime.now(tz=UTC).strftime("%H:%M:%S UTC")
    services = [
        ServiceHealthStatus(
            name="FastAPI Gateway",
            status="Operational",
            checked_at=now,
            latency_ms=0.2,
            detail="Active process",
        ),
        ServiceHealthStatus(
            name="PostgreSQL",
            status="Operational" if db_connected else "Unknown",
            checked_at=now,
            detail="Connected" if db_connected else "Standalone mode",
        ),
    ]
    ctx: dict[str, Any] = {
        "version": __version__,
        "active_nav": "overview",
        "db_connected": db_connected,
        "current_user": None,
        "csrf_token": "",
        "pending_approval_count": sum(1 for a in approvals if a.status == "pending"),
        "policy_version": policy_version,
        "window_hours": 24,
        "approval_error": None,
        "services": services,
        "kpis": metrics["kpis"],
        "charts": metrics["charts"],
        "decisions": decision_list,
        "server_count": len(server_list),
        "tool_count": len(tool_list),
        "quarantined_tools": sum(1 for t in tool_list if t.status == "quarantined"),
    }
    html_out = templates.get_template("pages/overview.html").render(**ctx)
    if trace_events:
        # Include escaped trace snippet so callers passing trace_events see them rendered safely.
        trace_html = templates.get_template("partials/trace_panel.html").render(
            trace_events=trace_events,
            session_id=None,
            chain_ok=None,
            chain_error=None,
        )
        html_out = html_out.replace(
            "</main>", f'<section class="panel">{trace_html}</section></main>'
        )
    return html_out


def create_dashboard_router(
    *,
    container: GatewayContainer | None = None,
    get_approvals: list[ApprovalRequest] | None = None,
    get_trace: list[ExecutionEvent] | None = None,
) -> APIRouter:
    """Create the FastAPI router exposing the full AgentShield SOC Console."""
    router = APIRouter(prefix="/dashboard", tags=["dashboard"])
    static_trace = get_trace or []
    _ = get_approvals

    def _render_page(
        request: Request,
        template_name: str,
        *,
        active_nav: str,
        extra: dict[str, Any],
        status_code: int = 200,
    ) -> HTMLResponse:
        csrf_token, is_new = _ensure_csrf(request)
        user = _current_user(request, container)
        ctx = _base_context(
            request=request,
            container=container,
            active_nav=active_nav,
            csrf_token=csrf_token,
            current_user=user,
            pending_approval_count=int(extra.pop("pending_approval_count", 0)),
        )
        ctx.update(extra)
        resp = templates.TemplateResponse(
            request=request,
            name=template_name,
            context=ctx,
            status_code=status_code,
        )
        if is_new:
            _set_csrf_cookie(resp, csrf_token)
        return resp

    def _render_partial(
        request: Request,
        template_name: str,
        context: dict[str, Any],
        *,
        status_code: int = 200,
    ) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name=template_name,
            context=context,
            status_code=status_code,
        )

    @router.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request) -> HTMLResponse:
        return _render_page(
            request,
            "pages/login.html",
            active_nav="",
            extra={"error": None},
        )

    @router.post("/login", response_model=None)
    async def login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
        csrf_token: str | None = Form(default=None),
    ) -> Response:
        cookie_csrf = request.cookies.get(_CSRF_COOKIE)
        if not verify_csrf_token(cookie_csrf, _submitted_csrf(request, csrf_token)):
            return _render_page(
                request,
                "pages/login.html",
                active_nav="",
                extra={"error": "Invalid or missing CSRF token. Refresh and try again."},
                status_code=403,
            )
        if container is None:
            return _render_page(
                request,
                "pages/login.html",
                active_nav="",
                extra={"error": "Authentication unavailable in standalone mode."},
                status_code=503,
            )
        try:
            user = container.identity.authenticate_user(username.strip(), password)
        except AuthenticationError:
            return _render_page(
                request,
                "pages/login.html",
                active_nav="",
                extra={"error": "Invalid username or password."},
                status_code=401,
            )
        token = container.identity.issue_user_jwt(user)
        resp = RedirectResponse(url="/dashboard", status_code=303)
        resp.set_cookie(
            key=_AUTH_COOKIE,
            value=token,
            httponly=True,
            samesite="strict",
            secure=False,
            path="/",
        )
        new_csrf = generate_csrf_token()
        _set_csrf_cookie(resp, new_csrf)
        return resp

    @router.post("/logout", response_model=None)
    async def logout_submit(
        request: Request,
        csrf_token: str | None = Form(default=None),
    ) -> Response:
        cookie_csrf = request.cookies.get(_CSRF_COOKIE)
        if not verify_csrf_token(cookie_csrf, _submitted_csrf(request, csrf_token)):
            return JSONResponse(status_code=403, content={"detail": "Invalid CSRF token"})
        resp = RedirectResponse(url="/dashboard/login", status_code=303)
        resp.delete_cookie(_AUTH_COOKIE, path="/")
        return resp

    @router.get("", response_class=HTMLResponse)
    async def overview_page(
        request: Request,
        window_hours: int = Query(default=24, ge=1, le=720),
    ) -> HTMLResponse:
        services = await check_all_services(container)
        if container is None:
            metrics = compute_overview_metrics(
                decisions=[],
                quarantine_records=[],
                sessions=[],
                pending_approvals=0,
                audit_event_count=0,
                window_hours=window_hours,
            )
            return _render_page(
                request,
                "pages/overview.html",
                active_nav="overview",
                extra={
                    "policy_version": "unconfigured",
                    "window_hours": window_hours,
                    "approval_error": None,
                    "services": services,
                    "kpis": metrics["kpis"],
                    "charts": metrics["charts"],
                    "decisions": [],
                    "server_count": 0,
                    "tool_count": 0,
                    "quarantined_tools": 0,
                },
            )

        decisions = container.audit.list_decisions(limit=200)
        quarantine_records = container.quarantine.list_records()
        sessions = container.identity.list_sessions(limit=200)
        servers = container.registry.list_servers()
        tools = container.registry.list_tools()
        audit_events = container.audit.list_events(limit=200)
        appr = await fetch_approval_requests(container)
        pending_count = sum(
            1 for r in appr.requests if str(r.get("status", "")).lower() == "pending"
        )
        metrics = compute_overview_metrics(
            decisions=decisions,
            quarantine_records=quarantine_records,
            sessions=sessions,
            pending_approvals=pending_count,
            audit_event_count=len(audit_events),
            window_hours=window_hours,
        )
        return _render_page(
            request,
            "pages/overview.html",
            active_nav="overview",
            extra={
                "policy_version": container.policy.policy_version,
                "window_hours": window_hours,
                "approval_error": appr.error if not appr.ok else None,
                "services": services,
                "kpis": metrics["kpis"],
                "charts": metrics["charts"],
                "decisions": decisions[:25],
                "server_count": len(servers),
                "tool_count": len(tools),
                "quarantined_tools": sum(1 for t in tools if t.status == "quarantined"),
                "pending_approval_count": pending_count,
            },
        )

    @router.get("/monitoring", response_class=HTMLResponse)
    async def monitoring_page(
        request: Request,
        session_id: str = Query(default=""),
        tool: str = Query(default=""),
        authorization: str = Query(default=""),
        disposition: str = Query(default=""),
        decision_id: str = Query(default=""),
    ) -> HTMLResponse:
        decisions = _filter_decisions(
            container,
            session_id=session_id,
            tool=tool,
            authorization=authorization,
            disposition=disposition,
        )
        inspected_ctx = _build_inspector_context(container, decision_id)
        return _render_page(
            request,
            "pages/monitoring.html",
            active_nav="monitoring",
            extra={
                "decisions": decisions,
                "filters": {
                    "session_id": session_id.strip(),
                    "tool": tool.strip(),
                    "authorization": authorization.strip().upper(),
                    "disposition": disposition.strip().upper(),
                },
                **inspected_ctx,
            },
        )

    @router.get("/security-events", response_class=HTMLResponse)
    async def security_events_page(
        request: Request,
        q: str = Query(default=""),
    ) -> HTMLResponse:
        quarantine_records = container.quarantine.list_records() if container is not None else []
        all_decisions = container.audit.list_decisions(limit=200) if container is not None else []
        needle = q.strip().lower()
        events: list[dict[str, Any]] = []
        for d in all_decisions:
            if (
                d.authorization == Authorization.ALLOW
                and d.disposition == ContentDisposition.ACCEPT
            ):
                continue
            haystack = " ".join(
                [d.qualified_tool_id, d.session_id, *d.rule_ids, *d.reasons]
            ).lower()
            if needle and needle not in haystack:
                continue
            events.append(
                {
                    "decision": d,
                    "category": infer_security_category(d),
                    "severity": _severity_for(d),
                }
            )
        return _render_page(
            request,
            "pages/security_events.html",
            active_nav="security_events",
            extra={
                "quarantine_records": quarantine_records,
                "events": events,
                "query": q.strip(),
            },
        )

    @router.get("/approvals", response_class=HTMLResponse)
    async def approvals_page(request: Request) -> HTMLResponse:
        appr = await fetch_approval_requests(container)
        pending_count = sum(
            1 for r in appr.requests if str(r.get("status", "")).lower() == "pending"
        )
        return _render_page(
            request,
            "pages/approvals.html",
            active_nav="approvals",
            extra={
                "approval_service_url": (
                    container.settings.approval_service_url
                    if container is not None
                    else "unconfigured"
                ),
                "requests": appr.requests,
                "approval_error": appr.error,
                "action_message": None,
                "action_error": None,
                "pending_approval_count": pending_count,
            },
        )

    @router.post("/approvals/{request_id}/approve", response_class=HTMLResponse)
    async def approve_action(
        request: Request,
        request_id: str,
        csrf_token: str | None = Form(default=None),
    ) -> HTMLResponse:
        return await _handle_approval_mutation(
            request, container, request_id=request_id, action="approve", form_csrf=csrf_token
        )

    @router.post("/approvals/{request_id}/reject", response_class=HTMLResponse)
    async def reject_action(
        request: Request,
        request_id: str,
        csrf_token: str | None = Form(default=None),
    ) -> HTMLResponse:
        return await _handle_approval_mutation(
            request, container, request_id=request_id, action="reject", form_csrf=csrf_token
        )

    @router.get("/sessions", response_class=HTMLResponse)
    async def sessions_page(
        request: Request,
        session_id: str = Query(default=""),
    ) -> HTMLResponse:
        sessions = container.identity.list_sessions(limit=200) if container is not None else []
        cleaned = session_id.strip()
        session_decisions: list[DecisionRecord] = []
        session_traces: list[ExecutionEvent] = []
        session_audit = []
        chain_ok: bool | None = None
        chain_error: str | None = None
        if container is not None and cleaned:
            session_decisions = container.audit.list_decisions(session_id=cleaned, limit=200)
            session_traces = container.traces.get_trace(cleaned)
            session_audit = container.audit.get_session_events(cleaned)
            chain_ok, chain_error = container.audit.verify_session_chain(cleaned)
        return _render_page(
            request,
            "pages/sessions.html",
            active_nav="sessions",
            extra={
                "sessions": sessions,
                "selected_session_id": cleaned or None,
                "session_decisions": session_decisions,
                "session_traces": session_traces,
                "session_audit": session_audit,
                "chain_ok": chain_ok,
                "chain_error": chain_error,
            },
        )

    @router.get("/registry", response_class=HTMLResponse)
    async def registry_page(
        request: Request,
        message: str | None = Query(default=None),
        error: str | None = Query(default=None),
    ) -> HTMLResponse:
        servers = container.registry.list_servers() if container is not None else []
        tools = container.registry.list_tools() if container is not None else []
        return _render_page(
            request,
            "pages/registry.html",
            active_nav="registry",
            extra={
                "servers": servers,
                "tools": tools,
                "action_message": message,
                "action_error": error,
            },
        )

    @router.post("/registry/tools/reapprove", response_class=HTMLResponse)
    async def reapprove_tool_action(
        request: Request,
        qualified_tool_id: str = Form(...),
        expected_fingerprint: str = Form(...),
        csrf_token: str | None = Form(default=None),
    ) -> HTMLResponse:
        cookie_csrf = request.cookies.get(_CSRF_COOKIE)
        if not verify_csrf_token(cookie_csrf, _submitted_csrf(request, csrf_token)):
            return _render_registry_with_status(
                request, error="Invalid or missing CSRF token.", status_code=403
            )
        user = _current_user(request, container)
        if user is None:
            return _render_registry_with_status(
                request, error="Authentication required to reapprove tools.", status_code=401
            )
        if user.role != Role.ADMIN:
            return _render_registry_with_status(
                request, error="Admin role required to reapprove tools.", status_code=403
            )
        if container is None:
            return _render_registry_with_status(
                request, error="Standalone mode: registry unavailable.", status_code=503
            )
        try:
            reapprove_tool_version(
                container.registry,
                container.audit,
                qualified_tool_id=qualified_tool_id,
                expected_fingerprint=expected_fingerprint,
                approved_by=user.username,
                correlation_id=str(uuid4()),
            )
        except RegistryError as exc:
            return _render_registry_with_status(request, error=str(exc), status_code=400)
        return _render_registry_with_status(
            request,
            message=f"Reapproved {qualified_tool_id} and recorded audit event.",
            status_code=200,
        )

    def _render_registry_with_status(
        request: Request,
        *,
        message: str | None = None,
        error: str | None = None,
        status_code: int = 200,
    ) -> HTMLResponse:
        servers = container.registry.list_servers() if container is not None else []
        tools = container.registry.list_tools() if container is not None else []
        return _render_page(
            request,
            "pages/registry.html",
            active_nav="registry",
            extra={
                "servers": servers,
                "tools": tools,
                "action_message": message,
                "action_error": error,
            },
            status_code=status_code,
        )

    @router.get("/audit", response_class=HTMLResponse)
    async def audit_page(request: Request) -> HTMLResponse:
        session_ids = container.audit.list_session_ids(limit=100) if container is not None else []
        audit_events = container.audit.list_events(limit=100) if container is not None else []
        return _render_page(
            request,
            "pages/audit.html",
            active_nav="audit",
            extra={
                "session_ids": session_ids,
                "audit_events": audit_events,
                "trace_events": static_trace,
                "session_id": None,
                "chain_ok": None,
                "chain_error": None,
            },
        )

    @router.get("/audit/export")
    async def audit_export() -> JSONResponse:
        if container is None:
            return JSONResponse(
                content={"exported_at": datetime.now(tz=UTC).isoformat(), "events": []}
            )
        events = container.audit.list_events(limit=250)
        decisions = container.audit.list_decisions(limit=250)
        return JSONResponse(
            content={
                "exported_at": datetime.now(tz=UTC).isoformat(),
                "policy_version": container.policy.policy_version,
                "audit_events": [
                    sanitize_evidence_payload(ev.model_dump(mode="json")) for ev in events
                ],
                "security_decisions": [
                    sanitize_evidence_payload(d.model_dump(mode="json")) for d in decisions
                ],
            },
            headers={"Content-Disposition": 'attachment; filename="agentshield-evidence.json"'},
        )

    @router.get("/policies", response_class=HTMLResponse)
    async def policies_page(request: Request) -> HTMLResponse:
        if container is None:
            return _render_page(
                request,
                "pages/policies.html",
                active_nav="policies",
                extra={
                    "policy_version": "unconfigured",
                    "policy_hash": "-" * 32,
                    "rules": [],
                    "default_auth": "BLOCK",
                    "default_disp": "REJECT",
                    "policy_yaml": "# DATABASE_URL not configured (standalone mode)",
                },
            )
        return _render_page(
            request,
            "pages/policies.html",
            active_nav="policies",
            extra={
                "policy_version": container.policy.policy_version,
                "policy_hash": container.policy.content_hash,
                "rules": container.policy.rules,
                "default_auth": container.policy.default_authorization.value,
                "default_disp": container.policy.default_disposition.value,
                "policy_yaml": read_policy_yaml(container.settings.policy_file_path),
            },
        )

    @router.post("/policies/test", response_class=HTMLResponse)
    async def policy_test_action(
        request: Request,
        user_role: str = Form("analyst"),
        agent_id: str = Form("agent-ops"),
        server_id: str = Form("knowledge"),
        tool_name: str = Form("read_document"),
        destination: str = Form(""),
        sensitivity: str = Form("public"),
        csrf_token: str | None = Form(default=None),
    ) -> HTMLResponse:
        cookie_csrf = request.cookies.get(_CSRF_COOKIE)
        if not verify_csrf_token(cookie_csrf, _submitted_csrf(request, csrf_token)):
            return _render_partial(
                request,
                "partials/policy_test_result.html",
                {"error": "Invalid or missing CSRF token.", "result": None},
                status_code=403,
            )
        if container is None:
            return _render_partial(
                request,
                "partials/policy_test_result.html",
                {"error": "Policy evaluator unavailable in standalone mode.", "result": None},
                status_code=503,
            )
        try:
            call = ToolCall(
                server_id=server_id.strip(),
                tool_name=tool_name.strip(),
                arguments={},
                correlation_id=f"dryrun-{uuid4()}",
                session_id="policy-simulator",
                agent_id=agent_id.strip(),
                user_id="policy-simulator",
            )
            ctx = EvaluationContext(
                user_role=user_role.strip(),
                destination=destination.strip() or None,
                sensitivity=sensitivity.strip(),
            )
            result = container.policy.evaluate(call, ctx, dry_run=True)
        except Exception as exc:
            return _render_partial(
                request,
                "partials/policy_test_result.html",
                {"error": f"Invalid simulator input: {exc}", "result": None},
                status_code=400,
            )
        return _render_partial(
            request,
            "partials/policy_test_result.html",
            {"error": None, "result": result},
        )

    @router.get("/settings", response_class=HTMLResponse)
    async def settings_page(request: Request) -> HTMLResponse:
        if container is None:
            return _render_page(
                request,
                "pages/settings.html",
                active_nav="settings",
                extra={
                    "config": {
                        "app_env": "standalone",
                        "model_provider": "unconfigured",
                        "gemini_model_id": "-",
                        "gemini_key_set": False,
                        "approval_pub_key_set": False,
                        "policy_file_path": "-",
                        "knowledge_mcp_url": "-",
                        "tasks_mcp_url": "-",
                        "research_mcp_url": "-",
                        "approval_service_url": "-",
                    },
                    "users": [],
                    "agents": [],
                },
            )
        s = container.settings
        return _render_page(
            request,
            "pages/settings.html",
            active_nav="settings",
            extra={
                "config": {
                    "app_env": s.app_env,
                    "model_provider": s.model_provider,
                    "gemini_model_id": s.gemini_model_id,
                    "gemini_key_set": bool(s.gemini_api_key),
                    "approval_pub_key_set": bool(s.approval_public_key_b64),
                    "policy_file_path": s.policy_file_path,
                    "knowledge_mcp_url": s.knowledge_mcp_url,
                    "tasks_mcp_url": s.tasks_mcp_url,
                    "research_mcp_url": s.research_mcp_url,
                    "approval_service_url": s.approval_service_url,
                },
                "users": container.identity.list_users(),
                "agents": container.identity.list_agents(),
            },
        )

    # --- HTMX Partials ---

    @router.get("/partials/health", response_class=HTMLResponse)
    async def health_partial(request: Request) -> HTMLResponse:
        services = await check_all_services(container)
        return _render_partial(request, "partials/service_health.html", {"services": services})

    @router.get("/partials/decisions", response_class=HTMLResponse)
    async def decisions_partial(request: Request) -> HTMLResponse:
        decisions = container.audit.list_decisions(limit=50) if container is not None else []
        return _render_partial(request, "partials/decisions_table.html", {"decisions": decisions})

    @router.get("/partials/monitoring", response_class=HTMLResponse)
    async def monitoring_partial(
        request: Request,
        session_id: str = Query(default=""),
        tool: str = Query(default=""),
        authorization: str = Query(default=""),
        disposition: str = Query(default=""),
    ) -> HTMLResponse:
        decisions = _filter_decisions(
            container,
            session_id=session_id,
            tool=tool,
            authorization=authorization,
            disposition=disposition,
        )
        return _render_partial(request, "partials/monitoring_table.html", {"decisions": decisions})

    @router.get("/partials/inspector", response_class=HTMLResponse)
    async def inspector_partial(
        request: Request,
        decision_id: str = Query(default=""),
    ) -> HTMLResponse:
        ctx = _build_inspector_context(container, decision_id)
        return _render_partial(request, "partials/execution_inspector.html", ctx)

    @router.get("/partials/approvals", response_class=HTMLResponse)
    async def approvals_partial(request: Request) -> HTMLResponse:
        csrf_token, _ = _ensure_csrf(request)
        appr = await fetch_approval_requests(container)
        return _render_partial(
            request,
            "partials/approvals_queue.html",
            {
                "requests": appr.requests,
                "approval_error": appr.error,
                "action_message": None,
                "action_error": None,
                "csrf_token": csrf_token,
            },
        )

    @router.get("/partials/trace", response_class=HTMLResponse)
    async def trace_partial(
        request: Request,
        session_id: str = Query(default=""),
    ) -> HTMLResponse:
        cleaned = session_id.strip()
        if container is None or not cleaned:
            return _render_partial(
                request,
                "partials/trace_panel.html",
                {
                    "trace_events": [],
                    "session_id": None,
                    "chain_ok": None,
                    "chain_error": None,
                    "event_count": 0,
                },
            )
        events = container.traces.get_trace(cleaned)
        audit_events = container.audit.get_session_events(cleaned)
        chain_ok, chain_err = container.audit.verify_session_chain(cleaned)
        status_label = chain_err or ("OK" if chain_ok else "Integrity check failed")
        return _render_partial(
            request,
            "partials/trace_panel.html",
            {
                "trace_events": events,
                "session_id": cleaned,
                "chain_ok": chain_ok,
                "chain_error": None if chain_ok else status_label,
                "event_count": len(audit_events),
            },
        )

    @router.get("/partials/search", response_class=HTMLResponse)
    async def search_partial(
        request: Request,
        q: str = Query(default=""),
    ) -> HTMLResponse:
        needle = q.strip().lower()
        hits: list[dict[str, str]] = []
        if container is not None and len(needle) >= 2:
            for sid in container.audit.list_session_ids(limit=100):
                if needle in sid.lower():
                    hits.append(
                        {
                            "label": sid,
                            "kind": "SESSION",
                            "href": f"/dashboard/sessions?session_id={sid}",
                        }
                    )
            for t in container.registry.list_tools():
                if needle in t.qualified_tool_id.lower():
                    hits.append(
                        {
                            "label": t.qualified_tool_id,
                            "kind": "TOOL",
                            "href": "/dashboard/registry",
                        }
                    )
            for d in container.audit.list_decisions(limit=100):
                if needle in d.decision_id.lower() or needle in d.correlation_id.lower():
                    hits.append(
                        {
                            "label": f"{d.decision_id[:12]} ({d.qualified_tool_id})",
                            "kind": "DECISION",
                            "href": f"/dashboard/monitoring?decision_id={d.decision_id}",
                        }
                    )
        return _render_partial(
            request,
            "partials/search_results.html",
            {"hits": hits[:12], "query": q.strip()},
        )

    return router


def _filter_decisions(
    container: GatewayContainer | None,
    *,
    session_id: str,
    tool: str,
    authorization: str,
    disposition: str,
) -> list[DecisionRecord]:
    if container is None:
        return []
    sid = session_id.strip() or None
    all_rows = container.audit.list_decisions(session_id=sid, limit=200)
    tool_q = tool.strip().lower()
    auth_q = authorization.strip().upper()
    disp_q = disposition.strip().upper()
    out: list[DecisionRecord] = []
    for d in all_rows:
        if tool_q and tool_q not in d.qualified_tool_id.lower():
            continue
        if auth_q and d.authorization.value.upper() != auth_q:
            continue
        if disp_q and d.disposition.value.upper() != disp_q:
            continue
        out.append(d)
    return out


def _build_inspector_context(
    container: GatewayContainer | None,
    decision_id: str,
) -> dict[str, Any]:
    cleaned = decision_id.strip()
    if container is None or not cleaned:
        return {
            "decision": None,
            "trace_events": [],
            "audit_event": None,
            "chain_ok": None,
            "chain_error": None,
        }
    decision = container.audit.get_decision(cleaned)
    if decision is None:
        return {
            "decision": None,
            "trace_events": [],
            "audit_event": None,
            "chain_ok": None,
            "chain_error": None,
        }
    trace_events = container.traces.list_by_correlation(decision.correlation_id)
    if not trace_events:
        trace_events = container.traces.get_trace(decision.session_id)
    audit_events = container.audit.get_session_events(decision.session_id)
    linked = next((ev for ev in audit_events if ev.decision_id == decision.decision_id), None)
    chain_ok, chain_error = container.audit.verify_session_chain(decision.session_id)
    return {
        "decision": decision,
        "trace_events": trace_events,
        "audit_event": linked,
        "chain_ok": chain_ok,
        "chain_error": chain_error,
    }


async def _handle_approval_mutation(
    request: Request,
    container: GatewayContainer | None,
    *,
    request_id: str,
    action: str,
    form_csrf: str | None,
) -> HTMLResponse:
    cookie_csrf = request.cookies.get(_CSRF_COOKIE)
    csrf_val = cookie_csrf or ""

    def _reply(
        *,
        requests_list: list[dict[str, Any]],
        approval_error: str | None = None,
        action_message: str | None = None,
        action_error: str | None = None,
        status_code: int = 200,
    ) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="partials/approvals_queue.html",
            context={
                "requests": requests_list,
                "approval_error": approval_error,
                "action_message": action_message,
                "action_error": action_error,
                "csrf_token": csrf_val,
            },
            status_code=status_code,
        )

    if not verify_csrf_token(cookie_csrf, _submitted_csrf(request, form_csrf)):
        return _reply(
            requests_list=[],
            action_error="Invalid or missing CSRF token.",
            status_code=403,
        )
    if container is None:
        return _reply(
            requests_list=[],
            action_error="Standalone mode: Approval Service not configured.",
            status_code=503,
        )
    user = _current_user(request, container)
    if user is None:
        appr = await fetch_approval_requests(container)
        return _reply(
            requests_list=appr.requests,
            approval_error=appr.error,
            action_error="Sign in required to approve or reject requests.",
            status_code=401,
        )
    if user.role not in (Role.ADMIN, Role.ANALYST):
        appr = await fetch_approval_requests(container)
        return _reply(
            requests_list=appr.requests,
            approval_error=appr.error,
            action_error="Operator or admin role required.",
            status_code=403,
        )

    res = await submit_approval_action(
        container,
        request_id=request_id,
        action=action,
        approver_user_id=user.user_id,
    )
    appr = await fetch_approval_requests(container)
    if not res.ok:
        return _reply(
            requests_list=appr.requests,
            approval_error=appr.error,
            action_error=res.error,
            status_code=400,
        )
    msg = (
        f"Approved {request_id[:12]} — signed single-use receipt issued by Approval Service."
        if action == "approve"
        else f"Rejected request {request_id[:12]}."
    )
    container.audit.append_event(
        correlation_id=str(uuid4()),
        session_id="dashboard-approvals",
        event_type=f"approval.{action}",
        actor_type="user",
        actor_id=user.username,
        payload=mask_sensitive({"request_id": request_id, "action": action}),
    )
    return _reply(
        requests_list=appr.requests,
        approval_error=appr.error,
        action_message=msg,
    )
