"""Service helpers for the AgentShield SOC dashboard (health, approvals, metrics, masking)."""

from __future__ import annotations

import hmac
import re
import secrets
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
from sqlalchemy import text

from agentshield.audit.chain import sanitize_audit_payload
from agentshield.core.models import Authorization, ContentDisposition, DecisionRecord
from agentshield.inspection.engine import QuarantineRecord

if TYPE_CHECKING:
    from apps.api.deps import GatewayContainer

_SENSITIVE_KEY_RE = re.compile(
    r"(api[_-]?key|token|secret|password|passwd|authorization|cookie|private[_-]?key|master[_-]?key)",
    re.IGNORECASE,
)
_BEARER_VALUE_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE)
_KEY_VALUE_RE = re.compile(r"((?:sk|ags|AIza)[A-Za-z0-9_\-]{10,})")


@dataclass(frozen=True)
class ServiceHealthStatus:
    """Application-level health probe outcome for a single platform component."""

    name: str
    status: str  # Operational | Degraded | Unavailable | Unknown
    checked_at: str
    latency_ms: float | None = None
    detail: str = ""
    endpoint: str = ""


@dataclass(frozen=True)
class ApprovalProxyResult:
    """Result from calling the independent Approval Service over HTTP."""

    ok: bool
    requests: list[dict[str, Any]]
    error: str | None = None
    receipt: dict[str, Any] | None = None
    updated_request: dict[str, Any] | None = None


def mask_sensitive(value: Any) -> Any:
    """Recursively mask credentials, tokens, private keys, and API keys for UI display."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _SENSITIVE_KEY_RE.search(key_str):
                out[key_str] = "***REDACTED***"
            else:
                out[key_str] = mask_sensitive(v)
        return out
    if isinstance(value, list):
        return [mask_sensitive(item) for item in value]
    if isinstance(value, str):
        masked = _BEARER_VALUE_RE.sub(r"\1***REDACTED***", value)
        masked = _KEY_VALUE_RE.sub("***REDACTED***", masked)
        return masked
    return value


def generate_csrf_token() -> str:
    """Generate a cryptographically random CSRF token for double-submit protection."""
    return secrets.token_urlsafe(32)


def verify_csrf_token(cookie_token: str | None, submitted_token: str | None) -> bool:
    """Constant-time verification of double-submit CSRF tokens."""
    if not cookie_token or not submitted_token:
        return False
    return hmac.compare_digest(cookie_token, submitted_token)


def _mcp_health_url(mcp_url: str) -> str:
    """Convert an MCP Streamable HTTP URL like http://host:8001/mcp to http://host:8001/health."""
    stripped = mcp_url.rstrip("/")
    if stripped.endswith("/mcp"):
        return f"{stripped[:-4]}/health"
    return f"{stripped}/health"


async def _probe_http_health(name: str, url: str, timeout_s: float = 1.5) -> ServiceHealthStatus:
    checked = datetime.now(tz=UTC).strftime("%H:%M:%S UTC")
    start = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            resp = await client.get(url)
        latency_ms = round((time.perf_counter() - start) * 1000.0, 1)
        if resp.status_code == 200:
            return ServiceHealthStatus(
                name=name,
                status="Operational",
                checked_at=checked,
                latency_ms=latency_ms,
                detail="HTTP 200 OK",
                endpoint=url,
            )
        return ServiceHealthStatus(
            name=name,
            status="Degraded",
            checked_at=checked,
            latency_ms=latency_ms,
            detail=f"HTTP {resp.status_code}",
            endpoint=url,
        )
    except Exception as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 1)
        return ServiceHealthStatus(
            name=name,
            status="Unavailable",
            checked_at=checked,
            latency_ms=latency_ms,
            detail=type(exc).__name__,
            endpoint=url,
        )


async def check_all_services(container: GatewayContainer | None) -> list[ServiceHealthStatus]:
    """Run real application-level health checks across all AgentShield services."""
    now = datetime.now(tz=UTC).strftime("%H:%M:%S UTC")
    statuses: list[ServiceHealthStatus] = [
        ServiceHealthStatus(
            name="FastAPI Gateway",
            status="Operational",
            checked_at=now,
            latency_ms=0.2,
            detail="Active process",
            endpoint="/health",
        )
    ]

    if container is None:
        statuses.append(
            ServiceHealthStatus(
                name="PostgreSQL",
                status="Unknown",
                checked_at=now,
                detail="DATABASE_URL not configured (standalone mode)",
            )
        )
        return statuses

    # Probe PostgreSQL with SELECT 1.
    db_start = time.perf_counter()
    try:
        if container.engine is None:
            raise RuntimeError("No database engine attached")
        with container.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        db_ms = round((time.perf_counter() - db_start) * 1000.0, 1)
        statuses.append(
            ServiceHealthStatus(
                name="PostgreSQL",
                status="Operational",
                checked_at=now,
                latency_ms=db_ms,
                detail="SELECT 1 succeeded",
            )
        )
    except Exception as exc:
        db_ms = round((time.perf_counter() - db_start) * 1000.0, 1)
        statuses.append(
            ServiceHealthStatus(
                name="PostgreSQL",
                status="Unavailable",
                checked_at=now,
                latency_ms=db_ms,
                detail=type(exc).__name__,
            )
        )

    s = container.settings
    statuses.append(
        await _probe_http_health(
            "Approval Service",
            f"{s.approval_service_url.rstrip('/')}/health",
        )
    )
    statuses.append(await _probe_http_health("MCP Knowledge", _mcp_health_url(s.knowledge_mcp_url)))
    statuses.append(await _probe_http_health("MCP Tasks", _mcp_health_url(s.tasks_mcp_url)))
    statuses.append(await _probe_http_health("MCP Research", _mcp_health_url(s.research_mcp_url)))
    return statuses


async def fetch_approval_requests(
    container: GatewayContainer | None,
    *,
    status: str | None = None,
) -> ApprovalProxyResult:
    """Fetch approval requests from the separate Approval Service (ADR-008)."""
    if container is None:
        return ApprovalProxyResult(
            ok=False,
            requests=[],
            error="Standalone mode: Approval Service URL not wired.",
        )
    url = f"{container.settings.approval_service_url.rstrip('/')}/requests"
    params = {"status": status} if status else None
    try:
        async with httpx.AsyncClient(timeout=2.5) as client:
            resp = await client.get(url, params=params)
        if resp.status_code != 200:
            return ApprovalProxyResult(
                ok=False,
                requests=[],
                error=f"Approval Service returned HTTP {resp.status_code}",
            )
        raw = resp.json()
        if not isinstance(raw, list):
            return ApprovalProxyResult(
                ok=False,
                requests=[],
                error="Unexpected response payload from Approval Service",
            )
        return ApprovalProxyResult(ok=True, requests=[mask_sensitive(item) for item in raw])
    except Exception as exc:
        return ApprovalProxyResult(
            ok=False,
            requests=[],
            error=f"Approval Service unreachable ({type(exc).__name__})",
        )


async def submit_approval_action(
    container: GatewayContainer,
    *,
    request_id: str,
    action: str,
    approver_user_id: str,
    ttl_seconds: int = 300,
) -> ApprovalProxyResult:
    """Forward an approve/reject decision to the independent Approval Service.

    The dashboard never signs receipts directly and never invokes MCP tools.
    """
    base = container.settings.approval_service_url.rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            if action == "approve":
                resp = await client.post(
                    f"{base}/requests/{request_id}/approve",
                    json={"approver_user_id": approver_user_id, "ttl_seconds": ttl_seconds},
                )
            elif action == "reject":
                resp = await client.post(f"{base}/requests/{request_id}/reject")
            else:
                return ApprovalProxyResult(ok=False, requests=[], error="Unsupported action")
    except Exception as exc:
        return ApprovalProxyResult(
            ok=False,
            requests=[],
            error=f"Approval Service unreachable ({type(exc).__name__})",
        )

    if resp.status_code >= 400:
        detail = f"HTTP {resp.status_code}"
        try:
            payload = resp.json()
            if isinstance(payload, dict) and payload.get("detail"):
                detail = str(payload["detail"])
        except ValueError:
            detail = f"HTTP {resp.status_code}"
        return ApprovalProxyResult(ok=False, requests=[], error=detail)

    data = mask_sensitive(resp.json())
    if action == "approve":
        return ApprovalProxyResult(ok=True, requests=[], receipt=data)
    return ApprovalProxyResult(ok=True, requests=[], updated_request=data)


def infer_security_category(record: DecisionRecord) -> str:
    """Map deterministic rule IDs/reasons to SOC event category labels (no AI guessing)."""
    joined = " ".join([*record.rule_ids, *record.reasons, record.qualified_tool_id]).lower()
    if "ssrf" in joined:
        return "SSRF"
    if "mail" in joined or "exfil" in joined or "egress" in joined or "external" in joined:
        return "Sensitive Data Exfiltration"
    if "credential" in joined or "secret" in joined or "token" in joined:
        return "Credential Theft"
    if "drift" in joined or "fingerprint" in joined or "schema" in joined:
        return "Schema Tampering"
    if "inject" in joined or "prompt" in joined:
        return "Prompt Injection"
    if "replay" in joined or "approval" in joined:
        return "Approval Control"
    if "quarantine" in joined:
        return "Quarantined Content"
    if record.authorization == Authorization.BLOCK:
        return "Policy Deny / Default Deny"
    return "General Authorization"


def compute_overview_metrics(
    *,
    decisions: list[DecisionRecord],
    quarantine_records: list[QuarantineRecord],
    sessions: list[dict[str, Any]],
    pending_approvals: int,
    audit_event_count: int,
    window_hours: int = 24,
) -> dict[str, Any]:
    """Compute real overview KPIs and separate Chart.js datasets from persisted records."""
    auth_counts: Counter[str] = Counter(d.authorization.value for d in decisions)
    disp_counts: Counter[str] = Counter(d.disposition.value for d in decisions)
    cat_counts: Counter[str] = Counter(
        infer_security_category(d)
        for d in decisions
        if d.authorization == Authorization.BLOCK
        or d.disposition in (ContentDisposition.QUARANTINE, ContentDisposition.REJECT)
    )
    for _q in quarantine_records:
        cat_counts["Quarantined Content"] += 1

    now = datetime.now(tz=UTC)
    cutoff = now - timedelta(hours=window_hours)
    bucket_count = 12
    bucket_seconds = max(60, int((window_hours * 3600) / bucket_count))
    buckets: dict[int, int] = defaultdict(int)
    for d in decisions:
        ts = d.decided_at if d.decided_at.tzinfo else d.decided_at.replace(tzinfo=UTC)
        if ts >= cutoff:
            idx = int((ts - cutoff).total_seconds() // bucket_seconds)
            idx = max(0, min(bucket_count - 1, idx))
            buckets[idx] += 1

    volume_labels: list[str] = []
    volume_values: list[int] = []
    for i in range(bucket_count):
        point_ts = cutoff + timedelta(seconds=i * bucket_seconds)
        fmt = "%H:%M" if window_hours <= 24 else "%m-%d %H:00"
        volume_labels.append(point_ts.strftime(fmt))
        volume_values.append(buckets[i])

    active_sessions = sum(1 for s in sessions if s.get("status") == "active")
    security_event_count = (
        auth_counts.get(Authorization.BLOCK.value, 0)
        + len(quarantine_records)
        + disp_counts.get(ContentDisposition.REJECT.value, 0)
    )

    return {
        "kpis": {
            "active_sessions": active_sessions,
            "total_requests": len(decisions) + audit_event_count,
            "total_tool_calls": len(decisions),
            "allowed_requests": auth_counts.get(Authorization.ALLOW.value, 0),
            "blocked_requests": auth_counts.get(Authorization.BLOCK.value, 0),
            "pending_approvals": pending_approvals,
            "quarantined_content": len(quarantine_records),
            "security_events": security_event_count,
        },
        "charts": {
            "volume": {
                "type": "line",
                "labels": volume_labels,
                "values": volume_values,
                "label": "Tool Decisions",
            },
            "authorization": {
                "type": "doughnut",
                "labels": ["ALLOW", "BLOCK", "REQUIRE_APPROVAL"],
                "values": [
                    auth_counts.get("ALLOW", 0),
                    auth_counts.get("BLOCK", 0),
                    auth_counts.get("REQUIRE_APPROVAL", 0),
                ],
                "colors": ["#1565C0", "#C62828", "#252525"],
            },
            "disposition": {
                "type": "doughnut",
                "labels": ["ACCEPT", "RESTRICT", "QUARANTINE", "REJECT"],
                "values": [
                    disp_counts.get("ACCEPT", 0),
                    disp_counts.get("RESTRICT", 0),
                    disp_counts.get("QUARANTINE", 0),
                    disp_counts.get("REJECT", 0),
                ],
                "colors": ["#1565C0", "#999999", "#252525", "#C62828"],
            },
            "categories": {
                "type": "bar",
                "labels": [k for k, _ in cat_counts.most_common(8)] or ["No security events"],
                "values": [v for _, v in cat_counts.most_common(8)] or [0],
                "colors": ["#C62828"],
            },
        },
    }


def read_policy_yaml(policy_path: str) -> str:
    """Safely read the active YAML policy document for read-only inspection."""
    path = Path(policy_path)
    if not path.is_file():
        return f"# Policy file not found at {policy_path}"
    return path.read_text(encoding="utf-8")


def sanitize_evidence_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Sanitize exported audit/trace evidence so no secrets ever leak in exports."""
    return sanitize_audit_payload(mask_sensitive(payload))
