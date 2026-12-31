"""Append-only, per-session hash-chained audit system (AUD-01, ADR-012)."""

from shield.audit.chain import (
    GENESIS_HASH,
    AuditChainError,
    build_audit_event,
    compute_event_hash,
    verify_event_chain,
)
from shield.audit.store import (
    AuditStore,
    audit_events_table,
    security_decisions_table,
)

__all__ = [
    "GENESIS_HASH",
    "AuditChainError",
    "AuditStore",
    "audit_events_table",
    "build_audit_event",
    "compute_event_hash",
    "security_decisions_table",
    "verify_event_chain",
]
