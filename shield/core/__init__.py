"""Core shared contracts, hashing, settings, and structured logging."""

from shield.core.hashing import canonical_json, sha256_canonical, sha256_text
from shield.core.models import (
    AuditEvent,
    Authorization,
    ContentDisposition,
    DecisionRecord,
    ErrorEnvelope,
    ToolCall,
)

__all__ = [
    "AuditEvent",
    "Authorization",
    "ContentDisposition",
    "DecisionRecord",
    "ErrorEnvelope",
    "ToolCall",
    "canonical_json",
    "sha256_canonical",
    "sha256_text",
]
