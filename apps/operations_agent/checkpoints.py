"""Checkpoint store preserving provenance DataEnvelopes and vault handles (AGT-02, A12)."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.engine import Engine

from agentshield.provenance.models import DataEnvelope
from agentshield.vault.crypto import EncryptedSecret, decrypt_secret, encrypt_secret


class AgentCheckpoint(BaseModel):
    """Serializable agent state retaining all provenance labels across restarts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str
    step_count: int = 0
    envelopes: tuple[DataEnvelope, ...] = Field(default_factory=tuple)
    vault_handles: tuple[str, ...] = Field(default_factory=tuple)
    notes: dict[str, Any] = Field(default_factory=dict)


class CheckpointStore:
    """JSON-serialized checkpoint store guaranteeing provenance survival (ADR-006, AGT-02)."""

    def __init__(self) -> None:
        self._blobs: dict[str, str] = {}

    def save(self, checkpoint: AgentCheckpoint) -> str:
        raw = checkpoint.model_dump_json()
        self._blobs[checkpoint.session_id] = raw
        return raw

    def restore(self, session_id: str) -> AgentCheckpoint | None:
        raw = self._blobs.get(session_id)
        if raw is None:
            return None
        # Round-trip through JSON to verify no in-memory object aliasing hides label loss.
        parsed = json.loads(raw)
        return AgentCheckpoint.model_validate(parsed)


class PostgresCheckpointStore(CheckpointStore):
    """Store the latest encrypted snapshot per session using only the vault role."""

    def __init__(self, engine: Engine, master_key: bytes) -> None:
        self._engine = engine
        self._key = master_key

    def save(self, checkpoint: AgentCheckpoint) -> str:
        raw = checkpoint.model_dump_json()
        sid = checkpoint.session_id
        blob = encrypt_secret(self._key, raw, aad=f"agent-checkpoint:v1:{sid}")
        with self._engine.begin() as conn:
            conn.execute(
                text("""
                INSERT INTO vault.agent_checkpoints(session_id, nonce, ciphertext)
                VALUES (:sid, :nonce, :ciphertext)
                ON CONFLICT (session_id) DO UPDATE
                SET nonce=excluded.nonce, ciphertext=excluded.ciphertext
            """),
                {"sid": sid, "nonce": blob.nonce_b64, "ciphertext": blob.ciphertext_b64},
            )
        return raw

    def restore(self, session_id: str) -> AgentCheckpoint | None:
        with self._engine.connect() as conn:
            row = conn.execute(
                text("""
                SELECT nonce, ciphertext FROM vault.agent_checkpoints WHERE session_id=:sid
            """),
                {"sid": session_id},
            ).one_or_none()
        if row is None:
            return None
        blob = EncryptedSecret(row.nonce, row.ciphertext, f"agent-checkpoint:v1:{session_id}")
        saved = AgentCheckpoint.model_validate_json(decrypt_secret(self._key, blob))
        if saved.session_id != session_id or any(
            e.session_id != session_id for e in saved.envelopes
        ):
            raise ValueError("Checkpoint session mismatch")
        return saved
