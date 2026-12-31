"""Encrypted session checkpoints, isolated under the vault role (AGT-02)."""

import sqlalchemy as sa
from alembic import op

revision = "0004_agent_checkpoints"
down_revision = "0003_m51_persistent_stores"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agent_checkpoints",
        sa.Column("session_id", sa.String(128), primary_key=True),
        sa.Column("nonce", sa.String(64), nullable=False),
        sa.Column("ciphertext", sa.Text(), nullable=False),
        schema="vault",
    )
    op.execute("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='agentshield_vault') THEN
            GRANT SELECT, INSERT, UPDATE ON vault.agent_checkpoints TO agentshield_vault;
        END IF;
    END $$;""")


def downgrade() -> None:
    op.drop_table("agent_checkpoints", schema="vault")
