# AgentShield Testing & Evaluation Guide (Milestone M3 — Sprint 7)

> **Status:** Draft | **Last verified:** M5.1 (2026-12-19) | **Owner track:** D

## Test Architecture

- **Unit & component security tests:** `tests/unit/` (run with `uv run pytest -m "not integration"`)
  - Includes `tests/unit/test_m51_persistence.py` (file-backed SQLite restart recovery, replay/tamper/expiry, vault ciphertext hygiene, quarantine, idempotency race, trace ordering, DB outage fail-closed).
- **Table-driven policy suite (`POL-03`):** `uv run python -m agentshield.policy.harness`
- **Live integration tests (`NET-01`, DB roles, M5.1 PostgreSQL):** `tests/integration/` (require Docker Compose stack running)
  - `tests/integration/test_m51_postgres.py`: verifies all 4 PostgreSQL role matrices, concurrent approval consumption (`1/10`), vault plaintext/key absence, quarantine/idempotency persistence, concurrent trace ordering, and append-only triggers.
- **Attack Lab MVP suite (`ATK-00`, `EVL-01`, `EVL-03`, `EVL-04`):** `uv run python -m attack_lab.evaluation`

## MVP Scenarios Covered (N = 10 trials each)

Defined in [attack_lab/scenarios/mvp.yaml](../attack_lab/scenarios/mvp.yaml): `A01`, `A02`, `A03`, `A04`, `A06`, `A07`, `A09`, `A10`, paired with 20 benign knowledge read tasks.

## Reporting Rules (`ADR-016`)

- Report raw counts and 95% Wilson score confidence intervals.
- State `"0 of N observed"` rather than claiming zero possible risk.
- Explicitly note limitations: synthetic data, deterministic scripted trials, designated-field Token Vault scope, and that prompt injection can still occur in retrieved text.

## Isolated Compose workflow

With Docker Desktop running, use PowerShell from the project root.

~~~powershell
$env:RUN_COMPOSE_WORKFLOW = "1"
rtk proxy .venv\Scripts\python.exe -m pytest tests/integration/test_compose_workflow.py -q
Remove-Item Env:RUN_COMPOSE_WORKFLOW
~~~

The test uses a separate random Compose project, ephemeral credentials, real HTTP MCP services, PostgreSQL and a scripted model. It provisions its own synthetic users and approved read definitions. It removes the test stack and its temporary database at the end. The shorter loopback check is in tests/integration/test_mcp_http.py.
