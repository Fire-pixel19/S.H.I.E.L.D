<h1 align="center">S.H.I.E.L.D</h1>

<p align="center"><strong>Runtime security for AI agents that use tools</strong></p>

<p align="center">
  <a href="#try-it-locally">Quick start</a> &nbsp;·&nbsp;
  <a href="#how-a-request-moves-through-shield">How it works</a> &nbsp;·&nbsp;
  <a href="SHOWCASE_GUIDE.md">Demo walkthrough</a> &nbsp;·&nbsp;
  <a href="#documentation">Documentation</a>
</p>

An assistant needs to read a private document to summarize it. Should it also be able to email that document to an external address?

**S.H.I.E.L.D checks each action separately.** It sits between an AI agent and its Model Context Protocol (MCP) tools. Before a tool runs, the gateway checks who requested it, which tool they chose, what arguments they supplied, and where the data would go.

![S.H.I.E.L.D Live Monitoring shows an allowed document read and a blocked email for the same agent and session](docs/images/live-monitoring.png)

<p align="center"><em>One session · Two decisions · One completed tool call · Zero calls to the mail service</em></p>

## Try it locally

You'll need **Python 3.12+**, **Git**, and **[uv](https://docs.astral.sh/uv/)**. The local showcase uses synthetic data, mock tools, and a temporary SQLite database. You can run it without Docker or a model API key.

```bash
git clone https://github.com/Fire-pixel19/S.H.I.E.L.D.git
cd S.H.I.E.L.D
uv sync --locked
uv run showcase.py
```

Open [Live Monitoring](http://127.0.0.1:8765/dashboard/monitoring). Keep the terminal open and press **Enter** there to advance.

| Step | What happens | What to look for |
| :--- | :--- | :--- |
| First Enter | The analyst's agent requests a document. | `ALLOW` · The knowledge tool runs. |
| Second Enter | The same agent requests an external email. | `BLOCK` · The mock mail service receives zero calls. |
| Before closing | Open **Audit & Traces**, select the session, and click **Inspect Trace & Verify Chain**. | `VALID` · Two decisions and one completed read. |
| Third Enter | The local server stops. | Run the command again for a fresh session. |

The showcase sends two scripted requests through the execution interceptor. It does not forward the document contents into the email. For an unattended check, run `uv run showcase.py --check`.

## How a request moves through S.H.I.E.L.D

```mermaid
flowchart LR
    A[Agent] --> G{Policy decision}
    G -->|Allow| T[MCP tool]
    G -->|Review| R[Human approval]
    R -->|Signed receipt| G
    G -->|Block| B[Stop]
    T --> I[Inspect result]
    I -->|Deliverable content| A
    G -.-> L[(Audit log)]
    T -.-> L
```

### Before execution

- **Identity and tool checks** bind the request to a user, agent, and session. The registry fingerprints tool definitions so operators can review changes.
- **Policy rules** decide whether to allow, block, or require approval. An explicit block wins. Compare the [default policy](policies/default.yaml) with the [operations policy](policies/operations.yaml), which requires review before reading an individual task.
- **Signed approvals** expire, apply to one specific operation, and can be used only once.

### During and after execution

- **The token vault** replaces detected secrets with opaque handles. Resolving a handle requires a permitted operation, destination, and session.
- **Response inspection** checks what comes back from the tool. The gateway can restrict or quarantine a result even when the original call was allowed.
- **The audit trail** links decisions and execution events in a per-session SHA-256 chain. Operators can inspect the matching rule and verify the recorded sequence from the dashboard.

> [!IMPORTANT]
> S.H.I.E.L.D governs requests routed through the gateway. Keep protected tools isolated from direct agent access. Untrusted text can still influence a model's proposals.

## Run the full stack

The [deployment guide](docs/DEPLOYMENT.md) covers PostgreSQL, the FastAPI gateway, the approval service, three MCP servers, and two mock destinations. The LangGraph workflow runs inside the gateway. An optional client submits requests over a separate Docker network.

<details>
<summary><strong>Verify the workflow in an isolated Docker project</strong></summary>

With Docker Compose available, run these commands from the repository root.

**PowerShell**

```powershell
$env:RUN_COMPOSE_WORKFLOW = "1"
uv run pytest tests/integration/test_compose_workflow.py -q
Remove-Item Env:RUN_COMPOSE_WORKFLOW
```

**macOS and Linux**

```bash
RUN_COMPOSE_WORKFLOW=1 uv run pytest tests/integration/test_compose_workflow.py -q
```

The test creates a temporary stack with generated credentials and a scripted model. It exercises two MCP services, checks that a signed approval works once, verifies a blocked email leaves the mail sink empty, and restores an encrypted checkpoint. It removes its temporary stack afterward.

</details>

## Documentation

| I want to | Start here |
| :--- | :--- |
| Understand the design | [Architecture](docs/ARCHITECTURE.md) · [Design decisions](docs/ADR/README.md) |
| Review security boundaries | [Security](docs/SECURITY.md) · [Policy guide](docs/POLICY_GUIDE.md) |
| Connect tools and models | [MCP integration](docs/MCP_INTEGRATION.md) · [Model providers](docs/MODEL_PROVIDER_GUIDE.md) · [API reference](docs/API_REFERENCE.md) |
| Deploy and verify | [Deployment](docs/DEPLOYMENT.md) · [Testing](docs/TESTING.md) · [Evaluation report](docs/EVALUATION_REPORT.md) |
| Explore the project history | [Changelog](CHANGELOG.md) · [Versions](docs/versions.md) · [Contributing](CONTRIBUTING.md) |
