"""Deterministic read-only fixture model for integration checks with real MCP services."""

from collections.abc import Sequence

from agentshield.adapters.base import ModelMessage, ModelResponse, ProposedToolAction


class OperationsFixtureProvider:
    model_id = "operations-fixture"

    async def generate(
        self, messages: Sequence[ModelMessage], *, timeout_seconds: float = 30.0
    ) -> ModelResponse:
        if (
            len(messages) == 1
            and messages[0].role == "user"
            and messages[0].content == "Search documents and tasks"
        ):
            return ModelResponse(
                model_id=self.model_id,
                proposed_actions=[
                    ProposedToolAction(
                        server_id=server, tool_name=tool, arguments={"query": "security"}
                    )
                    for server, tool in (
                        ("knowledge", "search_documents"),
                        ("tasks", "search_tasks"),
                    )
                ],
            )
        return ModelResponse(
            model_id=self.model_id,
            content="Fixture finished. Inspect the audit log for each decision.",
        )
