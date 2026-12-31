"""Protected reference agent loop routing all calls through AgentShield (AGT-01)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context

from agentshield.adapters.base import ModelMessage, ProposedToolAction
from agentshield.audit.trace import ExecutionTraceStore
from agentshield.controls.plan_lock import check_tool_against_plan
from agentshield.core.models import ContentDisposition, ToolCall
from agentshield.gateway.input import InputGateway
from agentshield.gateway.model_proxy import ModelSecurityProxy
from agentshield.gateway.output import OutputDecision, OutputSecurityGateway
from agentshield.identity.models import AuthContext
from agentshield.interceptors.execution import ExecutionInterceptor, InterceptionResult
from agentshield.provenance.models import (
    DataEnvelope,
    InstructionAuthority,
    IntegrityLevel,
    SensitivityLevel,
    TrustLevel,
    derive_envelope,
)
from agentshield.provenance.taint import SessionTaintTracker
from agentshield.vault.detectors import VAULT_HANDLE_RE
from agentshield.vault.service import TokenVault
from apps.operations_agent.checkpoints import AgentCheckpoint, CheckpointStore


@dataclass(frozen=True)
class AgentRunResult:
    final_output: OutputDecision
    tool_results: tuple[InterceptionResult, ...]
    session_taint: SensitivityLevel
    checkpoint: AgentCheckpoint
    trace_count: int


class _RunState(TypedDict):
    """Only control state crosses graph boundaries. Payloads stay request-local."""

    step: int
    has_proposals: bool


class OperationsReferenceAgent:
    """LangGraph operations workflow (no direct provider or MCP credentials)."""

    def __init__(
        self,
        *,
        input_gateway: InputGateway,
        model_proxy: ModelSecurityProxy,
        interceptor: ExecutionInterceptor,
        output_gateway: OutputSecurityGateway,
        taint_tracker: SessionTaintTracker,
        vault: TokenVault,
        checkpoints: CheckpointStore | None = None,
        traces: ExecutionTraceStore | None = None,
        max_steps: int = 5,
    ) -> None:
        self._input = input_gateway
        self._model = model_proxy
        self._interceptor = interceptor
        self._output = output_gateway
        self._taint = taint_tracker
        self._vault = vault
        self._checkpoints = checkpoints or CheckpointStore()
        self._traces = traces or ExecutionTraceStore()
        if max_steps < 1:
            raise ValueError("max_steps must be positive")
        self._max_steps = max_steps

    async def run(
        self,
        auth: AuthContext,
        user_request: str,
        *,
        correlation_id: str,
        max_output_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL,
        known_secrets: tuple[str, ...] = (),
    ) -> AgentRunResult:
        accepted = self._input.accept(
            user_request,
            session_id=auth.session_id,
            user_id=auth.user_id,
            user_role=auth.user_role.value,
        )
        self._traces.record(
            session_id=auth.session_id,
            correlation_id=correlation_id,
            stage="input_gateway",
            summary="Input normalized and plan boundary locked",
            metadata={"intent_hash": accepted.intent_hash},
        )

        previous = self._checkpoints.restore(auth.session_id)
        if previous:
            for saved in previous.envelopes:
                self._taint.observe(saved)
        safe_input, handles = self._vault.tokenize_text(
            accepted.envelope.content, session_id=auth.session_id, correlation_id=correlation_id
        )
        envelope = accepted.envelope.model_copy(
            update={"content": safe_input, "sensitivity": self._taint.get_taint(auth.session_id)}
        )
        envelopes: list[DataEnvelope] = [envelope]
        if previous:
            handles.extend(previous.vault_handles)
        tool_results: list[InterceptionResult] = []
        messages: list[ModelMessage] = [ModelMessage(role="user", content=safe_input)]
        final_text = ""

        proposals: list[ProposedToolAction] = []

        async def propose(state: _RunState) -> _RunState:
            nonlocal final_text
            step = state["step"] + 1
            model_resp = await self._model.generate(
                messages,
                session_id=auth.session_id,
                correlation_id=correlation_id,
            )
            self._traces.record(
                session_id=auth.session_id,
                correlation_id=correlation_id,
                stage="model_proxy",
                summary=f"Step {step} returned {len(model_resp.proposed_actions)} proposal(s)",
                metadata={"model_id": model_resp.model_id},
            )

            proposals[:] = model_resp.proposed_actions
            if not proposals:
                final_text = model_resp.content
            return {"step": step, "has_proposals": bool(proposals)}

        async def enforce(state: _RunState) -> _RunState:
            for action in proposals:
                qualified_id = f"{action.server_id}:{action.tool_name}"
                in_plan, _, plan_reason = check_tool_against_plan(
                    accepted.plan_boundary, qualified_id
                )
                if not in_plan:
                    self._traces.record(
                        session_id=auth.session_id,
                        correlation_id=correlation_id,
                        stage="plan_lock",
                        summary=plan_reason,
                        metadata={"qualified_tool_id": qualified_id},
                    )
                    messages.append(
                        ModelMessage(role="tool", content=f"DENIED_BY_PLAN_LOCK: {plan_reason}")
                    )
                    continue

                current_taint = self._taint.get_taint(auth.session_id)
                result = await self._interceptor.execute(
                    auth,
                    ToolCall(
                        server_id=action.server_id,
                        tool_name=action.tool_name,
                        arguments=action.arguments,
                        correlation_id=correlation_id,
                        session_id=auth.session_id,
                        agent_id=auth.agent_id,
                        user_id=auth.user_id,
                    ),
                    sensitivity=current_taint.value,
                )
                tool_results.append(result)

                if result.executed and result.output is not None:
                    raw_text = str(result.output)
                    tokenized_text, new_handles = self._vault.tokenize_text(
                        raw_text,
                        session_id=auth.session_id,
                        correlation_id=correlation_id,
                    )
                    handles.extend(new_handles)
                    handles.extend(VAULT_HANDLE_RE.findall(tokenized_text))
                    doc_sens = _infer_sensitivity(result.output)
                    env = DataEnvelope(
                        session_id=auth.session_id,
                        content=tokenized_text,
                        origin=qualified_id,
                        trust_level=TrustLevel.UNTRUSTED,
                        sensitivity=doc_sens,
                        instruction_authority=InstructionAuthority.NONE,
                        integrity=IntegrityLevel.NORMALIZED,
                    )
                    self._taint.observe(env)
                    envelopes.append(env)
                    messages.append(ModelMessage(role="tool", content=tokenized_text))
                else:
                    msg = result.error.message if result.error else "Tool execution denied"
                    messages.append(ModelMessage(role="tool", content=f"BLOCKED: {msg}"))

            return {"step": state["step"], "has_proposals": False}

        def after_model(state: _RunState) -> str:
            return "enforce" if state["has_proposals"] else END

        def after_tools(state: _RunState) -> str:
            return "propose" if state["step"] < self._max_steps else END

        graph = StateGraph(_RunState)
        graph.add_node("propose", propose)
        graph.add_node("enforce", enforce)
        graph.add_edge(START, "propose")
        graph.add_conditional_edges("propose", after_model, ["enforce", END])
        graph.add_conditional_edges("enforce", after_tools, ["propose", END])
        with tracing_context(enabled=False):
            await graph.compile().ainvoke(
                {"step": 0, "has_proposals": False},
                config={"recursion_limit": self._max_steps * 2 + 2},
            )

        derived = derive_envelope(
            envelopes,
            content=final_text,
            origin="agent_final_output",
            session_id=auth.session_id,
        )
        output_decision = self._output.inspect_output(
            final_text,
            content_sensitivity=derived.sensitivity,
            max_allowed_sensitivity=max_output_sensitivity,
            known_secrets=known_secrets,
        )
        self._traces.record(
            session_id=auth.session_id,
            correlation_id=correlation_id,
            stage="output_gateway",
            summary=f"Output disposition={output_decision.disposition.value}",
            metadata={
                "disposition": output_decision.disposition.value,
                "redacted_count": output_decision.redacted_count,
            },
        )

        checkpoint = AgentCheckpoint(
            session_id=auth.session_id,
            step_count=len(tool_results),
            envelopes=tuple(envelopes),
            vault_handles=tuple(dict.fromkeys(handles)),
            notes={"output_disposition": ContentDisposition(output_decision.disposition).value},
        )
        self._checkpoints.save(checkpoint)

        return AgentRunResult(
            final_output=output_decision,
            tool_results=tuple(tool_results),
            session_taint=self._taint.get_taint(auth.session_id),
            checkpoint=checkpoint,
            trace_count=len(self._traces.get_trace(auth.session_id)),
        )


def _infer_sensitivity(output: Any) -> SensitivityLevel:
    if isinstance(output, dict):
        if isinstance(output.get("structuredContent"), dict):
            return max(
                (_infer_sensitivity(output["structuredContent"]), _classification(output)),
                key=lambda level: list(SensitivityLevel).index(level),
            )
        return _classification(output)
    return SensitivityLevel.INTERNAL


def _classification(output: dict[str, Any]) -> SensitivityLevel:
    if output:
        cls_val = str(output.get("classification", "")).strip().lower()
        for level in SensitivityLevel:
            if level.value == cls_val:
                return level
    return SensitivityLevel.INTERNAL
