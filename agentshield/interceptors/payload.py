"""Resolve scoped handles only inside an authorized call. Protect tool responses."""

from typing import Any

from agentshield.core.models import ToolCall
from agentshield.gateway.validation import validate_tool_arguments
from agentshield.vault.detectors import VAULT_HANDLE_RE, detect_secret_matches
from agentshield.vault.service import TokenVault, VaultAuthorizationError


def prepare_arguments(
    call: ToolCall, schema: dict[str, Any], vault: TokenVault | None
) -> tuple[dict[str, Any], dict[str, str]]:
    """Only whole value fields may resolve. Routing and object keys stay immutable."""
    routing = {"to", "destination", "target_url", "url"}
    targets = [v for k, v in call.arguments.items() if k in routing]
    destination = targets[0] if targets else call.server_id
    resolved: dict[str, str] = {}

    def walk(value: Any) -> Any:
        if isinstance(value, dict):
            for key, item in value.items():
                if "{{vault:" in key or (key in routing and "{{vault:" in str(item)):
                    raise VaultAuthorizationError("Invalid handle placement")
            return {key: walk(item) for key, item in value.items()}
        if isinstance(value, list):
            return [walk(item) for item in value]
        if not isinstance(value, str) or "{{vault:" not in value:
            return value
        if (
            vault is None
            or not VAULT_HANDLE_RE.fullmatch(value)
            or len(targets) > 1
            or not isinstance(destination, str)
            or not destination.strip()
        ):
            raise VaultAuthorizationError("Invalid handle context")
        secret = vault.detokenize(
            value,
            session_id=call.session_id,
            destination=destination,
            operation=call.qualified_tool_id,
            authorized=True,
            correlation_id=call.correlation_id,
        )
        if not secret or "{{vault:" in secret:
            raise VaultAuthorizationError("Invalid resolved value")
        resolved[secret] = value
        return secret

    args = walk(call.arguments)
    if resolved:
        checked = validate_tool_arguments(args, schema)
        if args != checked.arguments:
            raise VaultAuthorizationError("Normalization changed protected data")
        return checked.arguments, resolved
    return args, resolved


def protect_result(
    value: Any, call: ToolCall, vault: TokenVault | None, resolved: dict[str, str]
) -> Any:
    """Suppress echoes and tokenize detected response fields with no default grants."""

    def clean(item: Any) -> Any:
        if isinstance(item, dict):
            return {
                key: clean(v)
                for key, v in item.items()
                if not isinstance(key, str)
                or (
                    not detect_secret_matches(key) and not any(secret in key for secret in resolved)
                )
            }
        if isinstance(item, list):
            return [clean(v) for v in item]
        if isinstance(item, str):
            for secret in sorted(resolved, key=len, reverse=True):
                item = item.replace(secret, resolved[secret])
            if vault is not None and detect_secret_matches(item):
                item, _ = vault.tokenize_text(
                    item, session_id=call.session_id, correlation_id=call.correlation_id
                )
        return item

    return clean(value)
