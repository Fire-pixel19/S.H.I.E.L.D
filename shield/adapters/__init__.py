"""Model provider abstraction and adapters (MDL-01, MDL-02, ADR-003, ADR-004)."""

from shield.adapters.base import (
    FakeModelProvider,
    ModelMessage,
    ModelProvider,
    ModelProviderError,
    ModelResponse,
    ProposedToolAction,
)
from shield.adapters.gemini import GeminiModelProvider

__all__ = [
    "FakeModelProvider",
    "GeminiModelProvider",
    "ModelMessage",
    "ModelProvider",
    "ModelProviderError",
    "ModelResponse",
    "ProposedToolAction",
]
