"""Canonical provider-agnostic types for AUGUR (MCP-only agent harness)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class AugurError(Exception):
    """Base error for AUGUR runtime failures."""


class NetGuardError(AugurError):
    """Raised when an outbound provider URL or resolved IP violates the egress policy."""


class SchemaConversionError(AugurError):
    """Raised when an MCP tool JSON Schema cannot be faithfully converted for a target wire."""


@dataclass(frozen=True)
class ToolSpec:
    """One MCP tool definition returned by `tools/list`."""

    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True)
class ProviderSpec:
    """How AUGUR reaches one model endpoint (never reads external OAuth stores)."""

    name: str
    wire: str  # "openai" (Phase 1); "anthropic" (Phase 2)
    base_url: str
    model: str
    api_key: str = ""
    local: bool = False  # explicitly classified by provider registry, never inferred from URL
    extra_headers: dict[str, str] = field(default_factory=dict)
    # Fields of the request body this endpoint takes and the wire does not know: sent as they are,
    # on top of what the wire builds, and never allowed to replace the wire's own (model, messages,
    # tools). For a local engine's thinking switch, for instance (reasoning_effort on the
    # OpenAI-compatible route of an Ollama endpoint). Empty for every hosted provider.
    extra_body: dict[str, Any] = field(default_factory=dict)
    # Optional per-request output token ceiling (used by wires that require max_tokens, e.g.
    # Anthropic Messages, when thinking shares the output budget). None uses the wire's default.
    max_tokens: int | None = None


@dataclass(frozen=True)
class NetGuardConfig:
    """Caller-supplied outbound deny policy (keeps augur/ decoupled from host settings)."""

    denied_cidrs: tuple[str, ...] = ()
    allow_local: bool = False


@dataclass(frozen=True)
class TurnLimits:
    """Hard caps enforced directly inside AUGUR's turn loop."""

    calls: int = 12
    tokens: int = 200_000
    seconds: float = 900.0
    idle_seconds: float = 300.0
    max_steps: int = 40


@dataclass
class TurnUsage:
    """Unified token accounting across wires.

    `total_read` = everything the model read (uncached input + cache read + cache creation).
    `total_written` = everything the model generated (output tokens).
    """

    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0
    estimated: bool = False

    @property
    def total_read(self) -> int:
        return self.input_tokens + self.cache_read_input_tokens + self.cache_creation_input_tokens

    @property
    def total_written(self) -> int:
        return self.output_tokens

    @property
    def total_tokens(self) -> int:
        return self.total_read + self.total_written

    def add(self, other: TurnUsage) -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_input_tokens += other.cache_read_input_tokens
        self.cache_creation_input_tokens += other.cache_creation_input_tokens
        self.estimated = self.estimated or other.estimated

    def as_dict(self) -> dict[str, int]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_input_tokens": self.cache_read_input_tokens,
            "cache_creation_input_tokens": self.cache_creation_input_tokens,
        }


@dataclass(frozen=True)
class ToolCallRequest:
    """One model-requested tool invocation (raw arguments retained for local JSON validation)."""

    id: str
    name: str
    raw_arguments: str


@dataclass
class WireResponse:
    """Normalized result of one model HTTP request."""

    text: str
    tool_calls: list[ToolCallRequest]
    usage: TurnUsage
    cost_usd: float | None = None
    cost_known: bool = False
    finish_reason: str = ""
    thinking_blocks: list[dict[str, Any]] = field(default_factory=list)
