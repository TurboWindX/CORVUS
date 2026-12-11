"""AUGUR: provider-agnostic, MCP-only Python agent runtime for CORVUS.

Invariants:
- Pure MCP-only: AUGUR registers zero local tools (no shell, no filesystem, no arbitrary HTTP).
- Never reads Claude Code's OAuth credentials from disk; Claude subscription stays CLI-only.
- Zero imports from the rest of `turboharness` (enforced by `test_augur_isolation.py`).
"""

from .compact import (
    estimate_history_bytes,
    hard_compact,
    micro_compact,
    sanitize_for_provider_switch,
    split_turns,
)
from .loop import run_turn
from .mcp_client import McpClient, StreamableMcpClient
from .netguard import PinnedTarget, check_and_pin_url
from .schema import mcp_tool_to_openai
from .types import (
    AugurError,
    NetGuardConfig,
    NetGuardError,
    ProviderSpec,
    SchemaConversionError,
    ToolCallRequest,
    ToolSpec,
    TurnLimits,
    TurnUsage,
    WireResponse,
)
from .wire_anthropic import AnthropicWire
from .wire_openai import OpenAIWire, reset_wire_cache

__all__ = [
    "AnthropicWire",
    "AugurError",
    "McpClient",
    "NetGuardConfig",
    "NetGuardError",
    "OpenAIWire",
    "PinnedTarget",
    "ProviderSpec",
    "SchemaConversionError",
    "StreamableMcpClient",
    "ToolCallRequest",
    "ToolSpec",
    "TurnLimits",
    "TurnUsage",
    "WireResponse",
    "check_and_pin_url",
    "estimate_history_bytes",
    "hard_compact",
    "mcp_tool_to_openai",
    "micro_compact",
    "reset_wire_cache",
    "run_turn",
    "sanitize_for_provider_switch",
    "split_turns",
]
