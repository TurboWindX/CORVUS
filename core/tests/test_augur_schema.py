"""Verify AUGUR's JSON Schema -> OpenAI converter against EVERY real CORVUS MCP tool."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from turboharness.augur import SchemaConversionError, ToolSpec, mcp_tool_to_openai
from turboharness.mcp_server import build_mcp
from turboharness.service import Harness
from turboharness.settings import Settings


def _assert_no_forbidden_keys(node: object, path: str = "$") -> None:
    if isinstance(node, dict):
        for bad in ("$ref", "$defs", "definitions", "anyOf", "oneOf", "allOf"):
            assert bad not in node, f"unconverted {bad!r} left at {path}"
        for k, v in node.items():
            _assert_no_forbidden_keys(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _assert_no_forbidden_keys(item, f"{path}[{i}]")


def test_every_corvus_mcp_tool_converts_faithfully_to_openai_schema(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        engagements_dir=tmp_path / "eng",
        engagement_dir=Path(__file__).resolve().parents[2] / "engagements" / "demo",
    )
    harness = Harness(settings)
    mcp = build_mcp(harness)
    tools = asyncio.run(mcp.list_tools())
    assert len(tools) >= 30

    converted_names: set[str] = set()
    for t in tools:
        raw_schema = getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {}
        spec = ToolSpec(name=t.name, description=t.description or "", input_schema=raw_schema)
        out = mcp_tool_to_openai(spec)
        assert out["type"] == "function"
        fn = out["function"]
        assert fn["name"] == t.name
        assert fn["parameters"]["type"] == "object"
        _assert_no_forbidden_keys(fn["parameters"], path=t.name)
        converted_names.add(t.name)

    assert "scope_check" in converted_names
    assert "adcs_exploit" in converted_names
    assert "relay_start" in converted_names


def test_schema_converter_resolves_defs_flattens_nullable_and_refuses_unconvertible() -> None:
    spec = ToolSpec(
        name="sample",
        description="desc",
        input_schema={
            "$defs": {
                "Item": {
                    "type": "object",
                    "properties": {"host": {"type": "string"}},
                    "required": ["host"],
                }
            },
            "type": "object",
            "properties": {
                "opt_str": {"anyOf": [{"type": "string"}, {"type": "null"}], "description": "optional"},
                "items": {"type": "array", "items": {"$ref": "#/$defs/Item"}},
            },
            "required": ["items"],
        },
    )
    out = mcp_tool_to_openai(spec)
    params = out["function"]["parameters"]
    assert params["properties"]["opt_str"]["type"] == "string"
    assert params["properties"]["opt_str"]["description"] == "optional"
    assert params["properties"]["items"]["items"]["properties"]["host"]["type"] == "string"
    assert params["required"] == ["items"]

    # Unresolved $ref is refused (never loosened)
    with pytest.raises(SchemaConversionError, match="resolve"):
        mcp_tool_to_openai(
            ToolSpec("bad_ref", "", {"type": "object", "properties": {"x": {"$ref": "#/$defs/Missing"}}})
        )

    # Cyclic $ref is refused
    with pytest.raises(SchemaConversionError, match="cyclic"):
        mcp_tool_to_openai(
            ToolSpec(
                "cycle",
                "",
                {
                    "$defs": {"Node": {"type": "object", "properties": {"next": {"$ref": "#/$defs/Node"}}}},
                    "type": "object",
                    "properties": {"root": {"$ref": "#/$defs/Node"}},
                },
            )
        )

    # Multi-branch non-null anyOf is refused (never loosened)
    with pytest.raises(SchemaConversionError, match="multi-branch"):
        mcp_tool_to_openai(
            ToolSpec(
                "union",
                "",
                {
                    "type": "object",
                    "properties": {"x": {"anyOf": [{"type": "string"}, {"type": "integer"}]}},
                },
            )
        )


def test_a_minimal_empty_schema_converts_to_a_closed_object() -> None:
    out = mcp_tool_to_openai(ToolSpec("anything", "  do a thing  ", {}))
    assert out == {
        "type": "function",
        "function": {
            "name": "anything",
            "description": "do a thing",
            "parameters": {"type": "object", "properties": {}},
        },
    }


def test_constraints_metadata_and_bare_property_nodes_are_kept() -> None:
    spec = ToolSpec(
        name="bounded",
        description="bounded thing",
        input_schema={
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "Arguments",
            "examples": [{"name": "abc"}],
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 8,
                    "pattern": "^[a-z]+$",
                    "description": "a name",
                },
                "level": {"enum": ["low", "high"]},
                "maybe": {"type": ["integer", "null"], "default": 3},
                "hosts": {"items": {"type": "string"}},
                "extra": {"additionalProperties": {"type": "integer"}},
            },
            "required": ["name"],
        },
    )
    params = mcp_tool_to_openai(spec)["function"]["parameters"]
    assert params == {
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "minLength": 1,
                "maxLength": 8,
                "pattern": "^[a-z]+$",
                "description": "a name",
            },
            "level": {"type": "string", "enum": ["low", "high"]},
            "maybe": {"type": "integer", "default": 3},
            "hosts": {"type": "array", "items": {"type": "string"}},
            "extra": {"type": "object", "additionalProperties": {"type": "integer"}, "properties": {}},
        },
        "required": ["name"],
    }


def test_invalid_or_unsupported_schemas_are_refused_not_loosened() -> None:
    with pytest.raises(SchemaConversionError, match="root input_schema must be object"):
        mcp_tool_to_openai(ToolSpec("array", "", {"type": "array", "items": {"type": "string"}}))

    with pytest.raises(SchemaConversionError, match="unsupported schema type"):
        mcp_tool_to_openai(ToolSpec("bad_type", "", {"type": "object", "properties": {"x": {"type": "date"}}}))

    with pytest.raises(SchemaConversionError, match="schema node must be a JSON object"):
        mcp_tool_to_openai(ToolSpec("bad_node", "", {"type": "object", "properties": {"x": "string"}}))

    with pytest.raises(SchemaConversionError, match="properties must be an object"):
        mcp_tool_to_openai(ToolSpec("bad_properties", "", {"type": "object", "properties": []}))

    with pytest.raises(SchemaConversionError, match="required must be a list of strings"):
        mcp_tool_to_openai(ToolSpec("bad_required", "", {"type": "object", "required": "x"}))

    with pytest.raises(SchemaConversionError, match="enum must be a non-empty list"):
        mcp_tool_to_openai(ToolSpec("bad_enum", "", {"type": "object", "properties": {"x": {"enum": []}}}))

    with pytest.raises(SchemaConversionError, match="invalid anyOf clause"):
        mcp_tool_to_openai(ToolSpec("bad_anyof", "", {"type": "object", "properties": {"x": {"anyOf": []}}}))

    with pytest.raises(SchemaConversionError, match="multi-branch oneOf"):
        mcp_tool_to_openai(
            ToolSpec("oneof", "", {"type": "object", "properties": {"x": {"oneOf": [{"type": "string"}, {"type": "integer"}]}}})
        )

    with pytest.raises(SchemaConversionError, match="unsupported union type list"):
        mcp_tool_to_openai(
            ToolSpec("union_list", "", {"type": "object", "properties": {"x": {"type": ["string", "integer"]}}})
        )

    with pytest.raises(SchemaConversionError, match="missing recognizable type"):
        mcp_tool_to_openai(ToolSpec("bare", "", {"type": "object", "properties": {"x": {"minimum": 1}}}))

    with pytest.raises(SchemaConversionError, match="invalid additionalProperties"):
        mcp_tool_to_openai(
            ToolSpec("bad_additional", "", {"type": "object", "additionalProperties": "yes"})
        )
