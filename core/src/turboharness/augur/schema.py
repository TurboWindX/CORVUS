"""Strict MCP JSON Schema -> OpenAI function-tool schema converter.

Pydantic v2 generates JSON Schema 2020-12 constructs (`$defs`/`$ref`, `anyOf: [T, {"type": "null"}]`,
`title`, `default`) that several OpenAI-compatible endpoints reject. This module converts schemas
faithfully without loosening `type`, `required`, or `enum`. If a schema cannot be converted
faithfully (e.g. unresolved `$ref`, cyclic `$ref`, or non-nullable multi-type `anyOf`/`oneOf`),
it raises `SchemaConversionError` so the caller withholds and logs the tool instead of sending
a weakened schema.
"""

from __future__ import annotations

from typing import Any

from .types import SchemaConversionError, ToolSpec

_STRIP_KEYS = frozenset({"$schema", "$defs", "definitions", "title", "examples"})
_ALLOWED_TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})


def _resolve_ref(ref: str, defs: dict[str, Any]) -> dict[str, Any]:
    for prefix in ("#/$defs/", "#/definitions/"):
        if ref.startswith(prefix):
            key = ref[len(prefix) :]
            if key in defs and isinstance(defs[key], dict):
                return defs[key]
    raise SchemaConversionError(f"cannot resolve schema reference {ref!r}")


def _convert_node(node: Any, defs: dict[str, Any], seen_refs: frozenset[str]) -> dict[str, Any]:
    if not isinstance(node, dict):
        raise SchemaConversionError("schema node must be a JSON object")

    if "$ref" in node:
        ref = str(node["$ref"])
        if ref in seen_refs:
            raise SchemaConversionError(f"cyclic schema reference {ref!r}")
        target = _resolve_ref(ref, defs)
        merged = {**target, **{k: v for k, v in node.items() if k != "$ref"}}
        return _convert_node(merged, defs, seen_refs | {ref})

    if "anyOf" in node or "oneOf" in node:
        branch_key = "anyOf" if "anyOf" in node else "oneOf"
        branches = node[branch_key]
        if not isinstance(branches, list) or not branches:
            raise SchemaConversionError(f"invalid {branch_key} clause")
        non_null = [b for b in branches if not (isinstance(b, dict) and b.get("type") == "null")]
        if len(non_null) == 1:
            # Pydantic `Optional[T]` -> flatten cleanly without losing T's constraints.
            base = _convert_node(non_null[0], defs, seen_refs)
            for meta in ("description", "default"):
                if meta in node and meta not in base:
                    base[meta] = node[meta]
            return base
        # Check if all branches are plain primitive types (e.g. string | integer)
        converted = [_convert_node(b, defs, seen_refs) for b in non_null]
        raise SchemaConversionError(
            f"unsupported multi-branch {branch_key} ({len(converted)} non-null branches)"
        )

    if "allOf" in node:
        branches = node["allOf"]
        if isinstance(branches, list) and len(branches) == 1:
            base = _convert_node(branches[0], defs, seen_refs)
            for meta in ("description", "default"):
                if meta in node and meta not in base:
                    base[meta] = node[meta]
            return base
        raise SchemaConversionError("unsupported multi-branch allOf clause")

    out: dict[str, Any] = {}
    for key, val in node.items():
        if key in _STRIP_KEYS:
            continue
        if key == "type":
            if isinstance(val, list):
                non_null_types = [t for t in val if t != "null"]
                if len(non_null_types) != 1 or non_null_types[0] not in _ALLOWED_TYPES:
                    raise SchemaConversionError(f"unsupported union type list {val!r}")
                out["type"] = non_null_types[0]
            elif val in _ALLOWED_TYPES:
                out["type"] = val
            else:
                raise SchemaConversionError(f"unsupported schema type {val!r}")
        elif key == "properties":
            if not isinstance(val, dict):
                raise SchemaConversionError("properties must be an object")
            out["properties"] = {
                str(prop): _convert_node(sub, defs, seen_refs) for prop, sub in val.items()
            }
        elif key == "items":
            out["items"] = _convert_node(val, defs, seen_refs)
        elif key == "additionalProperties":
            if isinstance(val, bool):
                out["additionalProperties"] = val
            elif isinstance(val, dict):
                out["additionalProperties"] = _convert_node(val, defs, seen_refs)
            else:
                raise SchemaConversionError("invalid additionalProperties")
        elif key == "required":
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                raise SchemaConversionError("required must be a list of strings")
            out["required"] = list(val)
        elif key == "enum":
            if not isinstance(val, list) or not val:
                raise SchemaConversionError("enum must be a non-empty list")
            out["enum"] = list(val)
        elif key in (
            "description",
            "default",
            "minimum",
            "maximum",
            "exclusiveMinimum",
            "exclusiveMaximum",
            "minLength",
            "maxLength",
            "minItems",
            "maxItems",
            "pattern",
            "format",
        ):
            out[key] = val

    # Bare object without explicit type (e.g. `dict` in Pydantic -> `{"additionalProperties": true}`)
    if "type" not in out:
        if "properties" in out or "additionalProperties" in out:
            out["type"] = "object"
        elif "items" in out:
            out["type"] = "array"
        elif "enum" in out:
            out["type"] = "string"
        else:
            # Empty `{}` schema in Pydantic represents `Any` -> keep object only if empty root,
            # otherwise treat as string/any? Refuse unknown bare non-empty nodes instead of loosening.
            if node and any(k not in _STRIP_KEYS and k not in ("description", "default") for k in node):
                raise SchemaConversionError(f"schema node missing recognizable type: {sorted(node)}")
            out["type"] = "object"

    if out.get("type") == "object" and "properties" not in out:
        out["properties"] = {}
    return out


def mcp_tool_to_openai(tool: ToolSpec) -> dict[str, Any]:
    """Convert one MCP `ToolSpec` into an OpenAI Chat Completions `tools[]` entry."""
    raw = tool.input_schema if isinstance(tool.input_schema, dict) else {"type": "object", "properties": {}}
    defs: dict[str, Any] = {}
    if isinstance(raw.get("$defs"), dict):
        defs.update(raw["$defs"])
    if isinstance(raw.get("definitions"), dict):
        defs.update(raw["definitions"])

    parameters = _convert_node(raw, defs, frozenset())
    if parameters.get("type") != "object":
        raise SchemaConversionError(
            f"tool {tool.name!r} root input_schema must be object, got {parameters.get('type')!r}"
        )
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": (tool.description or "").strip(),
            "parameters": parameters,
        },
    }
