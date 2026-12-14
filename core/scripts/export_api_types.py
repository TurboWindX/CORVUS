"""Generate `gui/src/api.generated.ts` from the core's Pydantic response models.

Uses Pydantic's built-in `model_json_schema(mode="serialization")` and a small stdlib converter
(zero extra dependencies). Output is deterministic: running this script twice produces a
byte-for-byte identical file, enforced by `core/tests/test_api_types.py`.

Usage (from repository root):
    core/.venv/Scripts/python.exe core/scripts/export_api_types.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "core" / "src"))

from pydantic import BaseModel  # noqa: E402

from turboharness.depot import LootImport, LootItem, LootSource, WorksOn  # noqa: E402
from turboharness.model_list import ModelList  # noqa: E402
from turboharness.models import (  # noqa: E402
    CoverageEntry,
    EvidenceRef,
    Finding,
    Mandate,
    Plan,
    Retest,
    RetestAxes,
    StepState,
)
from turboharness.policy.scope import Partition, Piece  # noqa: E402
from turboharness.relay_models import ChangeRecord, CoerceRecord, LootRef, RelaySession  # noqa: E402

OUT_PATH = ROOT / "gui" / "src" / "api.generated.ts"

# Top-level Pydantic response models consumed by the GUI (in stable declaration order).
# Models that are only serialized via hand-built dicts (/api/mission, /api/objective,
# /api/directory, /api/coverage, /api/network, /api/graph, /api/engagement, /api/evidence)
# have no Pydantic response model in the core and remain hand-written in `gui/src/api.ts`.
EXPORTED_MODELS: list[type[BaseModel]] = [
    Piece,
    Partition,
    StepState,
    Plan,
    Mandate,
    CoverageEntry,
    EvidenceRef,
    RetestAxes,
    Retest,
    Finding,
    ChangeRecord,
    LootRef,
    CoerceRecord,
    RelaySession,
    WorksOn,
    LootSource,
    LootItem,
    LootImport,
    ModelList,
]


def _ref_name(ref: str) -> str:
    return ref.rsplit("/", 1)[-1]


def _ts_literal(value: Any) -> str:
    return json.dumps(value)


def _schema_to_ts(schema: dict[str, Any], *, known_defs: set[str]) -> str:
    if "$ref" in schema:
        name = _ref_name(schema["$ref"])
        return name if name in known_defs else "unknown"

    if "const" in schema:
        return _ts_literal(schema["const"])

    if "enum" in schema:
        return " | ".join(_ts_literal(v) for v in schema["enum"])

    if "anyOf" in schema or "oneOf" in schema:
        variants = schema.get("anyOf") or schema.get("oneOf") or []
        parts: list[str] = []
        for variant in variants:
            part = _schema_to_ts(variant, known_defs=known_defs)
            if part not in parts:
                parts.append(part)
        return " | ".join(parts) if parts else "unknown"

    typ = schema.get("type")
    if isinstance(typ, list):
        parts = [_schema_to_ts({**schema, "type": t}, known_defs=known_defs) for t in typ]
        return " | ".join(dict.fromkeys(parts))

    if typ == "null":
        return "null"
    if typ == "boolean":
        return "boolean"
    if typ in ("integer", "number"):
        return "number"
    if typ == "string":
        return "string"
    if typ == "array":
        items = schema.get("items")
        if isinstance(items, dict):
            inner = _schema_to_ts(items, known_defs=known_defs)
            if " | " in inner:
                return f"({inner})[]"
            return f"{inner}[]"
        return "unknown[]"
    if typ == "object":
        props = schema.get("properties")
        if isinstance(props, dict) and props:
            fields = [
                f"{_ts_key(k)}: {_schema_to_ts(v, known_defs=known_defs)}"
                for k, v in props.items()
            ]
            return "{ " + "; ".join(fields) + " }"
        addl = schema.get("additionalProperties")
        if isinstance(addl, dict):
            val_type = _schema_to_ts(addl, known_defs=known_defs)
            return f"Record<string, {val_type}>"
        return "Record<string, unknown>"

    return "unknown"


def _ts_key(name: str) -> str:
    if name.isidentifier() and not name[0].isdigit():
        return name
    return json.dumps(name)


def _render_definition(name: str, schema: dict[str, Any], *, known_defs: set[str]) -> str:
    if "enum" in schema:
        union = " | ".join(_ts_literal(v) for v in schema["enum"])
        return f"export type {name} = {union};"

    props = schema.get("properties")
    if schema.get("type") == "object" and isinstance(props, dict):
        lines = [f"export interface {name} {{"]
        for prop_name, prop_schema in props.items():
            ts_type = _schema_to_ts(prop_schema, known_defs=known_defs)
            lines.append(f"  {_ts_key(prop_name)}: {ts_type};")
        lines.append("}")
        return "\n".join(lines)

    return f"export type {name} = {_schema_to_ts(schema, known_defs=known_defs)};"


def generate() -> str:
    """Build the complete contents of `gui/src/api.generated.ts`."""
    defs: dict[str, dict[str, Any]] = {}
    top_schemas: dict[str, dict[str, Any]] = {}

    for model in EXPORTED_MODELS:
        schema = model.model_json_schema(mode="serialization")
        for def_name, def_schema in schema.get("$defs", {}).items():
            defs.setdefault(def_name, def_schema)
        top = {k: v for k, v in schema.items() if k != "$defs"}
        top_schemas[model.__name__] = top

    top_names = [m.__name__ for m in EXPORTED_MODELS]
    top_set = set(top_names)
    # Helper/nested defs first (alphabetical), then exported top-level models in fixed order
    helper_names = sorted(name for name in defs if name not in top_set)
    known_defs = set(helper_names) | top_set

    header = [
        "/*",
        " * AUTO-GENERATED from core Pydantic response models.",
        " * Do not edit by hand; regenerate with:",
        " *   core/.venv/Scripts/python.exe core/scripts/export_api_types.py",
        " */",
        "",
    ]

    blocks: list[str] = []
    for name in helper_names:
        blocks.append(_render_definition(name, defs[name], known_defs=known_defs))
    for name in top_names:
        blocks.append(_render_definition(name, top_schemas[name], known_defs=known_defs))

    return "\n".join(header) + "\n\n".join(blocks) + "\n"


def main() -> int:
    text = generate()
    OUT_PATH.write_text(text, encoding="utf-8", newline="\n")
    print(f"Wrote {OUT_PATH} ({len(text)} bytes, {len(EXPORTED_MODELS)} top-level models)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
