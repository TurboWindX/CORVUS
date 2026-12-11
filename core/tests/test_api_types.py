"""Ensure `gui/src/api.generated.ts` stays in sync with core Pydantic response models."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "core" / "scripts" / "export_api_types.py"
GENERATED = ROOT / "gui" / "src" / "api.generated.ts"

_spec = importlib.util.spec_from_file_location("export_api_types", SCRIPT)
assert _spec and _spec.loader
export_api_types = importlib.util.module_from_spec(_spec)
sys.modules["export_api_types"] = export_api_types
_spec.loader.exec_module(export_api_types)


def test_generator_is_deterministic():
    first = export_api_types.generate()
    second = export_api_types.generate()
    assert first == second


def test_generated_types_file_is_up_to_date():
    assert GENERATED.is_file(), f"Missing generated file: {GENERATED}"
    expected = export_api_types.generate()
    actual = GENERATED.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert actual == expected, (
        "gui/src/api.generated.ts is out of date with core Pydantic models. "
        "Re-run: core/.venv/Scripts/python.exe core/scripts/export_api_types.py"
    )
