"""Enforce AUGUR's package-isolation and OAuth-isolation invariants.

Note: `test_augur_schema.py` intentionally imports `turboharness` to validate every real CORVUS MCP
tool schema; this isolation rule covers `core/src/turboharness/augur/` source files only so AUGUR
can be extracted into a standalone SDK cleanly.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from turboharness.assistant import Brain
from turboharness.augur import AugurError

AUGUR_DIR = Path(__file__).resolve().parents[1] / "src" / "turboharness" / "augur"


def test_augur_package_has_zero_turboharness_imports() -> None:
    py_files = sorted(AUGUR_DIR.rglob("*.py"))
    assert py_files, "expected augur/ Python source files"

    offenders: list[str] = []
    for path in py_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "turboharness" or alias.name.startswith("turboharness."):
                        offenders.append(f"{path.name}:{node.lineno} import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "turboharness" or mod.startswith("turboharness."):
                    offenders.append(f"{path.name}:{node.lineno} from {mod}")
                # Relative imports escaping augur/ (level >= 2) would reach turboharness.*
                if node.level >= 2:
                    offenders.append(f"{path.name}:{node.lineno} relative import level={node.level}")

    assert not offenders, f"augur/ must not import from turboharness: {offenders}"


def test_augur_never_uses_claude_oauth_subscription(tmp_path: Path) -> None:
    brain = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    with pytest.raises(AugurError, match="OAuth"):
        brain.augur_spec_for("anthropic", "sonnet")
