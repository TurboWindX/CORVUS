"""Out-of-tree playbooks: the plugin directory contract, and the checks that stand between a
plugin on disk and a process started for it.

A plugin is one directory, mounted read-only, named after the plugin:

    /plugins/<plugin_id>/
        manifest.json   id, version, author, entrypoint, files: {relpath: sha256 hex}
        playbook.yaml   id (plugin:<plugin_id>), title, description, action_class, inputs,
                        argv_template, timeout_s, cleanup_argv_template, secret_env,
                        output_mode, tradecraft
        ...             every other file, each one listed in the manifest

This module reads, checks and renders. It starts nothing: the caller runs
`plugin.command(argv)`, and nothing else, without a shell.

What is checked, and when:

  * Integrity. Every file in the directory is listed in the manifest with its SHA-256, and
    every listed file is there with that content. A path that leaves the directory, a link of
    any kind, a file the manifest does not list, a changed byte: each one refuses the whole
    plugin. `load_plugin` checks this when the catalog is read; `verify_plugin` checks it again
    just before a run and also refuses a manifest that is not the one that was loaded.
  * Trust. The SHA-256 of manifest.json is the plugin's digest: it covers every file through
    the hashes the manifest lists. `check_trust` allows a plugin whose digest the operator
    approved (trust "pinned"). Without that approval a plugin runs only in a lab engagement
    (trust "lab_unpinned"); every other kind of engagement refuses it.
  * Arguments. `validate_arguments` holds what the caller sent against the playbook's inputs:
    a small, closed subset of JSON Schema. A keyword outside the subset refuses the playbook
    at load, so no constraint its author wrote is silently ignored.
  * Rendering. `render_argv` fills the template one token at a time. A value never becomes
    more than the token it was placed in, is never split on spaces and is never read again
    for placeholders, so a quote, a semicolon or a dollar sign in it stays the character it
    is. The one exception is written in the template itself: a token that is exactly an array
    placeholder becomes one token per item.

What this module does not do. A value that begins with a dash is still read as an option by
the program that receives it: a `pattern` on the input is what prevents that. The secret a
plugin asks for is named by `secret_env` and has no placeholder, so it cannot be rendered into
argv; putting it in that variable of the child's environment is the caller's part. Between
`verify_plugin` and the start of the process the files could still change: the read-only
mount is what closes that window, not this module.

Everything a plugin carries (title, description, tradecraft, the manifest's author) is its
author's text, not the harness's: frame it as such wherever it is shown to a model.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import threading
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml

from .policy.scope import ActionClass, EngagementKind
from .store import atomic_write_text

MANIFEST_NAME = "manifest.json"
PLAYBOOK_NAME = "playbook.yaml"
APPROVED_NAME = "approved_plugins.json"
PLAYBOOK_PREFIX = "plugin:"

TRUST_PINNED = "pinned"
TRUST_LAB_UNPINNED = "lab_unpinned"

# Bounds. A plugin that needs more than these is not a playbook wrapper any more.
MAX_PLUGINS = 256
MAX_FILES = 512
MAX_DEPTH = 12
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_DOCUMENT_BYTES = 256 * 1024  # manifest.json, playbook.yaml, approved_plugins.json
MAX_PATH_CHARS = 240
MIN_TIMEOUT_S = 1
MAX_TIMEOUT_S = 3600
DEFAULT_TIMEOUT_S = 300
MAX_INPUTS = 32
MAX_TEMPLATE_TOKENS = 128
MAX_TOKEN_CHARS = 2048
MAX_STRING_CHARS = 4096  # one string argument, whatever the playbook's maxLength says
MAX_ARRAY_ITEMS = 256
MAX_ENUM_VALUES = 256
MAX_PATTERN_CHARS = 512
MAX_INTEGER = 2**63 - 1
MAX_ARGV_TOKENS = 1024
MAX_ARGV_BYTES = 96 * 1024
MAX_TARGETS = 4096
MAX_TEXT_CHARS = 4000
MAX_TRADECRAFT_ITEMS = 24

_ID_RE = re.compile(r"[a-z0-9](?:[a-z0-9_-]{0,46}[a-z0-9])?")
_VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_SEGMENT_RE = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,99}")
_INPUT_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")
_ENV_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
# An address, a network or a host name. No comma, no space, no leading dash: a target joined
# into {targets_csv} or placed alone in a token can be neither two targets nor an option.
_TARGET_RE = re.compile(r"[A-Za-z0-9_\[:][A-Za-z0-9_.:/\[\]%-]{0,254}")
_PIECE_RE = re.compile(r"\{\{|\}\}|\{([^{}]*)\}|[{}]")

# Names the dynamic loader, the shell and the interpreters read. A secret placed in one of
# them would be read as a path or as code by the child, not handed to the plugin.
_ENV_REFUSED = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "IFS", "ENV", "CDPATH", "PS4", "TERM", "TMPDIR",
    "TMP", "TEMP", "PWD", "OLDPWD", "LANG", "HOSTALIASES", "LOCALDOMAIN", "NLSPATH", "EDITOR",
    "PAGER", "BROWSER", "PERL5LIB", "PERL5OPT", "PERLLIB", "RUBYLIB", "RUBYOPT", "NODE_OPTIONS",
    "NODE_PATH", "CLASSPATH", "JAVA_TOOL_OPTIONS", "GCONV_PATH", "COMSPEC", "PATHEXT",
    "SYSTEMROOT", "WINDIR",
})
_ENV_REFUSED_PREFIXES = ("LD_", "DYLD_", "PYTHON", "BASH_", "LC_", "GIT_", "SSH_", "TH_", "TURBOHARNESS_")

_MANIFEST_KEYS = ("id", "version", "author", "entrypoint", "files")
_PLAYBOOK_REQUIRED = ("id", "title", "action_class", "argv_template")
_PLAYBOOK_KEYS = (*_PLAYBOOK_REQUIRED, "description", "inputs", "timeout_s", "cleanup_argv_template",
                  "secret_env", "output_mode", "tradecraft")
_OUTPUT_MODES = ("json", "text")
_TRADECRAFT_LISTS = ("prerequisites", "selection", "chain", "cautions")
_TYPES = ("string", "integer", "boolean", "array")
_ITEM_TYPES = ("string", "integer", "boolean")
_KEYWORDS = {
    "string": ("type", "description", "default", "enum", "pattern", "minLength", "maxLength"),
    "integer": ("type", "description", "default", "enum", "minimum", "maximum"),
    "boolean": ("type", "description", "default"),
    "array": ("type", "description", "default", "items", "minItems", "maxItems"),
}
_ITEM_KEYWORDS = {kind: tuple(k for k in _KEYWORDS[kind] if k not in ("description", "default"))
                  for kind in _ITEM_TYPES}


class PluginError(ValueError):
    """A plugin, or a request made of one, was refused."""


class PluginFormatError(PluginError):
    """manifest.json or playbook.yaml does not follow the contract."""


class PluginIntegrityError(PluginError):
    """What is on disk is not what the manifest lists."""


class PluginArgumentError(PluginError):
    """The caller's arguments or targets cannot be rendered into the plugin's argv."""


class PluginTrustError(PluginError):
    """The plugin may not run in this engagement."""


@dataclass(frozen=True)
class Plugin:
    """One plugin as it was read and verified. `digest` is the SHA-256 of its manifest.json."""

    id: str
    version: str
    author: str
    entrypoint: str  # path inside the plugin directory, with forward slashes
    files: Mapping[str, str]  # path inside the plugin directory -> SHA-256
    root: Path
    digest: str
    playbook_id: str
    title: str
    description: str
    action_class: ActionClass
    inputs: Mapping[str, Mapping[str, Any]]
    required: tuple[str, ...]
    argv_template: tuple[str, ...]
    cleanup_argv_template: tuple[str, ...] | None
    timeout_s: int
    secret_env: str | None
    output_mode: str
    tradecraft: Mapping[str, Any] = field(default_factory=dict)

    @property
    def entrypoint_path(self) -> Path:
        return self.root.joinpath(*self.entrypoint.split("/"))

    @property
    def per_target(self) -> bool:
        """True when the template names a single target: one run for each target of the plan."""
        return _uses(self.argv_template, "target")

    @property
    def cleanup_per_target(self) -> bool:
        """The same for the cleanup template: one cleanup run for each target."""
        return _uses(self.cleanup_argv_template, "target")

    def command(self, argv: Sequence[str]) -> list[str]:
        """The full argument vector of a run: the entrypoint, then the rendered tokens."""
        return [str(self.entrypoint_path), *argv]

    def input_schema(self) -> dict[str, Any]:
        """The inputs as one JSON Schema object, for a tool listing."""
        return {"type": "object", "properties": {name: copy.deepcopy(dict(spec)) for name, spec in self.inputs.items()},
                "required": list(self.required), "additionalProperties": False}


@dataclass(frozen=True)
class Catalog:
    """Every plugin under a root: the ones that passed, and why each of the others did not."""

    plugins: Mapping[str, Plugin]
    rejected: Mapping[str, str]  # directory name -> reason


@dataclass(frozen=True)
class Trust:
    trust: str  # TRUST_PINNED or TRUST_LAB_UNPINNED
    digest: str
    reason: str


# --------------------------------------------------------------------------- small helpers


def _show(value: object, limit: int = 60) -> str:
    """Somebody else's text, quoted and cut, for an error message."""
    text = repr(value) if isinstance(value, str) else f"{type(value).__name__} {value!r}"
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _plain_text(value: object, what: str, *, limit: int, required: bool = False, one_line: bool = False) -> str:
    if not isinstance(value, str):
        raise PluginFormatError(f"{what} must be text, got {_show(value)}")
    text = value.strip()
    if required and not text:
        raise PluginFormatError(f"{what} is empty")
    if len(text) > limit:
        raise PluginFormatError(f"{what} is longer than {limit} characters")
    allowed = "" if one_line else "\n\t"
    if any((ord(ch) < 32 and ch not in allowed) or ord(ch) == 127 for ch in text):
        raise PluginFormatError(f"{what} contains a control character")
    return text


def _only_keys(found: Mapping, known: Sequence[str], what: str) -> None:
    unknown = sorted(str(key) for key in found if key not in known)
    if unknown:
        raise PluginFormatError(f"{what} has unknown key(s) {', '.join(_show(k) for k in unknown)}; "
                                f"known: {', '.join(known)}")


def _is_link(path: str | os.PathLike) -> bool:
    """A symbolic link, or a Windows junction (which `islink` does not see)."""
    is_junction = getattr(os.path, "isjunction", None)
    return os.path.islink(path) or bool(is_junction and is_junction(path))


class _StrictYaml(yaml.SafeLoader):
    """YAML with one reading: a key written twice is an error, not "the last one wins". A
    reviewer who reads the first `action_class` must be reading the one that is loaded."""

    def construct_mapping(self, node, deep=False):
        seen: set[str] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, str) or key == "<<":
                raise yaml.constructor.ConstructorError(
                    None, None, f"key {_show(key)} is not plain text", key_node.start_mark)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"key {_show(key)} is written twice", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            raise ValueError(f"key {_show(key)} is written twice")
        found[key] = value
    return found


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON value")


def _json_object(raw: bytes, what: str) -> dict[str, Any]:
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_refuse_constant)
    except (ValueError, RecursionError) as exc:
        raise PluginFormatError(f"{what} is not readable JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise PluginFormatError(f"{what} must be a JSON object")
    return data


# --------------------------------------------------------------------------- paths and bytes


def check_plugin_id(value: object) -> str:
    """A plugin id as a caller may send it: the slug and nothing else. Returns it; raises
    `PluginFormatError`. Check an id with this before it becomes part of a path."""
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise PluginFormatError(f"{_show(value)} is not a plugin id "
                                "(lower-case letters, digits, '-', '_'; 1 to 48 characters)")
    return value


def plugin_dir(root: str | os.PathLike, plugin_id: object) -> Path:
    """Where the plugin with this id lives under `root`. The id is checked first, so what comes
    back is always a direct child of `root`."""
    return Path(root) / check_plugin_id(plugin_id)


def check_relpath(value: object) -> str:
    """A path inside a plugin directory as the manifest may write it: forward slashes, plain
    segments, nothing that could step out of the directory or name a different file on another
    system. Returns the path; raises `PluginIntegrityError`."""
    if not isinstance(value, str) or not value:
        raise PluginIntegrityError(f"a file path must be non-empty text, got {_show(value)}")
    shown = _show(value)
    if "\x00" in value:
        raise PluginIntegrityError(f"file path {shown} contains a NUL byte")
    if len(value) > MAX_PATH_CHARS:
        raise PluginIntegrityError(f"file path {shown} is longer than {MAX_PATH_CHARS} characters")
    if "\\" in value:
        raise PluginIntegrityError(f"file path {shown} uses a backslash; write forward slashes")
    if value.startswith("/") or re.match(r"[A-Za-z]:", value):
        raise PluginIntegrityError(f"file path {shown} is absolute; paths are relative to the plugin directory")
    segments = value.split("/")
    if len(segments) > MAX_DEPTH:
        raise PluginIntegrityError(f"file path {shown} is deeper than {MAX_DEPTH} levels")
    for segment in segments:
        if segment == "..":
            raise PluginIntegrityError(f"file path {shown} steps out of the plugin directory with '..'")
        if segment in ("", "."):
            raise PluginIntegrityError(f"file path {shown} has an empty or '.' segment")
        if not _SEGMENT_RE.fullmatch(segment) or segment.endswith("."):
            raise PluginIntegrityError(
                f"file path {shown}: segment {_show(segment)} is not a plain name "
                "(letters, digits, '_', '.', '-'; no leading '-', no trailing '.')")
    return value


def _read_bounded(path: Path, limit: int, what: str) -> bytes:
    """The bytes of a regular file that is not a link, or an integrity error."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise PluginIntegrityError(f"{what} cannot be read: {exc.strerror or exc}") from exc
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise PluginIntegrityError(f"{what} is not a regular file")
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise PluginIntegrityError(f"{what} is larger than {limit} bytes")
    return raw


def _walk(root: Path) -> set[str]:
    """Every file under `root`, as forward-slash paths. Refuses a link, anything that is neither
    a file nor a directory, and a tree deeper or larger than a plugin may be."""
    found: set[str] = set()
    base = root.resolve()

    def visit(folder: Path, prefix: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise PluginIntegrityError(f"the plugin directory is deeper than {MAX_DEPTH} levels at {_show(prefix)}")
        try:
            entries = sorted(os.scandir(folder), key=lambda entry: entry.name)
        except OSError as exc:
            raise PluginIntegrityError(f"{_show(prefix or '.')} cannot be listed: {exc.strerror or exc}") from exc
        for entry in entries:
            rel = f"{prefix}{entry.name}"
            if _is_link(entry.path):
                try:
                    inside = Path(entry.path).resolve().is_relative_to(base)
                except OSError:
                    inside = False
                where = "a link inside the plugin directory" if inside else "a link that leaves the plugin directory"
                raise PluginIntegrityError(f"{_show(rel)} is {where}; a plugin holds plain files only")
            if entry.is_dir(follow_symlinks=False):
                visit(Path(entry.path), f"{rel}/", depth + 1)
            elif entry.is_file(follow_symlinks=False):
                found.add(rel)
                if len(found) > MAX_FILES + 1:
                    raise PluginIntegrityError(f"the plugin directory holds more than {MAX_FILES} files")
            else:
                raise PluginIntegrityError(f"{_show(rel)} is neither a file nor a directory")

    visit(root, "", 1)
    return found


def _sha256_of(path: Path, what: str, budget: list[int]) -> str:
    """SHA-256 of a listed file, read in pieces. `budget` is what is left of the plugin's total."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise PluginIntegrityError(f"{what} cannot be read: {exc.strerror or exc}") from exc
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise PluginIntegrityError(f"{what} is not a regular file")
        while chunk := handle.read(1024 * 1024):
            size += len(chunk)
            budget[0] -= len(chunk)
            if size > MAX_FILE_BYTES:
                raise PluginIntegrityError(f"{what} is larger than {MAX_FILE_BYTES} bytes")
            if budget[0] < 0:
                raise PluginIntegrityError(f"the plugin's files are larger than {MAX_TOTAL_BYTES} bytes together")
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------------- manifest


def _parse_manifest(raw: bytes, plugin_id: str) -> tuple[str, str, str, dict[str, str]]:
    data = _json_object(raw, MANIFEST_NAME)
    _only_keys(data, _MANIFEST_KEYS, MANIFEST_NAME)
    missing = [key for key in _MANIFEST_KEYS if key not in data]
    if missing:
        raise PluginFormatError(f"{MANIFEST_NAME} lacks {', '.join(missing)}")
    if not isinstance(data["id"], str) or not _ID_RE.fullmatch(data["id"]):
        raise PluginFormatError(f"{MANIFEST_NAME}: id {_show(data['id'])} is not a plugin id "
                                "(lower-case letters, digits, '-', '_'; 1 to 48 characters)")
    if data["id"] != plugin_id:
        raise PluginFormatError(f"{MANIFEST_NAME}: id {_show(data['id'])} is not the directory's name {_show(plugin_id)}")
    if not isinstance(data["version"], str) or not _VERSION_RE.fullmatch(data["version"]):
        raise PluginFormatError(f"{MANIFEST_NAME}: version {_show(data['version'])} is not a version string")
    author = _plain_text(data["author"], f"{MANIFEST_NAME}: author", limit=128, required=True, one_line=True)
    listed = data["files"]
    if not isinstance(listed, dict) or not listed:
        raise PluginFormatError(f"{MANIFEST_NAME}: files must map each file's path to its SHA-256")
    if len(listed) > MAX_FILES:
        raise PluginIntegrityError(f"{MANIFEST_NAME} lists more than {MAX_FILES} files")
    files: dict[str, str] = {}
    folded: dict[str, str] = {}
    for rel, digest in listed.items():
        check_relpath(rel)
        if rel == MANIFEST_NAME:
            raise PluginIntegrityError(f"{MANIFEST_NAME} lists itself; its own SHA-256 is the plugin's digest")
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise PluginFormatError(f"{MANIFEST_NAME}: the SHA-256 of {_show(rel)} must be 64 lower-case hex digits")
        twin = folded.setdefault(rel.lower(), rel)
        if twin != rel:
            raise PluginIntegrityError(f"{MANIFEST_NAME} lists {_show(twin)} and {_show(rel)}, "
                                       "the same file where names ignore case")
        files[rel] = digest
    # A path that is a file here and a directory there cannot both exist.
    for rel in files:
        parent = rel.rpartition("/")[0]
        while parent:
            if parent in files:
                raise PluginIntegrityError(f"{MANIFEST_NAME} lists {_show(parent)} as a file and as a directory")
            parent = parent.rpartition("/")[0]
    entrypoint = check_relpath(data["entrypoint"])
    if entrypoint not in files:
        raise PluginIntegrityError(f"{MANIFEST_NAME}: entrypoint {_show(entrypoint)} is not among the listed files")
    if entrypoint == PLAYBOOK_NAME:
        raise PluginFormatError(f"{MANIFEST_NAME}: the entrypoint cannot be {PLAYBOOK_NAME}")
    if PLAYBOOK_NAME not in files:
        raise PluginIntegrityError(f"{MANIFEST_NAME} does not list {PLAYBOOK_NAME}")
    return data["version"], author, entrypoint, files


# --------------------------------------------------------------------------- inputs


def _check_schema(spec: object, what: str, *, item: bool = False) -> dict[str, Any]:
    """One input's schema (or an array's `items`), checked against the subset and returned."""
    if not isinstance(spec, dict):
        raise PluginFormatError(f"{what} must be a mapping with a type")
    kind = spec.get("type")
    kinds = _ITEM_TYPES if item else _TYPES
    if kind not in kinds:
        raise PluginFormatError(f"{what}: type must be one of {', '.join(kinds)}, got {_show(kind)}")
    _only_keys(spec, (_ITEM_KEYWORDS if item else _KEYWORDS)[kind], f"{what} (type {kind})")
    out: dict[str, Any] = {"type": kind}
    if "description" in spec:
        out["description"] = _plain_text(spec["description"], f"{what}: description", limit=MAX_TEXT_CHARS)

    def bound(key: str, *, least: int | None = 0, most: int | None = None) -> None:
        if key not in spec:
            return
        value = spec[key]
        if not _is_int(value) or abs(value) > MAX_INTEGER:
            raise PluginFormatError(f"{what}: {key} must be a whole number, got {_show(value)}")
        if least is not None and value < least:
            raise PluginFormatError(f"{what}: {key} must be at least {least}")
        if most is not None and value > most:
            raise PluginFormatError(f"{what}: {key} must be at most {most}")
        out[key] = value

    def ordered(low: str, high: str) -> None:
        if low in out and high in out and out[low] > out[high]:
            raise PluginFormatError(f"{what}: {low} is greater than {high}")

    if kind == "string":
        bound("minLength", most=MAX_STRING_CHARS)
        bound("maxLength", most=MAX_STRING_CHARS)
        ordered("minLength", "maxLength")
        if "pattern" in spec:
            pattern = spec["pattern"]
            if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN_CHARS:
                raise PluginFormatError(f"{what}: pattern must be text of 1 to {MAX_PATTERN_CHARS} characters")
            try:
                re.compile(pattern)
            except (re.error, RecursionError, OverflowError) as exc:
                raise PluginFormatError(f"{what}: pattern is not a regular expression: {exc}") from exc
            out["pattern"] = pattern
    elif kind == "integer":
        bound("minimum", least=None)
        bound("maximum", least=None)
        ordered("minimum", "maximum")
    elif kind == "array":
        if "items" not in spec:
            raise PluginFormatError(f"{what}: an array needs items")
        out["items"] = _check_schema(spec["items"], f"{what}: items", item=True)
        bound("minItems", most=MAX_ARRAY_ITEMS)
        bound("maxItems", most=MAX_ARRAY_ITEMS)
        ordered("minItems", "maxItems")
    if "enum" in spec:
        values = spec["enum"]
        if not isinstance(values, list) or not values or len(values) > MAX_ENUM_VALUES:
            raise PluginFormatError(f"{what}: enum must be a list of 1 to {MAX_ENUM_VALUES} values")
        plain = {key: value for key, value in out.items() if key not in ("description", "items")}
        for value in values:
            problem = _problem(value, plain)
            if problem:
                raise PluginFormatError(f"{what}: enum value {_show(value)} {problem}")
        if len(set(values)) != len(values):
            raise PluginFormatError(f"{what}: enum repeats a value")
        out["enum"] = list(values)
    if "default" in spec:
        problem = _problem(spec["default"], out)
        if problem:
            raise PluginFormatError(f"{what}: default {problem}")
        out["default"] = spec["default"]
    return out


def _parse_inputs(raw: object) -> tuple[dict[str, dict[str, Any]], tuple[str, ...]]:
    if raw is None:
        return {}, ()
    if not isinstance(raw, dict):
        raise PluginFormatError("inputs must be a mapping with properties and required")
    _only_keys(raw, ("type", "properties", "required", "additionalProperties"), "inputs")
    if raw.get("type", "object") != "object":
        raise PluginFormatError("inputs: type must be object")
    if raw.get("additionalProperties", False) is not False:
        raise PluginFormatError("inputs: additionalProperties must be false; an undeclared argument is always refused")
    properties = raw.get("properties") or {}
    if not isinstance(properties, dict):
        raise PluginFormatError("inputs: properties must map each argument's name to its schema")
    if len(properties) > MAX_INPUTS:
        raise PluginFormatError(f"inputs: more than {MAX_INPUTS} arguments")
    inputs: dict[str, dict[str, Any]] = {}
    for name, spec in properties.items():
        if not isinstance(name, str) or not _INPUT_NAME_RE.fullmatch(name):
            raise PluginFormatError(f"inputs: {_show(name)} is not an argument name "
                                    "(a lower-case letter, then letters, digits or '_'; 32 at most)")
        inputs[name] = _check_schema(spec, f"inputs: {name}")
    required = raw.get("required") or []
    if not isinstance(required, list) or any(not isinstance(name, str) for name in required):
        raise PluginFormatError("inputs: required must be a list of argument names")
    if len(set(required)) != len(required):
        raise PluginFormatError("inputs: required repeats a name")
    for name in required:
        if name not in inputs:
            raise PluginFormatError(f"inputs: required names {_show(name)}, which is not among the properties")
    return inputs, tuple(required)


def _problem(value: object, spec: Mapping[str, Any]) -> str:
    """What is wrong with `value` for this schema, or "" when it fits. The value is never
    quoted: an argument may be long, or something that should not be in a log."""
    kind = spec["type"]
    if kind == "string":
        if not isinstance(value, str):
            return "must be text"
        if "\x00" in value:
            return "contains a NUL byte"
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return "is not valid Unicode text"
        if len(value) > spec.get("maxLength", MAX_STRING_CHARS):
            return f"must be at most {spec.get('maxLength', MAX_STRING_CHARS)} characters"
        if len(value) < spec.get("minLength", 0):
            return f"must be at least {spec['minLength']} characters"
        # The whole value has to match, not a part of it: stricter than JSON Schema's search,
        # and "abc\n" does not pass a pattern that ends in "$".
        if "pattern" in spec and not re.fullmatch(spec["pattern"], value):
            return f"must match the pattern {spec['pattern']} from start to end"
    elif kind == "integer":
        if not _is_int(value):
            return "must be a whole number"
        if abs(value) > MAX_INTEGER:
            return "is out of range"
        if "minimum" in spec and value < spec["minimum"]:
            return f"must be at least {spec['minimum']}"
        if "maximum" in spec and value > spec["maximum"]:
            return f"must be at most {spec['maximum']}"
    elif kind == "boolean":
        if not isinstance(value, bool):
            return "must be true or false"
    else:
        if not isinstance(value, list):
            return "must be a list"
        if len(value) > spec.get("maxItems", MAX_ARRAY_ITEMS):
            return f"must have at most {spec.get('maxItems', MAX_ARRAY_ITEMS)} items"
        if len(value) < spec.get("minItems", 0):
            return f"must have at least {spec['minItems']} items"
        for index, item in enumerate(value):
            problem = _problem(item, spec["items"])
            if problem:
                return f"item {index + 1} {problem}"
    # 1 == True in Python; an enum of numbers must not accept a boolean, and it cannot: the
    # type check above has already refused it.
    if "enum" in spec and value not in spec["enum"]:
        return f"must be one of {', '.join(str(v) for v in spec['enum'])}"
    return ""


def validate_arguments(plugin: Plugin, arguments: Mapping[str, Any] | None) -> dict[str, Any]:
    """The caller's arguments, checked against the plugin's inputs, with defaults filled in.

    Nothing is converted: "80" is not the number 80, 1 is not true. An argument the playbook
    does not declare is refused. Every problem is reported, not only the first.
    """
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, Mapping):
        raise PluginArgumentError("arguments must be a mapping of names to values")
    problems: list[str] = []
    unknown = sorted(_show(name) for name in arguments if name not in plugin.inputs)
    if unknown:
        known = ", ".join(plugin.inputs) or "none"
        problems.append(f"unknown argument(s) {', '.join(unknown)} (this plugin takes: {known})")
    checked: dict[str, Any] = {}
    for name, spec in plugin.inputs.items():
        if name in arguments:
            problem = _problem(arguments[name], spec)
            if problem:
                problems.append(f"argument '{name}' {problem}")
            else:
                value = arguments[name]
                checked[name] = list(value) if isinstance(value, list) else value
        elif "default" in spec:
            default = spec["default"]
            checked[name] = list(default) if isinstance(default, list) else default
        elif name in plugin.required:
            problems.append(f"argument '{name}' is required")
    if problems:
        raise PluginArgumentError(f"plugin {plugin.id}: " + "; ".join(problems))
    return checked


# --------------------------------------------------------------------------- templates


@lru_cache(maxsize=4096)
def _pieces(token: str) -> tuple[tuple[str, str], ...]:
    """A template token as ("text", literal), ("target", ""), ("csv", "") and ("arg", name)
    pieces. `{{` and `}}` are a literal brace. Raises `PluginFormatError`."""
    pieces: list[tuple[str, str]] = []
    position = 0
    for match in _PIECE_RE.finditer(token):
        if match.start() > position:
            pieces.append(("text", token[position:match.start()]))
        position = match.end()
        found = match.group(0)
        if found in ("{{", "}}"):
            pieces.append(("text", found[0]))
        elif match.group(1) is None:
            raise PluginFormatError(f"token {_show(token)}: a lone brace; write {{{{ or }}}} for a literal one")
        elif found == "{target}":
            pieces.append(("target", ""))
        elif found == "{targets_csv}":
            pieces.append(("csv", ""))
        elif match.group(1).startswith("arg.") and _INPUT_NAME_RE.fullmatch(match.group(1)[4:]):
            pieces.append(("arg", match.group(1)[4:]))
        else:
            raise PluginFormatError(f"token {_show(token)}: unknown placeholder {_show(found)}; "
                                    "the placeholders are {target}, {targets_csv} and {arg.<name>}")
    if position < len(token):
        pieces.append(("text", token[position:]))
    return tuple(pieces)


def _uses(template: Sequence[str] | None, kind: str) -> bool:
    return any(piece[0] == kind for token in template or () for piece in _pieces(token))


def _parse_template(raw: object, what: str, inputs: Mapping[str, Mapping[str, Any]],
                    required: Sequence[str]) -> tuple[str, ...]:
    if not isinstance(raw, list):
        raise PluginFormatError(f"{what} must be a list of argv tokens, not one command line")
    if len(raw) > MAX_TEMPLATE_TOKENS:
        raise PluginFormatError(f"{what} has more than {MAX_TEMPLATE_TOKENS} tokens")
    for index, token in enumerate(raw, start=1):
        if not isinstance(token, str):
            raise PluginFormatError(f"{what}: token {index} must be text, got {_show(token)} (quote it in the YAML)")
        if "\x00" in token:
            raise PluginFormatError(f"{what}: token {index} contains a NUL byte")
        if len(token) > MAX_TOKEN_CHARS:
            raise PluginFormatError(f"{what}: token {index} is longer than {MAX_TOKEN_CHARS} characters")
        try:
            pieces = _pieces(token)
        except PluginFormatError as exc:
            raise PluginFormatError(f"{what}: {exc}") from None
        for kind, name in pieces:
            if kind != "arg":
                continue
            if name not in inputs:
                raise PluginFormatError(f"{what}: token {_show(token)} names the argument '{name}', "
                                        "which inputs does not declare")
            spec = inputs[name]
            if name not in required and "default" not in spec:
                raise PluginFormatError(f"{what}: token {_show(token)} names the argument '{name}', which is neither "
                                        "required nor has a default: without it the token could not be rendered")
            if spec["type"] == "array" and len(pieces) != 1:
                raise PluginFormatError(f"{what}: token {_show(token)}: the list argument '{name}' must be the "
                                        "whole token; it becomes one token for each item")
    return tuple(raw)


def check_targets(targets: Sequence[str]) -> list[str]:
    """The plan's targets as they may enter an argv: each an address, a network or a host name."""
    if isinstance(targets, (str, bytes)) or not isinstance(targets, Sequence):
        raise PluginArgumentError("targets must be a list of addresses or host names")
    if len(targets) > MAX_TARGETS:
        raise PluginArgumentError(f"more than {MAX_TARGETS} targets")
    for target in targets:
        if not isinstance(target, str) or not _TARGET_RE.fullmatch(target):
            raise PluginArgumentError(f"target {_show(target)} is not an address, a network or a host name")
    return list(targets)


def _render(plugin: Plugin, template: Sequence[str], arguments: Mapping[str, Any] | None,
            target: str | None, targets: Sequence[str]) -> list[str]:
    values = validate_arguments(plugin, arguments)
    every = check_targets(targets)
    if target is not None:
        check_targets([target])
    argv: list[str] = []
    for token in template:
        pieces = _pieces(token)
        if len(pieces) == 1 and pieces[0][0] == "arg" and plugin.inputs[pieces[0][1]]["type"] == "array":
            argv.extend(_text(item) for item in _value(plugin, values, pieces[0][1], token))
            continue
        parts: list[str] = []
        for kind, name in pieces:
            if kind == "text":
                parts.append(name)
            elif kind == "target":
                if target is None:
                    raise PluginArgumentError(f"plugin {plugin.id}: token {_show(token)} needs a target and none was given")
                parts.append(target)
            elif kind == "csv":
                if not every:
                    raise PluginArgumentError(f"plugin {plugin.id}: token {_show(token)} needs the targets and none were given")
                parts.append(",".join(every))
            else:
                parts.append(_text(_value(plugin, values, name, token)))
        argv.append("".join(parts))
    if len(argv) > MAX_ARGV_TOKENS:
        raise PluginArgumentError(f"plugin {plugin.id}: the command has more than {MAX_ARGV_TOKENS} tokens")
    if sum(len(token.encode("utf-8")) + 1 for token in argv) > MAX_ARGV_BYTES:
        raise PluginArgumentError(f"plugin {plugin.id}: the command is larger than {MAX_ARGV_BYTES} bytes")
    return argv


def _value(plugin: Plugin, values: Mapping[str, Any], name: str, token: str) -> Any:
    if name not in values:
        raise PluginArgumentError(f"plugin {plugin.id}: token {_show(token)} needs the argument '{name}' "
                                  "and it has no value")
    return values[name]


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def render_argv(plugin: Plugin, arguments: Mapping[str, Any] | None = None, *, target: str | None = None,
                targets: Sequence[str] = ()) -> list[str]:
    """The tokens that follow the entrypoint for one run, as a list for an exec without a shell.

    `{target}` takes `target`, `{targets_csv}` takes `targets` joined with commas, `{arg.<name>}`
    takes the validated argument: text as it is, a number in decimal, true or false in words, a
    list (only as a whole token) as one token per item. A placeholder with nothing to fill it is
    an error, never an empty string.
    """
    return _render(plugin, plugin.argv_template, arguments, target, targets)


def render_cleanup_argv(plugin: Plugin, arguments: Mapping[str, Any] | None = None, *, target: str | None = None,
                        targets: Sequence[str] = ()) -> list[str] | None:
    """The tokens of the run that undoes this one, or None when the plugin leaves nothing open."""
    if plugin.cleanup_argv_template is None:
        return None
    return _render(plugin, plugin.cleanup_argv_template, arguments, target, targets)


def render_invocations(plugin: Plugin, arguments: Mapping[str, Any] | None, targets: Sequence[str]) -> list[list[str]]:
    """Every run a plan makes: one for each target when the template names `{target}`, one for
    the whole plan otherwise."""
    every = check_targets(targets)
    if not plugin.per_target:
        return [render_argv(plugin, arguments, targets=every)]
    if not every:
        raise PluginArgumentError(f"plugin {plugin.id}: the template needs a target and none were given")
    return [render_argv(plugin, arguments, target=target, targets=every) for target in every]


# --------------------------------------------------------------------------- playbook


def _parse_tradecraft(raw: object) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PluginFormatError("tradecraft must be a mapping")
    _only_keys(raw, ("when", *_TRADECRAFT_LISTS), "tradecraft")
    out: dict[str, Any] = {}
    if "when" in raw:
        out["when"] = _plain_text(raw["when"], "tradecraft: when", limit=MAX_TEXT_CHARS)
    for key in _TRADECRAFT_LISTS:
        if key not in raw:
            continue
        lines = raw[key]
        if not isinstance(lines, list) or len(lines) > MAX_TRADECRAFT_ITEMS:
            raise PluginFormatError(f"tradecraft: {key} must be a list of at most {MAX_TRADECRAFT_ITEMS} lines")
        out[key] = [_plain_text(line, f"tradecraft: {key}", limit=MAX_TEXT_CHARS) for line in lines]
    return out


def _parse_secret_env(raw: object) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not _ENV_NAME_RE.fullmatch(raw):
        raise PluginFormatError(f"secret_env {_show(raw)} is not a variable name (upper-case letters, digits, '_')")
    if raw in _ENV_REFUSED or raw.startswith(_ENV_REFUSED_PREFIXES):
        raise PluginFormatError(f"secret_env {raw} is a variable the system or an interpreter reads; "
                                "choose a name of the plugin's own")
    return raw


def _parse_playbook(raw: bytes, plugin_id: str) -> dict[str, Any]:
    try:
        data = yaml.load(raw.decode("utf-8"), Loader=_StrictYaml)  # a SafeLoader: plain data only
    except (yaml.YAMLError, UnicodeDecodeError, RecursionError) as exc:
        raise PluginFormatError(f"{PLAYBOOK_NAME} is not readable YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise PluginFormatError(f"{PLAYBOOK_NAME} must be a mapping")
    _only_keys(data, _PLAYBOOK_KEYS, PLAYBOOK_NAME)
    missing = [key for key in _PLAYBOOK_REQUIRED if key not in data]
    if missing:
        raise PluginFormatError(f"{PLAYBOOK_NAME} lacks {', '.join(missing)}")
    expected = f"{PLAYBOOK_PREFIX}{plugin_id}"
    if data["id"] != expected:
        raise PluginFormatError(f"{PLAYBOOK_NAME}: id must be {expected}, got {_show(data['id'])}")
    try:
        action_class = ActionClass(data["action_class"]) if isinstance(data["action_class"], str) else None
    except ValueError:
        action_class = None
    if action_class is None:
        raise PluginFormatError(f"{PLAYBOOK_NAME}: action_class must be one of "
                                f"{', '.join(a.value for a in ActionClass)}, got {_show(data['action_class'])}")
    timeout_s = data.get("timeout_s", DEFAULT_TIMEOUT_S)
    if not _is_int(timeout_s) or not MIN_TIMEOUT_S <= timeout_s <= MAX_TIMEOUT_S:
        raise PluginFormatError(f"{PLAYBOOK_NAME}: timeout_s must be a whole number of seconds from "
                                f"{MIN_TIMEOUT_S} to {MAX_TIMEOUT_S}, got {_show(timeout_s)}")
    output_mode = data.get("output_mode", "text")
    if output_mode not in _OUTPUT_MODES:
        raise PluginFormatError(f"{PLAYBOOK_NAME}: output_mode must be json or text, got {_show(output_mode)}")
    try:
        inputs, required = _parse_inputs(data.get("inputs"))
        argv_template = _parse_template(data["argv_template"], "argv_template", inputs, required)
        cleanup = data.get("cleanup_argv_template")
        if cleanup is not None:
            cleanup = _parse_template(cleanup, "cleanup_argv_template", inputs, required)
            if _uses(cleanup, "target") and not _uses(argv_template, "target"):
                raise PluginFormatError("cleanup_argv_template names {target} and argv_template does not: "
                                        "there would be no single target to clean up after")
        secret_env = _parse_secret_env(data.get("secret_env"))
        tradecraft = _parse_tradecraft(data.get("tradecraft"))
    except PluginFormatError as exc:
        raise PluginFormatError(f"{PLAYBOOK_NAME}: {exc}") from None
    return {
        "playbook_id": expected,
        "title": _plain_text(data["title"], f"{PLAYBOOK_NAME}: title", limit=160, required=True, one_line=True),
        "description": _plain_text(data.get("description", ""), f"{PLAYBOOK_NAME}: description", limit=MAX_TEXT_CHARS),
        "action_class": action_class,
        "inputs": MappingProxyType(inputs),
        "required": required,
        "argv_template": argv_template,
        "cleanup_argv_template": cleanup,
        "timeout_s": timeout_s,
        "secret_env": secret_env,
        "output_mode": output_mode,
        "tradecraft": MappingProxyType(tradecraft),
    }


# --------------------------------------------------------------------------- loading


def load_plugin(root: str | os.PathLike) -> Plugin:
    """Read one plugin directory and verify every file in it. Raises `PluginError`."""
    root = Path(root)
    plugin_id = root.name
    if not _ID_RE.fullmatch(plugin_id):
        raise PluginFormatError(f"directory name {_show(plugin_id)} is not a plugin id "
                                "(lower-case letters, digits, '-', '_'; 1 to 48 characters)")
    if _is_link(root):
        raise PluginIntegrityError(f"plugin {plugin_id}: the plugin directory is a link")
    if not root.is_dir():
        raise PluginIntegrityError(f"plugin {plugin_id}: not a directory")
    try:
        present = _walk(root)
        if MANIFEST_NAME not in present:
            raise PluginIntegrityError(f"no {MANIFEST_NAME}")
        manifest_raw = _read_bounded(root / MANIFEST_NAME, MAX_DOCUMENT_BYTES, MANIFEST_NAME)
        version, author, entrypoint, files = _parse_manifest(manifest_raw, plugin_id)
        unlisted = sorted(present - set(files) - {MANIFEST_NAME})
        if unlisted:
            more = f" and {len(unlisted) - 5} more" if len(unlisted) > 5 else ""
            raise PluginIntegrityError(f"file(s) the manifest does not list: "
                                       f"{', '.join(_show(rel) for rel in unlisted[:5])}{more}")
        absent = sorted(set(files) - present)
        if absent:
            raise PluginIntegrityError(f"listed file {_show(absent[0])} is missing")
        budget = [MAX_TOTAL_BYTES]
        playbook_raw = b""
        for rel in sorted(files):
            path = root.joinpath(*rel.split("/"))
            if rel == PLAYBOOK_NAME:
                # Read once: the bytes that are hashed are the bytes that are parsed.
                playbook_raw = _read_bounded(path, MAX_DOCUMENT_BYTES, PLAYBOOK_NAME)
                budget[0] -= len(playbook_raw)
                found = hashlib.sha256(playbook_raw).hexdigest()
            else:
                found = _sha256_of(path, _show(rel), budget)
            if found != files[rel]:
                raise PluginIntegrityError(f"{_show(rel)} does not have the SHA-256 the manifest lists "
                                           f"(found {found[:12]}..., listed {files[rel][:12]}...)")
        playbook = _parse_playbook(playbook_raw, plugin_id)
    except PluginError as exc:
        raise type(exc)(f"plugin {plugin_id}: {exc}") from exc.__cause__
    return Plugin(id=plugin_id, version=version, author=author, entrypoint=entrypoint,
                  files=MappingProxyType(files), root=root,
                  digest=hashlib.sha256(manifest_raw).hexdigest(), **playbook)


def verify_plugin(plugin: Plugin) -> Plugin:
    """Check the plugin again, as it is on disk now: call this immediately before a run.

    Everything `load_plugin` checks is checked again, and the manifest has to be the one this
    plugin was loaded from: the digest that was approved, shown and planned with is the digest
    that runs. Returns the plugin as read now; raises `PluginIntegrityError` when it changed.
    """
    fresh = load_plugin(plugin.root)
    if fresh.digest != plugin.digest:
        raise PluginIntegrityError(f"plugin {plugin.id}: {MANIFEST_NAME} changed since the plugin was loaded "
                                   f"(was {plugin.digest[:12]}..., now {fresh.digest[:12]}...)")
    return fresh


def load_catalog(root: str | os.PathLike) -> Catalog:
    """Every plugin under `root`. One plugin that fails its checks is left out, with the reason
    in `rejected`; it does not take the others with it. A root that is not there is an empty
    catalog. Plain files and names that begin with a dot are not plugins and are passed over."""
    root = Path(root)
    plugins: dict[str, Plugin] = {}
    rejected: dict[str, str] = {}
    try:
        entries = sorted(os.scandir(root), key=lambda entry: entry.name)
    except FileNotFoundError:
        return Catalog(plugins, rejected)
    except OSError as exc:
        raise PluginError(f"the plugin directory cannot be listed: {exc.strerror or exc}") from exc
    for entry in entries:
        if entry.name.startswith("."):
            continue
        if not _is_link(entry.path) and not entry.is_dir(follow_symlinks=False):
            continue
        if len(plugins) + len(rejected) >= MAX_PLUGINS:
            rejected[entry.name] = f"more than {MAX_PLUGINS} plugins; this one was not read"
            break
        try:
            plugins[entry.name] = load_plugin(entry.path)
        except PluginError as exc:
            rejected[entry.name] = str(exc)
    return Catalog(plugins, rejected)


# --------------------------------------------------------------------------- trust


def check_trust(plugin: Plugin, engagement_kind: EngagementKind | str,
                approved_digests: Collection[str]) -> Trust:
    """May this plugin run in an engagement of this kind? Returns how it is trusted; raises
    `PluginTrustError` when it is not.

    A plugin whose manifest digest the operator approved is "pinned", in any engagement. One
    that is not approved runs in a lab only ("lab_unpinned"). Every other kind, known or not,
    is treated as a client's network: no approval, no run.
    """
    if isinstance(approved_digests, (str, bytes)) or not isinstance(approved_digests, Collection):
        raise TypeError("approved_digests must be a collection of digests, not one piece of text")
    kind = engagement_kind.value if isinstance(engagement_kind, EngagementKind) else engagement_kind
    if plugin.digest in approved_digests:
        return Trust(TRUST_PINNED, plugin.digest, "the operator approved this manifest digest")
    if kind == EngagementKind.lab.value:
        return Trust(TRUST_LAB_UNPINNED, plugin.digest, "not approved; allowed because the engagement is a lab")
    raise PluginTrustError(
        f"plugin {plugin.id} {plugin.version} is not approved for this engagement (kind {_show(kind)}): its manifest "
        f"digest {plugin.digest} is not in {APPROVED_NAME}. An unapproved plugin runs in a lab engagement only.")


_approvals_lock = threading.Lock()


def load_approved(path: str | os.PathLike) -> dict[str, dict[str, str]]:
    """The approved digests, each with the record of its approval. No file means none approved.
    A file that cannot be read as written raises: guessing at half a list of approvals would
    be worse than having none."""
    path = Path(path)
    try:
        raw = _read_bounded(path, MAX_DOCUMENT_BYTES, path.name)
    except PluginIntegrityError as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            return {}
        raise PluginError(f"{exc}; no plugin is approved until this is put right") from exc.__cause__
    try:
        data = _json_object(raw, path.name)
        _only_keys(data, ("version", "approved"), path.name)
        if data.get("version") != 1 or not isinstance(data.get("approved"), dict):
            raise PluginFormatError(f"{path.name} must hold version 1 and an approved mapping")
        approved: dict[str, dict[str, str]] = {}
        for digest, record in data["approved"].items():
            if not _SHA256_RE.fullmatch(digest):
                raise PluginFormatError(f"{path.name}: {_show(digest)} is not a SHA-256 digest")
            if not isinstance(record, dict) or any(not isinstance(v, str) for v in record.values()):
                raise PluginFormatError(f"{path.name}: the record of {digest[:12]}... must map names to text")
            approved[digest] = dict(record)
    except PluginFormatError as exc:
        raise PluginError(f"{exc}; no plugin is approved until this is put right") from None
    return approved


def _write_approved(path: Path, approved: Mapping[str, Mapping[str, str]]) -> None:
    body = {"version": 1, "approved": {digest: dict(approved[digest]) for digest in sorted(approved)}}
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(body, indent=2, sort_keys=True) + "\n")


def approve_plugin(path: str | os.PathLike, plugin: Plugin, *, approved_by: str = "",
                   now: datetime | None = None) -> dict[str, dict[str, str]]:
    """Record the operator's approval of this plugin as it is on disk now, and return the list.

    The plugin is verified first, so the digest written is the digest of what was looked at.
    A plugin has one approved digest: approving a new version withdraws the approval of the
    others, so putting an older version back needs a new approval.
    """
    path = Path(path)
    verify_plugin(plugin)
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat(timespec="seconds")
    with _approvals_lock:
        approved = {digest: record for digest, record in load_approved(path).items()
                    if record.get("plugin_id") != plugin.id}
        approved[plugin.digest] = {"plugin_id": plugin.id, "plugin_version": plugin.version,
                                   "approved_at": stamp, "approved_by": str(approved_by)[:128]}
        _write_approved(path, approved)
    return approved


def revoke_plugin(path: str | os.PathLike, *, digest: str | None = None, plugin_id: str | None = None) -> list[str]:
    """Withdraw an approval, by digest or for every digest of a plugin id. Returns the digests
    that were withdrawn: an empty list when there was nothing to withdraw."""
    if (digest is None) == (plugin_id is None):
        raise ValueError("name the approval to withdraw by digest or by plugin_id, one of the two")
    path = Path(path)
    with _approvals_lock:
        approved = load_approved(path)
        gone = sorted(d for d, record in approved.items()
                      if d == digest or (plugin_id is not None and record.get("plugin_id") == plugin_id))
        if gone:
            _write_approved(path, {d: record for d, record in approved.items() if d not in gone})
    return gone
