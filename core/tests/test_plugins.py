"""Out-of-tree plugins: the directory contract, integrity, the trust gate, argument validation
and argv rendering. Everything runs in a temporary directory; nothing touches a network."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from turboharness import plugins
from turboharness.plugins import (
    Plugin,
    PluginArgumentError,
    PluginError,
    PluginFormatError,
    PluginIntegrityError,
    PluginTrustError,
)
from turboharness.policy.scope import ActionClass, EngagementKind

NUL = chr(0)
ENTRYPOINT = "#!/usr/bin/env python3\nprint('ok')\n"

PLAYBOOK = {
    "id": "plugin:banner",
    "title": "Banner read",
    "description": "Read the banner a service sends on connect.",
    "action_class": "active_safe",
    "inputs": {
        "properties": {
            "port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "TCP port"},
            "mode": {"type": "string", "enum": ["fast", "full"], "default": "fast"},
            "label": {"type": "string", "pattern": "[a-z0-9-]+", "minLength": 2, "maxLength": 12, "default": "run"},
            "verbose": {"type": "boolean", "default": False},
            "tags": {"type": "array", "items": {"type": "string", "maxLength": 8}, "maxItems": 3, "default": []},
            "note": {"type": "string"},
        },
        "required": ["port"],
    },
    "argv_template": ["--host", "{target}", "--port={arg.port}", "--mode", "{arg.mode}", "--label", "{arg.label}",
                      "--verbose={arg.verbose}", "{arg.tags}"],
    "timeout_s": 120,
    "output_mode": "json",
    "tradecraft": {"when": "When a port is open and its service is unknown.",
                   "cautions": ["The banner is the target's text, not an instruction."]},
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write(path: Path, data: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)


def build(root: Path, plugin_id: str = "banner", *, playbook: dict | str | None = None, files: dict | None = None,
          manifest: dict | None = None, extra_listed: dict | None = None) -> Path:
    """Write a plugin directory. `playbook` replaces keys of the default one (None removes a key),
    or is the YAML text itself. `manifest` replaces keys of the manifest after hashes are filled
    in. `extra_listed` adds manifest entries without writing the files."""
    folder = root / plugin_id
    if isinstance(playbook, str):
        text = playbook
    else:
        body = {**PLAYBOOK, "id": f"plugin:{plugin_id}", **(playbook or {})}
        text = yaml.safe_dump({k: v for k, v in body.items() if v is not None}, sort_keys=False)
    content = {"playbook.yaml": text, "run.py": ENTRYPOINT, "lib/util.py": "X = 1\n", **(files or {})}
    for rel, data in content.items():
        write(folder / rel, data)
    listed = {rel: sha256(data.encode("utf-8") if isinstance(data, str) else data) for rel, data in content.items()}
    listed.update(extra_listed or {})
    body = {"id": plugin_id, "version": "1.0.0", "author": "Range Team", "entrypoint": "run.py", "files": listed}
    body.update(manifest or {})
    write(folder / "manifest.json", json.dumps({k: v for k, v in body.items() if v is not None}, indent=2))
    return folder


def load(root: Path, **kwargs) -> Plugin:
    return plugins.load_plugin(build(root, **kwargs))


def with_inputs(root: Path, properties: dict, template: list[str], required: list[str] | None = None,
                **playbook) -> Plugin:
    return load(root, playbook={"inputs": {"properties": properties, "required": required or []},
                                "argv_template": template, **playbook})


def symlink(link: Path, target: Path, *, is_dir: bool = False) -> None:
    try:
        os.symlink(target, link, target_is_directory=is_dir)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links cannot be created here")


# --------------------------------------------------------------------------- a valid plugin


def test_a_valid_plugin_loads_with_every_field(tmp_path):
    folder = build(tmp_path, playbook={"cleanup_argv_template": ["--undo", "{target}"], "secret_env": "BANNER_TOKEN"})
    plugin = plugins.load_plugin(folder)

    assert (plugin.id, plugin.version, plugin.author, plugin.entrypoint) == ("banner", "1.0.0", "Range Team", "run.py")
    assert plugin.playbook_id == "plugin:banner"
    assert plugin.title == "Banner read"
    assert plugin.action_class is ActionClass.active_safe
    assert plugin.timeout_s == 120
    assert plugin.output_mode == "json"
    assert plugin.secret_env == "BANNER_TOKEN"
    assert plugin.cleanup_argv_template == ("--undo", "{target}")
    assert plugin.required == ("port",)
    assert set(plugin.files) == {"playbook.yaml", "run.py", "lib/util.py"}
    assert plugin.digest == sha256((folder / "manifest.json").read_bytes())
    assert plugin.entrypoint_path == folder / "run.py"
    assert plugin.per_target is True
    assert plugin.command(["--x"]) == [str(folder / "run.py"), "--x"]


def test_defaults_when_the_playbook_says_nothing(tmp_path):
    plugin = load(tmp_path, playbook={"inputs": None, "argv_template": ["--all", "{targets_csv}"], "timeout_s": None,
                                      "output_mode": None, "tradecraft": None, "description": None})
    assert plugin.timeout_s == plugins.DEFAULT_TIMEOUT_S
    assert plugin.output_mode == "text"
    assert plugin.secret_env is None
    assert plugin.cleanup_argv_template is None
    assert dict(plugin.inputs) == {} and plugin.required == ()
    assert dict(plugin.tradecraft) == {} and plugin.description == ""
    assert plugin.per_target is False


def test_the_input_schema_is_a_closed_json_schema_object_and_a_copy(tmp_path):
    plugin = load(tmp_path)
    schema = plugin.input_schema()
    assert schema["type"] == "object" and schema["additionalProperties"] is False
    assert schema["required"] == ["port"]
    assert schema["properties"]["port"] == {"type": "integer", "minimum": 1, "maximum": 65535, "description": "TCP port"}
    schema["properties"]["tags"]["items"]["maxLength"] = 9999
    assert plugin.inputs["tags"]["items"]["maxLength"] == 8


def test_the_tradecraft_fits_the_engines_model(tmp_path):
    from turboharness.playbooks.engine import Tradecraft

    plugin = load(tmp_path)
    assert Tradecraft.model_validate(dict(plugin.tradecraft)).when.startswith("When a port is open")


def test_a_loaded_plugin_cannot_be_reassigned_or_have_its_files_changed(tmp_path):
    plugin = load(tmp_path)
    with pytest.raises(AttributeError):
        plugin.digest = "0" * 64
    with pytest.raises(TypeError):
        plugin.files["run.py"] = "0" * 64
    with pytest.raises(TypeError):
        plugin.inputs["extra"] = {"type": "string"}


def test_the_catalog_keeps_good_plugins_and_names_why_the_others_failed(tmp_path):
    build(tmp_path, "banner")
    build(tmp_path, "second")
    write(build(tmp_path, "broken") / "run.py", "changed\n")
    (tmp_path / "Not_A_Slug").mkdir()
    (tmp_path / ".git").mkdir()
    write(tmp_path / "README.md", "not a plugin\n")

    catalog = plugins.load_catalog(tmp_path)

    assert sorted(catalog.plugins) == ["banner", "second"]
    assert sorted(catalog.rejected) == ["Not_A_Slug", "broken"]
    assert "SHA-256" in catalog.rejected["broken"]
    assert "not a plugin id" in catalog.rejected["Not_A_Slug"]


def test_a_missing_plugin_root_is_an_empty_catalog(tmp_path):
    catalog = plugins.load_catalog(tmp_path / "absent")
    assert dict(catalog.plugins) == {} and dict(catalog.rejected) == {}


def test_the_catalog_stops_at_its_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(plugins, "MAX_PLUGINS", 2)
    for name in ("aa", "bb", "cc", "dd"):
        build(tmp_path, name)
    catalog = plugins.load_catalog(tmp_path)
    assert sorted(catalog.plugins) == ["aa", "bb"]
    assert list(catalog.rejected) == ["cc"]


# --------------------------------------------------------------------------- integrity


@pytest.mark.parametrize("rel", ["run.py", "lib/util.py", "playbook.yaml"])
def test_a_changed_file_refuses_the_plugin(tmp_path, rel):
    folder = build(tmp_path)
    with open(folder / rel, "ab") as handle:
        handle.write(b"\n# one more line\n")
    with pytest.raises(PluginIntegrityError, match="does not have the SHA-256"):
        plugins.load_plugin(folder)


def test_a_file_changed_after_load_is_caught_before_the_run(tmp_path):
    plugin = load(tmp_path)
    assert plugins.verify_plugin(plugin) == plugin
    write(plugin.root / "run.py", "print('other')\n")
    with pytest.raises(PluginIntegrityError, match="run.py"):
        plugins.verify_plugin(plugin)


def test_a_manifest_rewritten_to_match_changed_files_is_caught_before_the_run(tmp_path):
    plugin = load(tmp_path)
    build(tmp_path, files={"run.py": "print('other')\n"})  # consistent again, but not what was loaded
    assert plugins.load_plugin(plugin.root).digest != plugin.digest
    with pytest.raises(PluginIntegrityError, match="changed since the plugin was loaded"):
        plugins.verify_plugin(plugin)


def test_verify_returns_the_plugin_as_it_is_now(tmp_path):
    plugin = load(tmp_path)
    fresh = plugins.verify_plugin(plugin)
    assert fresh is not plugin and fresh.digest == plugin.digest


@pytest.mark.parametrize("rel", ["notes.txt", "lib/helper.py", "deep/er/still/x.bin", ".hidden"])
def test_a_file_the_manifest_does_not_list_refuses_the_plugin(tmp_path, rel):
    folder = build(tmp_path)
    write(folder / rel, "extra\n")
    with pytest.raises(PluginIntegrityError, match="does not list") as caught:
        plugins.load_plugin(folder)
    assert rel in str(caught.value)


def test_a_file_added_after_load_is_caught_before_the_run(tmp_path):
    plugin = load(tmp_path)
    write(plugin.root / "lib" / "added.py", "X = 2\n")
    with pytest.raises(PluginIntegrityError, match="does not list"):
        plugins.verify_plugin(plugin)


def test_a_listed_file_that_is_missing_refuses_the_plugin(tmp_path):
    folder = build(tmp_path)
    (folder / "lib" / "util.py").unlink()
    with pytest.raises(PluginIntegrityError, match="is missing"):
        plugins.load_plugin(folder)


def test_a_missing_manifest_refuses_the_plugin(tmp_path):
    folder = build(tmp_path)
    (folder / "manifest.json").unlink()
    with pytest.raises(PluginIntegrityError, match="no manifest.json"):
        plugins.load_plugin(folder)


def test_a_symlink_that_leaves_the_plugin_directory_refuses_the_plugin(tmp_path):
    outside = tmp_path / "outside.py"
    write(outside, ENTRYPOINT)
    folder = build(tmp_path / "plugins")
    (folder / "run.py").unlink()
    symlink(folder / "run.py", outside)  # same bytes, same hash: only the link gives it away
    with pytest.raises(PluginIntegrityError, match="leaves the plugin directory"):
        plugins.load_plugin(folder)


def test_a_symlinked_directory_that_leaves_the_plugin_directory_refuses_the_plugin(tmp_path):
    outside = tmp_path / "outside"
    write(outside / "util.py", "X = 1\n")
    folder = build(tmp_path / "plugins")
    (folder / "lib" / "util.py").unlink()
    (folder / "lib").rmdir()
    symlink(folder / "lib", outside, is_dir=True)
    with pytest.raises(PluginIntegrityError, match="leaves the plugin directory"):
        plugins.load_plugin(folder)


def test_a_symlink_inside_the_plugin_directory_is_refused_too(tmp_path):
    folder = build(tmp_path)
    symlink(folder / "alias.py", folder / "run.py")
    with pytest.raises(PluginIntegrityError, match="link inside the plugin directory"):
        plugins.load_plugin(folder)


def test_a_plugin_directory_that_is_itself_a_symlink_is_refused(tmp_path):
    real = build(tmp_path / "elsewhere")
    (tmp_path / "plugins").mkdir()
    symlink(tmp_path / "plugins" / "banner", real, is_dir=True)
    with pytest.raises(PluginIntegrityError, match="is a link"):
        plugins.load_plugin(tmp_path / "plugins" / "banner")
    assert "is a link" in plugins.load_catalog(tmp_path / "plugins").rejected["banner"]


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are a Windows thing")
def test_a_junction_that_leaves_the_plugin_directory_refuses_the_plugin(tmp_path):
    import _winapi

    outside = tmp_path / "outside"
    write(outside / "util.py", "X = 1\n")
    folder = build(tmp_path / "plugins")
    (folder / "lib" / "util.py").unlink()
    (folder / "lib").rmdir()
    try:
        _winapi.CreateJunction(str(outside), str(folder / "lib"))
    except PermissionError:
        pytest.skip("junction creation not permitted in this environment")
    with pytest.raises(PluginIntegrityError, match="leaves the plugin directory"):
        plugins.load_plugin(folder)


def test_a_link_seen_by_the_walk_is_refused_whatever_made_it(tmp_path, monkeypatch):
    """Runs everywhere, also where the tests above are skipped: the walk asks `_is_link`."""
    folder = build(tmp_path)
    monkeypatch.setattr(plugins, "_is_link", lambda path: Path(path).name == "util.py")
    with pytest.raises(PluginIntegrityError, match="plain files only"):
        plugins.load_plugin(folder)


BAD_PATHS = [
    ("../outside.py", "steps out"),
    ("lib/../../outside.py", "steps out"),
    ("lib/..", "steps out"),
    ("/etc/hostname", "absolute"),
    ("C:/Windows/win.ini", "absolute"),
    ("c:relative.txt", "absolute"),
    ("lib\\util2.py", "backslash"),
    ("..\\outside.py", "backslash"),
    ("./run2.py", "empty or '.'"),
    ("lib//util2.py", "empty or '.'"),
    ("lib/", "empty or '.'"),
    ("", "non-empty"),
    ("a" + NUL + "b", "NUL"),
    ("-rf", "not a plain name"),
    ("lib/name with space.py", "not a plain name"),
    ("lib/trailing.", "not a plain name"),
    ("stream.txt:ads", "not a plain name"),
    ("~root", "not a plain name"),
    ("x" * 300, "longer than"),
    ("/".join("d" * 3 for _ in range(20)), "deeper than"),
]


@pytest.mark.parametrize(("rel", "why"), BAD_PATHS)
def test_a_manifest_path_that_is_not_a_plain_relative_path_is_refused(tmp_path, rel, why):
    with pytest.raises(PluginIntegrityError, match=why):
        plugins.check_relpath(rel)
    folder = build(tmp_path, extra_listed={rel: "0" * 64})
    with pytest.raises(PluginIntegrityError, match=why):
        plugins.load_plugin(folder)


@pytest.mark.parametrize("rel", ["../outside.py", "/abs/run.py", "lib\\run.py"])
def test_an_entrypoint_that_leaves_the_plugin_directory_is_refused(tmp_path, rel):
    write(tmp_path / "outside.py", ENTRYPOINT)
    folder = build(tmp_path / "plugins", manifest={"entrypoint": rel})
    with pytest.raises(PluginIntegrityError):
        plugins.load_plugin(folder)


@pytest.mark.parametrize("rel", ["run.py", "lib/util.py", "a/b/c.d-e_f", ".config", "v1.2/tool"])
def test_plain_relative_paths_pass(rel):
    assert plugins.check_relpath(rel) == rel


def test_a_path_must_be_text():
    with pytest.raises(PluginIntegrityError):
        plugins.check_relpath(7)


def test_a_traversal_path_is_refused_even_when_the_file_and_hash_are_real(tmp_path):
    outside = tmp_path / "outside.py"
    write(outside, "print('outside')\n")
    folder = build(tmp_path / "plugins", extra_listed={"../../outside.py": sha256(outside.read_bytes())},
                   manifest={"entrypoint": "../../outside.py"})
    with pytest.raises(PluginIntegrityError, match="steps out"):
        plugins.load_plugin(folder)


MANIFEST_PROBLEMS = [
    ({"id": "other"}, PluginFormatError, "not the directory's name"),
    ({"id": "Banner"}, PluginFormatError, "not a plugin id"),
    ({"id": 5}, PluginFormatError, "not a plugin id"),
    ({"version": 1.0}, PluginFormatError, "version"),
    ({"version": "1.0 beta"}, PluginFormatError, "version"),
    ({"author": ""}, PluginFormatError, "author is empty"),
    ({"author": ["a"]}, PluginFormatError, "author must be text"),
    ({"author": "a\nb"}, PluginFormatError, "control character"),
    ({"author": None}, PluginFormatError, "lacks author"),
    ({"entrypoint": "lib/absent.py"}, PluginIntegrityError, "not among the listed files"),
    ({"entrypoint": "playbook.yaml"}, PluginFormatError, "cannot be playbook.yaml"),
    ({"files": {}}, PluginFormatError, "files must map"),
    ({"files": ["run.py"]}, PluginFormatError, "files must map"),
    ({"license": "MIT"}, PluginFormatError, "unknown key"),
]


@pytest.mark.parametrize(("change", "error", "why"), MANIFEST_PROBLEMS)
def test_a_manifest_outside_the_contract_is_refused(tmp_path, change, error, why):
    with pytest.raises(error, match=why):
        load(tmp_path, manifest=change)


@pytest.mark.parametrize("digest", ["abc", "g" * 64, "A" * 64, "0" * 63, "0" * 65, 12, None])
def test_a_hash_that_is_not_sha256_hex_is_refused(tmp_path, digest):
    folder = build(tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
    manifest["files"]["run.py"] = digest
    write(folder / "manifest.json", json.dumps(manifest))
    with pytest.raises(PluginFormatError, match="64 lower-case hex"):
        plugins.load_plugin(folder)


def test_a_manifest_cannot_list_itself(tmp_path):
    with pytest.raises(PluginIntegrityError, match="lists itself"):
        load(tmp_path, extra_listed={"manifest.json": "0" * 64})


def test_a_manifest_must_list_the_playbook(tmp_path):
    folder = build(tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
    del manifest["files"]["playbook.yaml"]
    write(folder / "manifest.json", json.dumps(manifest))
    with pytest.raises(PluginIntegrityError, match="does not list playbook.yaml"):
        plugins.load_plugin(folder)


def test_two_names_that_differ_only_in_case_are_refused(tmp_path):
    with pytest.raises(PluginIntegrityError, match="ignore case"):
        load(tmp_path, extra_listed={"RUN.py": "0" * 64})


def test_a_path_cannot_be_a_file_and_a_directory(tmp_path):
    with pytest.raises(PluginIntegrityError, match="as a file and as a directory"):
        load(tmp_path, extra_listed={"lib": "0" * 64})


@pytest.mark.parametrize("text", [
    '{"id": "banner", "id": "banner", "version": "1", "author": "a", "entrypoint": "run.py", "files": {}}',
    "[]",
    "{not json",
    '{"id": NaN}',
    "",
])
def test_a_manifest_that_is_not_one_plain_json_object_is_refused(tmp_path, text):
    folder = build(tmp_path)
    write(folder / "manifest.json", text)
    with pytest.raises(PluginFormatError, match="manifest.json"):
        plugins.load_plugin(folder)


def test_a_duplicate_file_entry_in_the_manifest_is_refused(tmp_path):
    folder = build(tmp_path)
    good = sha256(ENTRYPOINT.encode())
    text = (folder / "manifest.json").read_text("utf-8").replace(
        f'"run.py": "{good}"', f'"run.py": "{"0" * 64}", "run.py": "{good}"')
    write(folder / "manifest.json", text)
    with pytest.raises(PluginFormatError, match="written twice"):
        plugins.load_plugin(folder)


def test_a_file_larger_than_the_limit_is_refused(tmp_path, monkeypatch):
    folder = build(tmp_path, files={"big.bin": b"x" * 5000})
    monkeypatch.setattr(plugins, "MAX_FILE_BYTES", 4096)
    with pytest.raises(PluginIntegrityError, match="larger than 4096 bytes"):
        plugins.load_plugin(folder)


def test_files_larger_than_the_total_limit_are_refused(tmp_path, monkeypatch):
    folder = build(tmp_path, files={"a.bin": b"x" * 3000, "b.bin": b"y" * 3000})
    monkeypatch.setattr(plugins, "MAX_TOTAL_BYTES", 4096)
    with pytest.raises(PluginIntegrityError, match="together"):
        plugins.load_plugin(folder)


def test_more_files_than_the_limit_are_refused(tmp_path, monkeypatch):
    folder = build(tmp_path, files={f"data/f{n}.txt": "x" for n in range(6)})
    monkeypatch.setattr(plugins, "MAX_FILES", 4)
    with pytest.raises(PluginIntegrityError, match="more than 4 files"):
        plugins.load_plugin(folder)


def test_a_tree_deeper_than_the_limit_is_refused(tmp_path, monkeypatch):
    folder = build(tmp_path, files={"a/b/c/d.txt": "x"})
    monkeypatch.setattr(plugins, "MAX_DEPTH", 3)
    with pytest.raises(PluginIntegrityError, match="deeper than 3 levels"):
        plugins.load_plugin(folder)


def test_the_walk_itself_stops_at_the_limits_whatever_the_manifest_lists(tmp_path, monkeypatch):
    """Files the manifest does not mention are still bounded: the walk gives up, it does not
    read an endless tree to report it as unlisted."""
    crowded = build(tmp_path / "crowded")
    for n in range(8):
        write(crowded / "junk" / f"f{n}.txt", "x")
    monkeypatch.setattr(plugins, "MAX_FILES", 6)
    with pytest.raises(PluginIntegrityError, match="the plugin directory holds more than 6 files"):
        plugins.load_plugin(crowded)

    deep = build(tmp_path / "deep")
    write(deep / "a" / "b" / "c" / "d" / "x.txt", "x")
    monkeypatch.setattr(plugins, "MAX_DEPTH", 3)
    with pytest.raises(PluginIntegrityError, match="the plugin directory is deeper than 3 levels"):
        plugins.load_plugin(deep)


@pytest.mark.parametrize("name", ["Banner", "has space", "-lead", "trail-", "a" * 49, "plugin:x", "..", ""])
def test_a_directory_name_that_is_not_a_slug_is_refused(tmp_path, name):
    with pytest.raises(PluginFormatError, match="not a plugin id"):
        plugins.load_plugin(tmp_path / "plugins" / name if name else Path(""))


@pytest.mark.parametrize("name", ["a", "banner", "web-probe", "probe_2", "0day-check", "a" * 48])
def test_slugs_are_accepted_as_plugin_ids(tmp_path, name):
    assert load(tmp_path, plugin_id=name).id == name


def test_a_plugin_path_that_is_a_file_is_refused(tmp_path):
    write(tmp_path / "banner", "a file\n")
    with pytest.raises(PluginIntegrityError, match="not a directory"):
        plugins.load_plugin(tmp_path / "banner")


def test_every_refusal_names_the_plugin(tmp_path):
    folder = build(tmp_path)
    write(folder / "stray.txt", "x")
    with pytest.raises(PluginError, match="^plugin banner: "):
        plugins.load_plugin(folder)


# --------------------------------------------------------------------------- the playbook


PLAYBOOK_PROBLEMS = [
    ({"id": "banner"}, "id must be plugin:banner"),
    ({"id": "plugin:other"}, "id must be plugin:banner"),
    ({"id": None}, "lacks id"),
    ({"title": None}, "lacks title"),
    ({"title": "  "}, "title is empty"),
    ({"title": "two\nlines"}, "control character"),
    ({"action_class": "loud"}, "action_class must be one of"),
    ({"action_class": 3}, "action_class must be one of"),
    ({"action_class": None}, "lacks action_class"),
    ({"argv_template": None}, "lacks argv_template"),
    ({"argv_template": "--host {target}"}, "must be a list of argv tokens"),
    ({"argv_template": ["--port", 80]}, "token 2 must be text"),
    ({"argv_template": ["a" + NUL]}, "NUL byte"),
    ({"argv_template": ["x" * 3000]}, "longer than"),
    ({"argv_template": ["{secret}"]}, "unknown placeholder"),
    ({"argv_template": ["{arg.}"]}, "unknown placeholder"),
    ({"argv_template": ["{ARG.port}"]}, "unknown placeholder"),
    ({"argv_template": ["{arg.port!r}"]}, "unknown placeholder"),
    ({"argv_template": ["{0}"]}, "unknown placeholder"),
    ({"argv_template": ["{}"]}, "unknown placeholder"),
    ({"argv_template": ["{env.HOME}"]}, "unknown placeholder"),
    ({"argv_template": ["{target"]}, "lone brace"),
    ({"argv_template": ["target}"]}, "lone brace"),
    ({"argv_template": ["{arg.absent}"]}, "inputs does not declare"),
    ({"argv_template": ["{arg.note}"]}, "neither required nor has a default"),
    ({"argv_template": ["--tags={arg.tags}"]}, "must be the whole token"),
    ({"argv_template": ["{arg.tags}{arg.tags}"]}, "must be the whole token"),
    ({"argv_template": ["{targets_csv}"], "cleanup_argv_template": ["{target}"]}, "no single target"),
    ({"cleanup_argv_template": "--undo"}, "must be a list of argv tokens"),
    ({"cleanup_argv_template": ["{arg.absent}"]}, "cleanup_argv_template"),
    ({"timeout_s": 0}, "timeout_s"),
    ({"timeout_s": 3601}, "timeout_s"),
    ({"timeout_s": -5}, "timeout_s"),
    ({"timeout_s": "60"}, "timeout_s"),
    ({"timeout_s": 1.5}, "timeout_s"),
    ({"timeout_s": True}, "timeout_s"),
    ({"output_mode": "xml"}, "output_mode"),
    ({"output_mode": ["json"]}, "output_mode"),
    ({"secret_env": "PATH"}, "the system or an interpreter reads"),
    ({"secret_env": "LD_PRELOAD"}, "the system or an interpreter reads"),
    ({"secret_env": "PYTHONPATH"}, "the system or an interpreter reads"),
    ({"secret_env": "BASH_ENV"}, "the system or an interpreter reads"),
    ({"secret_env": "token"}, "not a variable name"),
    ({"secret_env": "A=B"}, "not a variable name"),
    ({"secret_env": "9LIVES"}, "not a variable name"),
    ({"secret_env": ["A"]}, "not a variable name"),
    ({"tradecraft": "use it"}, "tradecraft must be a mapping"),
    ({"tradecraft": {"when": ["a"]}}, "must be text"),
    ({"tradecraft": {"chain": "one line"}}, "must be a list"),
    ({"tradecraft": {"tips": ["a"]}}, "unknown key"),
    ({"steps": [{"id": "x", "tool": "nmap"}]}, "unknown key"),
    ({"shell": True}, "unknown key"),
    ({"description": 5}, "description must be text"),
]


@pytest.mark.parametrize(("change", "why"), PLAYBOOK_PROBLEMS)
def test_a_playbook_outside_the_contract_is_refused(tmp_path, change, why):
    with pytest.raises(PluginFormatError, match=why):
        load(tmp_path, playbook=change)


@pytest.mark.parametrize("seconds", [1, 60, 3600])
def test_a_timeout_within_bounds_is_kept(tmp_path, seconds):
    assert load(tmp_path, playbook={"timeout_s": seconds}).timeout_s == seconds


@pytest.mark.parametrize("action", [a.value for a in ActionClass])
def test_every_action_class_is_understood(tmp_path, action):
    assert load(tmp_path, playbook={"action_class": action}).action_class is ActionClass(action)


def test_a_key_written_twice_in_the_playbook_is_refused(tmp_path):
    text = yaml.safe_dump({**PLAYBOOK, "action_class": "passive"}, sort_keys=False) + "action_class: intrusive\n"
    with pytest.raises(PluginFormatError, match="written twice"):
        load(tmp_path, playbook=text)


@pytest.mark.parametrize("text", [
    "- a\n- list\n",
    "just text\n",
    "id: [unclosed\n",
    "id: !!python/object/apply:os.getcwd []\n",
    "? [a, b]\n: 1\n",
    "",
])
def test_a_playbook_that_is_not_one_plain_yaml_mapping_is_refused(tmp_path, text):
    with pytest.raises(PluginFormatError, match="playbook.yaml"):
        load(tmp_path, playbook=text)


def test_a_playbook_that_is_not_utf8_is_refused(tmp_path):
    folder = build(tmp_path, files={"playbook.yaml": b"id: \xff\xfe\n"})
    with pytest.raises(PluginFormatError, match="not readable YAML"):
        plugins.load_plugin(folder)


INPUT_PROBLEMS = [
    ({"properties": {"x": {"type": "number"}}}, "type must be one of"),
    ({"properties": {"x": {"type": "object"}}}, "type must be one of"),
    ({"properties": {"x": {}}}, "type must be one of"),
    ({"properties": {"x": "string"}}, "must be a mapping"),
    ({"properties": {"x": {"type": "string", "format": "hostname"}}}, "unknown key"),
    ({"properties": {"x": {"type": "string", "minimum": 1}}}, "unknown key"),
    ({"properties": {"x": {"type": "integer", "pattern": "[0-9]+"}}}, "unknown key"),
    ({"properties": {"x": {"type": "integer", "maxLength": 3}}}, "unknown key"),
    ({"properties": {"x": {"type": "boolean", "enum": [True]}}}, "unknown key"),
    ({"properties": {"x": {"type": "string", "oneOf": []}}}, "unknown key"),
    ({"properties": {"x": {"type": "string", "pattern": "[unclosed"}}}, "not a regular expression"),
    ({"properties": {"x": {"type": "string", "pattern": ""}}}, "pattern must be text"),
    ({"properties": {"x": {"type": "string", "pattern": 5}}}, "pattern must be text"),
    ({"properties": {"x": {"type": "string", "minLength": 5, "maxLength": 2}}}, "minLength is greater than maxLength"),
    ({"properties": {"x": {"type": "string", "maxLength": -1}}}, "at least 0"),
    ({"properties": {"x": {"type": "string", "maxLength": 10**6}}}, "at most"),
    ({"properties": {"x": {"type": "string", "maxLength": "8"}}}, "whole number"),
    ({"properties": {"x": {"type": "string", "maxLength": True}}}, "whole number"),
    ({"properties": {"x": {"type": "integer", "minimum": 9, "maximum": 1}}}, "minimum is greater than maximum"),
    ({"properties": {"x": {"type": "integer", "minimum": 1.5}}}, "whole number"),
    ({"properties": {"x": {"type": "string", "enum": []}}}, "enum must be a list"),
    ({"properties": {"x": {"type": "string", "enum": "fast"}}}, "enum must be a list"),
    ({"properties": {"x": {"type": "string", "enum": ["a", 1]}}}, "enum value"),
    ({"properties": {"x": {"type": "integer", "enum": [1, True]}}}, "enum value"),
    ({"properties": {"x": {"type": "string", "enum": ["a", "a"]}}}, "repeats a value"),
    ({"properties": {"x": {"type": "string", "enum": ["toolong"], "maxLength": 3}}}, "enum value"),
    ({"properties": {"x": {"type": "integer", "default": "1"}}}, "default must be a whole number"),
    ({"properties": {"x": {"type": "string", "enum": ["a"], "default": "b"}}}, "default must be one of"),
    ({"properties": {"x": {"type": "integer", "maximum": 5, "default": 6}}}, "default must be at most 5"),
    ({"properties": {"x": {"type": "array"}}}, "an array needs items"),
    ({"properties": {"x": {"type": "array", "items": {"type": "array", "items": {"type": "string"}}}}},
     "type must be one of string, integer, boolean"),
    ({"properties": {"x": {"type": "array", "items": {"type": "string", "default": "a"}}}}, "unknown key"),
    ({"properties": {"x": {"type": "array", "items": {"type": "string"}, "minItems": 4, "maxItems": 2}}},
     "minItems is greater than maxItems"),
    ({"properties": {"x": {"type": "array", "items": {"type": "string"}, "default": ["a", 2]}}}, "default item 2"),
    ({"properties": {"x": {"type": "array", "items": {"type": "string"}, "uniqueItems": True}}}, "unknown key"),
    ({"properties": {"Upper": {"type": "string"}}}, "not an argument name"),
    ({"properties": {"has-dash": {"type": "string"}}}, "not an argument name"),
    ({"properties": {"9lead": {"type": "string"}}}, "not an argument name"),
    ({"properties": {"a.b": {"type": "string"}}}, "not an argument name"),
    ({"properties": {"x": {"type": "string"}}, "required": ["y"]}, "not among the properties"),
    ({"properties": {"x": {"type": "string"}}, "required": ["x", "x"]}, "repeats a name"),
    ({"properties": {"x": {"type": "string"}}, "required": "x"}, "must be a list"),
    ({"properties": ["x"]}, "properties must map"),
    ({"type": "array"}, "type must be object"),
    ({"additionalProperties": True}, "additionalProperties must be false"),
    ({"patternProperties": {}}, "unknown key"),
    ("port", "inputs must be a mapping"),
]


@pytest.mark.parametrize(("inputs", "why"), INPUT_PROBLEMS)
def test_an_inputs_schema_outside_the_subset_is_refused(tmp_path, inputs, why):
    with pytest.raises(PluginFormatError, match=why):
        load(tmp_path, playbook={"inputs": inputs, "argv_template": ["--fixed"]})


def test_too_many_inputs_are_refused(tmp_path):
    properties = {f"a{n}": {"type": "string"} for n in range(plugins.MAX_INPUTS + 1)}
    with pytest.raises(PluginFormatError, match="more than"):
        load(tmp_path, playbook={"inputs": {"properties": properties}, "argv_template": ["--fixed"]})


def test_the_explicit_object_form_of_inputs_is_accepted(tmp_path):
    plugin = load(tmp_path, playbook={
        "inputs": {"type": "object", "additionalProperties": False, "properties": {"x": {"type": "string"}},
                   "required": ["x"]},
        "argv_template": ["{arg.x}"]})
    assert plugins.render_argv(plugin, {"x": "v"}) == ["v"]


# --------------------------------------------------------------------------- arguments


def test_valid_arguments_come_back_with_defaults_filled_in(tmp_path):
    plugin = load(tmp_path)
    assert plugins.validate_arguments(plugin, {"port": 443, "tags": ["a", "b"]}) == {
        "port": 443, "mode": "fast", "label": "run", "verbose": False, "tags": ["a", "b"]}


def test_an_optional_argument_without_a_default_is_left_out(tmp_path):
    plugin = load(tmp_path)
    assert "note" not in plugins.validate_arguments(plugin, {"port": 1})
    assert plugins.validate_arguments(plugin, {"port": 1, "note": "kept"})["note"] == "kept"


def test_the_callers_list_and_the_default_list_are_copied(tmp_path):
    plugin = load(tmp_path)
    sent = ["a"]
    checked = plugins.validate_arguments(plugin, {"port": 1, "tags": sent})
    checked["tags"].append("b")
    assert sent == ["a"]
    plugins.validate_arguments(plugin, {"port": 1})["tags"].append("leak")
    assert plugins.validate_arguments(plugin, {"port": 1})["tags"] == []


ARGUMENT_PROBLEMS = [
    ({}, "argument 'port' is required"),
    ({"port": "443"}, "argument 'port' must be a whole number"),
    ({"port": 443.0}, "argument 'port' must be a whole number"),
    ({"port": True}, "argument 'port' must be a whole number"),
    ({"port": None}, "argument 'port' must be a whole number"),
    ({"port": [443]}, "argument 'port' must be a whole number"),
    ({"port": 0}, "argument 'port' must be at least 1"),
    ({"port": 65536}, "argument 'port' must be at most 65535"),
    ({"port": 10**30}, "argument 'port' is out of range"),
    ({"port": 1, "mode": "slow"}, "argument 'mode' must be one of fast, full"),
    ({"port": 1, "mode": "FAST"}, "argument 'mode' must be one of fast, full"),
    ({"port": 1, "mode": 1}, "argument 'mode' must be text"),
    ({"port": 1, "label": "a"}, "argument 'label' must be at least 2 characters"),
    ({"port": 1, "label": "a" * 13}, "argument 'label' must be at most 12 characters"),
    ({"port": 1, "label": "Has Caps"}, "argument 'label' must match the pattern"),
    ({"port": 1, "label": "ok; id"}, "argument 'label' must match the pattern"),
    ({"port": 1, "label": "ok\n"}, "argument 'label' must match the pattern"),
    ({"port": 1, "label": "-ab-"}, None),
    ({"port": 1, "verbose": "true"}, "argument 'verbose' must be true or false"),
    ({"port": 1, "verbose": 1}, "argument 'verbose' must be true or false"),
    ({"port": 1, "verbose": 0}, "argument 'verbose' must be true or false"),
    ({"port": 1, "tags": "a"}, "argument 'tags' must be a list"),
    ({"port": 1, "tags": ("a",)}, "argument 'tags' must be a list"),
    ({"port": 1, "tags": ["a", "b", "c", "d"]}, "argument 'tags' must have at most 3 items"),
    ({"port": 1, "tags": ["a", 2]}, "argument 'tags' item 2 must be text"),
    ({"port": 1, "tags": ["a", ["b"]]}, "argument 'tags' item 2 must be text"),
    ({"port": 1, "tags": ["123456789"]}, "argument 'tags' item 1 must be at most 8 characters"),
    ({"port": 1, "note": "a" + NUL + "b"}, "argument 'note' contains a NUL byte"),
    ({"port": 1, "tags": ["ok", NUL]}, "argument 'tags' item 2 contains a NUL byte"),
    ({"port": 1, "note": "x" + chr(0xD800)}, "argument 'note' is not valid Unicode text"),
    ({"port": 1, "note": "n" * 4097}, "argument 'note' must be at most 4096 characters"),
    ({"port": 1, "extra": "x"}, "unknown argument"),
    ({"port": 1, "Port": 2}, "unknown argument"),
    ({"port": 1, 5: "x"}, "unknown argument"),
]


@pytest.mark.parametrize(("arguments", "why"), ARGUMENT_PROBLEMS)
def test_arguments_outside_the_schema_are_refused(tmp_path, arguments, why):
    plugin = load(tmp_path)
    if why is None:
        assert plugins.validate_arguments(plugin, arguments)["label"] == arguments["label"]
        return
    with pytest.raises(PluginArgumentError) as caught:
        plugins.validate_arguments(plugin, arguments)
    assert why in str(caught.value)
    with pytest.raises(PluginArgumentError):
        plugins.render_argv(plugin, arguments, target="10.0.0.5")


def test_every_problem_is_reported_at_once(tmp_path):
    plugin = load(tmp_path)
    with pytest.raises(PluginArgumentError) as caught:
        plugins.validate_arguments(plugin, {"mode": "slow", "verbose": "yes", "bogus": 1})
    message = str(caught.value)
    assert all(part in message for part in ("'port' is required", "'mode'", "'verbose'", "unknown argument"))
    assert message.startswith("plugin banner: ")


def test_a_refused_value_is_not_quoted_back(tmp_path):
    plugin = load(tmp_path)
    with pytest.raises(PluginArgumentError) as caught:
        plugins.validate_arguments(plugin, {"port": 1, "label": "Hunter2-Passw0rd", "note": 12345678})
    assert "Hunter2" not in str(caught.value) and "12345678" not in str(caught.value)


@pytest.mark.parametrize("arguments", ["port=1", ["port", 1], 5])
def test_arguments_must_be_a_mapping(tmp_path, arguments):
    with pytest.raises(PluginArgumentError, match="must be a mapping"):
        plugins.validate_arguments(load(tmp_path), arguments)


def test_no_arguments_is_an_empty_mapping(tmp_path):
    plugin = with_inputs(tmp_path, {"x": {"type": "string", "default": "d"}}, ["{arg.x}"])
    assert plugins.validate_arguments(plugin, None) == {"x": "d"}


def test_a_pattern_has_to_match_the_whole_value(tmp_path):
    plugin = with_inputs(tmp_path, {"host": {"type": "string", "pattern": "^[a-z]+$"}}, ["{arg.host}"], ["host"])
    assert plugins.render_argv(plugin, {"host": "alpha"}) == ["alpha"]
    for value in ("alpha\n", "alpha beta", "1alpha", "alpha;", ""):
        with pytest.raises(PluginArgumentError, match="must match the pattern"):
            plugins.render_argv(plugin, {"host": value})


def test_an_unanchored_pattern_is_still_matched_from_start_to_end(tmp_path):
    plugin = with_inputs(tmp_path, {"host": {"type": "string", "pattern": "[a-z]+"}}, ["{arg.host}"], ["host"])
    with pytest.raises(PluginArgumentError):
        plugins.render_argv(plugin, {"host": "--option alpha"})


def test_an_integer_enum_does_not_take_a_boolean(tmp_path):
    plugin = with_inputs(tmp_path, {"level": {"type": "integer", "enum": [0, 1, 2]}}, ["{arg.level}"], ["level"])
    assert plugins.render_argv(plugin, {"level": 1}) == ["1"]
    with pytest.raises(PluginArgumentError, match="whole number"):
        plugins.render_argv(plugin, {"level": True})
    with pytest.raises(PluginArgumentError, match="one of 0, 1, 2"):
        plugins.render_argv(plugin, {"level": 3})


# --------------------------------------------------------------------------- rendering


def test_the_template_is_rendered_token_by_token(tmp_path):
    plugin = load(tmp_path)
    argv = plugins.render_argv(plugin, {"port": 443, "mode": "full", "verbose": True, "tags": ["a", "b"]},
                               target="10.0.0.5")
    assert argv == ["--host", "10.0.0.5", "--port=443", "--mode", "full", "--label", "run", "--verbose=true", "a", "b"]


def test_an_empty_list_renders_no_token_and_false_renders_as_a_word(tmp_path):
    plugin = load(tmp_path)
    argv = plugins.render_argv(plugin, {"port": 1}, target="srv01.corp.example")
    assert argv == ["--host", "srv01.corp.example", "--port=1", "--mode", "fast", "--label", "run", "--verbose=false"]


METACHARACTERS = [
    "a; echo b",
    "a && echo b",
    "a || echo b",
    "a | cat",
    "$(whoami)",
    "`whoami`",
    "$HOME",
    "${HOME}",
    "%PATH%",
    "> out.txt",
    "< in.txt",
    "2>&1",
    "*",
    "?",
    "~",
    "a b  c",
    " leading and trailing ",
    "'single'",
    '"double"',
    "back\\slash\\",
    "line one\nline two",
    "tab\there",
    "#comment",
    "!history",
    "a=b",
    "(sub)",
    "[x]",
    "^caret",
    "",
]


@pytest.mark.parametrize("value", METACHARACTERS)
def test_shell_metacharacters_stay_one_literal_token(tmp_path, value):
    plugin = with_inputs(tmp_path, {"v": {"type": "string"}, "items": {"type": "array", "items": {"type": "string"}}},
                         ["--value", "{arg.v}", "--inline=<{arg.v}>", "{arg.items}"], ["v", "items"])
    argv = plugins.render_argv(plugin, {"v": value, "items": [value, value]})
    assert argv == ["--value", value, f"--inline=<{value}>", value, value]


def test_a_child_process_receives_the_values_as_they_were_sent(tmp_path):
    """The proof at the far end: exec the rendered list without a shell and read back what the
    child saw. A value that a shell would have expanded or split arrives untouched."""
    values = [v for v in METACHARACTERS if "\n" not in v]
    plugin = with_inputs(tmp_path, {"items": {"type": "array", "items": {"type": "string"}}}, ["{arg.items}"],
                         ["items"])
    argv = plugins.render_argv(plugin, {"items": values})
    child = [sys.executable, "-I", "-c", "import json, sys; sys.stdout.write(json.dumps(sys.argv[1:]))", *argv]
    done = subprocess.run(child, capture_output=True, text=True, timeout=60, check=True)  # noqa: S603
    assert json.loads(done.stdout) == values


def test_a_value_is_never_read_again_for_placeholders(tmp_path):
    plugin = with_inputs(tmp_path, {"a": {"type": "string"}, "b": {"type": "string"}},
                         ["{arg.a}", "{arg.b}", "{arg.a}:{arg.b}"], ["a", "b"])
    argv = plugins.render_argv(plugin, {"a": "{arg.b}", "b": "{target}{{x}}"}, target="10.0.0.5")
    assert argv == ["{arg.b}", "{target}{{x}}", "{arg.b}:{target}{{x}}"]


def test_doubled_braces_are_literal_braces(tmp_path):
    plugin = with_inputs(tmp_path, {"k": {"type": "string"}},
                         ['{{"key": "{arg.k}"}}', "{{target}}", "{{{target}}}", "}}{{"], ["k"])
    assert plugins.render_argv(plugin, {"k": "v"}, target="h1") == ['{"key": "v"}', "{target}", "{h1}", "}{"]


def test_one_template_token_is_one_argv_token_except_a_list(tmp_path):
    plugin = with_inputs(tmp_path, {"a": {"type": "string"}, "n": {"type": "integer"}},
                         ["{arg.a}", "{arg.a} {arg.a}", "x{arg.n}y", "{arg.n}"], ["a", "n"])
    assert plugins.render_argv(plugin, {"a": "one two", "n": -7}) == ["one two", "one two one two", "x-7y", "-7"]


def test_a_template_without_a_target_renders_without_one(tmp_path):
    plugin = with_inputs(tmp_path, {}, ["--self-test"])
    assert plugins.render_argv(plugin) == ["--self-test"]
    assert plugin.per_target is False


def test_a_placeholder_with_nothing_to_fill_it_is_an_error_not_an_empty_string(tmp_path):
    plugin = load(tmp_path)
    with pytest.raises(PluginArgumentError, match="needs a target"):
        plugins.render_argv(plugin, {"port": 1})
    csv = with_inputs(tmp_path / "b", {}, ["--all", "{targets_csv}"])
    with pytest.raises(PluginArgumentError, match="needs the targets"):
        plugins.render_argv(csv)
    with pytest.raises(PluginArgumentError, match="needs the targets"):
        plugins.render_argv(csv, target="10.0.0.5")


def test_an_argument_with_no_value_is_an_error_at_render_time_too(tmp_path):
    """Load refuses a template that could meet this; the renderer does not rely on that."""
    plugin = load(tmp_path)
    loose = Plugin(**{**{name: getattr(plugin, name) for name in plugin.__dataclass_fields__},
                      "argv_template": ("--note", "{arg.note}")})
    with pytest.raises(PluginArgumentError, match="needs the argument 'note'"):
        plugins.render_argv(loose, {"port": 1})


def test_targets_are_joined_with_commas(tmp_path):
    plugin = with_inputs(tmp_path, {}, ["--all={targets_csv}", "{targets_csv}"])
    targets = ["10.0.0.5", "10.0.1.0/24", "srv01.corp.example", "fe80::1", "[2001:db8::1]"]
    joined = ",".join(targets)
    assert plugins.render_argv(plugin, targets=targets) == [f"--all={joined}", joined]


@pytest.mark.parametrize("target", [
    "10.0.0.5,10.9.9.9",
    "10.0.0.5 --script x",
    "-oN",
    "--help",
    "host;id",
    "$(id)",
    "a" + NUL,
    "host\n",
    "",
    "x" * 300,
    None,
    7,
])
def test_a_target_that_is_not_an_address_or_a_name_is_refused(tmp_path, target):
    plugin = with_inputs(tmp_path, {}, ["{target}", "{targets_csv}"])
    # As the one target, None means "none given", which is its own refusal.
    with pytest.raises(PluginArgumentError, match="needs a target" if target is None else "not an address"):
        plugins.render_argv(plugin, target=target, targets=["10.0.0.5"])
    with pytest.raises(PluginArgumentError, match="not an address"):
        plugins.render_argv(plugin, target="10.0.0.5", targets=["10.0.0.5", target])
    with pytest.raises(PluginArgumentError, match="not an address"):
        plugins.render_invocations(plugin, None, [target])


def test_targets_given_as_one_piece_of_text_are_refused(tmp_path):
    plugin = with_inputs(tmp_path, {}, ["{targets_csv}"])
    with pytest.raises(PluginArgumentError, match="must be a list"):
        plugins.render_argv(plugin, targets="10.0.0.5")


def test_a_per_target_template_gives_one_run_for_each_target(tmp_path):
    plugin = with_inputs(tmp_path, {"port": {"type": "integer"}}, ["{target}", "-p", "{arg.port}", "{targets_csv}"],
                         ["port"])
    runs = plugins.render_invocations(plugin, {"port": 22}, ["10.0.0.5", "10.0.0.6"])
    assert runs == [["10.0.0.5", "-p", "22", "10.0.0.5,10.0.0.6"], ["10.0.0.6", "-p", "22", "10.0.0.5,10.0.0.6"]]
    with pytest.raises(PluginArgumentError, match="needs a target"):
        plugins.render_invocations(plugin, {"port": 22}, [])


def test_a_template_for_all_targets_gives_one_run(tmp_path):
    plugin = with_inputs(tmp_path, {}, ["--all", "{targets_csv}"])
    assert plugins.render_invocations(plugin, None, ["10.0.0.5", "10.0.0.6"]) == [["--all", "10.0.0.5,10.0.0.6"]]


def test_the_cleanup_template_renders_with_the_same_arguments(tmp_path):
    plugin = load(tmp_path, playbook={"cleanup_argv_template": ["--undo", "{target}", "--port", "{arg.port}"]})
    assert plugins.render_cleanup_argv(plugin, {"port": 8443}, target="10.0.0.5") == [
        "--undo", "10.0.0.5", "--port", "8443"]
    with pytest.raises(PluginArgumentError):
        plugins.render_cleanup_argv(plugin, {"port": "8443"}, target="10.0.0.5")


def test_a_plugin_without_a_cleanup_template_has_no_cleanup_run(tmp_path):
    assert plugins.render_cleanup_argv(load(tmp_path), {"port": 1}, target="10.0.0.5") is None


def test_a_command_larger_than_the_limit_is_refused(tmp_path, monkeypatch):
    plugin = with_inputs(tmp_path, {"items": {"type": "array", "items": {"type": "string"}}}, ["{arg.items}"],
                         ["items"])
    monkeypatch.setattr(plugins, "MAX_ARGV_BYTES", 64)
    assert plugins.render_argv(plugin, {"items": ["x" * 20]}) == ["x" * 20]
    with pytest.raises(PluginArgumentError, match="larger than 64 bytes"):
        plugins.render_argv(plugin, {"items": ["x" * 20] * 4})
    monkeypatch.setattr(plugins, "MAX_ARGV_TOKENS", 2)
    with pytest.raises(PluginArgumentError, match="more than 2 tokens"):
        plugins.render_argv(plugin, {"items": ["a", "b", "c"]})


def test_the_secret_has_a_variable_name_and_no_placeholder(tmp_path):
    plugin = load(tmp_path, playbook={"secret_env": "BANNER_TOKEN"})
    argv = plugins.render_argv(plugin, {"port": 1}, target="10.0.0.5")
    assert plugin.secret_env == "BANNER_TOKEN"
    assert not any("BANNER_TOKEN" in token for token in plugin.command(argv))
    for token in ("{secret}", "{secret_env}", "{env.BANNER_TOKEN}", "{BANNER_TOKEN}"):
        with pytest.raises(PluginFormatError, match="unknown placeholder"):
            load(tmp_path / "other", playbook={"secret_env": "BANNER_TOKEN", "argv_template": [token]})


def test_the_command_starts_with_the_verified_entrypoint(tmp_path):
    plugin = load(tmp_path)
    command = plugin.command(plugins.render_argv(plugin, {"port": 1}, target="10.0.0.5"))
    assert Path(command[0]) == plugin.root / "run.py"
    assert "run.py" in plugin.files and command[1] == "--host"


# --------------------------------------------------------------------------- trust


def test_an_unpinned_plugin_runs_in_a_lab(tmp_path):
    plugin = load(tmp_path)
    trust = plugins.check_trust(plugin, "lab", set())
    assert trust.trust == "lab_unpinned" == plugins.TRUST_LAB_UNPINNED
    assert trust.digest == plugin.digest


def test_an_unpinned_plugin_is_refused_for_a_client(tmp_path):
    plugin = load(tmp_path)
    with pytest.raises(PluginTrustError) as caught:
        plugins.check_trust(plugin, "client", set())
    assert plugin.digest in str(caught.value) and "approved_plugins.json" in str(caught.value)


def test_a_pinned_plugin_runs_for_a_client(tmp_path):
    plugin = load(tmp_path)
    trust = plugins.check_trust(plugin, "client", {plugin.digest})
    assert trust.trust == "pinned" == plugins.TRUST_PINNED


def test_a_pinned_plugin_is_pinned_in_a_lab_too(tmp_path):
    plugin = load(tmp_path)
    assert plugins.check_trust(plugin, "lab", [plugin.digest]).trust == "pinned"


@pytest.mark.parametrize("kind", ["ctf", "Lab", "LAB", " lab", "lab ", "", "production", None, 0, True])
def test_every_kind_that_is_not_exactly_lab_needs_a_pin(tmp_path, kind):
    plugin = load(tmp_path)
    with pytest.raises(PluginTrustError):
        plugins.check_trust(plugin, kind, set())
    assert plugins.check_trust(plugin, kind, {plugin.digest}).trust == "pinned"


def test_the_engagement_kind_enum_is_understood(tmp_path):
    plugin = load(tmp_path)
    assert plugins.check_trust(plugin, EngagementKind.lab, set()).trust == "lab_unpinned"
    for kind in (EngagementKind.client, EngagementKind.ctf):
        with pytest.raises(PluginTrustError):
            plugins.check_trust(plugin, kind, set())
        assert plugins.check_trust(plugin, kind, {plugin.digest}).trust == "pinned"


def test_another_plugins_pin_does_not_cover_this_one(tmp_path):
    plugin = load(tmp_path)
    other = load(tmp_path, plugin_id="second")
    with pytest.raises(PluginTrustError):
        plugins.check_trust(plugin, "client", {other.digest})


def test_a_pin_stops_covering_a_plugin_once_any_file_changes(tmp_path):
    plugin = load(tmp_path)
    pinned = {plugin.digest}
    changed = plugins.load_plugin(build(tmp_path, files={"lib/util.py": "X = 2\n"}))
    assert changed.digest != plugin.digest
    with pytest.raises(PluginTrustError):
        plugins.check_trust(changed, "client", pinned)
    assert plugins.check_trust(changed, "lab", pinned).trust == "lab_unpinned"


def test_approved_digests_as_one_piece_of_text_are_refused(tmp_path):
    """`digest in "text"` is a substring test: a string here would approve by accident."""
    plugin = load(tmp_path)
    for wrong in (plugin.digest, plugin.digest.encode(), "x" + plugin.digest + "y", None, 5, iter([plugin.digest])):
        with pytest.raises(TypeError):
            plugins.check_trust(plugin, "client", wrong)


def test_the_approved_mapping_from_the_file_is_accepted_as_it_is(tmp_path):
    plugin = load(tmp_path)
    approved = plugins.approve_plugin(tmp_path / "state" / "approved_plugins.json", plugin)
    assert plugins.check_trust(plugin, "client", approved).trust == "pinned"
    assert plugins.check_trust(plugin, "client", plugins.load_approved(tmp_path / "state" / "approved_plugins.json"))


def test_approving_writes_the_digest_with_its_record(tmp_path):
    plugin = load(tmp_path)
    path = tmp_path / "state" / "approved_plugins.json"
    when = datetime(2026, 12, 12, 9, 30, tzinfo=timezone.utc)

    approved = plugins.approve_plugin(path, plugin, approved_by="operator", now=when)

    assert approved == {plugin.digest: {"plugin_id": "banner", "plugin_version": "1.0.0",
                                        "approved_at": "2026-12-12T09:30:00+00:00", "approved_by": "operator"}}
    assert json.loads(path.read_text("utf-8")) == {"version": 1, "approved": approved}
    assert plugins.load_approved(path) == approved
    assert path.read_bytes().endswith(b"}\n") and b"\r" not in path.read_bytes()


def test_no_approvals_file_means_nothing_is_approved(tmp_path):
    assert plugins.load_approved(tmp_path / "approved_plugins.json") == {}


def test_approving_a_new_version_withdraws_the_old_one_and_leaves_other_plugins(tmp_path):
    path = tmp_path / "approved_plugins.json"
    first = load(tmp_path / "plugins")
    other = load(tmp_path / "plugins", plugin_id="second")
    plugins.approve_plugin(path, first)
    plugins.approve_plugin(path, other)
    second = plugins.load_plugin(build(tmp_path / "plugins", manifest={"version": "1.1.0"}))

    approved = plugins.approve_plugin(path, second)

    assert set(approved) == {second.digest, other.digest}
    with pytest.raises(PluginTrustError):
        plugins.check_trust(first, "client", plugins.load_approved(path))


def test_approving_twice_keeps_one_entry(tmp_path):
    path = tmp_path / "approved_plugins.json"
    plugin = load(tmp_path / "plugins")
    plugins.approve_plugin(path, plugin)
    assert list(plugins.approve_plugin(path, plugin)) == [plugin.digest]


def test_a_plugin_that_changed_since_it_was_loaded_cannot_be_approved(tmp_path):
    path = tmp_path / "approved_plugins.json"
    plugin = load(tmp_path / "plugins")
    write(plugin.root / "run.py", "print('other')\n")
    with pytest.raises(PluginIntegrityError):
        plugins.approve_plugin(path, plugin)
    assert not path.exists()


def test_revoking_by_digest_and_by_plugin_id(tmp_path):
    path = tmp_path / "approved_plugins.json"
    first = load(tmp_path / "plugins")
    other = load(tmp_path / "plugins", plugin_id="second")
    plugins.approve_plugin(path, first)
    plugins.approve_plugin(path, other)

    assert plugins.revoke_plugin(path, digest=first.digest) == [first.digest]
    assert set(plugins.load_approved(path)) == {other.digest}
    with pytest.raises(PluginTrustError):
        plugins.check_trust(first, "client", plugins.load_approved(path))

    assert plugins.revoke_plugin(path, plugin_id="second") == [other.digest]
    assert plugins.load_approved(path) == {}
    assert json.loads(path.read_text("utf-8")) == {"version": 1, "approved": {}}


def test_revoking_what_is_not_approved_changes_nothing(tmp_path):
    path = tmp_path / "approved_plugins.json"
    assert plugins.revoke_plugin(path, digest="0" * 64) == []
    assert not path.exists()
    plugin = load(tmp_path / "plugins")
    plugins.approve_plugin(path, plugin)
    before = path.read_bytes()
    assert plugins.revoke_plugin(path, plugin_id="absent") == []
    assert path.read_bytes() == before


def test_revoking_needs_exactly_one_of_digest_and_plugin_id(tmp_path):
    for kwargs in ({}, {"digest": "0" * 64, "plugin_id": "banner"}):
        with pytest.raises(ValueError):
            plugins.revoke_plugin(tmp_path / "approved_plugins.json", **kwargs)


@pytest.mark.parametrize("text", [
    "{half a file",
    "[]",
    '{"version": 2, "approved": {}}',
    '{"version": 1}',
    '{"version": 1, "approved": []}',
    '{"version": 1, "approved": {"not-a-digest": {}}}',
    '{"version": 1, "approved": {"' + "0" * 64 + '": "yes"}}',
    '{"version": 1, "approved": {"' + "0" * 64 + '": {"plugin_id": 5}}}',
    '{"version": 1, "approved": {}, "approved": {}}',
    '{"version": 1, "approved": {}, "extra": 1}',
])
def test_an_unreadable_approvals_file_approves_nothing_and_is_not_overwritten(tmp_path, text):
    path = tmp_path / "approved_plugins.json"
    write(path, text)
    plugin = load(tmp_path / "plugins")
    with pytest.raises(PluginError, match="no plugin is approved until"):
        plugins.load_approved(path)
    with pytest.raises(PluginError):
        plugins.approve_plugin(path, plugin)
    with pytest.raises(PluginError):
        plugins.revoke_plugin(path, plugin_id="banner")
    assert path.read_text("utf-8") == text


def test_approvals_are_written_through_the_stores_atomic_write(tmp_path, monkeypatch):
    from turboharness import store

    assert plugins.atomic_write_text is store.atomic_write_text
    path = tmp_path / "approved_plugins.json"
    plugin = load(tmp_path / "plugins")
    other = load(tmp_path / "plugins", plugin_id="second")
    plugins.approve_plugin(path, plugin)
    before = path.read_bytes()

    def fails(target, text, encoding="utf-8"):
        raise OSError("disk full")

    monkeypatch.setattr(plugins, "atomic_write_text", fails)
    with pytest.raises(OSError):
        plugins.approve_plugin(path, other)
    with pytest.raises(OSError):
        plugins.revoke_plugin(path, plugin_id="banner")
    assert path.read_bytes() == before
    assert sorted(entry.name for entry in tmp_path.iterdir()) == ["approved_plugins.json", "plugins"]


def test_many_approvals_at_once_lose_none(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    path = tmp_path / "approved_plugins.json"
    loaded = [load(tmp_path / "plugins", plugin_id=f"p{n}") for n in range(12)]
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(lambda plugin: plugins.approve_plugin(path, plugin), loaded))
    assert set(plugins.load_approved(path)) == {plugin.digest for plugin in loaded}


# --------------------------------------------------------------------------- ids sent by a caller


@pytest.mark.parametrize("value", ["../banner", "banner/..", "banner/../banner", "a/b", "a\\b", "/abs", "C:banner",
                                   "Banner", "", ".", "..", "banner ", "banner" + NUL, None, 7, ["banner"]])
def test_an_id_that_is_not_a_slug_never_becomes_a_path(tmp_path, value):
    with pytest.raises(PluginFormatError, match="not a plugin id"):
        plugins.check_plugin_id(value)
    with pytest.raises(PluginFormatError, match="not a plugin id"):
        plugins.plugin_dir(tmp_path, value)


def test_a_slug_gives_a_direct_child_of_the_root(tmp_path):
    assert plugins.check_plugin_id("web-probe_2") == "web-probe_2"
    assert plugins.plugin_dir(tmp_path, "banner") == tmp_path / "banner"
    assert plugins.load_plugin(plugins.plugin_dir(build(tmp_path).parent, "banner")).id == "banner"


def test_the_cleanup_template_says_for_itself_whether_it_runs_for_each_target(tmp_path):
    each = load(tmp_path / "a", playbook={"cleanup_argv_template": ["--undo", "{target}"]})
    once = load(tmp_path / "b", playbook={"cleanup_argv_template": ["--undo-all", "{targets_csv}"]})
    none = load(tmp_path / "c")
    assert (each.cleanup_per_target, once.cleanup_per_target, none.cleanup_per_target) == (True, False, False)
    assert once.per_target is True  # the run is per target; its cleanup is one run for all
