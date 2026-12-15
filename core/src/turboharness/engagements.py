"""Multi-engagement & in-GUI scope / VPN management.

When `TH_ENGAGEMENTS_DIR` is configured (e.g. `/engagements` on a shared Docker volume),
`core` mounts it read-write while `gate` and `runner` mount the exact same volume read-only
(`:ro`), and `assistant` never mounts it at all. That lets the operator create, edit, and
switch engagements or upload WireGuard/OpenVPN profiles directly in the GUI while keeping
independent scope enforcement in `runner` and firewall enforcement in `gate`.

When `TH_ENGAGEMENTS_DIR` is not set (unit tests or single-folder mounts), every helper
falls back to `settings.engagement_dir` unchanged. Setting `TH_LOCK_SCOPE=1` disables all
in-GUI writes for strict read-only engagements.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .policy.scope import DEFAULT_MATRIX, EngagementKind, ScopeConfig, load_scope
from .settings import Settings

ACTIVE_FILE = "active"
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_VPN_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_VPN_EXTS = {".conf", ".ovpn", ".auth", ".crt", ".key", ".pem"}
MAX_VPN_BYTES = 256 * 1024


class EngagementError(ValueError):
    """Invalid engagement name, scope policy, VPN upload, or locked state."""


def resolve_engagement_dir(settings: Settings) -> Path:
    """Return the active engagement directory.

    Used identically by `core`, `gate`, and `runner`. When `settings.engagements_dir` is
    present and contains a valid `active` pointer, returns `<engagements_dir>/<active>`;
    otherwise returns `settings.engagement_dir`.
    """
    root = settings.engagements_dir
    if root is None:
        return settings.engagement_dir
    active_file = root / ACTIVE_FILE
    with contextlib.suppress(OSError):
        name = active_file.read_text(encoding="utf-8").strip()
        if name and _NAME_RE.match(name):
            candidate = root / name
            if (candidate / "scope.yaml").is_file():
                return candidate
    # Fallback: first valid engagement directory in root if active file is missing
    if root.is_dir():
        for child in sorted(root.iterdir()):
            if child.is_dir() and _NAME_RE.match(child.name) and (child / "scope.yaml").is_file():
                return child
    return settings.engagement_dir


def seed_engagements_dir(settings: Settings) -> Path:
    """Ensure `settings.engagements_dir` has at least one engagement, seeded from `settings.engagement_dir`."""
    root = settings.engagements_dir
    if root is None:
        return settings.engagement_dir
    root.mkdir(parents=True, exist_ok=True)
    has_any = any(
        child.is_dir() and _NAME_RE.match(child.name) and (child / "scope.yaml").is_file()
        for child in root.iterdir()
    )
    if not has_any and (settings.engagement_dir / "scope.yaml").is_file():
        cfg = load_scope(settings.engagement_dir / "scope.yaml")
        dest = root / cfg.engagement
        shutil.copytree(settings.engagement_dir, dest, dirs_exist_ok=True)
        _atomic_write(root / ACTIVE_FILE, cfg.engagement + "\n")
    active = resolve_engagement_dir(settings)
    if active.parent == root and not (root / ACTIVE_FILE).is_file():
        _atomic_write(root / ACTIVE_FILE, active.name + "\n")
    return active


def _atomic_write(path: Path, text: str, *, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    if mode is not None:
        with contextlib.suppress(OSError):
            os.chmod(tmp, mode)
    os.replace(tmp, path)


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    tmp.write_bytes(data)
    if mode is not None:
        with contextlib.suppress(OSError):
            os.chmod(tmp, mode)
    os.replace(tmp, path)


def _matrix_overrides(cfg: ScopeConfig) -> dict[str, dict[str, str]]:
    # ScopeConfig expands defaults on load. In particular the excluded row must
    # never be supplied as input, even when all of its entries are deny.
    overrides = {}
    for tier, row in cfg.matrix.items():
        changes = {a.value: v.value for a, v in row.items() if v != DEFAULT_MATRIX[tier][a]}
        if changes:
            overrides[tier.value] = changes
    return overrides


def dump_scope_yaml(cfg: ScopeConfig) -> str:
    """Serialize a validated ScopeConfig into clean, human-readable YAML."""
    data = cfg.model_dump(mode="json", exclude_defaults=False)
    # Keep YAML clean: omit empty default sections and omit default matrix
    clean: dict[str, Any] = {
        "engagement": data["engagement"],
        "kind": data["kind"],
    }
    auth = {k: v for k, v in (data.get("authorization") or {}).items() if v}
    if auth:
        clean["authorization"] = auth
    win = {k: v for k, v in (data.get("window") or {}).items() if v is not None}
    clean["window"] = win
    egress: dict[str, Any] = {}
    if data.get("egress", {}).get("chain"):
        egress["chain"] = [
            {k: v for k, v in hop.items() if v is not None}
            for hop in data["egress"]["chain"]
        ]
    elif data.get("egress", {}).get("adapter"):
        egress["adapter"] = data["egress"]["adapter"]
    if data["egress"]["dns"]:
        egress["dns"] = data["egress"]["dns"]
    if egress:
        clean["egress"] = egress
    for tier in ("in_scope", "excluded", "auth_dependency", "third_party_infra"):
        block = data.get(tier) or {}
        sub: dict[str, Any] = {}
        if block.get("cidrs"):
            sub["cidrs"] = block["cidrs"]
        if block.get("domains"):
            sub["domains"] = block["domains"]
        if sub:
            clean[tier] = sub
    # the operator's declared lockout limits: written by hand, kept through every save
    lockout = cfg.model_dump(mode="json", exclude_none=True)["lockout"]
    lockout = {k: v for k, v in lockout.items() if v}
    if lockout:
        clean["lockout"] = lockout
    if overrides := _matrix_overrides(cfg):
        clean["matrix"] = overrides
    return yaml.safe_dump(clean, sort_keys=False, allow_unicode=True)


def list_vpn_files(eng_dir: Path) -> list[dict[str, Any]]:
    """Metadata of uploaded VPN files under `<eng_dir>/vpn/`. Never returns file contents."""
    vpn_dir = eng_dir / "vpn"
    if not vpn_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for path in sorted(vpn_dir.iterdir()):
        if not path.is_file() or path.name.startswith("."):
            continue
        st = path.stat()
        out.append({
            "name": path.name,
            "path": f"vpn/{path.name}",
            "size": st.st_size,
            "modified": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(timespec="seconds"),
        })
    return out


class EngagementManager:
    """Create, inspect, edit, switch, and archive/reset engagements."""

    def __init__(self, settings: Settings, *, guard: Callable[[], None] | None = None,
                 bind: Callable[..., ScopeConfig] | None = None) -> None:
        self.settings = settings
        self._guard = guard
        self._bind = bind

    def publish_active(self, name: str) -> None:
        if self.settings.engagements_dir is not None:
            _atomic_write(self.settings.engagements_dir / ACTIVE_FILE, name + "\n")

    def _activate(self, directory: Path, cfg: ScopeConfig, *, publish: bool) -> None:
        if self.multi and directory.name != cfg.engagement:
            raise EngagementError("engagement name does not match its directory")
        if self._bind:
            self._bind(directory, publish=publish)
        elif publish:
            self.publish_active(cfg.engagement)

    @property
    def multi(self) -> bool:
        return self.settings.engagements_dir is not None

    def writable(self) -> tuple[bool, str]:
        if self.settings.lock_scope:
            return False, "scope editing is locked by TH_LOCK_SCOPE=1"
        target = self.settings.engagements_dir or self.settings.engagement_dir
        try:
            target.mkdir(parents=True, exist_ok=True)
            probe = target / f".write-probe-{os.getpid()}"
            probe.write_text("", encoding="utf-8")
            probe.unlink()
            return True, ""
        except OSError:
            return False, "engagement directory is mounted read-only"

    def _require_writable(self) -> None:
        ok, reason = self.writable()
        if not ok:
            raise EngagementError(reason)

    def _dir_for(self, name: str) -> Path:
        name = name.strip()
        if not _NAME_RE.match(name):
            raise EngagementError("engagement name: letters, digits, '_', '.', '-' only")
        if self.settings.engagements_dir is not None:
            return self.settings.engagements_dir / name
        current = load_scope(self.settings.engagement_dir / "scope.yaml").engagement
        if name != current:
            raise EngagementError("multi-engagement mode requires TH_ENGAGEMENTS_DIR; only the mounted engagement can be edited")
        return self.settings.engagement_dir

    def active_dir(self) -> Path:
        return resolve_engagement_dir(self.settings)

    def list_all(self) -> list[dict[str, Any]]:
        active_path = self.active_dir().resolve()
        dirs: list[Path] = []
        if self.settings.engagements_dir is not None and self.settings.engagements_dir.is_dir():
            for child in sorted(self.settings.engagements_dir.iterdir()):
                if child.is_dir() and _NAME_RE.match(child.name) and (child / "scope.yaml").is_file():
                    dirs.append(child)
        elif (self.settings.engagement_dir / "scope.yaml").is_file():
            dirs.append(self.settings.engagement_dir)

        rows: list[dict[str, Any]] = []
        for d in dirs:
            try:
                cfg = load_scope(d / "scope.yaml")
            except Exception:
                continue
            egress_mode = "chain" if cfg.egress.chain else ("adapter" if cfg.egress.adapter else "none")
            egress_summary = (
                " -> ".join(f"{h.name} ({h.adapter})" for h in cfg.egress.chain)
                if cfg.egress.chain
                else (cfg.egress.adapter or "none")
            )
            data_path = self.settings.data_dir / cfg.engagement
            rows.append({
                "name": cfg.engagement,
                "kind": cfg.kind.value,
                "active": d.resolve() == active_path,
                "in_scope_cidrs": list(cfg.in_scope.cidrs),
                "in_scope_domains": list(cfg.in_scope.domains),
                "excluded_cidrs": list(cfg.excluded.cidrs),
                "egress_mode": egress_mode,
                "egress_summary": egress_summary,
                "vpn_files": list_vpn_files(d),
                "has_data": (data_path / "state.json").is_file() or (data_path / "evidence.jsonl").is_file(),
            })
        return rows

    def read_detail(self, name: str | None = None) -> dict[str, Any]:
        eng_dir = self._dir_for(name) if name else self.active_dir()
        scope_file = eng_dir / "scope.yaml"
        if not scope_file.is_file():
            raise EngagementError(f"engagement {name!r} not found")
        cfg = load_scope(scope_file)
        dumped = cfg.model_dump(mode="json")
        # Exclude expanded default matrix from the editable config view
        dumped.pop("matrix", None)
        return {
            "config": dumped,
            "yaml": scope_file.read_text(encoding="utf-8"),
            "vpn_files": list_vpn_files(eng_dir),
            "active": eng_dir.resolve() == self.active_dir().resolve(),
        }

    def save_config(self, payload: dict[str, Any], *, create: bool = False, activate: bool = False) -> tuple[ScopeConfig, Path]:
        self._require_writable()
        # Strip matrix if client echoed it back empty; ScopeConfig validates everything else strictly
        clean = dict(payload)
        if not clean.get("matrix"):
            clean.pop("matrix", None)
        if not create:
            # Defensively preserve fields the Scope form does not edit (lockout, custom matrix,
            # egress.dns, and restrictive tier CIDRs when omitted) so a GUI save cannot silently
            # weaken scope fences.
            try:
                scope_file = self._dir_for(str(clean.get("engagement"))) / "scope.yaml"
                existing = load_scope(scope_file)
            except FileNotFoundError:
                pass  # importing a new engagement
            except (OSError, ValueError, yaml.YAMLError) as exc:
                raise EngagementError("cannot read existing scope safely; refusing to overwrite it") from exc
            else:
                if "lockout" not in clean:
                    clean["lockout"] = existing.lockout.model_dump(mode="json", exclude_none=True)
                if "matrix" not in clean:
                    clean["matrix"] = _matrix_overrides(existing)
                egress = clean.setdefault("egress", existing.egress.model_dump(mode="json"))
                if isinstance(egress, dict) and "dns" not in egress and existing.egress.dns:
                    clean["egress"] = {**egress, "dns": list(existing.egress.dns)}
                for tier_key in ("auth_dependency", "third_party_infra"):
                    tier_val = clean.setdefault(tier_key, getattr(existing, tier_key).model_dump(mode="json"))
                    existing_cidrs = list(getattr(existing, tier_key).cidrs)
                    if isinstance(tier_val, dict) and "cidrs" not in tier_val and existing_cidrs:
                        clean[tier_key] = {**tier_val, "cidrs": existing_cidrs}
        try:
            cfg = ScopeConfig.model_validate(clean)
        except Exception as exc:
            raise EngagementError(str(exc)) from exc

        eng_dir = self._dir_for(cfg.engagement)
        if create and (eng_dir / "scope.yaml").is_file():
            raise EngagementError(f"engagement {cfg.engagement!r} already exists")
        rebind = activate or eng_dir.resolve() == self.active_dir().resolve()
        if rebind and self._guard:
            self._guard()
        eng_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write(eng_dir / "scope.yaml", dump_scope_yaml(cfg))
        if rebind:
            self._activate(eng_dir, cfg, publish=activate)
        return cfg, eng_dir

    def import_yaml(self, raw_yaml: str, *, activate: bool = False) -> tuple[ScopeConfig, Path]:
        self._require_writable()
        try:
            parsed = yaml.safe_load(raw_yaml)
        except yaml.YAMLError as exc:
            raise EngagementError(f"invalid YAML: {exc}") from exc
        if not isinstance(parsed, dict):
            raise EngagementError("scope YAML must be a mapping")
        return self.save_config(parsed, create=False, activate=activate)

    def select_active(self, name: str) -> tuple[ScopeConfig, Path]:
        self._require_writable()
        if self.settings.engagements_dir is None:
            raise EngagementError("switching engagements requires TH_ENGAGEMENTS_DIR")
        eng_dir = self._dir_for(name)
        scope_file = eng_dir / "scope.yaml"
        if not scope_file.is_file():
            raise EngagementError(f"engagement {name!r} not found")
        cfg = load_scope(scope_file)
        self._activate(eng_dir, cfg, publish=True)
        return cfg, eng_dir

    def upload_vpn_file(self, name: str, filename: str, content: bytes) -> dict[str, Any]:
        self._require_writable()
        if not content:
            raise EngagementError("VPN file is empty")
        if len(content) > MAX_VPN_BYTES:
            raise EngagementError(f"VPN file exceeds {MAX_VPN_BYTES // 1024} KB limit")
        clean_name = Path(filename.replace("\\", "/")).name.strip()
        if not _VPN_FILE_RE.match(clean_name):
            raise EngagementError("filename must use letters, digits, '.', '_' or '-' only")
        ext = Path(clean_name).suffix.lower()
        if ext not in _VPN_EXTS:
            raise EngagementError(f"unsupported VPN file type {ext!r} (allowed: {', '.join(sorted(_VPN_EXTS))})")
        eng_dir = self._dir_for(name)
        if not (eng_dir / "scope.yaml").is_file():
            raise EngagementError(f"engagement {name!r} not found")
        dest = eng_dir / "vpn" / clean_name
        # Readable across containers on the private th-engagements volume (gate runs with
        # cap_drop: [ALL] so it has no CAP_DAC_OVERRIDE to read 0600 files owned by core's uid).
        _atomic_write_bytes(dest, content, mode=0o644)
        return {"name": clean_name, "path": f"vpn/{clean_name}", "size": len(content)}

    def delete_vpn_file(self, name: str, filename: str) -> None:
        self._require_writable()
        clean_name = Path(filename.replace("\\", "/")).name.strip()
        if not _VPN_FILE_RE.match(clean_name):
            raise EngagementError("invalid filename")
        eng_dir = self._dir_for(name)
        dest = eng_dir / "vpn" / clean_name
        if not dest.is_file():
            raise EngagementError(f"VPN file {clean_name!r} not found")
        dest.unlink()

    def archive_reset(self, name: str) -> dict[str, Any]:
        """Archive and reset progress for a lab/ctf engagement. Refused for client engagements."""
        self._require_writable()
        eng_dir = self._dir_for(name)
        scope_file = eng_dir / "scope.yaml"
        if not scope_file.is_file():
            raise EngagementError(f"engagement {name!r} not found")
        cfg = load_scope(scope_file)
        if cfg.kind is EngagementKind.client:
            raise EngagementError("client engagement data cannot be reset from the GUI (evidence must stay intact)")
        src = self.settings.data_dir / cfg.engagement
        archived_as = None
        if src.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            dest = self.settings.data_dir / f"{cfg.engagement}-archived-{stamp}"
            counter = 1
            while dest.exists():
                dest = self.settings.data_dir / f"{cfg.engagement}-archived-{stamp}-{counter}"
                counter += 1
            src.rename(dest)
            archived_as = dest.name
        src.mkdir(parents=True, exist_ok=True)
        return {"engagement": cfg.engagement, "archived_as": archived_as}

    def delete_engagement(self, name: str, *, delete_data: bool = False) -> dict[str, Any]:
        """Delete an engagement config folder and optionally its stored progress/evidence data.

        Refuses to delete the last remaining engagement so the harness always has a valid active
        scope, and refuses `delete_data=True` on `client` engagements so client audit evidence
        cannot be erased from the GUI.
        """
        self._require_writable()
        if self.settings.engagements_dir is None:
            raise EngagementError("deleting engagements requires TH_ENGAGEMENTS_DIR")
        eng_dir = self._dir_for(name)
        scope_file = eng_dir / "scope.yaml"
        if not scope_file.is_file():
            raise EngagementError(f"engagement {name!r} not found")
        cfg = load_scope(scope_file)
        others = [
            child
            for child in sorted(self.settings.engagements_dir.iterdir())
            if child.is_dir()
            and child.resolve() != eng_dir.resolve()
            and _NAME_RE.match(child.name)
            and (child / "scope.yaml").is_file()
        ]
        if not others:
            raise EngagementError("cannot delete the only engagement; create another engagement first")
        if delete_data and cfg.kind is EngagementKind.client:
            raise EngagementError("client engagement data cannot be deleted from the GUI (evidence must stay intact)")

        was_active = eng_dir.resolve() == self.active_dir().resolve()
        switched_to: str | None = None
        if was_active:
            next_cfg = load_scope(others[0] / "scope.yaml")
            self._activate(others[0], next_cfg, publish=True)
            switched_to = next_cfg.engagement

        shutil.rmtree(eng_dir)
        data_deleted = False
        if delete_data:
            data_path = self.settings.data_dir / cfg.engagement
            if data_path.exists():
                shutil.rmtree(data_path)
                data_deleted = True
        return {
            "deleted": cfg.engagement,
            "data_deleted": data_deleted,
            "was_active": was_active,
            "switched_to": switched_to,
        }
