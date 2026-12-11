"""Seed the plugins the assistant image carries into the brain's home.

The brain's home (`/home/th`) is a Docker volume: it is empty the first time the container starts,
and anything put under it at build time is hidden by the volume. The image has no git, so Claude
Code cannot clone a marketplace there. So each start puts what the image carries into the volume
and writes the three records Claude Code reads (the install record, the marketplace registry, and
the plugin files themselves). Without all three the plugin is listed as installed and still
refused ("Marketplace not found").

Idempotent. It never removes an install record it did not write, and it merges into the settings
file instead of replacing it. Version and commit come from the image, not from arguments.

TH_ASSISTANT_CAVEMAN=0 takes the plugin out of the install record, so Claude Code stops loading
it; the files stay for the next time it is switched on. A single brain turn can also run without
the style by setting CAVEMAN_DEFAULT_MODE=off in that process: the plugin's own hook then returns
at once and injects nothing (that is what the worker processes use)."""
import json
import os
import shutil
import sys
import time
from pathlib import Path

SOURCE = Path("/opt/th-plugins")
# directory in the image -> (marketplace, plugin name, version = the commit it was taken at)
PLUGINS = {"caveman": ("caveman", "caveman", "ef6050c5e184")}
COMMIT = "ef6050c5e1848b6880ff47c32ade1a608a64f85e"
MARKETPLACE_SOURCE = {"source": "github", "repo": "JuliusBrussee/caveman"}


def _read_json(path: Path, default):
    if not path.is_file():
        return default
    try:
        held = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return default
    return held if isinstance(held, type(default)) else default


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())


def main() -> int:
    wanted = os.environ.get("TH_ASSISTANT_CAVEMAN", "1").strip().lower() not in ("0", "off", "no", "false")
    home = Path(os.environ.get("HOME", "/home/th"))
    try:
        if not home.is_dir() or not os.access(home, os.W_OK):
            print(f"plugins not seeded: home {home} is not writable", file=sys.stderr)
            return 0                      # never keep the assistant from starting
        root = home / ".claude" / "plugins"
        root.mkdir(parents=True, exist_ok=True)
        record_path = root / "installed_plugins.json"
        record = _read_json(record_path, {"version": 2, "plugins": {}})
        record = {"version": record.get("version", 2), "plugins": dict(record.get("plugins") or {})}
        changed = False
        for folder, (market, name, version) in PLUGINS.items():
            src = SOURCE / folder
            dest = root / "cache" / market / name / version
            key = f"{name}@{market}"
            if not wanted:
                # switched off: out of the install record, so Claude Code does not load it
                if key in record["plugins"]:
                    record["plugins"].pop(key)
                    changed = True
                continue
            if not (dest / ".claude-plugin" / "plugin.json").is_file():
                shutil.copytree(src, dest)
                for script in (dest / "hooks").glob("*"):
                    if script.suffix in (".js", ".sh"):
                        script.chmod(0o755)
                changed = True
            market_dir = root / "marketplaces" / market / ".claude-plugin"
            market_dir.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src / ".claude-plugin" / "marketplace.json", market_dir / "marketplace.json")
            held = record["plugins"].get(key)
            if not (isinstance(held, list) and held and held[0].get("installPath") == str(dest)
                    and held[0].get("gitCommitSha") == COMMIT):
                record["plugins"][key] = [{
                    "scope": "user", "installPath": str(dest), "version": version,
                    "installedAt": _now(), "lastUpdated": _now(), "gitCommitSha": COMMIT,
                    "entryDeclarations": {"strict": True, "relativeSource": "./"}}]
                changed = True
            known_path = root / "known_marketplaces.json"
            known = _read_json(known_path, {})
            where = str(root / "marketplaces" / market)
            if not (isinstance(known.get(market), dict) and known[market].get("installLocation") == where):
                known[market] = {"source": MARKETPLACE_SOURCE, "installLocation": where,
                                 "lastUpdated": _now()}
                known_path.write_text(json.dumps(known, indent=2), encoding="utf-8")
                changed = True
            # The activation hook ends with a request to "proactively offer" to set up its
            # statusline badge whenever the settings hold no statusLine. The brain has no tool to
            # change a file and should not be making that offer, so it is given one.
            settings_path = home / ".claude" / "settings.json"
            settings = _read_json(settings_path, {})
            if isinstance(settings, dict) and not settings.get("statusLine"):
                settings["statusLine"] = {"type": "command",
                                         "command": f"bash '{dest}/hooks/caveman-statusline.sh'"}
                settings_path.parent.mkdir(parents=True, exist_ok=True)
                settings_path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
                changed = True
        if changed or not record_path.is_file():
            record_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        print(f"plugins: {', '.join(sorted(record['plugins'])) or 'none'}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"plugins not seeded: {type(exc).__name__}: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
