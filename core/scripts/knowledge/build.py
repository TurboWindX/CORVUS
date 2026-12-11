#!/usr/bin/env python3
"""Rebuild the embedded knowledge pack from official sources.

Downloads MITRE ATT&CK (Enterprise), OWASP WSTG and MITRE CWE, rewrites the
three JSON files and ``sources.json`` (url, license, retrieval date, source
SHA-256 and entry count) under ``src/turboharness/knowledge/data``.

The generated data is committed so the binary needs no network at runtime.
Review the diff before committing: the result is a new pack version.  Each
source keeps its own license (see the NOTICE file next to the data); they are
not covered by the project's license.

Run from anywhere:  python3 scripts/knowledge/build.py
A single source that fails to download leaves its previous JSON untouched and
is reported, so a network hiccup does not wipe the pack.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sys
import urllib.request
import zipfile
from datetime import date
from pathlib import Path

DATA = Path(__file__).resolve().parents[2] / "src" / "turboharness" / "knowledge" / "data"

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
CWE_URL = "https://cwe.mitre.org/data/csv/1000.csv.zip"
WSTG_URL = "https://raw.githubusercontent.com/OWASP/wstg/master/checklists/checklist.json"

DESC_CAP = 400
UA = {"User-Agent": "turboharness-knowledge-build"}


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 - fixed official URLs
        return resp.read()


def _cap(text: str) -> tuple[str, bool]:
    text = re.sub(r"\s+", " ", (text or "").strip())
    if len(text) <= DESC_CAP:
        return text, False
    return text[:DESC_CAP].rstrip() + "…", True


def _alt_terms(raw: str) -> list[str]:
    """Common names from a CWE 'Alternate Terms' cell (::TERM:<name>[:DESCRIPTION:<d>]::).

    These hold the phrases people actually search by (Cross-site Scripting, XSS,
    SQL Injection, SQLi), which the formal CWE name omits.
    """
    terms: list[str] = []
    for part in (raw or "").split("::"):
        part = part.strip()
        if part.startswith("TERM:"):
            name = part[len("TERM:"):].split(":DESCRIPTION:", 1)[0].strip()
            if name and name not in terms:
                terms.append(name)
    return terms


# -- ATT&CK ------------------------------------------------------------------


def build_attack(raw: bytes) -> list[dict]:
    bundle = json.loads(raw)
    out: list[dict] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tid = ""
        url = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                tid = ref.get("external_id", "")
                url = ref.get("url", "")
                break
        if not tid:
            continue
        tactics = [
            ph.get("phase_name", "").replace("-", " ")
            for ph in obj.get("kill_chain_phases", [])
            if ph.get("kill_chain_name") == "mitre-attack"
        ]
        desc, trunc = _cap(obj.get("description", ""))
        out.append(
            {
                "id": tid,
                "name": obj.get("name", ""),
                "category": ", ".join(tactics),
                "description": desc,
                "truncated": trunc,
                "url": url,
            }
        )
    out.sort(key=lambda r: r["id"])
    return out


# -- CWE ---------------------------------------------------------------------


def build_cwe(raw: bytes) -> list[dict]:
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        name = next(n for n in zf.namelist() if n.lower().endswith(".csv"))
        text = zf.read(name).decode("utf-8", errors="replace")
    out: list[dict] = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        cid = (row.get("CWE-ID") or "").strip()
        if not cid.isdigit():
            continue
        desc, trunc = _cap(row.get("Description", ""))
        out.append(
            {
                "id": f"CWE-{cid}",
                "name": (row.get("Name") or "").strip(),
                "category": (row.get("Weakness Abstraction") or row.get("Abstraction") or "").strip(),
                "aliases": _alt_terms(row.get("Alternate Terms", "")),
                "description": desc,
                "truncated": trunc,
                "url": f"https://cwe.mitre.org/data/definitions/{cid}.html",
            }
        )
    out.sort(key=lambda r: int(r["id"].split("-")[1]))
    return out


# -- WSTG --------------------------------------------------------------------


def build_wstg(raw: bytes) -> list[dict]:
    doc = json.loads(raw)
    categories = doc.get("categories", doc)
    out: list[dict] = []
    for cat_name, category in categories.items():
        if not isinstance(category, dict):
            continue
        for test in category.get("tests", []):
            wid = (test.get("id") or "").strip()
            if not re.match(r"^WSTG-[A-Z]+-\d{2}$", wid, re.IGNORECASE):
                continue
            objectives = test.get("objectives")
            if isinstance(objectives, list):
                objectives = " ".join(str(o) for o in objectives)
            desc, trunc = _cap(objectives or test.get("name", ""))
            out.append(
                {
                    "id": wid.upper(),
                    "name": test.get("name", ""),
                    "category": cat_name,
                    "description": desc,
                    "truncated": trunc,
                    "url": test.get("reference", ""),
                }
            )
    out.sort(key=lambda r: r["id"])
    return out


SOURCES = {
    "attack": {
        "url": ATTACK_URL,
        "license": "MITRE ATT&CK Terms of Use",
        "builder": build_attack,
    },
    "wstg": {
        "url": WSTG_URL,
        "license": "CC-BY-SA-4.0",
        "builder": build_wstg,
    },
    "cwe": {
        "url": CWE_URL,
        "license": "MITRE CWE Terms of Use",
        "builder": build_cwe,
    },
}


def main() -> int:
    DATA.mkdir(parents=True, exist_ok=True)
    sources_meta: dict = {}
    existing = {}
    sources_path = DATA / "sources.json"
    if sources_path.is_file():
        existing = json.loads(sources_path.read_text(encoding="utf-8"))

    failures: list[str] = []
    for name, spec in SOURCES.items():
        try:
            print(f"[{name}] fetching {spec['url']}")
            raw = _fetch(spec["url"])
            entries = spec["builder"](raw)
            if not entries:
                raise ValueError("no entries parsed")
            (DATA / f"{name}.json").write_text(
                json.dumps(entries, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
            sources_meta[name] = {
                "url": spec["url"],
                "license": spec["license"],
                "retrieved": date.today().isoformat(),
                "source_sha256": hashlib.sha256(raw).hexdigest(),
                "count": len(entries),
            }
            print(f"[{name}] wrote {len(entries)} entries")
        except Exception as exc:  # noqa: BLE001 - report and keep going per source
            failures.append(f"{name}: {exc}")
            if name in existing:
                sources_meta[name] = existing[name]
            print(f"[{name}] FAILED: {exc}", file=sys.stderr)

    sources_path.write_text(
        json.dumps(sources_meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"\nwrote {sources_path}")
    if failures:
        print("\nsome sources failed (their previous data was kept):", file=sys.stderr)
        for line in failures:
            print(f"  - {line}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
