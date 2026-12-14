"""Dynamic vulnerability intelligence cache (CISA KEV + FIRST EPSS + offline bundles).

Provides defensive asset-to-advisory matching with explicit confidence levels
(exact version vs. product-only) and per-engagement analyst patch triage.
Never ingests or executes untrusted third-party exploit/PoC code.
"""

from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx


CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"

VALID_TRIAGE = frozenset({"unreviewed", "needs_verification", "patched", "not_applicable", "verified"})

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_VERSION_RE = re.compile(r"\b(\d+(?:\.\d+){1,3}[a-z0-9_-]*)\b", re.IGNORECASE)
_YEAR_RE = re.compile(r"\b(20\d{2})\b")

# Canonical product normalization: (pattern on discovered asset text, canonical tokens to match KEV vendor/product)
_PRODUCT_ALIASES: list[tuple[re.Pattern[str], tuple[str, ...]]] = [
    (re.compile(r"\bmicrosoft\s+iis\b|\biis\s+httpd\b", re.I), ("microsoft", "internet information services", "iis")),
    (re.compile(r"\bms-?sql\b|\bsql\s+server\b", re.I), ("microsoft", "sql server")),
    (re.compile(r"\bhttpapi\b|\bhttp\.sys\b", re.I), ("microsoft", "http.sys", "http protocol stack")),
    (re.compile(r"\bms-wbt-server\b|\bterminal\s+services\b|\brdp\b", re.I), ("microsoft", "remote desktop")),
    (re.compile(r"\bwsman\b|\bwinrm\b", re.I), ("microsoft", "winrm", "windows remote management")),
    (re.compile(r"\bexchange\b", re.I), ("microsoft", "exchange server")),
    (re.compile(r"\bsharepoint\b", re.I), ("microsoft", "sharepoint")),
    (re.compile(r"\bopenssh\b", re.I), ("openbsd", "openssh")),
    (re.compile(r"\bopenssl\b", re.I), ("openssl",)),
    (re.compile(r"\bapache\s+httpd\b|\bapache/\d", re.I), ("apache", "http server")),
    (re.compile(r"\btomcat\b", re.I), ("apache", "tomcat")),
    (re.compile(r"\bnginx\b", re.I), ("nginx",)),
    (re.compile(r"\bphp\b", re.I), ("php",)),
    (re.compile(r"\bnode\.?js\b|\bexpress\b", re.I), ("node.js", "nodejs")),
    (re.compile(r"\bplex\b", re.I), ("plex",)),
    (re.compile(r"\bsamba\b", re.I), ("samba",)),
    (re.compile(r"\bpostgresql\b", re.I), ("postgresql",)),
    (re.compile(r"\bmysql\b", re.I), ("mysql",)),
    (re.compile(r"\bmariadb\b", re.I), ("mariadb",)),
    (re.compile(r"\bjenkins\b", re.I), ("jenkins",)),
    (re.compile(r"\bgitlab\b", re.I), ("gitlab",)),
    (re.compile(r"\bconfluence\b", re.I), ("atlassian", "confluence")),
    (re.compile(r"\bjira\b", re.I), ("atlassian", "jira")),
    (re.compile(r"\bvmware\b|\besxi\b|\bvcenter\b", re.I), ("vmware", "esxi", "vcenter")),
    (re.compile(r"\bfortinet\b|\bfortios\b|\bfortigate\b", re.I), ("fortinet", "fortios")),
    (re.compile(r"\bivanti\b", re.I), ("ivanti",)),
    (re.compile(r"\bpan-os\b|\bpalo\s+alto\b", re.I), ("palo alto", "pan-os")),
    (re.compile(r"\bcitrix\b|\bnetscaler\b", re.I), ("citrix", "netscaler")),
    (re.compile(r"\bexim\b", re.I), ("exim",)),
    (re.compile(r"\bproftpd\b", re.I), ("proftpd",)),
    (re.compile(r"\bvsftpd\b", re.I), ("vsftpd",)),
    (re.compile(r"\bredis\b", re.I), ("redis",)),
    (re.compile(r"\belasticsearch\b", re.I), ("elastic", "elasticsearch")),
]

# Generic tokens that must never trigger a product match on their own
_STOPWORDS = frozenset(
    {
        "server",
        "client",
        "service",
        "services",
        "microsoft",
        "windows",
        "linux",
        "generic",
        "unknown",
        "tcpwrapped",
        "http",
        "https",
        "httpd",
        "tcp",
        "udp",
        "ssl",
        "tls",
        "msrpc",
        "netbios",
        "rpc",
        "software",
        "system",
        "enterprise",
        "edition",
        "standard",
        "professional",
        "core",
        "open",
        "source",
        "network",
        "web",
        "api",
        "app",
        "application",
        "multiple",
        "products",
    }
)


class IntelError(ValueError):
    pass


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def _normalize_cve(raw: str) -> str:
    val = (raw or "").strip().upper()
    if not _CVE_RE.match(val):
        raise IntelError(f"invalid CVE id: {raw!r}")
    return val


def _extract_advisory_references(cve_id: str, notes: str = "", extra_refs: list[str] | None = None) -> list[str]:
    refs: list[str] = [f"https://nvd.nist.gov/vuln/detail/{cve_id}"]
    for url in re.findall(r"https?://[^\s;,)\"'>]+", notes or ""):
        cleaned = url.rstrip(".")
        if cleaned not in refs:
            refs.append(cleaned)
    for url in extra_refs or []:
        u = str(url).strip()
        if u.startswith(("http://", "https://")) and u not in refs:
            refs.append(u)
    return refs[:8]


def parse_kev_catalog(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse an official CISA KEV JSON payload into normalized advisory records."""
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise IntelError("expected a CISA KEV JSON object with a 'vulnerabilities' list")
    out: list[dict[str, Any]] = []
    for item in vulns:
        if not isinstance(item, dict):
            continue
        raw_cve = str(item.get("cveID") or item.get("cve_id") or "").strip().upper()
        if not _CVE_RE.match(raw_cve):
            continue
        notes = str(item.get("notes") or "")
        cwes = item.get("cwes") if isinstance(item.get("cwes"), list) else []
        out.append(
            {
                "cve_id": raw_cve,
                "vendor": str(item.get("vendorProject") or item.get("vendor") or "").strip(),
                "product": str(item.get("product") or "").strip(),
                "title": str(item.get("vulnerabilityName") or item.get("title") or raw_cve).strip(),
                "description": str(item.get("shortDescription") or item.get("description") or "").strip(),
                "required_action": str(item.get("requiredAction") or "").strip(),
                "date_added": str(item.get("dateAdded") or "").strip(),
                "due_date": str(item.get("dueDate") or "").strip(),
                "known_ransomware": str(item.get("knownRansomwareCampaignUse") or "Unknown").strip(),
                "cwes": [str(c).strip() for c in cwes if str(c).strip()],
                "kev": True,
                "epss": None,
                "epss_percentile": None,
                "cvss": None,
                "fixed_version": "",
                "source": "cisa_kev",
                "references": _extract_advisory_references(raw_cve, notes=notes),
            }
        )
    return out


def parse_custom_bundle(payload: Any) -> list[dict[str, Any]]:
    """Parse either a CISA KEV JSON object or a custom advisory list/bundle."""
    if isinstance(payload, dict) and isinstance(payload.get("vulnerabilities"), list):
        return parse_kev_catalog(payload)
    items = payload.get("advisories") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        raise IntelError("offline bundle must be a CISA KEV JSON object or a list of advisory objects")
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        raw_cve = str(item.get("cve_id") or item.get("cveID") or item.get("id") or "").strip().upper()
        if not _CVE_RE.match(raw_cve):
            continue
        epss_val = item.get("epss")
        epss = float(epss_val) if isinstance(epss_val, (int, float)) else None
        pct_val = item.get("epss_percentile")
        pct = float(pct_val) if isinstance(pct_val, (int, float)) else None
        cvss_val = item.get("cvss")
        cvss = float(cvss_val) if isinstance(cvss_val, (int, float)) else None
        extra_refs = item.get("references") if isinstance(item.get("references"), list) else []
        out.append(
            {
                "cve_id": raw_cve,
                "vendor": str(item.get("vendor") or item.get("vendorProject") or "").strip(),
                "product": str(item.get("product") or "").strip(),
                "title": str(item.get("title") or item.get("vulnerabilityName") or raw_cve).strip(),
                "description": str(item.get("description") or item.get("shortDescription") or "").strip(),
                "required_action": str(item.get("required_action") or item.get("requiredAction") or "").strip(),
                "date_added": str(item.get("date_added") or item.get("dateAdded") or "").strip(),
                "due_date": str(item.get("due_date") or item.get("dueDate") or "").strip(),
                "known_ransomware": str(item.get("known_ransomware") or "Unknown").strip(),
                "cwes": [str(c).strip() for c in (item.get("cwes") or []) if str(c).strip()],
                "kev": bool(item.get("kev", False)),
                "epss": epss,
                "epss_percentile": pct,
                "cvss": cvss,
                "fixed_version": str(item.get("fixed_version") or "").strip(),
                "source": str(item.get("source") or "offline_bundle").strip(),
                "references": _extract_advisory_references(raw_cve, extra_refs=extra_refs),
            }
        )
    if not out:
        raise IntelError("no valid CVE advisory entries found in bundle")
    return out


def _service_signatures(address: str, host: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract normalized product/version observations from a stored host record."""
    signatures: list[dict[str, Any]] = []
    ports = host.get("ports") or {}
    for port_key, port in ports.items():
        if not isinstance(port, dict) or port.get("state", "open") != "open":
            continue
        product = str(port.get("product") or "").strip()
        version = str(port.get("version") or "").strip()
        service = str(port.get("service") or "").strip()
        extrainfo = str(port.get("extrainfo") or "").strip()
        cpes = [str(c).strip() for c in (port.get("cpe") or []) if str(c).strip()]
        raw_parts = [p for p in (product, version, extrainfo, " ".join(cpes)) if p]
        if not raw_parts:
            continue
        raw_text = " ".join(raw_parts)
        lower = raw_text.lower()
        aliases: list[str] = []
        for pattern, tokens in _PRODUCT_ALIASES:
            if pattern.search(raw_text) or (service and pattern.search(service)):
                aliases.extend(tokens)
        # Extract product words from cpe:/a:vendor:product:version or cpe:2.3:a:vendor:product:version
        cpe_tokens: list[str] = []
        for cpe in cpes:
            parts = cpe.lower().replace("cpe:/", "").replace("cpe:2.3:", "").split(":")
            for tok in parts[1:4]:
                clean = tok.replace("_", " ").strip()
                if clean and clean not in ("*", "-") and clean not in _STOPWORDS:
                    cpe_tokens.append(clean)
        versions = list(dict.fromkeys(_VERSION_RE.findall(f"{product} {version} {extrainfo}")))
        years = list(dict.fromkeys(_YEAR_RE.findall(f"{product} {version} {extrainfo}")))
        signatures.append(
            {
                "address": address,
                "asset": f"{address}:{port_key}",
                "port": port_key,
                "service": service,
                "display": " ".join(p for p in (product, version) if p) or service or port_key,
                "raw_lower": lower,
                "aliases": tuple(dict.fromkeys(aliases)),
                "cpe_tokens": tuple(dict.fromkeys(cpe_tokens)),
                "versions": versions,
                "years": years,
            }
        )
    return signatures


def _match_signature_to_advisory(sig: dict[str, Any], adv: dict[str, Any]) -> tuple[str, str] | None:
    """Return (confidence, reason) if a service signature matches an advisory, else None."""
    vendor = (adv.get("vendor") or "").lower().strip()
    product = (adv.get("product") or "").lower().strip()
    title = (adv.get("title") or "").lower()
    desc = (adv.get("description") or "").lower()
    if not product:
        return None
    adv_vp = f"{vendor} {product}".strip()

    matched_product = False
    reason = ""

    # 1. Alias match (e.g. Microsoft SQL Server, IIS, OpenSSH, Apache Tomcat, etc.)
    aliases = sig["aliases"]
    if aliases:
        vendor_alias = aliases[0]
        product_aliases = aliases[1:] or aliases
        for pa in product_aliases:
            if len(pa) >= 3 and (pa in product or pa in title):
                # For broad vendors (Microsoft/Apache), require vendor agreement too.
                if vendor_alias in ("microsoft", "apache", "atlassian", "vmware", "citrix", "fortinet", "palo alto"):
                    if vendor_alias in adv_vp:
                        matched_product = True
                        reason = f"matched {sig['display']} against {adv.get('vendor')} {adv.get('product')}"
                        break
                else:
                    matched_product = True
                    reason = f"matched {sig['display']} against {adv.get('product')}"
                    break

    # 2. Direct CPE token match (high precision for specific non-generic products)
    if not matched_product and sig["cpe_tokens"]:
        for tok in sig["cpe_tokens"]:
            if len(tok) >= 4 and tok not in _STOPWORDS and tok in product:
                matched_product = True
                reason = f"CPE token '{tok}' matched {adv.get('product')}"
                break

    # 3. Direct non-generic product phrase match in discovered banner
    if not matched_product and len(product) >= 4:
        prod_words = [w for w in re.findall(r"[a-z0-9._-]+", product) if len(w) >= 3 and w not in _STOPWORDS]
        if prod_words:
            # Require either the full product phrase or all meaningful product words (at least 1 non-stopword)
            if product in sig["raw_lower"] and product not in _STOPWORDS:
                matched_product = True
                reason = f"banner mentions '{adv.get('product')}'"
            elif len(prod_words) >= 2 and all(w in sig["raw_lower"] for w in prod_words):
                matched_product = True
                reason = f"banner matches {adv.get('product')}"

    if not matched_product:
        return None

    # Determine confidence: exact version/release mention vs product-only
    adv_text = f"{product} {title} {desc}"
    for ver in sig["versions"]:
        # Match full version or major.minor prefix (e.g. 2.4.49 or 10.0)
        if re.search(rf"(?<![\d.]){re.escape(ver)}(?![\d.])", adv_text):
            return ("exact_version", f"{reason} (version {ver} referenced in advisory)")
    for yr in sig["years"]:
        if re.search(rf"\b{re.escape(yr)}\b", adv_text):
            return ("exact_version", f"{reason} (release {yr} referenced in advisory)")

    return ("product_only", f"{reason} — verify patch level against vendor advisory")


class IntelCache:
    """Shared local vulnerability catalog cache (stored under data_dir/intel)."""

    def __init__(self, cache_dir: Path) -> None:
        self.dir = cache_dir
        self.catalog_path = cache_dir / "catalog.json"
        self._lock = threading.RLock()
        self.advisories: dict[str, dict[str, Any]] = {}
        self.feeds: dict[str, dict[str, Any]] = {
            "cisa_kev": {"name": "CISA KEV", "status": "never_synced", "count": 0, "last_synced": None, "error": None},
            "first_epss": {"name": "FIRST EPSS", "status": "never_synced", "count": 0, "last_synced": None, "error": None},
            "offline_bundle": {"name": "Offline / Custom", "status": "idle", "count": 0, "last_synced": None, "error": None},
        }
        self._load()

    def _load(self) -> None:
        if not self.catalog_path.is_file():
            return
        try:
            data = json.loads(self.catalog_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        items = data.get("advisories")
        if isinstance(items, dict):
            self.advisories = items
        saved_feeds = data.get("feeds")
        if isinstance(saved_feeds, dict):
            for key, meta in saved_feeds.items():
                if key in self.feeds and isinstance(meta, dict):
                    self.feeds[key].update(meta)

    def _save(self) -> None:
        _atomic_write_json(
            self.catalog_path,
            {
                "updated": _now_iso(),
                "feeds": self.feeds,
                "advisories": self.advisories,
            },
        )

    def status(self) -> dict[str, Any]:
        with self._lock:
            kev_count = sum(1 for a in self.advisories.values() if a.get("kev"))
            epss_count = sum(1 for a in self.advisories.values() if a.get("epss") is not None)
            return {
                "total_advisories": len(self.advisories),
                "kev_count": kev_count,
                "epss_enriched": epss_count,
                "feeds": {k: dict(v) for k, v in self.feeds.items()},
            }

    def sync_online(self, timeout: float = 20.0, client: httpx.Client | None = None) -> dict[str, Any]:
        """Fetch CISA KEV catalog and enrich cached CVEs with FIRST EPSS scores."""
        own_client = client is None
        http = client or httpx.Client(timeout=timeout, follow_redirects=False, headers={"User-Agent": "TurboHarness-Intel/1.0"})
        now = _now_iso()
        kev_entries: list[dict[str, Any]] = []
        kev_error: str | None = None
        epss_error: str | None = None
        epss_updated = 0
        max_feed_bytes = 32 * 1024 * 1024

        try:
            try:
                resp = http.get(CISA_KEV_URL)
                resp.raise_for_status()
                if len(resp.content) > max_feed_bytes:
                    raise IntelError("CISA KEV feed exceeded 32 MiB size limit")
                kev_entries = parse_kev_catalog(resp.json())
            except Exception as exc:
                kev_error = f"CISA KEV sync failed: {exc}"

            with self._lock:
                if kev_entries:
                    for entry in kev_entries:
                        cid = entry["cve_id"]
                        existing = self.advisories.get(cid)
                        if existing:
                            # Preserve previously fetched EPSS/CVSS if already present
                            entry["epss"] = existing.get("epss")
                            entry["epss_percentile"] = existing.get("epss_percentile")
                            entry["cvss"] = existing.get("cvss")
                            entry["fixed_version"] = existing.get("fixed_version") or entry.get("fixed_version", "")
                        self.advisories[cid] = entry
                    self.feeds["cisa_kev"] = {
                        "name": "CISA KEV",
                        "status": "ok",
                        "count": len(kev_entries),
                        "last_synced": now,
                        "error": None,
                    }
                elif kev_error:
                    self.feeds["cisa_kev"]["status"] = "error"
                    self.feeds["cisa_kev"]["error"] = kev_error

                cve_ids = sorted(self.advisories.keys())

            # Enrich all cached CVEs with FIRST EPSS scores in batches of 100
            if cve_ids:
                epss_map: dict[str, tuple[float, float]] = {}
                try:
                    for i in range(0, len(cve_ids), 100):
                        chunk = cve_ids[i : i + 100]
                        r = http.get(FIRST_EPSS_URL, params={"cve": ",".join(chunk)})
                        r.raise_for_status()
                        rows = r.json().get("data") or []
                        for row in rows:
                            cid = str(row.get("cve") or "").upper()
                            if not cid:
                                continue
                            try:
                                score = float(row.get("epss"))
                                pct = float(row.get("percentile"))
                            except (TypeError, ValueError):
                                continue
                            epss_map[cid] = (score, pct)
                except Exception as exc:
                    epss_error = f"FIRST EPSS sync failed: {exc}"

                with self._lock:
                    for cid, (score, pct) in epss_map.items():
                        adv = self.advisories.get(cid)
                        if adv is not None:
                            adv["epss"] = round(score, 5)
                            adv["epss_percentile"] = round(pct, 5)
                            epss_updated += 1
                    if epss_updated > 0 and not epss_error:
                        self.feeds["first_epss"] = {
                            "name": "FIRST EPSS",
                            "status": "ok",
                            "count": epss_updated,
                            "last_synced": now,
                            "error": None,
                        }
                    elif epss_error:
                        self.feeds["first_epss"]["status"] = "error"
                        self.feeds["first_epss"]["error"] = epss_error
                        if epss_updated > 0:
                            self.feeds["first_epss"]["count"] = epss_updated

            with self._lock:
                self._save()
            return self.status()
        finally:
            if own_client:
                http.close()

    def import_bundle(self, raw_text: str) -> dict[str, Any]:
        """Import an offline CISA KEV JSON or custom advisory bundle into the local cache."""
        try:
            payload = json.loads(raw_text)
        except ValueError as exc:
            raise IntelError(f"invalid JSON bundle: {exc}") from exc
        entries = parse_custom_bundle(payload)
        now = _now_iso()
        with self._lock:
            is_kev_file = isinstance(payload, dict) and isinstance(payload.get("vulnerabilities"), list)
            for entry in entries:
                cid = entry["cve_id"]
                existing = self.advisories.get(cid)
                if existing:
                    if entry.get("epss") is None and existing.get("epss") is not None:
                        entry["epss"] = existing["epss"]
                        entry["epss_percentile"] = existing.get("epss_percentile")
                    if entry.get("cvss") is None and existing.get("cvss") is not None:
                        entry["cvss"] = existing["cvss"]
                self.advisories[cid] = entry
            feed_key = "cisa_kev" if is_kev_file else "offline_bundle"
            self.feeds[feed_key] = {
                "name": "CISA KEV" if is_kev_file else "Offline / Custom",
                "status": "ok",
                "count": len(entries),
                "last_synced": now,
                "error": None,
            }
            self._save()
            result = self.status()
        result["imported"] = len(entries)
        return result

    def search(
        self,
        query: str = "",
        *,
        kev_only: bool = False,
        min_epss: float = 0.0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        q = query.strip().lower()
        limit = max(1, min(limit, 500))
        with self._lock:
            rows = list(self.advisories.values())
        out: list[dict[str, Any]] = []
        for adv in rows:
            if kev_only and not adv.get("kev"):
                continue
            epss = adv.get("epss")
            if min_epss > 0.0 and (epss is None or epss < min_epss):
                continue
            if q:
                hay = " ".join(
                    str(adv.get(k) or "") for k in ("cve_id", "vendor", "product", "title", "description")
                ).lower()
                if q not in hay:
                    continue
            out.append(adv)
        out.sort(
            key=lambda a: (
                1 if a.get("kev") else 0,
                float(a.get("epss") or -1.0),
                str(a.get("date_added") or ""),
                str(a.get("cve_id") or ""),
            ),
            reverse=True,
        )
        return out[:limit]


class IntelService:
    """Combines the shared IntelCache with per-engagement host matching & triage."""

    def __init__(self, cache: IntelCache, engagement_dir: Path) -> None:
        self.cache = cache
        self.triage_path = engagement_dir / "intel_triage.json"
        self._lock = threading.RLock()
        self.triage: dict[str, dict[str, Any]] = {}
        self._load_triage()

    def _load_triage(self) -> None:
        if not self.triage_path.is_file():
            return
        try:
            data = json.loads(self.triage_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if isinstance(data, dict):
            self.triage = {k: v for k, v in data.items() if isinstance(v, dict)}

    def _save_triage(self) -> None:
        _atomic_write_json(self.triage_path, self.triage)

    def set_triage(self, match_id: str, status: str, note: str = "", operator: str = "operator") -> dict[str, Any]:
        status = (status or "").strip().lower()
        if status not in VALID_TRIAGE:
            raise IntelError(f"invalid triage status: {status!r}")
        match_id = (match_id or "").strip()
        if not match_id or len(match_id) > 160:
            raise IntelError("invalid match id")
        record = {
            "match_id": match_id,
            "status": status,
            "note": (note or "").strip()[:500],
            "updated_by": operator,
            "updated_at": _now_iso(),
        }
        with self._lock:
            self.triage[match_id] = record
            self._save_triage()
        return record

    def match_hosts(
        self,
        hosts: dict[str, dict[str, Any]],
        *,
        host_filter: str = "",
        kev_only: bool = False,
        exact_only: bool = False,
        min_epss: float = 0.0,
        include_dismissed: bool = False,
        per_service_product_only_cap: int = 12,
    ) -> dict[str, Any]:
        with self.cache._lock:
            advisories = list(self.cache.advisories.values())
        with self._lock:
            triage_snap = dict(self.triage)

        all_matches: list[dict[str, Any]] = []
        target_host = host_filter.strip()

        for address, host in sorted(hosts.items()):
            if target_host and address != target_host:
                continue
            for sig in _service_signatures(address, host):
                exact_hits: list[dict[str, Any]] = []
                product_hits: list[dict[str, Any]] = []
                for adv in advisories:
                    hit = _match_signature_to_advisory(sig, adv)
                    if not hit:
                        continue
                    confidence, reason = hit
                    match_id = f"{adv['cve_id']}@{sig['asset']}"
                    tr = triage_snap.get(match_id)
                    triage_status = tr.get("status", "unreviewed") if tr else "unreviewed"
                    item = {
                        "id": match_id,
                        "cve_id": adv["cve_id"],
                        "host": address,
                        "asset": sig["asset"],
                        "port": sig["port"],
                        "service": sig["service"],
                        "detected": sig["display"],
                        "confidence": confidence,
                        "reason": reason,
                        "vendor": adv.get("vendor", ""),
                        "product": adv.get("product", ""),
                        "title": adv.get("title", adv["cve_id"]),
                        "description": adv.get("description", ""),
                        "required_action": adv.get("required_action", ""),
                        "date_added": adv.get("date_added", ""),
                        "due_date": adv.get("due_date", ""),
                        "known_ransomware": adv.get("known_ransomware", "Unknown"),
                        "kev": bool(adv.get("kev")),
                        "epss": adv.get("epss"),
                        "epss_percentile": adv.get("epss_percentile"),
                        "cvss": adv.get("cvss"),
                        "fixed_version": adv.get("fixed_version", ""),
                        "references": adv.get("references") or [],
                        "triage": triage_status,
                        "triage_note": tr.get("note", "") if tr else "",
                        "triage_updated_at": tr.get("updated_at") if tr else None,
                    }
                    if confidence == "exact_version":
                        exact_hits.append(item)
                    else:
                        product_hits.append(item)

                product_hits.sort(
                    key=lambda m: (
                        1 if m["triage"] != "unreviewed" else 0,
                        1 if m["kev"] else 0,
                        float(m["epss"] or -1.0),
                        m["date_added"],
                        m["cve_id"],
                    ),
                    reverse=True,
                )
                # Keep all triaged product_only hits plus top N unreviewed to avoid banner noise floods
                kept_product: list[dict[str, Any]] = []
                unreviewed_seen = 0
                for item in product_hits:
                    if item["triage"] != "unreviewed":
                        kept_product.append(item)
                    elif unreviewed_seen < per_service_product_only_cap:
                        kept_product.append(item)
                        unreviewed_seen += 1
                all_matches.extend(exact_hits)
                all_matches.extend(kept_product)

        # Compute summary counts BEFORE applying view filters (for sidebar badge & header KPIs)
        unreviewed_high_signal = sum(
            1
            for m in all_matches
            if m["triage"] == "unreviewed" and (m["confidence"] == "exact_version" or (m["kev"] and (m["epss"] or 0.0) >= 0.5))
        )
        kev_total = sum(1 for m in all_matches if m["kev"] and m["triage"] not in ("patched", "not_applicable"))
        exact_total = sum(1 for m in all_matches if m["confidence"] == "exact_version" and m["triage"] not in ("patched", "not_applicable"))
        dismissed_total = sum(1 for m in all_matches if m["triage"] in ("patched", "not_applicable"))

        filtered: list[dict[str, Any]] = []
        for m in all_matches:
            if not include_dismissed and m["triage"] in ("patched", "not_applicable"):
                continue
            if kev_only and not m["kev"]:
                continue
            if exact_only and m["confidence"] != "exact_version":
                continue
            if min_epss > 0.0 and (m["epss"] is None or m["epss"] < min_epss):
                continue
            filtered.append(m)

        filtered.sort(
            key=lambda m: (
                1 if m["confidence"] == "exact_version" else 0,
                1 if m["kev"] else 0,
                float(m["epss"] or -1.0),
                m["date_added"],
                m["cve_id"],
            ),
            reverse=True,
        )

        return {
            "summary": {
                "total": len(all_matches),
                "visible": len(filtered),
                "kev": kev_total,
                "exact_version": exact_total,
                "unreviewed_high_signal": unreviewed_high_signal,
                "dismissed": dismissed_total,
            },
            "matches": filtered,
        }
