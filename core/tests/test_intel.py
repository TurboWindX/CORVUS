from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from turboharness.intel import CISA_KEV_URL, FIRST_EPSS_URL, IntelCache, IntelError, IntelService


SAMPLE_KEV = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.10",
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-41773",
            "vendorProject": "Apache",
            "product": "HTTP Server",
            "vulnerabilityName": "Apache HTTP Server 2.4.49 Path Traversal",
            "dateAdded": "2021-11-03",
            "shortDescription": "Path traversal in Apache HTTP Server 2.4.49.",
            "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2021-11-17",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "https://httpd.apache.org/security/vulnerabilities_24.html",
            "cwes": ["CWE-22"],
        },
        {
            "cveID": "CVE-2023-23397",
            "vendorProject": "Microsoft",
            "product": "SQL Server",
            "vulnerabilityName": "Microsoft SQL Server 2019 Elevation of Privilege",
            "dateAdded": "2023-03-14",
            "shortDescription": "Affects Microsoft SQL Server 2019 builds prior to CU20.",
            "requiredAction": "Apply cumulative update.",
            "dueDate": "2023-04-04",
            "knownRansomwareCampaignUse": "Known",
            "notes": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-23397",
            "cwes": ["CWE-269"],
        },
        {
            "cveID": "CVE-2022-21907",
            "vendorProject": "Microsoft",
            "product": "HTTP Protocol Stack",
            "vulnerabilityName": "Microsoft HTTP Protocol Stack RCE",
            "dateAdded": "2022-05-24",
            "shortDescription": "Remote code execution in Windows HTTP.sys.",
            "requiredAction": "Apply Microsoft patches.",
            "dueDate": "2022-06-14",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "",
            "cwes": [],
        },
    ],
}

SAMPLE_EPSS = {
    "status": "OK",
    "data": [
        {"cve": "CVE-2021-41773", "epss": "0.97421", "percentile": "0.9994"},
        {"cve": "CVE-2023-23397", "epss": "0.84210", "percentile": "0.9910"},
        {"cve": "CVE-2022-21907", "epss": "0.18500", "percentile": "0.8600"},
    ],
}


def test_sync_online_and_search(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == CISA_KEV_URL:
            return httpx.Response(200, json=SAMPLE_KEV)
        if url.startswith(FIRST_EPSS_URL):
            return httpx.Response(200, json=SAMPLE_EPSS)
        return httpx.Response(404)

    cache = IntelCache(tmp_path / "intel")
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        status = cache.sync_online(client=client)

    assert status["total_advisories"] == 3
    assert status["kev_count"] == 3
    assert status["epss_enriched"] == 3
    assert status["feeds"]["cisa_kev"]["status"] == "ok"
    assert status["feeds"]["first_epss"]["status"] == "ok"

    # Reload from disk and verify persistence
    reloaded = IntelCache(tmp_path / "intel")
    assert reloaded.status()["total_advisories"] == 3

    results = reloaded.search("apache", kev_only=True, min_epss=0.9)
    assert [r["cve_id"] for r in results] == ["CVE-2021-41773"]
    assert results[0]["epss"] == pytest.approx(0.97421)


def test_import_bundle_and_errors(tmp_path: Path) -> None:
    cache = IntelCache(tmp_path / "intel")
    with pytest.raises(IntelError):
        cache.import_bundle("{not valid json")
    with pytest.raises(IntelError):
        cache.import_bundle(json.dumps({"hello": "world"}))

    custom = [
        {
            "cve_id": "CVE-2024-99999",
            "vendor": "OpenBSD",
            "product": "OpenSSH",
            "title": "OpenSSH 8.9p1 test advisory",
            "description": "Test advisory for OpenSSH 8.9p1.",
            "kev": False,
            "epss": 0.65,
            "cvss": 8.1,
            "fixed_version": "9.8p1",
        }
    ]
    res = cache.import_bundle(json.dumps(custom))
    assert res["imported"] == 1
    assert res["total_advisories"] == 1
    assert cache.search("openssh")[0]["fixed_version"] == "9.8p1"


def test_match_hosts_confidence_and_triage(tmp_path: Path) -> None:
    cache = IntelCache(tmp_path / "intel")
    cache.import_bundle(json.dumps(SAMPLE_KEV))

    hosts = {
        "10.2.10.12": {
            "address": "10.2.10.12",
            "ports": {
                "1433/tcp": {
                    "port": 1433,
                    "state": "open",
                    "service": "ms-sql-s",
                    "product": "Microsoft SQL Server 2019",
                    "version": "15.00.2000",
                    "cpe": ["cpe:/a:microsoft:sql_server:2019"],
                },
                "5985/tcp": {
                    "port": 5985,
                    "state": "open",
                    "service": "wsman",
                    "product": "Microsoft HTTPAPI httpd",
                    "version": "2.0",
                },
            },
        },
        "10.2.10.20": {
            "address": "10.2.10.20",
            "ports": {
                "80/tcp": {
                    "port": 80,
                    "state": "open",
                    "service": "http",
                    "product": "Apache httpd",
                    "version": "2.4.49",
                    "cpe": ["cpe:/a:apache:http_server:2.4.49"],
                },
            },
        },
    }

    svc = IntelService(cache, tmp_path / "eng")
    matched = svc.match_hosts(hosts)
    by_id = {m["id"]: m for m in matched["matches"]}

    assert "CVE-2023-23397@10.2.10.12:1433/tcp" in by_id
    assert by_id["CVE-2023-23397@10.2.10.12:1433/tcp"]["confidence"] == "exact_version"

    assert "CVE-2022-21907@10.2.10.12:5985/tcp" in by_id
    assert by_id["CVE-2022-21907@10.2.10.12:5985/tcp"]["confidence"] == "product_only"

    assert "CVE-2021-41773@10.2.10.20:80/tcp" in by_id
    assert by_id["CVE-2021-41773@10.2.10.20:80/tcp"]["confidence"] == "exact_version"

    # Triage one as patched and ensure it hides by default unless include_dismissed=True
    svc.set_triage("CVE-2023-23397@10.2.10.12:1433/tcp", "patched", note="CU25 confirmed")
    after = svc.match_hosts(hosts)
    assert "CVE-2023-23397@10.2.10.12:1433/tcp" not in {m["id"] for m in after["matches"]}
    assert after["summary"]["dismissed"] == 1

    with_dismissed = svc.match_hosts(hosts, include_dismissed=True, host_filter="10.2.10.12")
    patched_row = next(m for m in with_dismissed["matches"] if m["id"] == "CVE-2023-23397@10.2.10.12:1433/tcp")
    assert patched_row["triage"] == "patched"
    assert patched_row["triage_note"] == "CU25 confirmed"
