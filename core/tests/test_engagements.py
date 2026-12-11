"""Tests for in-GUI multi-engagement management, VPN uploads, lab reset, and scope lock."""

from __future__ import annotations

from pathlib import Path

import pytest

from test_api import client, sign_in
from turboharness.engagements import EngagementError, EngagementManager, resolve_engagement_dir, seed_engagements_dir


def _with_multi(settings, tmp_path: Path, **extra):
    eng_root = tmp_path / "engagements-store"
    return settings.model_copy(update={"engagements_dir": eng_root, **extra})


def test_seed_create_switch_vpn_upload_and_lab_reset(settings, runner, tmp_path):
    multi = _with_multi(settings, tmp_path)
    c = client(multi, runner)

    # Unauthenticated mutations are refused
    assert c.post("/api/engagements", json={"config": {"engagement": "x"}}).status_code == 401
    assert c.post("/api/engagements/demo-lab/select").status_code == 401
    assert c.post("/api/engagements/demo-lab/vpn", content=b"[Interface]", headers={"X-Filename": "a.conf"}).status_code == 401
    assert c.post("/api/engagements/demo-lab/reset").status_code == 401
    assert c.post("/api/engagements/demo-lab/delete", json={"delete_data": True}).status_code == 401

    sign_in(c)
    headers = {"X-Operator-Token": c.token}

    # Initial seeded engagement matches the default engagement
    initial = c.get("/api/engagements").json()
    assert initial["multi"] is True
    assert initial["writable"] is True
    assert len(initial["engagements"]) == 1
    seeded_name = initial["active"]
    assert resolve_engagement_dir(multi).name == seeded_name

    # Create and activate a GOAD-style engagement with WireGuard hop
    goad_cfg = {
        "engagement": "goad-test",
        "kind": "lab",
        "authorization": {"purpose": "AD lab", "authorized_by": "operator", "reference": "lab", "contact": ""},
        "window": {"not_before": None, "not_after": None},
        "egress": {
            "adapter": "wg0",
            "chain": [{"name": "ludus", "type": "wireguard", "config": "vpn/ludus.conf", "adapter": "wg0", "auth": None}],
        },
        "in_scope": {"cidrs": ["10.2.10.0/24"], "domains": []},
        "excluded": {"cidrs": ["10.2.10.254/32"], "domains": []},
        "auth_dependency": {"cidrs": [], "domains": []},
        "third_party_infra": {"cidrs": [], "domains": []},
    }
    created = c.post("/api/engagements", json={"config": goad_cfg, "create": True, "activate": True}, headers=headers)
    assert created.status_code == 200, created.text
    body = created.json()
    assert body["active"] == "goad-test"
    assert resolve_engagement_dir(multi).name == "goad-test"
    assert c.get("/api/engagement").json()["name"] == "goad-test"

    # Upload a WireGuard profile; secret key is stored on disk but never echoed by API or evidence log
    wg_bytes = b"[Interface]\nPrivateKey = SUPERSECRETKEY123456\nAddress = 10.9.0.2/32\n"
    up = c.post(
        "/api/engagements/goad-test/vpn",
        content=wg_bytes,
        headers={**headers, "X-Filename": "ludus.conf"},
    )
    assert up.status_code == 200, up.text
    assert up.json()["uploaded"]["path"] == "vpn/ludus.conf"
    assert "SUPERSECRETKEY123456" not in up.text
    assert "SUPERSECRETKEY123456" not in str(c.get("/api/engagements").json())
    assert "SUPERSECRETKEY123456" not in str(c.harness.evidence.read())

    # Reject disallowed VPN file extension
    bad_ext = c.post(
        "/api/engagements/goad-test/vpn",
        content=b"echo pwn",
        headers={**headers, "X-Filename": "evil.sh"},
    )
    assert bad_ext.status_code == 400

    # Delete VPN file
    rm = c.post("/api/engagements/goad-test/vpn/delete", json={"filename": "ludus.conf"}, headers=headers)
    assert rm.status_code == 200
    assert rm.json()["detail"]["vpn_files"] == []

    # Archive & reset lab engagement moves old data aside cleanly
    reset = c.post("/api/engagements/goad-test/reset", headers=headers)
    assert reset.status_code == 200, reset.text
    assert reset.json()["reset"]["archived_as"] is not None
    assert (multi.data_dir / reset.json()["reset"]["archived_as"]).is_dir()

    # Switch back to seeded engagement
    sw = c.post(f"/api/engagements/{seeded_name}/select", headers=headers)
    assert sw.status_code == 200
    assert sw.json()["active"] == seeded_name
    assert resolve_engagement_dir(multi).name == seeded_name


def test_client_engagement_cannot_be_reset_and_lock_scope_blocks_writes(settings, runner, tmp_path):
    multi = _with_multi(settings, tmp_path)
    c = client(multi, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}

    client_cfg = {
        "engagement": "acme-prod",
        "kind": "client",
        "egress": {"adapter": "tun0", "chain": []},
        "in_scope": {"cidrs": ["192.168.50.0/24"], "domains": []},
        "excluded": {"cidrs": ["192.168.50.1/32"], "domains": []},
    }
    res = c.post("/api/engagements", json={"config": client_cfg, "create": True, "activate": True}, headers=headers)
    assert res.status_code == 200

    # Client engagements refuse GUI reset
    denied = c.post("/api/engagements/acme-prod/reset", headers=headers)
    assert denied.status_code == 400
    assert "client" in denied.json()["detail"].lower()

    # TH_LOCK_SCOPE=1 disables all in-GUI scope writes
    locked = _with_multi(settings, tmp_path, lock_scope=True)
    seed_engagements_dir(locked)
    mgr = EngagementManager(locked)
    ok, reason = mgr.writable()
    assert ok is False and "TH_LOCK_SCOPE" in reason
    with pytest.raises(EngagementError, match="TH_LOCK_SCOPE"):
        mgr.save_config(client_cfg)


def test_import_yaml_validates_and_activates(settings, runner, tmp_path):
    multi = _with_multi(settings, tmp_path)
    c = client(multi, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}

    raw_yaml = """
engagement: imported-ctf
kind: ctf
egress:
  adapter: 10.10.0.0/16
in_scope:
  cidrs:
    - 10.10.14.0/24
excluded:
  cidrs:
    - 10.10.14.1/32
"""
    imp = c.post("/api/engagements/import", json={"yaml": raw_yaml, "activate": True}, headers=headers)
    assert imp.status_code == 200, imp.text
    assert imp.json()["active"] == "imported-ctf"
    assert imp.json()["detail"]["config"]["kind"] == "ctf"

    # Bad YAML rejected cleanly
    bad = c.post("/api/engagements/import", json={"yaml": "engagement: bad\nin_scope:\n  cidrs: ['not-a-cidr']\n"}, headers=headers)
    assert bad.status_code == 400


def test_delete_engagement_with_data_switches_active_and_protects_last_or_client(settings, runner, tmp_path):
    multi = _with_multi(settings, tmp_path)
    c = client(multi, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    seeded = c.get("/api/engagements").json()["active"]

    # Cannot delete the only remaining engagement
    only = c.post(f"/api/engagements/{seeded}/delete", json={"delete_data": True}, headers=headers)
    assert only.status_code == 400
    assert "only engagement" in only.json()["detail"].lower()

    # Create a lab engagement and a client engagement
    lab_cfg = {
        "engagement": "temp-lab",
        "kind": "lab",
        "egress": {"adapter": "10.213.77.0/24", "chain": []},
        "in_scope": {"cidrs": ["10.213.77.0/24"], "domains": []},
    }
    client_cfg = {
        "engagement": "client-one",
        "kind": "client",
        "egress": {"adapter": "tun0", "chain": []},
        "in_scope": {"cidrs": ["10.50.0.0/24"], "domains": []},
    }
    assert c.post("/api/engagements", json={"config": lab_cfg, "create": True, "activate": True}, headers=headers).status_code == 200
    assert c.post("/api/engagements", json={"config": client_cfg, "create": True, "activate": False}, headers=headers).status_code == 200

    # Seed some data file inside temp-lab and client-one
    (multi.data_dir / "temp-lab" / "extra.txt").write_text("hi", encoding="utf-8")
    (multi.data_dir / "client-one").mkdir(parents=True, exist_ok=True)
    (multi.data_dir / "client-one" / "marker.txt").write_text("client evidence\n", encoding="utf-8")

    # Deleting the active lab engagement with delete_data=True removes config + data and switches active
    deleted = c.post("/api/engagements/temp-lab/delete", json={"delete_data": True}, headers=headers)
    assert deleted.status_code == 200, deleted.text
    d = deleted.json()["deleted"]
    assert d["deleted"] == "temp-lab"
    assert d["data_deleted"] is True
    assert d["was_active"] is True
    assert d["switched_to"] in (seeded, "client-one")
    assert not (multi.engagements_dir / "temp-lab").exists()
    assert not (multi.data_dir / "temp-lab").exists()

    # Refuses delete_data=True on a client engagement; allows config-only delete while preserving data
    refused = c.post("/api/engagements/client-one/delete", json={"delete_data": True}, headers=headers)
    assert refused.status_code == 400
    assert "client" in refused.json()["detail"].lower()

    cfg_only = c.post("/api/engagements/client-one/delete", json={"delete_data": False}, headers=headers)
    assert cfg_only.status_code == 200
    assert cfg_only.json()["deleted"]["data_deleted"] is False
    assert not (multi.engagements_dir / "client-one").exists()
    assert (multi.data_dir / "client-one" / "marker.txt").is_file()
