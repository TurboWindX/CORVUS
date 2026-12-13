import asyncio
import hashlib
import ipaddress
import json
import os
import ssl
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from turboharness.api.lab_routes import build_lab_router
from turboharness.lab_ludus import LabError, LudusLab, probe_cert


KEY = "lab-test-secret"


def test_real_tls_probe_and_authentication_on_same_connection(tmp_path, caplog, monkeypatch):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-ludus")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(47).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    pem, private = tmp_path / "tls.pem", tmp_path / "tls.key"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(pem, private)

    async def run():
        requests = []
        async def serve(reader, writer):
            try:
                headers = await reader.readuntil(b"\r\n\r\n")
                requests.append(headers.lower())
                body = b'{"testingEnabled":false,"VMs":[]}'
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                             str(len(body)).encode() + b"\r\n\r\n" + body)
                await writer.drain()
            except (asyncio.IncompleteReadError, OSError):
                pass
            finally:
                writer.close()

        async with await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_ctx) as server:
            url = f"https://127.0.0.1:{server.sockets[0].getsockname()[1]}"
            inspected = await probe_cert(url)
            assert inspected["subject"] == "CN=test-ludus" and inspected["expires"]
            pin = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
            assert inspected["cert_sha256"] == pin
            lab = LudusLab(tmp_path, engagement_kind=lambda: "lab")
            for wrong in ["", "0" * 64]:
                lab.configure(url, "", wrong, KEY)
                with pytest.raises(LabError, match="certificate trust"):
                    await lab.get_range()
            assert not requests
            lab.configure(url, "", pin, None)
            assert await lab.get_range() == {"vms": [], "testing": False}
            assert len(requests) == 1 and b"x-api-key: lab-test-secret" in requests[0]
            monkeypatch.setenv("SSL_CERT_FILE", str(pem))
            lab.configure(url, "", "", None)
            assert await lab.get_range() == {"vms": [], "testing": False}
            assert len(requests) == 2
    asyncio.run(run())
    assert KEY not in caplog.text


def test_config_restart_origin_binding_and_redaction(tmp_path):
    lab = LudusLab(tmp_path, engagement_kind=lambda: "client")
    lab.configure("https://range.example:8080", "JD", "", KEY)
    again = LudusLab(tmp_path, engagement_kind=lambda: "lab")
    assert again.config() == {"base_url": "https://range.example:8080/api/v2", "user_id": "JD",
                              "cert_sha256": "", "has_api_key": True}
    assert KEY not in (tmp_path / "lab.json").read_text()
    if os.name == "posix":
        assert (tmp_path / "lab.seal").stat().st_mode & 0o777 == 0o600
    for url in ["http://range.example", "https://name:pass@range.example", "https://range.example?key=test"]:
        with pytest.raises(LabError):
            again.configure(url, "", "", KEY)
    with pytest.raises(LabError, match="changing servers"):
        again.configure("https://elsewhere.example", "", "", None)
    with pytest.raises(LabError, match="fingerprint"):
        again.configure("https://range.example:8080", "JD", "bad", None)
    assert lab.config() == again.config()


def test_operator_routes_and_ludus_wire_contract(tmp_path):
    calls = []
    def upstream(req):
        assert req.headers["x-api-key"] == KEY and req.url.params["userID"] == "JD"
        path = req.url.path.removeprefix("/api/v2")
        calls.append((req.method, path, json.loads(req.content) if req.content else None))
        if path == "/range":
            assert req.url.params["details"] == "true"
            return httpx.Response(200, json={"testingEnabled": True, "VMs": [
                {"name": "vm1", "ip": "192.0.2.1", "osVersion": "Linux", "poweredOn": True, "proxmoxID": 100}
            ]})
        if path == "/snapshots/list":
            return httpx.Response(200, json={"snapshots": [{"name": "clean", "vmid": 100, "vmname": "vm1"}]})
        return httpx.Response(201)

    kind = "client"
    lab = LudusLab(tmp_path, engagement_kind=lambda: kind, transport=httpx.MockTransport(upstream))
    app = FastAPI()
    def operator(x_operator_token: str = Header(default="")):
        if x_operator_token != "operator":
            raise HTTPException(401)
    router = build_lab_router(lambda: lab, operator)
    app.include_router(router)
    with TestClient(app) as client:
        for route in router.routes:
            response = client.request(next(iter(route.methods)), route.path)
            assert response.status_code == 401
        client.headers["X-Operator-Token"] = "operator"
        result = client.post("/api/lab/config", json={"base_url": "https://range.example", "api_key": KEY,
                             "cert_sha256": "", "user_id": "JD"})
        assert result.status_code == 200 and KEY not in result.text
        assert client.get("/api/lab/config").json() == result.json()
        assert client.get("/api/lab/range").json()["vms"][0]["os"] == "Linux"
        assert client.get("/api/lab/snapshots").json()["snapshots"][0]["name"] == "clean"
        for path in ("snapshots", "snapshots/revert"):
            assert client.post("/api/lab/" + path, json={"name": "clean"}).is_success
        for enabled in (True, False):
            assert client.post("/api/lab/testing", json={"enabled": enabled}).is_success
        assert calls == [
            ("GET", "/range", None), ("GET", "/snapshots/list", None),
            ("POST", "/snapshots/create", {"name": "clean"}), ("POST", "/snapshots/rollback", {"name": "clean"}),
            ("PUT", "/testing/start", None), ("PUT", "/testing/stop", None),
        ]
        assert client.post("/api/lab/sync").status_code == 409
        kind = "lab"
        assert client.post("/api/lab/sync").status_code == 501
        invalid = client.post("/api/lab/config", json={"api_key": {"bad": KEY}})
        assert invalid.status_code == 422 and KEY not in invalid.text


@pytest.mark.parametrize("code,body", [(301, {}), (401, {"error": KEY}), (200, {"name": KEY}),
                                      (200, {"errors": [{"vmid": 100}]})])
def test_failed_or_partial_requests_do_not_leak_secrets(tmp_path, code, body):
    calls = []
    def upstream(req):
        calls.append(req)
        return httpx.Response(code, json=body, headers={"Location": "https://elsewhere.example"})
    lab = LudusLab(tmp_path, engagement_kind=lambda: "lab", transport=httpx.MockTransport(upstream))
    lab.configure("https://range.example", "", "", KEY)
    with pytest.raises(LabError) as exc:
        asyncio.run(lab.create_snapshot("clean"))
    assert KEY not in str(exc.value) and len(calls) == 1


def test_mounted_lab_router_syncs_lab_engagement_and_has_zero_mcp_surface(settings, runner, tmp_path):
    from turboharness.api.app import create_app
    from turboharness.mcp_server import build_mcp

    engagements_dir = tmp_path / "engagements"
    eng_dir = engagements_dir / "lab-test"
    eng_dir.mkdir(parents=True)
    (eng_dir / "scope.yaml").write_text(
        "engagement: lab-test\n"
        "kind: lab\n"
        "authorization:\n"
        "  purpose: Lab test\n"
        "  authorized_by: operator\n"
        "  reference: own-lab\n"
        "in_scope:\n"
        "  cidrs: ['10.2.10.0/24']\n",
        encoding="utf-8",
    )
    settings.engagements_dir = engagements_dir
    settings.engagement_dir = eng_dir
    app = create_app(settings, runner=runner)

    wg_text = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 198.51.100.2/32\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 192.0.2.5:51820\nAllowedIPs = 10.2.20.0/24\n"

    def upstream(req):
        path = req.url.path.removeprefix("/api/v2")
        if path == "/range":
            return httpx.Response(200, json={"testingEnabled": False, "VMs": [
                {"name": "dc01", "ip": "10.2.20.10", "osVersion": "Windows", "poweredOn": True, "proxmoxID": 101},
                {"name": "srv01", "ip": "10.2.20.11", "osVersion": "Windows", "poweredOn": True, "proxmoxID": 102},
            ]})
        if path == "/user/wireguard":
            return httpx.Response(200, json={"result": {"wireGuardConfig": wg_text}})
        return httpx.Response(404)

    app.state.lab.transport = httpx.MockTransport(upstream)

    # Zero MCP surface for lab/ludus controls
    mcp_names = {t.name for t in asyncio.run(build_mcp(app.state.harness).list_tools())}
    assert not any("lab" in name or "ludus" in name for name in mcp_names)

    from test_api import sign_in

    with TestClient(app, base_url="http://localhost:8787") as client:
        client.harness = app.state.harness
        assert client.get("/api/lab/config").status_code == 401
        sign_in(client)
        headers = {"X-Operator-Token": client.token}
        assert client.post(
            "/api/lab/config",
            headers=headers,
            json={"base_url": "https://ludus.example:8080", "api_key": KEY, "cert_sha256": "", "user_id": ""},
        ).status_code == 200
        synced = client.post("/api/lab/sync", headers=headers)
        assert synced.status_code == 200, synced.text
        body = synced.json()
        assert body["ok"] is True
        assert "10.2.20.0/24" in body["cidrs"]
        assert body["vpn_file"] == "vpn/ludus-wg0.conf"
        assert (eng_dir / "vpn" / "ludus-wg0.conf").read_text(encoding="utf-8") == wg_text
        assert "10.2.20.0/24" in app.state.harness.config.in_scope.cidrs
        assert any(h.name == "ludus" and h.type == "wireguard" for h in app.state.harness.config.egress.chain)


@pytest.mark.parametrize("body,expected", [
    ({}, []),  # what Ludus 2.3.11 sends for a range with no snapshots
    ({"errors": None}, []),
    ({"errors": []}, []),
    ({"snapshots": None, "errors": None}, []),
    ({"snapshots": None}, []),
    ({"snapshots": [], "errors": []}, []),
    ({"snapshots": [{"name": "clean", "vmid": 100, "vmname": "vm1", "snaptime": 1, "parent": ""}], "errors": None},
     [{"name": "clean", "vmid": 100, "vmname": "vm1"}]),
])
def test_a_range_without_snapshots_lists_none(tmp_path, body, expected):
    """Ludus answers `{}` for a range that has no snapshots yet: the list is left out. That is an
    empty list, not a broken reply (the Lab tab loads the range and the snapshots together)."""
    lab = LudusLab(tmp_path, engagement_kind=lambda: "lab",
                   transport=httpx.MockTransport(lambda req: httpx.Response(200, json=body)))
    lab.configure("https://range.example", "", "", KEY)
    assert asyncio.run(lab.list_snapshots()) == {"snapshots": expected}


@pytest.mark.parametrize("body", [{"result": {"snapshots": []}}, {"result": None}, {"snapshots": None, "VMs": []},
                                  {"snapshots": "none"}, {"snapshots": {}},
                                  {"snapshots": [None]}, {"snapshots": [{"vmid": 100}]}, {"snapshots": [{"name": 7}]}])
def test_a_reply_that_is_not_a_snapshot_list_is_still_refused(tmp_path, body):
    lab = LudusLab(tmp_path, engagement_kind=lambda: "lab",
                   transport=httpx.MockTransport(lambda req: httpx.Response(200, json=body)))
    lab.configure("https://range.example", "", "", KEY)
    with pytest.raises(LabError, match="Invalid Ludus snapshot list"):
        asyncio.run(lab.list_snapshots())
