import asyncio
import hashlib
import ipaddress
import json
import os
import ssl
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from turboharness.api.lab_routes import build_lab_router
from turboharness.lab_ludus import LabError, LudusLab, check_config, lab_networks, probe_cert


KEY = "lab-test-secret"
EMPTY_RANGE = {"range_id": "", "name": "", "state": "", "number": None, "vms": [], "testing": False,
               "allowed_ips": [], "allowed_domains": []}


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
            assert await lab.get_range() == EMPTY_RANGE
            assert len(requests) == 1 and b"x-api-key: lab-test-secret" in requests[0]
            monkeypatch.setenv("SSL_CERT_FILE", str(pem))
            lab.configure(url, "", "", None)
            assert await lab.get_range() == EMPTY_RANGE
            assert len(requests) == 2
    asyncio.run(run())
    assert KEY not in caplog.text


def test_config_restart_origin_binding_and_redaction(tmp_path):
    lab = LudusLab(tmp_path, engagement_kind=lambda: "client")
    lab.configure("https://range.example:8080", "JD", "", KEY)
    again = LudusLab(tmp_path, engagement_kind=lambda: "lab")
    assert again.config() == {"base_url": "https://range.example:8080/api/v2", "user_id": "JD",
                              "cert_sha256": "", "range_id": "", "has_api_key": True}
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
     [{"name": "clean", "vmid": 100, "vmname": "vm1", "description": "", "time": 1, "ram": False}]),
])
def test_a_range_without_snapshots_lists_none(tmp_path, body, expected):
    """Ludus answers `{}` for a range that has no snapshots yet: the list is left out. That is an
    empty list, not a broken reply (the Lab tab loads the range and the snapshots together)."""
    lab = LudusLab(tmp_path, engagement_kind=lambda: "lab",
                   transport=httpx.MockTransport(lambda req: httpx.Response(200, json=body)))
    lab.configure("https://range.example", "", "", KEY)
    assert asyncio.run(lab.list_snapshots()) == {"snapshots": expected}


def test_the_running_state_proxmox_calls_current_is_not_offered_as_a_snapshot(tmp_path):
    """As a live Ludus 2.3.11 lists them: one row for each VM and snapshot, and a `current` row for each VM."""
    rows = [{"name": "clean", "vmid": 102, "vmname": "router", "includesRAM": True, "snaptime": 1796671380, "parent": "",
             "description": "GOAD with LAPS active"},
            {"name": "current", "vmid": 102, "vmname": "router", "parent": "clean"},
            {"name": "clean", "vmid": 103, "vmname": "dc01"}, {"name": "current", "vmid": 103, "vmname": "dc01"}]
    lab = LudusLab(tmp_path, engagement_kind=lambda: "lab",
                   transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"snapshots": rows})))
    lab.configure("https://range.example", "", "", KEY)
    assert asyncio.run(lab.list_snapshots()) == {"snapshots": [
        {"name": "clean", "vmid": 102, "vmname": "router", "description": "GOAD with LAPS active",
         "time": 1796671380, "ram": True},
        {"name": "clean", "vmid": 103, "vmname": "dc01", "description": "", "time": None, "ram": False}]}


@pytest.mark.parametrize("body", [{"result": {"snapshots": []}}, {"result": None}, {"snapshots": None, "VMs": []},
                                  {"snapshots": "none"}, {"snapshots": {}},
                                  {"snapshots": [None]}, {"snapshots": [{"vmid": 100}]}, {"snapshots": [{"name": 7}]}])
def test_a_reply_that_is_not_a_snapshot_list_is_still_refused(tmp_path, body):
    lab = LudusLab(tmp_path, engagement_kind=lambda: "lab",
                   transport=httpx.MockTransport(lambda req: httpx.Response(200, json=body)))
    lab.configure("https://range.example", "", "", KEY)
    with pytest.raises(LabError, match="Invalid Ludus snapshot list"):
        asyncio.run(lab.list_snapshots())


# --------------------------------------------------------------------------- one lab for each range

WG = ("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 198.51.100.2/32\n\n"
      "[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 192.0.2.5:51820\n"
      "AllowedIPs = 10.2.0.0/16, 10.3.0.0/16\n")
RANGES = [
    {"rangeID": "GOAD", "rangeNumber": 2, "name": "GOAD full", "numberOfVMs": 3, "testingEnabled": False,
     "rangeState": "SUCCESS", "VMs": None},
    {"rangeID": "exch", "rangeNumber": 3, "name": "Exchange replica", "numberOfVMs": 0, "testingEnabled": True,
     "rangeState": "NEVER DEPLOYED"},
]
VMS = {
    "GOAD": [{"name": "router", "ip": "10.2.10.254", "isRouter": True, "poweredOn": True, "proxmoxID": 100},
             {"name": "dc01", "ip": "10.2.10.10", "osVersion": "Windows", "poweredOn": True, "proxmoxID": 101},
             {"name": "srv", "ip": "10.2.20.11", "poweredOn": False, "proxmoxID": 102},
             {"name": "odd", "ip": "8.8.8.8", "poweredOn": True, "proxmoxID": 103},
             {"name": "other-range", "ip": "10.3.10.5", "poweredOn": True, "proxmoxID": 104},
             {"name": "no-address", "poweredOn": False, "proxmoxID": 105}],
    "exch": None,
}


def ludus(calls, *, ranges=RANGES, fail=()):
    """A Ludus server with two ranges, as the client's own structs describe its replies."""
    def upstream(req):
        path = req.url.path.removeprefix("/api/v2")
        asked = req.url.params.get("rangeID", "")
        calls.append((req.method, path, asked, json.loads(req.content) if req.content else None))
        if path in fail:
            return httpx.Response(500)
        if path == "/range/all":
            return httpx.Response(200, json=ranges)
        if path == "/range":
            row = next(r for r in ranges if r["rangeID"] == (asked or "GOAD"))
            return httpx.Response(200, json={**row, "VMs": VMS.get(row["rangeID"])})
        if path == "/user/wireguard":
            return httpx.Response(200, json={"result": {"wireGuardConfig": WG}})
        return httpx.Response(200, json={} if path == "/snapshots/list" else {"result": "ok"})
    return httpx.MockTransport(upstream)


def a_lab(tmp_path, calls, **kwargs):
    lab = LudusLab(tmp_path, engagement_kind=lambda: "client", transport=ludus(calls, **kwargs.pop("server", {})),
                   **kwargs)
    lab.configure("https://range.example", "", "", KEY)
    return lab


def test_the_ranges_of_the_user_are_listed_with_the_engagement_each_one_belongs_to(tmp_path):
    calls = []
    lab = a_lab(tmp_path, calls)
    listed = asyncio.run(lab.list_ranges())
    assert listed == {"selected": "", "unusable": 0, "ranges": [
        {"range_id": "GOAD", "name": "GOAD full", "state": "SUCCESS", "number": 2, "vm_count": 3,
         "testing": False, "engagement": "lab-goad"},
        {"range_id": "exch", "name": "Exchange replica", "state": "NEVER DEPLOYED", "number": 3, "vm_count": 0,
         "testing": True, "engagement": "lab-exch"},
    ]}
    assert calls == [("GET", "/range/all", "", None)]  # the list is the user's: it names no range


@pytest.mark.parametrize("reply,ranges,unusable", [
    (None, 0, 0), ([], 0, 0), ({}, 0, 0),
    ([{"rangeID": "ok"}, {"rangeID": "../x"}, {"rangeID": 7}, {"name": "no id"}, {"rangeID": "a" * 60}], 1, 4),
])
def test_an_empty_list_is_empty_and_an_id_that_cannot_be_used_is_left_out_and_counted(tmp_path, reply, ranges, unusable):
    listed = asyncio.run(a_lab(tmp_path, [], server={"ranges": reply}).list_ranges())
    assert (len(listed["ranges"]), listed["unusable"]) == (ranges, unusable)


@pytest.mark.parametrize("reply", [{"result": []}, "ranges", [["GOAD"]], [None], 7])
def test_a_reply_that_is_not_a_range_list_is_refused(tmp_path, reply):
    with pytest.raises(LabError, match="Invalid Ludus range list"):
        asyncio.run(a_lab(tmp_path, [], server={"ranges": reply}).list_ranges())


def test_the_selected_range_is_named_in_every_request_about_a_range_and_in_no_other(tmp_path):
    calls = []
    lab = a_lab(tmp_path, calls)
    assert asyncio.run(lab.select_range("exch"))["range_id"] == "exch"
    assert LudusLab(tmp_path, engagement_kind=lambda: "lab").config()["range_id"] == "exch"  # kept on disk
    calls.clear()

    async def use():
        await lab.get_range()
        await lab.list_snapshots()
        await lab.create_snapshot("clean")
        await lab.set_testing(True)
        await lab.set_power(False)
        await lab.get_wireguard()
        await lab.list_ranges()
    asyncio.run(use())
    assert [(path, asked) for _method, path, asked, _body in calls] == [
        ("/range", "exch"), ("/snapshots/list", "exch"), ("/snapshots/create", "exch"), ("/testing/start", "exch"),
        ("/range/poweroff", "exch"), ("/user/wireguard", ""), ("/range/all", "")]
    assert calls[4] == ("PUT", "/range/poweroff", "exch", {"machines": ["all"]})

    # saving the same connection again keeps the selection; another server starts without one
    lab.configure("https://range.example", "JD", "", None)
    assert lab.config()["range_id"] == "exch"
    lab.configure("https://elsewhere.example", "", "", KEY)
    assert lab.config()["range_id"] == ""
    asyncio.run(lab.select_range("GOAD"))
    assert asyncio.run(lab.select_range(""))["range_id"] == ""  # back to the user's default range


@pytest.mark.parametrize("range_id,status", [("nope", 404), ("../GOAD", 422), ("GOAD?x=1", 422), ("a b", 422),
                                             ("", 422), ("a" * 60, 422)])
def test_a_range_the_user_does_not_have_is_neither_selected_nor_switched_to(tmp_path, range_id, status):
    calls, switched = [], []

    async def on_switch(*args):
        switched.append(args)
        return {}
    lab = a_lab(tmp_path, calls, on_switch=on_switch)
    with pytest.raises(LabError) as exc:
        asyncio.run(lab.switch_to(range_id, power_on=True))
    assert exc.value.status == status and not switched and lab.config()["range_id"] == ""
    assert all(path == "/range/all" for _m, path, _r, _b in calls)  # nothing was started, nothing was asked of it
    if range_id:
        with pytest.raises(LabError):
            asyncio.run(lab.select_range(range_id))
        assert lab.config()["range_id"] == ""


def test_requests_to_ludus_go_one_at_a_time_and_a_vm_listed_twice_is_one_vm(tmp_path):
    """A live Ludus 2.3.11 lists VMs twice when two reads of a range arrive together (4 at once
    gave up to 7 rows for 2 VMs). CORVUS does not send two at once, and reads a repeat as one."""
    in_flight, most = 0, 0

    async def upstream(req):
        nonlocal in_flight, most
        in_flight += 1
        most = max(most, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        if req.url.path.endswith("/snapshots/list"):
            return httpx.Response(200, json={})
        vm = {"name": "turbo-router", "ip": "10.1.10.254", "poweredOn": True, "proxmoxID": 108, "isRouter": True}
        other = {"name": "turbo-debian13", "ip": "10.1.10.20", "poweredOn": True, "proxmoxID": 109}
        return httpx.Response(200, json={"rangeID": "turbo", "rangeNumber": 1, "numberOfVMs": 2, "testingEnabled": False,
                                         "VMs": [vm, vm, other, vm, other, {"name": "no-id"}, {"name": "no-id"}]})
    lab = LudusLab(tmp_path, engagement_kind=lambda: "lab", transport=httpx.MockTransport(upstream))
    lab.configure("https://range.example", "", "", KEY)

    async def at_once():
        return await asyncio.gather(lab.get_range(), lab.list_snapshots(), lab.get_range(), lab.get_range("turbo"),
                                    lab.list_snapshots())
    for _ in range(2):  # the second time in a new event loop, as a restarted server would
        results = asyncio.run(at_once())
        assert most == 1
        assert [vm["name"] for vm in results[0]["vms"]] == ["turbo-router", "turbo-debian13", "no-id"]
        assert lab_networks(results[0]) == {"cidrs": ["10.1.10.0/24"], "excluded": ["10.1.10.254/32"], "skipped": []}


def test_a_vm_that_is_off_has_no_address_and_puts_nothing_in_scope(tmp_path):
    """As a live Ludus 2.3.11 answers for a range whose VMs are powered off."""
    off = {"rangeID": "turbo", "rangeNumber": 1, "rangeState": "SUCCESS", "testingEnabled": False, "VMs": [
        {"name": "turbo-router", "ip": "null", "osVersion": "N/A", "poweredOn": False, "proxmoxID": 108, "isRouter": True},
        {"name": "turbo-debian13", "ip": "null", "osVersion": "N/A", "poweredOn": False, "proxmoxID": 109}]}
    lab = LudusLab(tmp_path, engagement_kind=lambda: "lab",
                   transport=httpx.MockTransport(lambda req: httpx.Response(200, json=off)))
    lab.configure("https://range.example", "", "", KEY)
    rng = asyncio.run(lab.get_range())
    assert [(vm["ip"], vm["os"], vm["poweredOn"], vm["router"]) for vm in rng["vms"]] == [
        (None, None, False, True), (None, None, False, False)]
    assert lab_networks(rng) == {"cidrs": [], "excluded": [], "skipped": []}


def test_scope_comes_from_the_networks_of_the_range_and_from_nothing_else():
    rng = {"number": 2, "vms": [{"ip": "10.2.10.254", "router": True}, {"ip": "10.2.10.10"}, {"ip": "10.2.20.11/24"},
                                {"ip": "8.8.8.8"}, {"ip": "10.3.10.5"}, {"ip": "192.168.1.5"}, {"ip": "fe80::1"},
                                {"ip": "not-an-address"}, {"ip": None}, {"ip": ""}, {}]}
    assert lab_networks(rng) == {
        "cidrs": ["10.2.10.0/24", "10.2.20.0/24"], "excluded": ["10.2.10.254/32"],
        "skipped": ["8.8.8.8", "10.3.10.5", "192.168.1.5", "fe80::1", "not-an-address"]}
    # without a usable range number, a private address is the most that is taken
    for number in (None, 0, 256, "2", True):
        loose = lab_networks({"number": number, "vms": [{"ip": "192.168.1.5"}, {"ip": "8.8.8.8"}, {"ip": "127.0.0.1"},
                                                        {"ip": "169.254.1.1"}]})
        assert loose == {"cidrs": ["192.168.1.0/24"], "excluded": [], "skipped": ["8.8.8.8", "127.0.0.1", "169.254.1.1"]}
    assert lab_networks({"number": 2, "vms": None}) == {"cidrs": [], "excluded": [], "skipped": []}


def test_a_switch_powers_on_when_asked_reads_that_range_and_saves_the_selection_last(tmp_path):
    calls, seen = [], []

    async def on_switch(range_id, wg, cidrs, excluded, operator):
        seen.append((range_id, wg, cidrs, excluded, operator, lab.config()["range_id"]))
        return {"ok": True, "engagement": "lab-goad"}
    lab = a_lab(tmp_path, calls, on_switch=on_switch)
    result = asyncio.run(lab.switch_to("GOAD", power_on=True, operator="alex"))
    assert seen == [("GOAD", WG, ["10.2.10.0/24", "10.2.20.0/24"], ["10.2.10.254/32"], "alex", "")]
    assert result == {"ok": True, "engagement": "lab-goad", "range_id": "GOAD", "powered_on": True,
                      "skipped": ["8.8.8.8", "10.3.10.5"]}
    assert [(m, path, asked) for m, path, asked, _b in calls] == [
        ("GET", "/range/all", ""), ("PUT", "/range/poweron", "GOAD"), ("GET", "/range", "GOAD"),
        ("GET", "/user/wireguard", ""), ("GET", "/range/all", "")]
    assert lab.config()["range_id"] == "GOAD"

    # without power_on nothing is started; a range that was never deployed switches with an empty scope
    calls.clear()
    asyncio.run(lab.switch_to("exch"))
    assert not any("power" in path for _m, path, _r, _b in calls)
    assert seen[-1][:4] == ("exch", WG, [], []) and lab.config()["range_id"] == "exch"


@pytest.mark.parametrize("broken", ["/range", "/user/wireguard", "/range/poweron", "callback"])
def test_a_switch_that_fails_part_way_leaves_the_selection_where_it_was(tmp_path, broken):
    async def on_switch(*_args):
        if broken == "callback":
            raise LabError("Engagement lab-exch exists and is not a lab engagement. Nothing was changed.", 409)
        return {"ok": True}
    lab = a_lab(tmp_path, [], on_switch=on_switch, server={"fail": (broken,)})
    asyncio.run(lab.select_range("GOAD"))
    with pytest.raises(LabError):
        asyncio.run(lab.switch_to("exch", power_on=True))
    assert lab.config()["range_id"] == "GOAD"
    with pytest.raises(LabError, match="unavailable"):
        asyncio.run(LudusLab(tmp_path, engagement_kind=lambda: "lab").switch_to("exch"))


def test_switching_labs_from_a_client_engagement_makes_and_activates_one_lab_engagement_for_each_range(
        settings, runner, tmp_path):
    from test_api import sign_in
    from turboharness.api.app import create_app
    from turboharness.mcp_server import build_mcp

    engagements_dir = tmp_path / "engagements"
    for name, kind in (("acme", "client"), ("lab-taken", "client")):
        (engagements_dir / name).mkdir(parents=True)
        (engagements_dir / name / "scope.yaml").write_text(
            f"engagement: {name}\nkind: {kind}\nauthorization:\n  purpose: Internal test of the estate\n"
            "  authorized_by: the client\n  reference: SOW-1\nin_scope:\n  cidrs: ['172.16.5.0/24']\n", encoding="utf-8")
    settings.engagements_dir = engagements_dir
    settings.engagement_dir = engagements_dir / "acme"
    app = create_app(settings, runner=runner)
    calls = []
    taken = {"rangeID": "taken", "rangeNumber": 9, "name": "", "numberOfVMs": 0, "testingEnabled": False}
    app.state.lab.transport = ludus(calls, ranges=[*RANGES, taken])
    client_scope = (engagements_dir / "acme" / "scope.yaml").read_bytes()
    assert not any("lab" in t.name or "ludus" in t.name or "range" in t.name
                   for t in asyncio.run(build_mcp(app.state.harness).list_tools()))

    with TestClient(app, base_url="http://localhost:8787") as client:
        client.harness = app.state.harness
        for method, path in (("get", "/api/lab/ranges"), ("post", "/api/lab/switch"), ("post", "/api/lab/power"),
                             ("post", "/api/lab/ranges/select")):
            assert getattr(client, method)(path).status_code == 401
        sign_in(client)
        headers = {"X-Operator-Token": client.token}
        assert client.post("/api/lab/config", headers=headers, json={
            "base_url": "https://ludus.example:8080", "api_key": KEY, "cert_sha256": "", "user_id": ""}).status_code == 200
        assert [r["engagement"] for r in client.get("/api/lab/ranges", headers=headers).json()["ranges"]] == [
            "lab-goad", "lab-exch", "lab-taken"]

        went = client.post("/api/lab/switch", headers=headers, json={"range_id": "GOAD", "power_on": True})
        assert went.status_code == 200, went.text
        assert went.json() == {
            "ok": True, "engagement": "lab-goad", "created": True, "was_active": "acme", "range_id": "GOAD",
            "powered_on": True, "cidrs": ["10.2.10.0/24", "10.2.20.0/24"], "excluded": ["10.2.10.254/32"],
            "skipped": ["8.8.8.8", "10.3.10.5"], "vpn_file": "vpn/ludus-wg0.conf"}
        active = app.state.harness.config
        assert (active.engagement, active.kind.value) == ("lab-goad", "lab")
        assert list(active.in_scope.cidrs) == ["10.2.10.0/24", "10.2.20.0/24"]
        assert list(active.excluded.cidrs) == ["10.2.10.254/32"]
        assert [(h.name, h.type, h.adapter) for h in active.egress.chain] == [("ludus", "wireguard", "wg0")]
        assert (engagements_dir / "lab-goad" / "vpn" / "ludus-wg0.conf").read_text(encoding="utf-8") == WG
        assert (engagements_dir / "acme" / "scope.yaml").read_bytes() == client_scope  # the client's is untouched
        last = app.state.harness.evidence.read()[-1]
        assert last["kind"] == "lab_switched" and last["payload"]["range_id"] == "GOAD"
        assert last["payload"]["from"] == "acme" and last["operator"] and KEY not in json.dumps(last)
        assert client.get("/api/lab/config", headers=headers).json()["range_id"] == "GOAD"

        # the other lab: its own engagement; going back to the first finds it as it was left
        other = client.post("/api/lab/switch", headers=headers, json={"range_id": "exch"}).json()
        assert (other["engagement"], other["created"], other["was_active"], other["cidrs"]) == (
            "lab-exch", True, "lab-goad", [])
        assert app.state.harness.config.engagement == "lab-exch"
        back = client.post("/api/lab/switch", headers=headers, json={"range_id": "GOAD"}).json()
        assert (back["engagement"], back["created"], back["powered_on"]) == ("lab-goad", False, False)
        assert back["cidrs"] == ["10.2.10.0/24", "10.2.20.0/24"] and back["excluded"] == ["10.2.10.254/32"]
        assert sorted(p.name for p in engagements_dir.iterdir() if p.is_dir()) == [
            "acme", "lab-exch", "lab-goad", "lab-taken"]

        # an engagement of that name that is not a lab is never turned into one
        before = (engagements_dir / "lab-taken" / "scope.yaml").read_bytes()
        refused = client.post("/api/lab/switch", headers=headers, json={"range_id": "taken"})
        assert refused.status_code == 409 and "not a lab engagement" in refused.json()["detail"]
        assert (engagements_dir / "lab-taken" / "scope.yaml").read_bytes() == before
        assert not (engagements_dir / "lab-taken" / "vpn").exists()
        assert app.state.harness.config.engagement == "lab-goad"
        assert client.get("/api/lab/config", headers=headers).json()["range_id"] == "GOAD"

        for body in ({"range_id": "GOAD", "power_on": "yes"}, {"range_id": ""}, {}, {"range_id": "x" * 65}):
            assert client.post("/api/lab/switch", headers=headers, json=body).status_code == 422
        assert client.post("/api/lab/power", headers=headers, json={"on": False}).json() == {"ok": True}
        assert calls[-1] == ("PUT", "/range/poweroff", "GOAD", {"machines": ["all"]})
        assert client.post("/api/lab/power", headers=headers, json={"on": 1}).status_code == 422


# --------------------------------------------------------------------------- building a range

SMALL = ('ludus:\n  - vm_name: "{{ range_id }}-debian13"\n    template: debian-13\n    vlan: 10\n'
         "    ip_last_octet: 20\n    ram_gb: 2\n    cpus: 1\n    linux: true\n")
TWO = SMALL + '  - vm_name: "{{ range_id }}-dc"\n    template: win2022\n    ram_gb: 8\n    cpus: 4\n'
TEMPLATES = [{"name": "debian-13", "built": True, "status": "built", "os": "linux"},
             {"name": "win2022", "built": True, "status": "built", "os": "windows"},
             {"name": "win11", "built": False, "status": "not_built", "os": "windows"}]


class Builder:
    """A Ludus server that takes a config, deploys and snapshots, as the live 2.3.11 answers."""

    def __init__(self, states=("DEPLOYING", "SUCCESS")):
        self.calls, self.config, self.states, self.uploads = [], SMALL, list(states), []
        self.refuse: dict[str, tuple[int, dict]] = {}

    def __call__(self, req):
        path = req.url.path.removeprefix("/api/v2")
        raw_path = req.url.raw_path.decode().split("?")[0].removeprefix("/api/v2")
        asked = req.url.params.get("rangeID", "")
        self.calls.append((req.method, raw_path, asked))
        if (req.method, path) in self.refuse or path in self.refuse:
            code, body = self.refuse.get((req.method, path)) or self.refuse[path]
            return httpx.Response(code, json=body)
        if path == "/range/all":
            return httpx.Response(200, json=RANGES)
        if path == "/range":
            state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
            return httpx.Response(200, json={"rangeID": asked, "rangeNumber": 2, "rangeState": state,
                                             "testingEnabled": False, "VMs": []})
        if path == "/templates" and req.method == "GET":
            return httpx.Response(200, json=TEMPLATES)
        if path == "/blueprints":
            return httpx.Response(200, json=[{"blueprintID": "src/goad", "name": "GOAD", "description": "AD lab"},
                                             {"blueprintID": "../evil", "name": "x"}, {"name": "no id"}])
        if raw_path == "/blueprints/src%2Fgoad/config":
            return httpx.Response(200, json={"result": TWO})
        if raw_path == "/blueprints/src%2Fgoad":
            return httpx.Response(200, json={"id": "src/goad", "roleStatus": [
                {"name": "role.a", "installed": True}, {"name": "role.b", "installed": False}, "junk"]})
        if path == "/range/config/example":
            return httpx.Response(200, json={"result": TWO.replace("win2022", "win11")})
        if path == "/range/config" and req.method == "GET":
            return httpx.Response(200, json={"result": self.config})
        if path == "/range/config" and req.method == "PUT":
            body = req.content
            assert b'name="file"; filename="config.yml"' in body and b'name="force"' in body
            self.uploads.append((asked, body))
            return httpx.Response(200, json={"result": "Your range config has been successfully updated."})
        if path == "/range/logs":
            return httpx.Response(200, json={"result": "TASK [x]\nok\n", "cursor": int(req.url.params["cursor"]) + 2})
        return httpx.Response(200, json={"result": "ok"})


def a_builder(tmp_path, server=None, select="exch"):
    server = server or Builder()
    lab = LudusLab(tmp_path, engagement_kind=lambda: "lab", transport=httpx.MockTransport(server))
    lab.configure("https://range.example", "", "", KEY)
    lab.poll_s = 0.01
    if select:
        asyncio.run(lab.select_range(select))
    server.calls.clear()
    return lab, server


def asks(*args, **kwargs):
    """A config check without the drawing, which has its own tests."""
    result = check_config(*args, **kwargs)
    assert set(result.pop("layout")) == {"router", "vlans", "inter_vlan", "external", "rules"}
    return result


def test_a_config_is_read_for_what_it_asks_of_the_host_without_being_run():
    assert asks(TWO, [{"name": "debian-13", "built": True}, {"name": "win2022", "built": False}]) == {
        "vms": 2, "ram_gb": 10, "cpus": 5, "templates": [
            {"name": "debian-13", "built": True, "known": True}, {"name": "win2022", "built": False, "known": True}]}
    assert check_config(TWO)["templates"][0] == {"name": "debian-13", "built": None, "known": None}
    assert check_config(TWO, [])["templates"][1] == {"name": "win2022", "built": None, "known": False}
    odd = asks("ludus:\n  - {ram_gb: -4, cpus: yes, template: 7}\n  - {ram_gb: 99999}\n  - {ram_gb: 3}\n", [])
    assert odd == {"vms": 3, "ram_gb": 3, "cpus": 0, "templates": []}
    for bad, why in [("", "empty"), ("   \n", "empty"), ("ludus: [", "not valid YAML"), ("- a\n- b\n", "`ludus` list"),
                     ("ludus: {}\n", "`ludus` list"), ("ludus: []\n", "`ludus` list"), ("ludus: [1, 2]\n", "`ludus` list"),
                     ("network: {}\n", "`ludus` list"), ("x" * (256 * 1024 + 1), "KiB"), (None, "empty"),
                     ("!!python/object/apply:os.system ['true']\n", "not valid YAML")]:
        with pytest.raises(LabError, match=why):
            check_config(bad)


def test_the_build_panel_shows_the_selected_range_with_what_its_config_asks_for(tmp_path):
    lab, server = a_builder(tmp_path)
    build = asyncio.run(lab.get_build())
    assert build["range_id"] == "exch" and build["config"] == SMALL and build["deploy"] is None
    layout = build["check"].pop("layout")
    assert build["check"] == {"vms": 1, "ram_gb": 2, "cpus": 1,
                              "templates": [{"name": "debian-13", "built": True, "known": True}]}
    # Drawn for the selected range: its ID in the names, its number in the addresses.
    assert layout["vlans"] == [{"vlan": 10, "vms": [{
        "name": "exch-debian13", "hostname": "", "template": "debian-13", "built": True, "os": "linux", "vlan": 10,
        "ip": "10.3.10.20", "cpus": 1, "ram_gb": 2, "ram_min_gb": None, "domain": None, "roles": []}]}]
    lab._numbers.clear()  # a range whose number has not been read: the address says so
    assert asyncio.run(lab.check(SMALL))["layout"]["vlans"][0]["vms"][0]["ip"] == "10.?.10.20"
    assert [t["name"] for t in build["templates"]] == ["debian-13", "win2022", "win11"]
    assert build["blueprints"] == [{"id": "src/goad", "name": "GOAD", "description": "AD lab"}]  # unusable IDs left out
    assert ("GET", "/range/config", "exch") in server.calls
    server.config = "not: a range config"  # shown as it is, so that it can be edited
    assert asyncio.run(lab.get_build())["check"] is None


def test_a_blueprint_or_the_example_is_read_as_a_starting_point_and_sets_nothing(tmp_path):
    lab, server = a_builder(tmp_path)
    blueprint = asyncio.run(lab.get_source("src/goad"))
    assert blueprint["config"] == TWO and blueprint["check"]["ram_gb"] == 10
    assert blueprint["roles"] == [{"name": "role.a", "installed": True}, {"name": "role.b", "installed": False}]
    assert ("GET", "/blueprints/src%2Fgoad/config", "") in server.calls  # the slash is escaped; no range is named
    example = asyncio.run(lab.get_source("example"))
    assert example["roles"] == [] and example["check"]["templates"][1] == {"name": "win11", "built": False, "known": True}
    assert all(method == "GET" for method, _p, _r in server.calls) and not server.uploads
    for bad in ("", "../x", "a/b/c", "a/../b", "src/goad/config", "a b", "x" * 200, "src%2Fgoad", None):
        with pytest.raises(LabError, match="Unknown config source"):
            asyncio.run(lab.get_source(bad))


def test_a_config_is_set_on_the_selected_range_only_and_not_while_a_template_is_missing(tmp_path):
    lab, server = a_builder(tmp_path)
    done = asyncio.run(lab.set_config(TWO, force=True))
    assert done["range_id"] == "exch" and done["check"]["vms"] == 2 and len(done["sha256"]) == 64
    (asked, body), = server.uploads
    assert asked == "exch" and TWO.encode() in body and b"\r\n\r\ntrue\r\n" in body
    asyncio.run(lab.set_config(SMALL))
    assert b"\r\n\r\nfalse\r\n" in server.uploads[-1][1]

    for config, why in [(TWO.replace("win2022", "win11"), "not built on this Ludus server: win11"),
                        (TWO.replace("win2022", "made-up"), "not built on this Ludus server: made-up"),
                        ("ludus: []\n", "`ludus` list")]:
        with pytest.raises(LabError, match=why):
            asyncio.run(lab.set_config(config))
    assert len(server.uploads) == 2


@pytest.mark.parametrize("action", ["get_build", "set_config", "deploy", "deploy_status", "abort_deploy", "destroy_vms"])
def test_nothing_is_built_or_destroyed_on_the_default_range_by_omission(tmp_path, action):
    lab, server = a_builder(tmp_path, select="")
    args = {"set_config": (SMALL,), "destroy_vms": ("",)}.get(action, ())
    with pytest.raises(LabError, match="Select a range first") as exc:
        asyncio.run(getattr(lab, action)(*args))
    assert exc.value.status == 409 and server.calls == []


def test_a_deploy_is_followed_to_its_end_and_the_snapshot_is_taken_only_after_success(tmp_path):
    def run(states, snapshot):
        lab, server = a_builder(tmp_path / f"{len(states)}{snapshot}{states[-1]}", Builder(states))

        async def go():
            started = await lab.deploy(snapshot=snapshot)
            assert started["state"] == "DEPLOYING" and started["snapshot_state"] == ("waiting" if snapshot else "")
            with pytest.raises(LabError, match="still being followed"):
                await lab.deploy()
            with pytest.raises(LabError, match="still being followed"):
                await lab.destroy_vms("exch")
            await asyncio.wait_for(lab._followers["exch"], 5)
        asyncio.run(go())
        return lab, server

    lab, server = run(["DEPLOYING", "DEPLOYING", "SUCCESS"], "clean")
    record = lab.deploys["exch"]
    assert (record["state"], record["snapshot_state"], record["error"]) == ("SUCCESS", "taken", "")
    assert record["ended"] >= record["started"]
    posts = [(m, p, r) for m, p, r in server.calls if m == "POST"]
    assert posts == [("POST", "/range/deploy", "exch"), ("POST", "/snapshots/create", "exch")]
    assert server.calls.index(posts[1]) == len(server.calls) - 1  # the snapshot is the last thing done

    for end in ("ERROR", "ABORTED"):
        lab, server = run(["DEPLOYING", end], "clean")
        assert (lab.deploys["exch"]["state"], lab.deploys["exch"]["snapshot_state"]) == (end, "not taken")
        assert not any(p == "/snapshots/create" for _m, p, _r in server.calls)

    lab, server = run(["DEPLOYING", "SUCCESS"], "")
    assert lab.deploys["exch"]["snapshot_state"] == "" and not any("snapshots" in p for _m, p, _r in server.calls)


def test_core_lifespan_recovers_a_waiting_snapshot_once(settings, runner):
    from turboharness.api.app import create_app

    server = Builder(["DEPLOYING", "SUCCESS"])

    def application(interval):
        app = create_app(settings, runner=runner)
        app.state.lab.transport = httpx.MockTransport(server)
        app.state.lab.poll_s = interval
        return app

    first = application(3600)
    lab = first.state.lab
    lab.configure("https://range.example", "", "", KEY)
    asyncio.run(lab.select_range("exch"))
    with TestClient(first) as client:
        client.portal.call(lambda: lab.deploy(snapshot="clean"))
        assert lab.deploys["exch"]["snapshot_state"] == "waiting"
    assert lab._followers["exch"].cancelled()
    assert lab._read()["pending_snapshots"]["exch"]["snapshot_state"] == "waiting"

    second = application(0.001)
    restored = second.state.lab
    with TestClient(second) as client:
        client.portal.call(asyncio.wait_for, restored._followers["exch"], 3)
        assert restored.deploys["exch"]["snapshot_state"] == "taken"
    assert "pending_snapshots" not in restored._read()
    third = application(0.001)
    with TestClient(third):
        assert not third.state.lab._followers
    assert [call for call in server.calls if call[0] == "POST"] == [
        ("POST", "/range/deploy", "exch"), ("POST", "/snapshots/create", "exch")]


def test_resaving_the_same_connection_preserves_a_pending_snapshot(tmp_path):
    lab, _ = a_builder(tmp_path)

    async def go():
        lab.poll_s = 3600
        await lab.deploy(snapshot="clean")
        try:
            lab.configure("https://range.example", "", "", KEY)
            assert lab._read()["pending_snapshots"]["exch"]["snapshot"] == "clean"
            assert not lab._followers["exch"].done()
            lab.configure("https://range.example", "", "", KEY + "-replacement")
            assert "pending_snapshots" not in lab._read()
            assert not lab._followers
        finally:
            await lab.stop_followers()
    asyncio.run(go())


def test_snapshot_progress_write_failure_stops_before_remote_request(tmp_path, monkeypatch):
    lab, server = a_builder(tmp_path)
    write = lab._write

    def fail_before_send(data):
        pending = data.get("pending_snapshots", {}).get("exch", {})
        if pending.get("snapshot_state") == "taking":
            raise OSError("disk full")
        write(data)

    async def go():
        monkeypatch.setattr(lab, "_write", fail_before_send)
        await lab.deploy(snapshot="clean")
        await asyncio.wait_for(lab._followers["exch"], 2)
        assert lab.deploys["exch"]["snapshot_state"] == "not taken"
        assert "Could not save" in lab.deploys["exch"]["error"]
        assert "pending_snapshots" not in lab._read()
        assert not any(path == "/snapshots/create" for _, path, _ in server.calls)
    asyncio.run(go())


@pytest.mark.parametrize("end", ["SUCCESS", "ABORTED", "ERROR"])
def test_restart_resumes_only_the_original_range_without_redeploying(tmp_path, end):
    lab, server = a_builder(tmp_path, Builder(["DEPLOYING", end]))

    async def go():
        lab.poll_s = 60
        await lab.deploy(snapshot="clean", tags=["network"])
        await lab.select_range("")
        await lab.stop_followers()
        assert KEY not in lab.path.read_text()
        assert "pending_snapshots" not in lab.config()
        restarted = LudusLab(tmp_path, engagement_kind=lambda: "lab", transport=lab.transport)
        restarted.poll_s = 0.001
        restarted.resume_snapshots()
        restarted.resume_snapshots()
        await asyncio.wait_for(restarted._followers["exch"], 2)
        record = restarted.deploys["exch"]
        assert record["partial"] and record["state"] == end
        assert record["snapshot_state"] == ("taken" if end == "SUCCESS" else "not taken")
        again = LudusLab(tmp_path, engagement_kind=lambda: "lab", transport=lab.transport)
        again.resume_snapshots()
        assert not again._followers
    asyncio.run(go())
    posts = [call for call in server.calls if call[0] == "POST"]
    assert posts == [("POST", "/range/deploy", "exch")] + (
        [("POST", "/snapshots/create", "exch")] if end == "SUCCESS" else [])


@pytest.mark.parametrize("observed", [True, False])
def test_restart_does_not_confuse_an_old_success_with_this_deploy(tmp_path, observed):
    lab, server = a_builder(tmp_path, Builder(["SUCCESS"]))

    async def go():
        await lab.deploy(snapshot="clean")
        await lab.stop_followers()
        data = lab._read()
        item = data["pending_snapshots"]["exch"]
        item["started"] -= 180
        item["seen_running"] = observed
        lab._write(data)
        restarted = LudusLab(tmp_path, engagement_kind=lambda: "lab", transport=lab.transport)
        restarted.poll_s = 0.001
        restarted.resume_snapshots()
        await asyncio.wait_for(restarted._followers["exch"], 2)
        assert (("POST", "/snapshots/create", "exch") in server.calls) == observed
    asyncio.run(go())


def test_restart_does_not_replay_inflight_snapshot(tmp_path, monkeypatch):
    lab, server = a_builder(tmp_path)

    async def go():
        started = asyncio.Event()

        async def interrupted(*args, **kwargs):
            started.set()
            await asyncio.Event().wait()

        monkeypatch.setattr(lab, "create_snapshot", interrupted)
        await lab.deploy(snapshot="clean")
        await asyncio.wait_for(started.wait(), 2)
        await lab.stop_followers()
        restarted = LudusLab(tmp_path, engagement_kind=lambda: "lab", transport=lab.transport)
        restarted.resume_snapshots()
        assert not restarted._followers
        assert restarted.deploys["exch"]["snapshot_state"] == "unknown"
        assert not any(path == "/snapshots/create" for _, path, _ in server.calls)
        await restarted.deploy()
        await restarted.stop_followers()
        assert "pending_snapshots" not in restarted._read()
    asyncio.run(go())


@pytest.mark.parametrize("change", ["connection", "expired", "malformed"])
def test_invalidated_snapshot_requests_never_reach_ludus(tmp_path, change):
    lab, server = a_builder(tmp_path)

    async def go():
        await lab.deploy(snapshot="clean")
        await lab.stop_followers()
        if change == "connection":
            lab.configure("https://other.example", "", "", KEY)
        else:
            data = lab._read()
            item = data["pending_snapshots"]["exch"]
            if change == "expired":
                item["started"] -= 86401
            else:
                item["snapshot"] = "../bad"
            lab._write(data)
        server.calls.clear()
        restarted = LudusLab(tmp_path, engagement_kind=lambda: "lab", transport=lab.transport)
        restarted.resume_snapshots()
        assert not restarted._followers and not server.calls
    asyncio.run(go())


def test_the_state_left_by_the_deploy_before_is_not_taken_for_the_end_of_this_one(tmp_path, monkeypatch):
    """Ludus may still answer SUCCESS (the last deploy) for a moment after a new one was asked for."""
    lab, server = a_builder(tmp_path, Builder(["SUCCESS", "SUCCESS", "DEPLOYING", "ERROR"]))

    async def go():
        await lab.deploy(snapshot="clean")
        await asyncio.wait_for(lab._followers["exch"], 5)
    asyncio.run(go())
    assert (lab.deploys["exch"]["state"], lab.deploys["exch"]["snapshot_state"]) == ("ERROR", "not taken")
    assert not any(p == "/snapshots/create" for _m, p, _r in server.calls)


def test_a_follow_up_that_loses_sight_of_ludus_or_whose_snapshot_fails_says_so(tmp_path):
    server = Builder(["DEPLOYING", "SUCCESS"])
    lab, _ = a_builder(tmp_path / "a", server)

    async def snapshot_fails():
        server.refuse["/snapshots/create"] = (500, {"error": "storage is full"})
        await lab.deploy(snapshot="clean")
        await asyncio.wait_for(lab._followers["exch"], 5)
    asyncio.run(snapshot_fails())
    record = lab.deploys["exch"]
    assert (record["state"], record["snapshot_state"]) == ("SUCCESS", "failed")
    assert 'storage is full' in record["error"] and KEY not in record["error"]

    server = Builder(["DEPLOYING"])
    lab, _ = a_builder(tmp_path / "b", server)

    async def lost():
        await lab.deploy(snapshot="clean")
        server.refuse["/range"] = (502, {})
        await asyncio.wait_for(lab._followers["exch"], 5)
    asyncio.run(lost())
    assert lab.deploys["exch"]["state"] == "UNKNOWN" and lab.deploys["exch"]["snapshot_state"] == "not taken"
    assert "Lost sight" in lab.deploys["exch"]["error"]


def test_a_follow_up_snapshot_that_missed_some_vms_is_not_called_taken(tmp_path):
    lab, server = a_server(tmp_path)
    server.states = ["DEPLOYING", "SUCCESS"]
    server.replies[("POST", "/snapshots/create")] = {"success": [200], "errors": [
        {"vmid": 201, "vmname": "exch-dc", "error": "VM is locked"}]}

    async def go():
        await lab.deploy(snapshot="clean")
        await asyncio.wait_for(lab._followers["exch"], 5)
    asyncio.run(go())
    record = lab.deploys["exch"]
    assert (record["state"], record["snapshot_state"]) == ("SUCCESS", "failed")
    assert "exch-dc: VM is locked" in record["error"]


@pytest.mark.parametrize("name", ["clean setup", "1clean", "a" * 41, "clean;rm", "../x", "clé", "current "])
def test_a_snapshot_name_that_is_not_plain_starts_no_deploy(tmp_path, name):
    lab, server = a_builder(tmp_path)
    with pytest.raises(LabError, match="snapshot name"):
        asyncio.run(lab.deploy(snapshot=name))
    assert server.calls == [] and lab.deploys == {}


def test_a_refused_deploy_is_not_followed_and_ludus_reason_is_shown_as_data(tmp_path):
    server = Builder()
    lab, _ = a_builder(tmp_path, server)
    server.refuse["/range/deploy"] = (409, {"error": "Testing mode is enabled,\n  use --force"})
    with pytest.raises(LabError) as exc:
        asyncio.run(lab.deploy(snapshot="clean"))
    assert str(exc.value) == 'Ludus returned HTTP 409 ("Testing mode is enabled, use --force").'
    assert lab.deploys == {} and lab._followers == {}
    for body in ({"error": f"bad key {KEY}"}, {"error": 'say "hi"'}, {"error": "bell\x07"}, {"error": 7}, {"error": " "},
                 ["error"], {"message": "other"}):
        server.refuse["/range/deploy"] = (500, body)
        with pytest.raises(LabError) as exc:
            asyncio.run(lab.deploy())
        assert str(exc.value) == "Ludus returned HTTP 500."
    server.refuse["/range/deploy"] = (500, {"error": "x" * 900})
    with pytest.raises(LabError) as exc:
        asyncio.run(lab.deploy())
    assert len(str(exc.value)) < 340


def test_the_log_is_read_from_the_cursor_and_a_range_without_one_reads_as_empty(tmp_path):
    server = Builder(["NEVER DEPLOYED"])
    lab, _ = a_builder(tmp_path, server)
    status = asyncio.run(lab.deploy_status(7))
    assert status == {"range_id": "exch", "state": "NEVER DEPLOYED", "vms": 0, "deploy": None,
                      "log": "TASK [x]\nok\n", "cursor": 9}
    assert ("GET", "/range/logs", "exch") in server.calls
    server.refuse["/range/logs"] = (500, {"error": "open /opt/ludus/ranges/exch/ansible.log: no such file or directory"})
    assert asyncio.run(lab.deploy_status(7)) == {**status, "log": "", "cursor": 7}


def test_destroying_takes_the_range_id_again_and_touches_only_that_range(tmp_path):
    lab, server = a_builder(tmp_path)
    for wrong in ("", "GOAD", "EXCH", "exch ", "all"):
        with pytest.raises(LabError, match="does not match"):
            asyncio.run(lab.destroy_vms(wrong))
    assert server.calls == []
    assert asyncio.run(lab.destroy_vms("exch")) == {"ok": True, "range_id": "exch"}
    assert server.calls == [("DELETE", "/range/exch/vms", "exch")]
    assert asyncio.run(lab.abort_deploy()) == {"ok": True, "range_id": "exch"}
    assert server.calls[-1] == ("POST", "/range/abort", "exch")


def test_build_routes_are_the_operators_and_what_changes_a_range_is_recorded_in_a_lab_engagement_only(
        settings, runner, tmp_path):
    from test_api import sign_in
    from turboharness.api.app import create_app
    from turboharness.mcp_server import build_mcp

    engagements_dir = tmp_path / "engagements"
    for name, kind in (("acme", "client"), ("lab-exch", "lab")):
        (engagements_dir / name).mkdir(parents=True)
        (engagements_dir / name / "scope.yaml").write_text(
            f"engagement: {name}\nkind: {kind}\nauthorization:\n  purpose: Internal test of the estate\n"
            "  authorized_by: the owner\n  reference: R-1\nin_scope:\n  cidrs: ['10.3.10.0/24']\n", encoding="utf-8")
    settings.engagements_dir = engagements_dir
    settings.engagement_dir = engagements_dir / "acme"
    app = create_app(settings, runner=runner)
    server = Builder(["DEPLOYING"])
    app.state.lab.transport = httpx.MockTransport(server)
    app.state.lab.poll_s = 3600
    assert not any(word in t.name for t in asyncio.run(build_mcp(app.state.harness).list_tools())
                   for word in ("lab", "ludus", "deploy", "blueprint", "destroy"))
    routes = [("get", "/api/lab/build", None), ("get", "/api/lab/build/source?source=example", None),
              ("post", "/api/lab/build/check", {"config": SMALL}), ("post", "/api/lab/build/config", {"config": SMALL}),
              ("get", "/api/lab/deploy", None), ("post", "/api/lab/deploy", {}), ("post", "/api/lab/deploy/abort", None),
              ("post", "/api/lab/destroy", {"range_id": "exch"})]

    with TestClient(app, base_url="http://localhost:8787") as client:
        client.harness = app.state.harness
        for method, path, body in routes:
            sent = getattr(client, method)(path, json=body) if method == "post" else client.get(path)
            assert sent.status_code == 401, path
        assert server.calls == []
        sign_in(client)
        headers = {"X-Operator-Token": client.token}
        client.post("/api/lab/config", headers=headers, json={
            "base_url": "https://ludus.example:8080", "api_key": KEY, "cert_sha256": "", "user_id": ""})
        assert client.get("/api/lab/build", headers=headers).status_code == 409  # no range selected yet
        assert client.post("/api/lab/ranges/select", headers=headers, json={"range_id": "exch"}).status_code == 200

        def evidence_kinds():
            return [r["kind"] for r in app.state.harness.evidence.read() if r["kind"].startswith("lab_")]

        # in a client engagement the range is built all the same, and nothing of it enters the client's record
        assert client.post("/api/lab/build/config", headers=headers, json={"config": SMALL}).status_code == 200
        assert evidence_kinds() == [] and len(server.uploads) == 1

        assert client.post("/api/engagements/lab-exch/select", headers=headers).status_code == 200
        assert client.get("/api/lab/build", headers=headers).json()["check"]["vms"] == 1
        assert client.get("/api/lab/build/source?source=src/goad", headers=headers).json()["check"]["ram_gb"] == 10
        assert client.post("/api/lab/build/check", headers=headers, json={"config": TWO}).json()["vms"] == 2
        assert client.post("/api/lab/build/config", headers=headers, json={"config": TWO, "force": True}).status_code == 200
        started = client.post("/api/lab/deploy", headers=headers, json={"snapshot": "clean"})
        assert started.status_code == 200 and started.json()["snapshot_state"] == "waiting"
        status = client.get("/api/lab/deploy?cursor=4", headers=headers).json()
        assert (status["state"], status["cursor"], status["deploy"]["snapshot"]) == ("DEPLOYING", 6, "clean")
        assert client.post("/api/lab/deploy", headers=headers, json={}).status_code == 409
        assert client.post("/api/lab/destroy", headers=headers, json={"range_id": "exch"}).status_code == 409
        assert client.post("/api/lab/deploy/abort", headers=headers).status_code == 200
        app.state.lab._followers["exch"].cancel()
        assert client.post("/api/lab/destroy", headers=headers, json={"range_id": "GOAD"}).status_code == 409
        assert client.post("/api/lab/destroy", headers=headers, json={"range_id": "exch"}).status_code == 200
        assert evidence_kinds() == ["lab_config_set", "lab_deploy_started", "lab_deploy_aborted", "lab_vms_destroyed"]
        last = [r for r in app.state.harness.evidence.read() if r["kind"] == "lab_config_set"][-1]
        assert set(last["payload"]) == {"range_id", "sha256", "vms", "ram_gb"} and last["operator"]
        assert "debian" not in json.dumps(last)  # the config itself is not copied into the record

        for path, body in [("/api/lab/build/config", {"config": ""}), ("/api/lab/build/config", {"config": SMALL, "force": 1}),
                           ("/api/lab/deploy", {"snapshot": "x" * 41}), ("/api/lab/destroy", {}),
                           ("/api/lab/build/check", {"config": "x" * 300_001})]:
            assert client.post(path, headers=headers, json=body).status_code == 422
        assert client.get("/api/lab/deploy?cursor=-1", headers=headers).status_code == 422


# --------------------------------------------------------------------------- what the Ludus web page offers


class Server(Builder):
    """The Builder, with the rest of what the Lab tab asks of Ludus. Bodies are kept as sent."""

    def __init__(self, states=("SUCCESS",)):
        super().__init__(states)
        self.bodies: list[tuple[str, str, object]] = []
        self.vms = [{"name": "exch-router", "ip": "10.3.10.254", "poweredOn": True, "proxmoxID": 200, "isRouter": True},
                    {"name": "exch-dc", "ip": "10.3.10.10", "poweredOn": True, "proxmoxID": 201}]
        self.replies: dict[tuple[str, str], object] = {}

    def __call__(self, req):
        path = req.url.path.removeprefix("/api/v2")
        if req.method != "GET" and b"multipart" not in req.headers.get("content-type", "").encode():
            self.bodies.append((req.method, path, json.loads(req.content) if req.content else None))
        if (req.method, path) in self.replies and (req.method, path) not in self.refuse and path not in self.refuse:
            self.calls.append((req.method, path, req.url.params.get("rangeID", "")))
            return httpx.Response(200, json=self.replies[(req.method, path)])
        if path == "/range" and req.method == "GET" and path not in self.refuse:
            self.calls.append(("GET", path, req.url.params.get("rangeID", "")))
            state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
            return httpx.Response(200, json={"rangeID": req.url.params.get("rangeID", ""), "rangeNumber": 3,
                                             "rangeState": state, "testingEnabled": True, "VMs": self.vms,
                                             "allowedIPs": ["1.1.1.1"], "allowedDomains": ["example.com", 7]})
        return super().__call__(req)


def a_server(tmp_path, select="exch"):
    return a_builder(tmp_path, Server(), select)


def test_a_snapshot_is_made_reverted_and_removed_for_the_vms_chosen_and_partial_failure_is_reported(tmp_path):
    lab, server = a_server(tmp_path)
    server.replies[("POST", "/snapshots/create")] = {"success": [200, 201], "errors": None}
    assert asyncio.run(lab.create_snapshot("clean")) == {"ok": True, "done": 2, "errors": []}
    assert server.bodies[-1] == ("POST", "/snapshots/create", {"name": "clean"})  # as before: every VM, Ludus's defaults
    asyncio.run(lab.create_snapshot("pre", [201, 201], description="before the test", include_ram=False))
    assert server.bodies[-1] == ("POST", "/snapshots/create", {
        "name": "pre", "vmids": [201], "description": "before the test", "includeRAM": False})

    server.replies[("POST", "/snapshots/rollback")] = {"success": [201], "errors": [
        {"vmid": 200, "vmname": "exch-router", "error": "snapshot 'pre'\n does not exist"}]}
    partly = asyncio.run(lab.revert_snapshot("pre", [200, 201]))
    assert partly == {"ok": False, "done": 1, "errors": [{"what": "exch-router", "why": "snapshot 'pre' does not exist"}]}
    assert server.bodies[-1] == ("POST", "/snapshots/rollback", {"name": "pre", "vmids": [200, 201]})

    server.replies[("POST", "/snapshots/remove")] = {"success": [201]}
    assert asyncio.run(lab.remove_snapshot("pre", [201]))["done"] == 1
    assert server.bodies[-1] == ("POST", "/snapshots/remove", {"name": "pre", "vmids": [201]})
    assert server.calls[-1] == ("POST", "/snapshots/remove", "exch")

    server.replies[("POST", "/snapshots/remove")] = {"errors": [{"vmid": 201, "vmname": "exch-dc", "error": "locked"}]}
    with pytest.raises(LabError, match="Ludus did not do it: exch-dc: locked"):
        asyncio.run(lab.remove_snapshot("pre"))
    sent = len(server.bodies)
    for vmids in ([], [0], [-1], ["201"], [True], 201, [1] * 129, [10**9]):
        with pytest.raises(LabError, match="VM IDs"):
            asyncio.run(lab.revert_snapshot("pre", vmids))
    for description in ("x" * 301, "two\nlines", 7):
        with pytest.raises(LabError, match="description"):
            asyncio.run(lab.create_snapshot("pre", description=description))
    assert len(server.bodies) == sent


def test_power_and_deploy_can_be_limited_to_vms_tags_and_roles_given_as_plain_names(tmp_path):
    lab, server = a_server(tmp_path)
    asyncio.run(lab.set_power(True, machines=["exch-dc", "exch-dc"]))
    assert server.bodies[-1] == ("PUT", "/range/poweron", {"machines": ["exch-dc"]})
    for machines in ([], ["a b"], ["../x"], ["all;x"], [7], "exch-dc", ["x"] * 65):
        with pytest.raises(LabError):
            asyncio.run(lab.set_power(False, machines=machines))
    assert server.bodies[-1][1] == "/range/poweron"

    server.replies[("GET", "/range/tags")] = {"tags": ["network", "dns-rewrites", "Bad Tag", 7, "user-defined-roles"]}
    assert asyncio.run(lab.get_build())["tags"] == ["dns-rewrites", "network", "user-defined-roles"]

    async def go():
        started = await lab.deploy(tags=["network", "user-defined-roles"], only_roles=["badsectorlabs.ludus_adcs"],
                                   limit=["exch-dc"])
        lab._followers["exch"].cancel()
        return started
    assert asyncio.run(go())["partial"] is True
    assert server.bodies[-1] == ("POST", "/range/deploy", {
        "tags": "network,user-defined-roles", "only_roles": ["badsectorlabs.ludus_adcs"], "limit": "exch-dc",
        "force": False, "verbose": False})
    for bad in ({"tags": ["net work"]}, {"tags": ["a,b"]}, {"tags": ["--force"]}, {"only_roles": ["role;id"]},
                {"only_roles": ["../role"]}, {"limit": ["all:!x"]}, {"limit": ["-e", "x=1"]}, {"tags": "network"}):
        with pytest.raises(LabError):
            asyncio.run(lab.deploy(**bad))
    assert server.bodies[-1][2]["limit"] == "exch-dc"  # none of them was sent


def test_testing_mode_shows_what_it_lets_through_and_takes_names_and_addresses_only(tmp_path):
    lab, server = a_server(tmp_path)
    rng = asyncio.run(lab.get_range())
    assert (rng["testing"], rng["allowed_ips"], rng["allowed_domains"]) == (True, ["1.1.1.1"], ["example.com"])
    server.replies[("POST", "/testing/allow")] = {"allowed": ["example.org", "1.1.1.1"], "errors": [
        {"item": "bad.example", "reason": "could not resolve"}]}
    result = asyncio.run(lab.testing_access(True, domains=["example.org", "bad.example"], ips=["1.1.1.1", "2001:db8::1"]))
    assert result == {"ok": False, "done": 2, "errors": [{"what": "bad.example", "why": "could not resolve"}]}
    assert server.bodies[-1] == ("POST", "/testing/allow", {"domains": ["example.org", "bad.example"],
                                                            "ips": ["1.1.1.1", "2001:db8::1"]})
    server.replies[("POST", "/testing/deny")] = {"denied": ["1.1.1.1"]}
    assert asyncio.run(lab.testing_access(False, ips=["1.1.1.1"])) == {"ok": True, "done": 1, "errors": []}
    sent = len(server.bodies)
    for kwargs in ({}, {"domains": ["http://example.org"]}, {"domains": ["example.org/x"]}, {"domains": ["a b.com"]},
                   {"domains": ["localhost"]}, {"ips": ["1.1.1.1/24"]}, {"ips": ["example.org"]}, {"ips": [7]},
                   {"domains": ["x.com"] * 65}, {"ips": ["1.1.1.1; rm"]}):
        with pytest.raises(LabError):
            asyncio.run(lab.testing_access(True, **kwargs))
    assert len(server.bodies) == sent


def test_one_vm_is_destroyed_only_by_its_name_and_only_in_the_selected_range(tmp_path):
    lab, server = a_server(tmp_path)
    for vmid, name, why in [(201, "exch-router", "not that VM's name"), (201, "", "not that VM's name"),
                            (103, "GOAD-DC01", "no such VM"), ("201", "exch-dc", "no such VM"), (True, "exch-dc", "no such VM")]:
        with pytest.raises(LabError, match=why):
            asyncio.run(lab.destroy_vm(vmid, name))
    assert not any(method == "DELETE" for method, _p, _r in server.calls)
    assert asyncio.run(lab.destroy_vm(201, "exch-dc")) == {"ok": True, "range_id": "exch", "vm": "exch-dc"}
    assert server.calls[-1] == ("DELETE", "/vm/201", "exch")


def test_exports_and_the_logs_of_earlier_deploys_are_read_for_the_selected_range(tmp_path):
    lab, server = a_server(tmp_path)
    server.replies[("GET", "/range/etchosts")] = {"result": "10.3.10.10 exch-dc\n"}
    server.replies[("GET", "/range/ansibleinventory")] = {"result": "[all]\n" + "x" * 300_000}
    assert asyncio.run(lab.export("hosts")) == {"kind": "hosts", "text": "10.3.10.10 exch-dc\n"}
    assert len(asyncio.run(lab.export("inventory"))["text"]) == 256 * 1024
    assert server.calls[-1] == ("GET", "/range/ansibleinventory", "exch")
    for kind in ("", "rdp", "../etchosts", "machine-credentials"):
        with pytest.raises(LabError, match="Unknown export"):
            asyncio.run(lab.export(kind))

    server.replies[("GET", "/range/logs/history")] = [
        {"id": "nq6jl2zlsbutidj", "status": "success", "start": "2026-12-07T16:05:39.988Z", "end": "2026-12-07T16:20:39.614Z"},
        {"id": "../x", "status": "failure"}, {"status": "no id"}, "junk"]
    assert asyncio.run(lab.log_history()) == [{"id": "nq6jl2zlsbutidj", "status": "success",
                                              "start": "2026-12-07T16:05:39.988Z", "end": "2026-12-07T16:20:39.614Z"}]
    server.replies[("GET", "/range/logs/history/nq6jl2zlsbutidj")] = {"id": "nq6jl2zlsbutidj", "result": "PLAY RECAP\n"}
    assert asyncio.run(lab.log_entry("nq6jl2zlsbutidj")) == {"id": "nq6jl2zlsbutidj", "log": "PLAY RECAP\n"}
    for entry in ("", "../x", "a/b", "x" * 41, None):
        with pytest.raises(LabError, match="Unknown log"):
            asyncio.run(lab.log_entry(entry))


def test_the_selected_range_is_saved_as_a_blueprint_under_a_plain_id(tmp_path):
    lab, server = a_server(tmp_path)
    asyncio.run(lab.save_blueprint("exch-2019", "Exchange 2019 on a domain", "one DC, one Exchange"))
    assert server.bodies[-1] == ("POST", "/blueprints/from-range", {
        "blueprintID": "exch-2019", "name": "Exchange 2019 on a domain", "description": "one DC, one Exchange",
        "rangeID": "exch"})
    assert server.calls[-1] == ("POST", "/blueprints/from-range", "")  # the range goes in the body
    sent = len(server.bodies)
    for args in (("Exch", "n"), ("a/b", "n"), ("ok", ""), ("ok", " "), ("ok", "two\nlines"), ("ok", "n", "x" * 301)):
        with pytest.raises(LabError):
            asyncio.run(lab.save_blueprint(*args))
    assert len(server.bodies) == sent


def test_a_range_is_created_under_a_new_id_and_deleted_only_when_empty_and_named_again(tmp_path):
    lab, server = a_server(tmp_path, select="GOAD")
    assert asyncio.run(lab.create_range("exch2019", "Exchange replica", "for the mail tests")) == {"ok": True, "range_id": "exch2019"}
    assert server.bodies[-1] == ("POST", "/ranges/create", {"name": "Exchange replica", "rangeID": "exch2019",
                                                            "description": "for the mail tests"})
    assert server.calls[-1] == ("POST", "/ranges/create", "")
    sent = len(server.bodies)
    for args, why in [(("goad", "x"), "exists already"), (("EXCH", "x"), "exists already"), (("../x", "x"), "Invalid Ludus range ID"),
                      (("a b", "x"), "Invalid Ludus range ID"), (("new", ""), "name"), (("new", "two\nlines"), "printable")]:
        with pytest.raises(LabError, match=why):
            asyncio.run(lab.create_range(*args))
    assert len(server.bodies) == sent

    for args, why in [(("GOAD", "GOAD"), "still has VMs"), (("GOAD", "goad"), "does not match"), (("nope", "nope"), "no such range")]:
        with pytest.raises(LabError, match=why):
            asyncio.run(lab.delete_range(*args))
    assert not any(method == "DELETE" for method, _p, _r in server.calls)
    server.vms = []
    with pytest.raises(LabError, match="still has VMs"):  # the list still counts VMs for it: not deleted on one say-so
        asyncio.run(lab.delete_range("GOAD", "GOAD"))
    assert asyncio.run(lab.delete_range("exch", "exch")) == {"ok": True, "range_id": "exch"}
    assert server.calls[-1] == ("DELETE", "/range", "exch") and lab.config()["range_id"] == "GOAD"
    asyncio.run(lab.select_range("exch"))
    asyncio.run(lab.delete_range("exch", "exch"))
    assert lab.config()["range_id"] == ""  # the selected range is gone: nothing is selected


def test_templates_are_built_by_name_and_roles_installed_by_their_galaxy_name(tmp_path):
    lab, server = a_server(tmp_path)
    assert asyncio.run(lab.build_templates(["win11", "win11"])) == {"ok": True, "templates": ["win11"]}
    assert server.bodies[-1] == ("POST", "/templates", {"templates": ["win11"], "parallel": 1})
    for names, why in [(["made-up"], "no such template on this server: made-up"), ([], "no such template"),
                       (["all"], "no such template"), (["../x"], "Invalid template name"), (["x"] * 17, "Invalid template name")]:
        with pytest.raises(LabError, match=why):
            asyncio.run(lab.build_templates(names))
    assert server.bodies[-1][2] == {"templates": ["win11"], "parallel": 1}
    server.replies[("GET", "/templates/status")] = [{"template": "win11", "user": "turbo"}, {"user": "x"}]
    server.replies[("GET", "/templates/logs")] = {"result": "==> downloading\n", "cursor": 12}
    status = asyncio.run(lab.templates_status(3))
    assert (status["building"], status["log"], status["cursor"], len(status["templates"])) == (["win11"], "==> downloading\n", 12, 3)
    server.replies[("GET", "/templates/status")] = None
    server.refuse["/templates/logs"] = (500, {"error": "no log"})
    assert asyncio.run(lab.templates_status(3)) == {**status, "building": [], "log": "", "cursor": 3}
    assert asyncio.run(lab.abort_templates()) == {"ok": True}

    server.replies[("GET", "/ansible")] = [{"name": "badsectorlabs.ludus_adcs", "version": "1.6.0", "type": "role"},
                                           {"name": "microsoft.ad", "version": "1.8.0", "type": "collection", "global": True},
                                           {"version": "no name"}]
    assert asyncio.run(lab.list_ansible()) == [
        {"name": "badsectorlabs.ludus_adcs", "version": "1.6.0", "type": "role", "global": False},
        {"name": "microsoft.ad", "version": "1.8.0", "type": "collection", "global": True}]
    asyncio.run(lab.change_ansible("role", "aleemladha.ludus_exchange", install=True, version="1.0.2", force=True))
    assert server.bodies[-1] == ("POST", "/ansible/role", {"role": "aleemladha.ludus_exchange", "version": "1.0.2",
                                                           "force": True, "action": "install", "global": False})
    asyncio.run(lab.change_ansible("collection", "community.general", install=False))
    assert server.bodies[-1] == ("POST", "/ansible/collection", {"collection": "community.general", "version": "", "force": False,
                                                                 "action": "remove", "global": False})
    sent = len(server.bodies)
    for kind, name, version in [("role", "https://example.org/role.git", ""), ("role", "norole", ""), ("role", "a.b; id", ""),
                                ("role", "../a.b", ""), ("module", "a.b", ""), ("role", "a.b", "1.0; id"), ("role", "a.b.c.d", ""),
                                ("role", "git+ssh://x/y.z", ""), ("role", "-e.x", "")]:
        with pytest.raises(LabError):
            asyncio.run(lab.change_ansible(kind, name, install=True, version=version))
    assert len(server.bodies) == sent


def test_the_new_routes_are_the_operators_take_strict_bodies_and_keep_a_record_in_a_lab_engagement(settings, runner, tmp_path):
    from test_api import sign_in
    from turboharness.api.app import create_app

    engagements_dir = tmp_path / "engagements"
    (engagements_dir / "lab-exch").mkdir(parents=True)
    (engagements_dir / "lab-exch" / "scope.yaml").write_text(
        "engagement: lab-exch\nkind: lab\nauthorization:\n  purpose: Own lab range for tests\n"
        "  authorized_by: the owner\n  reference: R-1\nin_scope:\n  cidrs: ['10.3.10.0/24']\n", encoding="utf-8")
    settings.engagements_dir = engagements_dir
    settings.engagement_dir = engagements_dir / "lab-exch"
    app = create_app(settings, runner=runner)
    server = Server()
    server.replies.update({("POST", "/snapshots/remove"): {"success": [201]}, ("POST", "/testing/allow"): {"allowed": ["1.1.1.1"]},
                           ("GET", "/range/etchosts"): {"result": "hosts"}, ("GET", "/range/logs/history"): [],
                           ("GET", "/templates/status"): [], ("GET", "/ansible"): []})
    app.state.lab.transport = httpx.MockTransport(server)
    posts = [("/api/lab/snapshots/remove", {"name": "pre", "vmids": [201]}),
             ("/api/lab/power", {"on": True, "machines": ["exch-dc"]}),
             ("/api/lab/testing/access", {"allow": True, "ips": ["1.1.1.1"]}),
             ("/api/lab/vm/destroy", {"vmid": 201, "name": "exch-dc"}),
             ("/api/lab/blueprints/save", {"blueprint_id": "mine", "name": "Mine"}),
             ("/api/lab/ranges/create", {"range_id": "new1", "name": "New"}),
             ("/api/lab/templates/build", {"names": ["win11"]}), ("/api/lab/templates/abort", None),
             ("/api/lab/ansible", {"kind": "role", "name": "a.b", "install": True})]
    gets = ["/api/lab/export?kind=hosts", "/api/lab/logs/history", "/api/lab/logs/history/abc", "/api/lab/templates", "/api/lab/ansible"]

    with TestClient(app, base_url="http://localhost:8787") as client:
        client.harness = app.state.harness
        for path, body in posts:
            assert client.post(path, json=body).status_code == 401, path
        for path in gets:
            assert client.get(path).status_code == 401, path
        assert server.calls == []
        sign_in(client)
        headers = {"X-Operator-Token": client.token}
        client.post("/api/lab/config", headers=headers, json={
            "base_url": "https://ludus.example:8080", "api_key": KEY, "cert_sha256": "", "user_id": ""})
        client.post("/api/lab/ranges/select", headers=headers, json={"range_id": "exch"})
        for path, body in posts:
            done = client.post(path, headers=headers, json=body)
            assert done.status_code == 200, (path, done.text)
        for path in gets:
            assert client.get(path, headers=headers).status_code == 200, path
        kinds = [r["kind"] for r in app.state.harness.evidence.read() if r["kind"].startswith("lab_")]
        assert kinds == ["lab_vm_destroyed", "lab_range_created", "lab_templates_build_started", "lab_ansible_changed"]
        assert client.post("/api/lab/ranges/delete", headers=headers, json={"range_id": "GOAD", "confirm": "GOAD"}).status_code == 409
        for path, body in [("/api/lab/snapshots/remove", {"name": "pre", "vmids": ["201"]}), ("/api/lab/power", {"on": True, "machines": "all"}),
                           ("/api/lab/testing/access", {"allow": "yes", "ips": []}), ("/api/lab/vm/destroy", {"vmid": "201", "name": "x"}),
                           ("/api/lab/ranges/create", {"range_id": "new1"}), ("/api/lab/templates/build", {"names": []}),
                           ("/api/lab/ansible", {"kind": "role", "name": "a.b", "install": "true"}),
                           ("/api/lab/deploy", {"tags": "network"}), ("/api/lab/blueprints/save", {"blueprint_id": "x" * 65, "name": "n"})]:
            assert client.post(path, headers=headers, json=body).status_code == 422, path


# --------------------------------------------------------------------------- the range drawn from its config

RICH = """
ludus:
  - vm_name: "{{ range_id }}-dc01"
    hostname: "{{range_id}}-DC01"
    template: win2022
    vlan: 10
    ip_last_octet: 10
    ram_gb: 8
    ram_min_gb: 4
    cpus: 4
    windows: {sysprep: false}
    domain: {fqdn: corp.example, role: primary-dc}
    roles:
      - badsectorlabs.ludus_adcs
      - name: example.ludus_exchange
        depends_on: [{vm_name: "{{ range_id }}-dc01", role: badsectorlabs.ludus_adcs}]
  - vm_name: "{{ range_id }}-kali"
    template: kali-x64-desktop-template
    vlan: 99
    ip_last_octet: 1
    linux: true
  - vm_name: "{{ range_id }}-web"
    template: debian-13
    vlan: 10
    ip_last_octet: 20
  - vm_name: loose
    template: win11
router:
  vm_name: "{{ range_id }}-router"
  template: debian-13
  cpus: 2
  ram_gb: 2
  ram_min_gb: 1
network:
  inter_vlan_default: reject
  external_default: ACCEPT
  rules:
    - {name: kali to dc smb, vlan_src: 99, vlan_dst: 10, ip_last_octet_dst: 10, protocol: tcp, ports: 445, action: ACCEPT}
    - {name: out, vlan_src: 10, vlan_dst: public, protocol: all, ports: all, action: drop}
    - not a rule
"""


def test_a_config_is_drawn_as_the_range_it_would_build_before_anything_is_deployed():
    layout = check_config(RICH, TEMPLATES, range_id="exch", number=3)["layout"]
    assert [(v["vlan"], [vm["name"] for vm in v["vms"]]) for v in layout["vlans"]] == [
        (10, ["exch-dc01", "exch-web"]), (99, ["exch-kali"]), (None, ["loose"])]
    dc, web = layout["vlans"][0]["vms"]
    assert dc == {"name": "exch-dc01", "hostname": "exch-DC01", "template": "win2022", "built": True, "os": "windows",
                  "vlan": 10, "ip": "10.3.10.10", "cpus": 4, "ram_gb": 8, "ram_min_gb": 4,
                  "domain": {"fqdn": "corp.example", "role": "primary-dc"},
                  "roles": ["badsectorlabs.ludus_adcs", "example.ludus_exchange"]}
    assert (web["os"], web["ip"], web["cpus"], web["domain"], web["roles"]) == ("linux", "10.3.10.20", None, None, [])
    kali, loose = layout["vlans"][1]["vms"][0], layout["vlans"][2]["vms"][0]
    assert (kali["os"], kali["built"], kali["ip"]) == ("kali", None, "10.3.99.1")  # a template the server does not have
    assert (loose["os"], loose["built"], loose["ip"], loose["vlan"]) == ("windows", False, None, None)
    assert layout["router"] == {"name": "exch-router", "hostname": "", "template": "debian-13", "built": True,
                                "cpus": 2, "ram_gb": 2, "ram_min_gb": 1, "roles": []}
    assert (layout["inter_vlan"], layout["external"]) == ("REJECT", "ACCEPT")
    assert layout["rules"] == [
        {"name": "kali to dc smb", "src": "VLAN 99", "dst": "VLAN 10 .10", "protocol": "tcp", "ports": "445", "action": "ACCEPT"},
        {"name": "out", "src": "VLAN 10", "dst": "public", "protocol": "all", "ports": "all", "action": "DROP"}]

    # Before a range is chosen, and without the server's template list: nothing is made up.
    bare = check_config(RICH)["layout"]
    assert bare["vlans"][0]["vms"][0]["name"] == "<range>-dc01" and bare["vlans"][0]["vms"][0]["ip"] == "10.?.10.10"
    assert bare["vlans"][0]["vms"][0]["built"] is None and bare["router"]["built"] is None
    assert check_config(SMALL)["layout"]["router"] is None  # a config that leaves the router to Ludus


def test_a_drawing_shows_a_hostile_config_as_short_plain_text_and_keeps_to_what_is_a_number():
    config = yaml.safe_dump({"ludus": [
        {"vm_name": "x" * 500 + "\x1b[31m", "hostname": ["a"], "template": {"a": 1}, "vlan": True, "ip_last_octet": 999,
         "ram_gb": "8", "cpus": -1, "domain": "corp", "roles": "all", "windows": None},
        {"vm_name": 7, "template": "a\nb\u202e", "vlan": 300, "ip_last_octet": 5, "domain": {"fqdn": 5, "role": ["x"]},
         "roles": [{"name": "ok.role"}, {"nope": 1}, 3, None, "y" * 300]},
    ] + [{"vm_name": f"vm{i}"} for i in range(300)], "router": "none", "network": {"rules": {"a": 1}, "inter_vlan_default": 5}})
    layout = check_config(config, TEMPLATES, range_id="r", number=1)["layout"]
    cards = [vm for group in layout["vlans"] for vm in group["vms"]]
    assert len(cards) == 256 and layout["router"] is None and layout["rules"] == [] and layout["inter_vlan"] == "5"
    first, second = cards[0], cards[1]
    assert first["name"] == "x" * 120 and first["hostname"] == "" and first["template"] == ""
    assert (first["vlan"], first["ip"], first["ram_gb"], first["cpus"], first["domain"], first["roles"]) == (None, None, None, None, None, [])
    assert second["name"] == "7" and second["template"] == "ab" and second["vlan"] is None and second["ip"] is None
    assert second["domain"] == {"fqdn": "5", "role": ""} and second["roles"] == ["ok.role", "3", "y" * 120]
    many = check_config(yaml.safe_dump({"ludus": [{"vm_name": "a", "roles": [f"ns.role{i}" for i in range(90)]}],
                                        "router": {"roles": [f"ns.role{i}" for i in range(90)]}}))["layout"]
    assert len(many["vlans"][0]["vms"][0]["roles"]) == 40 and len(many["router"]["roles"]) == 40
    for card in cards:
        for value in card.values():
            assert not isinstance(value, str) or (value.isprintable() and len(value) <= 120)


def test_a_check_made_while_typing_reuses_the_template_list_and_a_save_always_reads_it_again(tmp_path):
    lab, server = a_server(tmp_path)

    def template_reads():
        return sum(1 for method, path, _r in server.calls if (method, path) == ("GET", "/templates"))
    for _ in range(3):
        assert asyncio.run(lab.check(SMALL))["vms"] == 1
    assert template_reads() == 1 and len(server.calls) == 1  # a check asks Ludus for nothing else
    asyncio.run(lab.set_config(SMALL + "# edited\n"))
    assert template_reads() == 2
    asyncio.run(lab.build_templates(["win11"]))
    before = template_reads()
    asyncio.run(lab.check(SMALL))
    assert template_reads() == before + 1  # a build was started: what was remembered is dropped
    lab.configure("https://other.example:8080", "", "", KEY)
    assert lab._numbers == {} and lab._templates_seen is None
