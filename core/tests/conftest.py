from __future__ import annotations

import asyncio
import hashlib
import io
import ipaddress
import json
import zipfile
from pathlib import Path

import pytest

import turboharness.runner as _runner_module
from turboharness import lockout
from turboharness.settings import Settings
from turboharness.tools import cracker, ldap_enum
from turboharness.tools.nmap import NmapMode, NmapRequest


def bloodhound_zip() -> bytes:
    """A minimal SharpHound-format zip, as bloodhound-ce-python would drop it."""
    docs = {
        "20261207_users.json": {"meta": {"type": "users"}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1-1-1-1105",
             "Properties": {"name": "ALICE@CORP.EXAMPLE", "samaccountname": "alice", "domain": "CORP.EXAMPLE"}}]},
        "20261207_computers.json": {"meta": {"type": "computers"}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1-1-1-1001",
             "Properties": {"name": "DC01.CORP.EXAMPLE", "samaccountname": "DC01$"}, "IsDC": True}]},
        "20261207_domains.json": {"meta": {"type": "domains"}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1-1-1", "Properties": {"name": "CORP.EXAMPLE"}}]},
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, obj in docs.items():
            z.writestr(name, json.dumps(obj))
    return buf.getvalue()

DEMO_SCOPE = Path(__file__).resolve().parents[2] / "engagements" / "demo" / "scope.yaml"


def nmap_xml(hosts: list[dict]) -> str:
    """Build nmap-style XML. hosts: [{"addr": "...", "ports": {80: ("http", "nginx", "1.27")}}]"""
    out = ['<?xml version="1.0"?>', '<nmaprun scanner="nmap" args="nmap test">']
    for host in hosts:
        out.append(f'<host><status state="{host.get("state", "up")}"/>')
        out.append(f'<address addr="{host["addr"]}" addrtype="ipv4"/>')
        out.append("<ports>")
        for port, (name, product, version) in host.get("ports", {}).items():
            out.append(
                f'<port protocol="tcp" portid="{port}"><state state="open"/>'
                f'<service name="{name}" product="{product}" version="{version}"/></port>'
            )
        out.append("</ports></host>")
    out.append(f'<runstats><finished summary="{len(hosts)} hosts"/></runstats></nmaprun>')
    return "".join(out)


class _Held:
    """A file the fake runner holds, as the engine takes one: its size and digest, and its bytes
    as chunks (the runner client's RunnerFile is the real thing)."""

    def __init__(self, data: bytes) -> None:
        self.data, self.size, self.sha256 = data, len(data), hashlib.sha256(data).hexdigest()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc) -> bool:
        return False

    @property
    def chunks(self):
        return iter([self.data])


class FakeRunner:
    """Stands in for the runner container; answers like a small lab network."""

    LAB = {
        "10.213.77.10": {80: ("http", "nginx", "1.27.3")},
        "10.213.77.11": {6379: ("redis", "Redis key-value store", "7.4")},
        "10.213.77.12": {},
    }

    def __init__(self) -> None:
        self.pulls: list = []          # pullfile: the requests it was asked
        self.pulled: dict = {}         # (job id, file id) -> the bytes a fake pull took
        self.requests: list[NmapRequest] = []
        self.collections: list = []
        self.enums: list = []
        self.certipies: list = []
        self.certipy_escs: list = []
        self.certipy_adwrites: list = []
        self.kerberoasts: list = []
        self.sprays: list = []
        self.gpps: list = []
        self.spiders: list = []
        self.dcsyncs: list = []
        self.ldap_enums: list = []
        self.remote_execs: list = []
        self.delegations: list = []
        self.addcomputers: list = []
        self.standalone_coerces: list = []       # coercions run as plans of their own (not the relay's)
        # Responder sessions: what the fake runner says a poll sees, and what a stop hands back
        self.responder_payloads: dict[str, dict] = {}
        self.responder_live: dict[str, dict] = {}
        self.krb_starts: list = []               # krbrelayx listener requests (the key request model)
        self.webs: list = []                     # web inspection requests
        self.plugins: list = []                  # plugin requests
        self.plugin_result: dict | None = None   # what the next plugin job answers, when a test sets it
        self.cert_auths: list = []
        self.mssqls: list = []
        self.gettgts: list = []
        self.nxc_reads: list = []
        self.shadowcreds: list = []
        self.dacls: list = []
        self.lsass_dumps: list = []
        self.dpapi_dumps: list = []
        self.ticketers: list = []
        self.trust_abuses: list = []
        self.nopacs: list = []
        self.zerologons: list = []
        self.secretsdumps: list = []
        self.cracks: list = []
        self.resolves: list = []
        self.filereads: list = []
        self.snaffles: list = []
        self.crack_seen: list = []     # every state handed to a crack plan's live hook, in order
        self.crack_finds = True        # False: the wordlist runs out with nothing found
        self.relay_specs: dict = {}   # runner_sid -> the RelayStartSpec it was started with
        self.coerces: list = []
        self.collection_zip: bytes = bloodhound_zip()
        self.cancelled = 0

    async def run_collection(self, request) -> bytes:
        self.collections.append(request)
        return self.collection_zip

    async def run_kerberoast(self, request) -> list:
        self.kerberoasts.append(request)
        return [
            {"account": "svc_sql", "realm": "CORP.LOCAL",
             "hash": "$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/db*$aa11$bb22ccdd"},
        ]

    async def run_dcsync(self, request) -> list:
        self.dcsyncs.append(request)
        return [
            {"account": "Administrator", "realm": "corp.example",
             "nt_hash": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"},
            {"account": "krbtgt", "realm": "corp.example",
             "nt_hash": "deadbeefdeadbeefdeadbeefdeadbeef"},
            {"account": "svc_sql", "realm": "corp.example",
             "nt_hash": "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"},
        ]

    async def run_spider(self, request) -> list:
        self.spiders.append(request)
        return [
            {"host": "10.213.77.10", "share": "Users$", "path": "admin/vault.kdbx",
             "size": "2.0 KB", "severity": "high", "label": "ext:kdbx"},
            {"host": "10.213.77.10", "share": "NETLOGON", "path": "logon.bat",
             "size": "1.0 KB", "severity": "medium", "label": "ext:bat"},
        ]

    async def run_gpp(self, request) -> list:
        self.gpps.append(request)
        return [
            {"account": "svc_legacy", "password": "G3nericL0cal!", "realm": "corp.example",
             "source": "gpp_password"},
        ]

    async def run_spray(self, request) -> list:
        # the runner's lockout guard is not modelled here (it lives in the real run_spray and is
        # tested against the runner app directly); the engine only sees the accounts that hit.
        self.sprays.append(request)
        return ["svc_web"]

    async def run_certipy(self, request) -> list:
        self.certipies.append(request)
        return [
            {"kind": "template", "name": "UserAuth", "escs": ["ESC1"]},
            {"kind": "ca", "name": "CORP-CA", "escs": ["ESC8"]},
        ]

    FAKE_ESC_NT = "cc33cc33cc33cc33cc33cc33cc33cc33"  # the NT hash certipy auth "recovers"

    async def run_certipy_esc(self, request) -> dict:
        self.certipy_escs.append(request)
        # ESC3: the authenticated identity is the victim we enrolled on behalf of, not the agent login.
        who = request.on_behalf_of if request.is_esc3() else (request.upn or f"{request.username}@{request.domain}")
        esc = {"minted": True, "authenticated": False, "pfx_b64": self.FAKE_PFX_B64,
               "pfx_name": "minted.pfx", "nt_hash": None, "lm_hash": None, "upn": who}
        if request.authenticate:
            esc.update(authenticated=True, nt_hash=self.FAKE_ESC_NT, lm_hash="a" * 32)
        return esc

    # AD-write ESC (ESC4/7/9/10): one job does setup -> mint -> auto-revert. The fake reproduces the
    # result shape the runner returns, including the ChangeRecord and the revert state. revert_ok=False
    # lets a test exercise the loud revert-failed path; mints follows the real request.mints().
    FAKE_ORIG_UPN = "host/attacker.corp.example"

    def _set_adwrite_revert(self, ok: bool) -> None:
        self._adwrite_revert_ok = ok

    async def run_certipy_adwrite(self, request) -> dict:
        self.certipy_adwrites.append(request)
        revert_ok = getattr(self, "_adwrite_revert_ok", True)
        mints = request.mints()
        v = request.variant.value
        who = request.victim_upn or request.upn or f"{request.username}@{request.domain}"
        change = {"kind": {"esc4": "template_overwrite", "esc7": "ca_right"}.get(v, "account_upn_swap"),
                  "object": request.target_account or request.esc7_template or request.template or request.ca,
                  "value": v, "revert_hint": "certipy ... (masked)", "reverted": revert_ok}
        result = {
            "variant": v, "setup_ok": True, "setup_detail": f"{v} write applied",
            "minted": mints, "authenticated": mints, "pfx_b64": self.FAKE_PFX_B64 if mints else None,
            "pfx_name": "minted.pfx" if mints else None,
            "nt_hash": self.FAKE_ESC_NT if mints else None, "lm_hash": "a" * 32 if mints else None,
            "upn": who if mints else None,
            "original_upn": self.FAKE_ORIG_UPN if v in ("esc9", "esc10", "esc16") else None,
            "reverted": revert_ok, "revert_detail": "restore applied" if revert_ok else "",
            "revert_failed": not revert_ok,
            "manual_revert": None if revert_ok else "certipy ... -p ******** (masked manual revert)",
            "change": change,
        }
        return result

    # -- Tier-A acting tools. Each returns the result-dict shape its runner builds, with DISTINCTIVE
    # secrets so leak tests can assert none reach evidence/state while the metadata (counts, names,
    # ChangeRecords) does. The *_revert_ok toggles drive the loud revert-failed path. ---------------
    FAKE_LAPS_PW = "LAPS-Pw-9900"                                   # a recovered LAPS password
    FAKE_MACHINE = "DESKTOP-ABCD1234$"                              # a machine account a plan created
    FAKE_MACHINE_PW = "Xk9_pQ2rS7tUvW3z"                            # and its generated password
    GMSA_NT = "209c6174da490caeb422f3fa5a7b6f8c"                   # a gMSA account's NT hash
    GMSA_AES256 = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f"
    # what `nxc ldap --gmsa` prints for two managed accounts, one the login cannot read
    GMSA_OUT = (
        "LDAP        10.213.77.10 389 DC01    Getting GMSA Passwords\n"
        "LDAP        10.213.77.10 389 DC01    Account: SVC_WEB$             NTLM: 209c6174da490caeb422f3fa5a7b6f8c    PrincipalsAllowedToReadPassword: ['jdoe', 'svc_sql']\n"
        "LDAP        10.213.77.10 389 DC01    Account: SVC_WEB$             aes128-cts-hmac-sha1-96: d9d2c1e8b5f4a7a3c6d1e0f9a8b7c6d5\n"
        "LDAP        10.213.77.10 389 DC01    Account: SVC_WEB$             aes256-cts-hmac-sha1-96: f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f\n"
        "LDAP        10.213.77.10 389 DC01    Account: SVC_LOCKED$          NTLM: <no read permissions>              PrincipalsAllowedToReadPassword: ['bob']\n"
    )
    FAKE_DACL_TGS = "$krb5tgs$23$*svc_x$CORP.LOCAL$cifs/svc_x*$aa11$bb22ccdd"  # a targeted-roast hash
    FAKE_CCACHE_B64 = "RkFLRS1DQ0FDSEUtZG8tbm90LWxvZw=="            # base64("FAKE-CCACHE-do-not-log")
    FAKE_SC_DEVICE = "11111111-2222-3333-4444-555555555555"         # the added KeyCredential DeviceID
    FAKE_LSASS_NT = "dd44dd44dd44dd44dd44dd44dd44dd44"              # an NT hash out of an LSASS dump
    FAKE_LSASS_PW = "Lsass-Plain-7788"                              # a plaintext out of an LSASS dump
    FAKE_DPAPI_MK = "$DPAPImk$2*1*S-1-5-21-DPAPI*aes256*sha512*8000*mkguid*aa11bb22"  # crackable masterkey
    FAKE_DPAPI_CRED = "Dpapi-Cred-3344"                             # a DPAPI-decrypted secret
    FAKE_TICKETER_CCACHE_B64 = "RkFLRS1USUNLRVQtQ0NBQ0hF"          # base64("FAKE-TICKET-CCACHE")
    FAKE_TRUST_NT = "ee55ee55ee55ee55ee55ee55ee55ee55"              # trust abuse dumped NT hash
    FAKE_SECRETS_NT = "66776677667766776677667766776677"              # a local account's NT hash out of the SAM
    FAKE_SECRETS_DCC2 = "$DCC2$10240#689520079#6895b08e3a9c81f6d1c2b3a4d5e6f708"  # a cached domain logon
    FAKE_SECRETS_DPAPI = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"  # dpapi_machinekey
    FAKE_SECRETS_PW = "Svc-AutoLogon-99"                              # an LSA secret (DefaultPassword)

    def _set_deleg_revert(self, ok: bool) -> None:
        self._deleg_revert_ok = ok

    def _set_sc_revert(self, ok: bool) -> None:
        self._sc_revert_ok = ok

    def _set_dacl_revert(self, ok: bool) -> None:
        self._dacl_revert_ok = ok

    async def run_ldap_enum(self, request) -> dict:
        self.ldap_enums.append(request)
        m = request.module.value
        if m == "laps":
            return {"module": "laps", "metadata": {"computers": ["WS01$"], "count": 1},
                    "secrets": [{"kind": "laps", "computer": "WS01$", "user": "Administrator",
                                 "password": self.FAKE_LAPS_PW}]}
        if m == "gmsa":   # the real parser on NetExec's line shapes
            return ldap_enum.parse_gmsa(self.GMSA_OUT)
        if m in ("get-desc-users", "user-desc"):
            return {"module": m, "metadata": {"users": ["svc_old"], "count": 1},
                    "secrets": [{"kind": "description", "account": "svc_old",
                                 "description": f"service account, pw is {self.FAKE_LAPS_PW}"}]}
        if m == "maq":
            return {"module": "maq", "metadata": {"machine_account_quota": 10,
                    "containers": ["CN=Computers,DC=corp,DC=example"]}, "secrets": []}
        if m == "groupmembership":
            return {"module": "groupmembership",
                    "metadata": {"user": request.target, "groups": ["Domain Admins"], "count": 1}, "secrets": []}
        return {"module": m, "metadata": {"count": 0}, "secrets": []}

    async def run_remote_exec(self, request) -> dict:
        self.remote_execs.append(request)
        return {"method": request.method.value, "host": request.host, "shell": request.shell.value,
                "stdout": "nt authority\\system", "pwned": True, "succeeded": True}

    async def run_addcomputer(self, request):
        self.addcomputers.append(request)
        if request.operation.value == "delete":
            return {"operation": "delete", "removed": True, "computer": request.computer_name, "error": None,
                    "change": {"kind": "computer_account_deleted", "object": request.computer_name,
                               "value": request.username, "reverted": True}}
        return {"operation": "add", "added": True, "computer": self.FAKE_MACHINE, "error": None,
                "computer_password": self.FAKE_MACHINE_PW,
                "change": {"kind": "computer_account", "object": self.FAKE_MACHINE, "value": request.username,
                           "revert_hint": "addcomputer.py ... -delete (masked)", "reverted": False},
                "left_open": True}

    async def run_coerce(self, request):
        self.standalone_coerces.append(request)
        return {"sent": True, "vulnerable": ["Petitpotam", "Printerbug"],
                "exploited": [r"\PIPE\efsr\ Petitpotam"]}

    async def run_cert_auth(self, request):
        self.cert_auths.append(request)
        if getattr(self, "_cert_auth_ok", True):
            return {"nt_hash": self.FAKE_ESC_NT, "lm_hash": "a" * 32, "upn": f"erin@{request.domain or 'corp.example'}",
                    "ccache_b64": self.FAKE_CCACHE_B64, "ccache_name": "erin.ccache"}
        return {"nt_hash": None, "lm_hash": None, "upn": None}

    async def run_mssql(self, request):
        self.mssqls.append(request)
        out = {"links": "MSSQL 10.213.77.10 1433 SQL01 Linked servers found:\n"
                        "MSSQL 10.213.77.10 1433 SQL01 Linked server: NORTH\n"
                        "MSSQL 10.213.77.10 1433 SQL01   - Local login: sql_svc\n",
              "privesc": "MSSQL 10.213.77.10 1433 SQL01 sql_svc is now a sysadmin! (Pwn3d!)\n",
              "enable_cmdshell": "MSSQL 10.213.77.10 1433 SQL01 xp_cmdshell successfully enabled.\n",
              "exec": "MSSQL 10.213.77.10 1433 SQL01 Executed command via mssqlexec\n"
                      "MSSQL 10.213.77.10 1433 SQL01 nt authority\\network service\n"}.get(
            request.operation.value, "MSSQL 10.213.77.10 1433 SQL01 sql_svc can privesc via dbowner\n")
        from turboharness.tools import mssql
        return mssql.parse_mssql(request, out)

    async def run_nxc_reads(self, request) -> dict:
        self.nxc_reads.append(request)
        m = request.module.value
        if m == "pre2k":
            return {
                "module": "pre2k",
                "metadata": {"precreated": ["OLDWS01$"], "tgt_accounts": ["oldws01$"],
                             "count": 1, "tgt_count": 1, "error": None},
                "secrets": [{"kind": "pre2k_password", "account": "OLDWS01$",
                             "realm": request.domain or "corp.example", "password": "oldws01"},
                            {"kind": "ticket", "account": "OLDWS01$", "realm": request.domain or "corp.example",
                             "ticket_b64": self.FAKE_TICKETER_CCACHE_B64, "ticket_name": "oldws01.ccache"}],
            }
        if m == "webdav":
            return {"module": "webdav",
                    "metadata": {"enabled": True, "hosts": [request.host], "count": 1, "error": None},
                    "secrets": []}
        if m == "spooler":
            return {"module": "spooler", "metadata": {"enabled": True, "error": None}, "secrets": []}
        if m == "winlogon":
            return {"module": "winlogon",
                    "metadata": {"auto_logon": "1", "user": "svc_backup", "domain": "CORP", "password_set": True,
                                 "error": None},
                    "secrets": [{"kind": "winlogon_password", "account": "svc_backup", "realm": "CORP",
                                 "password": "Autologon-Pw-1"}]}
        if m == "reach":
            return {"module": "reach", "metadata": {"reachable": True, "error": None}, "secrets": []}
        return {
            "module": "timeroast",
            "metadata": {"started": True, "rids": [1001], "count": 1, "error": None},
            "secrets": [{"kind": "timeroast", "rid": 1001, "account": "RID-1001",
                         "hash": "1001:$sntp-ms$" + "a1" * 16 + "$" + "b2" * 48}],
        }

    async def run_gettgt(self, request):
        self.gettgts.append(request)
        return {"saved": True, "ccache_name": f"{request.username}.ccache",
                "ccache_b64": self.FAKE_TICKETER_CCACHE_B64, "error": None}

    async def run_delegation(self, request) -> dict:
        self.delegations.append(request)
        op = request.operation.value
        if op in ("enum", "unconstrained"):
            return {"operation": op, "delegations": [
                {"account": "WS01$", "account_type": "Computer", "delegation_type": "Constrained",
                 "rights_to": "cifs/dc01.corp.example", "spn_exists": "True"}]}
        if op in ("addspn", "dnstool"):
            kind = "spn" if op == "addspn" else "dns"
            obj = request.delegate_to if op == "addspn" else request.record_fqdn
            value = request.spn if op == "addspn" else request.record_ip
            hint = {"kind": kind, "object": obj, "value": value,
                    "revert_hint": f"{'addspn.py -r' if op == 'addspn' else 'dnstool.py -a ldapdelete'} (masked)"}
            if request.keep:
                return {"operation": op, "applied": True, "left_open": True,
                        "change": {**hint, "reverted": False}}
            ok = getattr(self, "_deleg_revert_ok", True)
            return {"operation": op, "applied": True, "reverted": ok, "revert_failed": not ok,
                    "manual_revert": None if ok else hint["revert_hint"],
                    "change": {**hint, "reverted": ok}}
        if op == "rbcd_remove":
            return {"operation": op, "removed": True, "error": None,
                    "delegate_from": request.delegate_from, "delegate_to": request.delegate_to}
        if op == "rbcd":
            hint = {"kind": "rbcd", "object": request.delegate_to, "value": request.delegate_from,
                    "revert_hint": "rbcd.py ... -action remove (masked)"}
            if request.keep:
                return {"operation": "rbcd", "wrote": True, "already": False,
                        "delegate_from": request.delegate_from, "delegate_to": request.delegate_to,
                        "left_open": True, "change": {**hint, "reverted": False}}
            ok = getattr(self, "_deleg_revert_ok", True)
            return {"operation": "rbcd", "wrote": True, "already": False,
                    "delegate_from": request.delegate_from, "delegate_to": request.delegate_to,
                    "reverted": ok, "revert_failed": not ok,
                    "manual_revert": None if ok else "rbcd.py ... -action remove (masked)",
                    "change": {**hint, "reverted": ok}}
        return {"operation": op, "success": True, "impersonated": request.impersonate, "error": None,
                "ccache_b64": self.FAKE_CCACHE_B64, "ccache_name": "ticket.ccache"}

    async def run_shadowcred(self, request) -> dict:
        self.shadowcreds.append(request)
        ok = getattr(self, "_sc_revert_ok", True)
        return {"added": True, "device_id": self.FAKE_SC_DEVICE, "target": request.target,
                "minted": True, "authenticated": True, "pfx_b64": self.FAKE_PFX_B64, "pfx_name": "shadow.pfx",
                "nt_hash": self.FAKE_ESC_NT, "lm_hash": "a" * 32, "upn": request.target,
                "reverted": ok, "revert_failed": not ok,
                "revert_detail": "key credential removed" if ok else "",
                "manual_revert": None if ok else "nxc ldap ... ACTION=remove (masked)",
                "change": {"kind": "msDS-KeyCredentialLink", "object": request.target,
                           "value": self.FAKE_SC_DEVICE, "revert_hint": "nxc ... remove (masked)", "reverted": ok}}

    async def run_dacl(self, request) -> dict:
        self.dacls.append(request)
        op = request.operation.value
        self_rev = request.is_self_reverting()
        ok = getattr(self, "_dacl_revert_ok", True)
        if request.is_inverse():      # takes a kept write off: this run is the revert
            return {"operation": op, "setup_ok": True, "reverted": True, "revert_failed": False,
                    "self_reverting": False, "hashes": [],
                    "change": {"kind": op, "object": request.target or "", "value": "", "reverted": True}}
        if request.is_left_open():    # kept on purpose
            return {"operation": op, "setup_ok": True, "reverted": False, "revert_failed": False,
                    "left_open": True, "original_owner": "S-1-5-21-1-1-1-500" if op == "grant_ownership" else None,
                    "manual_revert": "dacledit.py ... -action remove (masked)",
                    "self_reverting": False, "hashes": [],
                    "change": {"kind": op, "object": request.target or "", "value": "", "reverted": False}}
        reverted = True if self_rev else ok
        hashes = ([{"account": "svc_x", "realm": request.domain, "hash": self.FAKE_DACL_TGS}]
                  if op == "targeted_kerberoast" else [])
        return {"operation": op, "setup_ok": True, "reverted": reverted,
                "revert_failed": False if (self_rev or ok) else True,
                "revert_detail": "revert applied" if reverted else "",
                "manual_revert": None if (self_rev or ok) else "dacledit.py ... -action remove (masked)",
                "self_reverting": self_rev, "hashes": hashes,
                "change": {"kind": op, "object": request.target or "", "value": "",
                           "revert_hint": "... (masked)", "reverted": reverted}}

    async def run_lsass(self, request) -> list[dict]:
        self.lsass_dumps.append(request)
        return [{"account": "Administrator", "realm": request.domain or "", "nt_hash": self.FAKE_LSASS_NT},
                {"account": "svc_run", "realm": request.domain or "", "password": self.FAKE_LSASS_PW}]

    async def run_dpapi(self, request) -> list[dict]:
        self.dpapi_dumps.append(request)
        if request.mode.value == "masterkey_hash":
            return [{"kind": "masterkey_hash", "account": "alice", "hash": self.FAKE_DPAPI_MK}]
        return [{"kind": "credential", "winuser": "alice", "tag": "CHROME",
                 "target": "https://portal.corp.example", "account": "alice", "secret": self.FAKE_DPAPI_CRED},
                {"kind": "gmsa_nt", "account": "gmsa_svc$", "nt_hash": self.FAKE_LSASS_NT},
                {"kind": "dpapi_systemkey", "which": "machine", "key": "0xabcdef0123"}]

    async def run_ticketer(self, request) -> dict:
        self.ticketers.append(request)
        return {"saved": True, "ccache_b64": self.FAKE_TICKETER_CCACHE_B64,
                "ccache_name": f"{request.username}.ccache", "error": None}

    async def run_trust_abuse(self, request) -> dict:
        self.trust_abuses.append(request)
        return {"dumped": [
            {"account": "Administrator", "realm": "corp.example", "rid": "500",
             "nt_hash": self.FAKE_TRUST_NT},
            {"account": "krbtgt", "realm": "corp.example", "rid": "502",
             "nt_hash": "deadbeefdeadbeefdeadbeefdeadbeef"},
        ], "enterprise_admin": True}

    async def run_nopac(self, request) -> dict:
        self.nopacs.append(request)
        return {"vulnerable": True, "ticket_saved": False, "tgt_with_pac": 1500,
                "tgt_without_pac": 900, "detail": "DC is vulnerable to noPac"}

    async def run_zerologon(self, request) -> dict:
        self.zerologons.append(request)
        return {"vulnerable": True, "detail": "DC accepted the all-zero Netlogon handshake"}

    async def run_secretsdump(self, request) -> dict:
        self.secretsdumps.append(request)
        # the shape the runner returns: records as the depot's parser hands them on, nothing raw
        def record(kind, value, account="", realm="", hash_type="", label="", tags=(), meta=None):
            return {"kind": kind, "value": value, "account": account, "realm": realm, "hash_type": hash_type,
                    "label": label, "context": "", "found_on": [], "works_on": [], "tags": list(tags),
                    "meta": meta or {}, "valid": False, "line": 0}
        return {"backend": request.backend.value, "method": request.method.value, "host": request.host,
                "records": [
                    record("hash", self.FAKE_SECRETS_NT, "WS01$", hash_type="nt", tags=["machine"],
                           meta={"rid": "1001", "dump": "sam"}),
                    record("hash", self.FAKE_SECRETS_DCC2, "jdoe", "corp.example", "dcc2"),
                    record("key", self.FAKE_SECRETS_DPAPI, hash_type="dpapi", label="dpapi_machinekey"),
                    record("password", self.FAKE_SECRETS_PW, "WS01\\DefaultPassword", label="LSA secret DefaultPassword"),
                ],
                "counts": {}, "accounts": [], "sections": ["sam", "lsa", "cached"], "warnings": []}

    async def run_enum(self, request) -> dict:
        self.enums.append(request)
        # a small lab answer: three users, one of them AS-REP-roastable
        return {
            "users": ["Administrator", "alice", "carol"],
            "hashes": [
                {"account": "carol", "realm": "CORP.LOCAL",
                 "hash": "$krb5asrep$23$carol@CORP.LOCAL:aa11bb22$ccddeeff0011"},
            ],
        }

    # -- resolve: what the lab's DNS would answer. DC01 sits outside the engagement's scope.
    DNS = {"web01.corp.local": "10.213.77.10", "file01.corp.local": "10.213.77.11", "dc01.corp.local": "10.9.9.9"}

    async def run_resolve(self, request) -> dict:
        self.resolves.append(request)
        addresses = {name: [self.DNS[name]] for name in request.names if name in self.DNS}
        unresolved = [name for name in request.names if name not in addresses]
        return {"addresses": addresses, "unresolved": unresolved, "not_found": unresolved,
                "nothing_answered": not addresses}

    # -- read_files: the fake answers like a job that read every file it was given and found one
    # credential in each file whose path says it is a script or a list (the real parser reads the
    # text: tests/test_fileread.py gives it the real files).
    FAKE_READ_PASSWORD = "Read-From-Share-5566"

    # -- the host key scan (an ssh pivot's proposal): one ed25519 key, as ssh-keyscan writes it
    KEY_TYPE, KEY = "ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAIJ19i2EUkVoGR9gIlptspIpWP6raVfT6uYFzLCruvWmw"

    async def keyscan(self, host, port: int = 22) -> dict:
        from turboharness.pivot_ssh import fingerprint
        return {"host_keys": [{"type": self.KEY_TYPE, "key": self.KEY, "fingerprint": fingerprint(self.KEY_TYPE, self.KEY)}]}

    # -- snaffle: the fake answers like a run that classified two files on each host asked
    async def run_snaffle(self, request) -> dict:
        self.snaffles.append(request)
        hits, records = [], []
        for host in request.hosts:
            for triage, rule, share, path, context in (
                ("Red", "PasswordInScript", "SYSVOL", "scripts\\reset.ps1", '$pass = "Sn@ffled-Pass-99"'),
                ("Black", "KeePassFile", "Users", "admin\\vault.kdbx", ""),
            ):
                unc = f"\\\\{host}\\{share}\\{path}"
                hits.append({"host": host, "share": share, "path": path, "triage": triage, "rule": rule, "size": "120",
                             "last_write": "2025-01-01T00:00:00", "manual_pull": not context})
                records.append({"kind": "file" if context else "share", "value": context, "label": unc, "found_on": [host],
                                "tags": [f"triage:{triage.lower()}", "snaffle"], "meta": {"triage": triage, "rule": rule},
                                "valid": False})
        return {"hosts": list(request.hosts), "hits": hits, "records": records,
                "counts": {"Red": len(request.hosts), "Black": len(request.hosts)}, "total": len(hits),
                "eligible": len(hits), "truncated": False, "stats": "Total files downloaded: 1 Totaling 1 KB"}

    # -- pullfile: the fake answers like a job that pulled every file asked for (a small content of
    # its own for each), and serves each one as the runner does: by the job's id and the file's
    async def run_pullfile(self, request) -> dict:
        self.pulls.append(request)
        rows = []
        for host in request.login.hosts:
            for target in request.files:
                share, _, path = target.partition("\\")
                data = f"pulled off {host}: {target}".encode()
                fid = f"f{len(rows) + 1}"                  # unique over the hosts, as the runner's job numbers them
                self.pulled[("fake-job-7", fid)] = data
                rows.append({"id": fid, "status": "pulled", "host": host, "share": share, "path": path,
                             "name": path.rsplit("\\", 1)[-1], "size": len(data),
                             "sha256": hashlib.sha256(data).hexdigest(), "listed": len(data)})
        return {"hosts": list(request.login.hosts), "files": rows, "job_id": "fake-job-7",
                "pulled": len(rows), "bytes": sum(row["size"] for row in rows), "refused": 0, "stats": "Pulled"}

    async def job_file(self, job_id: str, file_id: str):
        data = self.pulled.get((job_id, file_id))
        if data is None:
            raise RuntimeError(f"runner has no file {file_id} for job {job_id}")
        return _Held(data)

    async def release_files(self, job_id: str) -> int:
        return sum(1 for job, _ in self.pulled if job == job_id)

    async def run_fileread(self, request) -> dict:
        self.filereads.append(request)

        def record(file):
            return {"kind": "password", "value": self.FAKE_READ_PASSWORD, "account": "svc_share", "realm": "corp.example",
                    "label": f"read from \\\\{file.share}\\{file.path}", "context": "", "found_on": [request.host],
                    "works_on": [], "tags": [], "meta": {"how": "list", "line": "3", "file": file.where()},
                    "valid": False}
        files = [{"share": f.share, "path": f.path, "status": "read", "note": ""} for f in request.files]
        return {"host": request.host, "files": files,
                "records": [record(f) for f in request.files if f.path.lower().endswith((".txt", ".ps1", ".bat", ".xml"))],
                "counts": {"read": len(files)}, "credentials": sum(
                    1 for f in request.files if f.path.lower().endswith((".txt", ".ps1", ".bat", ".xml"))),
                "guest": False}

    # -- crack: the fake answers like a job that found the password of every hash it was given (a
    # different one per hashcat mode), and hands each change of its state to the live hook the way
    # the client hands over the runner's job. -------------------------------------------------------

    FAKE_CRACK_PASSWORD = "Crack-Me-Pass-4433"
    FAKE_CRACK_PASSWORD_2 = "Second-Mode-Pass-6688"
    # hashcat 6.2.6's own output, as read off a real run in the runner image.
    CRACK_STDOUT = """hashcat (v6.2.6) starting

Counting lines in h.txt. Please be patient...Counted lines in h.txtParsing Hashes: 1/1 (100.00%)...Sorted hashes
Rules: 1

[s]tatus [p]ause [b]ypass [c]heckpoint [f]inish [q]uit =>
Session..........: hashcat
Status...........: Running
Hash.Mode........: {mode} ({name})
Time.Started.....: Wed Dec  9 00:34:27 2026 (4 secs)
Speed.#1.........:  9702.6 kH/s (0.20ms) @ Accel:1024 Loops:1 Thr:1 Vec:16
Recovered........: 0/{total} (0.00%) Digests (total), 0/{total} (0.00%) Digests (new)
Progress.........: 44032/14344391 (0.31%)
Candidates.#1....: 4chz2yct -> 7j1z0kwa

[s]tatus [p]ause [b]ypass [c]heckpoint [f]inish [q]uit =>
Session..........: hashcat
Status...........: {final}
Hash.Mode........: {mode} ({name})
Time.Started.....: Wed Dec  9 00:34:27 2026 (2 mins, 42 secs)
Speed.#1.........:  9702.6 kH/s (0.20ms) @ Accel:1024 Loops:1 Thr:1 Vec:16
Recovered........: {found}/{total} (100.00%) Digests (total), {found}/{total} (100.00%) Digests (new)
Progress.........: 14344391/14344391 (100.00%)
Started: Wed Dec  9 00:33:58 2026
Stopped: Wed Dec  9 00:37:10 2026
"""

    async def run_crack(self, request, live=None) -> dict:
        self.cracks.append(request)
        found, attempts = [], []
        for number, (mode, items) in enumerate(cracker.by_mode(request).items()):
            password = (self.FAKE_CRACK_PASSWORD, self.FAKE_CRACK_PASSWORD_2)[number % 2]
            if self.crack_finds:
                found += [{"id": item.id, "hash": item.value, "password": password} for item in items]
            name = cracker.HASH_TYPES.get(items[0].hash_type, (None, ""))[1]
            stdout = self.CRACK_STDOUT.format(mode=mode, name=name, total=len(items),
                                              found=len(items) if self.crack_finds else 0,
                                              final="Cracked" if self.crack_finds else "Exhausted")
            attempts.append(cracker.summarize(stdout, mode, items))
        state = cracker.new_result()
        seen = self.crack_seen.append
        if live is not None:
            live(state)
        state["live"] = {"status": "running", "speed": "9702.6 kH/s", "recovered": [0, len(request.hashes)],
                         "progress": [44032, 14344391]}
        if live is not None:
            live(dict(state))
        state["cracked"] = found
        if live is not None:
            live(dict(state))
        await asyncio.sleep(0)
        state["attempts"] = attempts
        state["live"] = {"status": "exhausted", "speed": "9702.6 kH/s", "recovered": [len(found), len(request.hashes)],
                         "progress": [14344391, 14344391]}
        state["closed"] = True
        return state

    async def run_nmap(self, request: NmapRequest, progress=None) -> str:
        self.requests.append(request)
        if request.mode is NmapMode.host_discovery:
            nets = [ipaddress.ip_network(target, strict=False) for target in request.targets]
            return nmap_xml([{"addr": a} for a in self.LAB if any(ipaddress.ip_address(a) in net for net in nets)])
        wanted = [a for a in self.LAB if a in request.targets]
        if request.mode is NmapMode.port_scan:
            return nmap_xml(
                [{"addr": a, "ports": {p: ("", "", "") for p in self.LAB[a]}} for a in wanted if self.LAB[a]]
            )
        return nmap_xml([{"addr": a, "ports": self.LAB[a]} for a in wanted if self.LAB[a]])

    # -- relay: a persistent listener modelled as a dict of started specs. relay_stop returns a
    # scenario-appropriate loot payload with DISTINCTIVE secrets, so leak tests can assert none of
    # them reach evidence/state while the metadata (ChangeRecords) does. --------------------------
    FAKE_SAM_NT = "aa11aa11aa11aa11aa11aa11aa11aa11"
    FAKE_PFX_B64 = "RkFLRS1QRlgtQllURVMtZG8tbm90LWxvZw=="   # base64("FAKE-PFX-BYTES-do-not-log")
    FAKE_PFX_PW = "PfxSecret-7788"
    FAKE_MACH_PW = "MachPw-5566"
    FAKE_NAA_USER = "CORP\\svc_sccm_naa"
    FAKE_NAA_PW = "NaaSecret-9900:withcolon"   # a colon in the password: the parser must keep it

    async def run_web(self, request) -> dict:
        self.webs.append(request)
        target = request.targets[0] if request.targets else "10.213.77.10"
        address = target.split(":")[0].split("://")[-1]
        return {"mode": request.mode.value, "requests": 1, "truncated": False,
                "blocked_redirects": [], "results": [{
                    "url": f"http://{address}/", "address": address, "port": 80, "scheme": "http",
                    "status": 200, "title": "Admin Portal", "server": "nginx/1.25.3",
                    "powered_by": "", "product": "nginx", "version": "1.25.3",
                    "auth_schemes": ["negotiate"], "sso_redirect": None, "security_headers": {},
                    "tls": None, "redirects": [], "blocked_redirects": [], "truncated": False,
                    "body_snippet": "<title>Admin Portal</title>"}]}

    async def run_plugin(self, request) -> dict:
        self.plugins.append(request)
        if self.plugin_result is not None:
            return self.plugin_result
        return {
            "plugin_id": request.plugin_id, "version": "1.0.0", "digest": request.expected_digest,
            "output_mode": "text", "cleanup": request.cleanup,
            "runs": [{"target": target, "returncode": 0, "stdout": f"ok:{request.plugin_id}:{target}\n",
                      "stderr": "", "truncated": False, "timed_out": False, "error": None}
                     for target in request.targets],
        }

    async def relay_start(self, request) -> dict:
        sid = f"relay-fake{len(self.relay_specs)}"
        self.relay_specs[sid] = request
        return {"id": sid, "status": "listening", "scenario": request.scenario.value,
                "listener_ip": request.listener_ip}

    FAKE_TGT_B64 = "RkFLRS1UR1QtQ0FDSEUtZG8tbm90LWxvZw=="   # base64("FAKE-TGT-CCACHE-do-not-log")
    FAKE_TGT_ACCOUNT = "DC01$"
    FAKE_TGT_REALM = "CORP.LOCAL"

    async def relay_start_krbrelayx(self, request) -> dict:
        sid = f"relay-krb{len(self.relay_specs)}"
        self.relay_specs[sid] = request.spec
        self.krb_starts.append(request)
        return {"id": sid, "status": "listening", "scenario": "krbrelayx",
                "listener_ip": request.spec.listener_ip, "timeout_s": request.spec.timeout_s}

    async def relay_status(self, session_id: str) -> dict:
        spec = self.relay_specs.get(session_id)
        live = {"id": session_id, "status": "listening",
                "scenario": spec.scenario.value if spec else "", "changes": [],
                "sam_done": False, "lsa_done": False, "exec_done": False,
                "cert_minted": False, "computer_added": False, "started": "", "note": ""}
        if session_id in self.responder_live:        # a Responder session: what a poll may see (counts)
            live["responder"] = self.responder_live[session_id]
        if spec is not None and spec.scenario.value == "krbrelayx":
            live["tickets"] = [{"account": self.FAKE_TGT_ACCOUNT, "realm": self.FAKE_TGT_REALM,
                                "service": f"krbtgt/{self.FAKE_TGT_REALM}"}]
            live["landed"] = True
        return live

    async def relay_coerce(self, session_id: str, request) -> dict:
        self.coerces.append((session_id, request))
        return {"sent": True, "returncode": 0, "vulnerable": ["PetitPotam"],
                "exploited": ["efsrpc\\PetitPotam"]}

    async def relay_stop(self, session_id: str) -> dict:
        spec = self.relay_specs.get(session_id)
        empty = {"sam_done": False, "lsa_done": False, "exec_done": False,
                 "changes": [], "computer": None, "shadowcred": None, "adcs": None}
        if spec is not None and spec.scenario.value.startswith("responder_"):
            # a Responder session: the runner hands back what the tool's database held (requests,
            # and captures -- the second list holds secrets, for the core's ingest and nothing else)
            return {"responder": self.responder_payloads.get(session_id, {"requests": [], "captures": []})}
        if spec is not None and spec.scenario.value == "krbrelayx":
            # a captured delegated TGT: bytes for the depot, metadata for the session
            return {"tickets": [{"name": f"{self.FAKE_TGT_ACCOUNT}@{self.FAKE_TGT_REALM}_krbtgt@"
                                         f"{self.FAKE_TGT_REALM}.ccache",
                                 "b64": self.FAKE_TGT_B64, "account": self.FAKE_TGT_ACCOUNT,
                                 "realm": self.FAKE_TGT_REALM, "service": f"krbtgt/{self.FAKE_TGT_REALM}"}],
                    "outcome": {"tickets": [{"account": self.FAKE_TGT_ACCOUNT,
                                             "realm": self.FAKE_TGT_REALM,
                                             "service": f"krbtgt/{self.FAKE_TGT_REALM}"}], "error": None}}
        if spec is None:
            return {"hashes": [], "pfx": {}, "outcome": empty}
        s = spec.scenario.value
        if s == "smb_dump":
            return {"hashes": [{"account": "Administrator", "realm": "", "nt_hash": self.FAKE_SAM_NT,
                                "found_on": spec.relay_target}],
                    "pfx": {}, "outcome": {**empty, "sam_done": True}}
        if s == "ldap_rbcd":
            outcome = {**empty, "changes": [{"kind": "rbcd", "object": "DC01$", "value": "EVIL$",
                       "revert_hint": "clear msDS-AllowedToActOnBehalfOfOtherIdentity on DC01$"}]}
            if spec.add_computer:
                outcome["computer"] = {"name": spec.add_computer, "password": self.FAKE_MACH_PW}
                outcome["changes"].append({"kind": "computer_added", "object": spec.add_computer,
                                           "value": "", "revert_hint": f"delete {spec.add_computer}"})
            return {"hashes": [], "pfx": {}, "outcome": outcome}
        if s == "ldap_shadowcred":
            return {"hashes": [], "pfx": {"shadow.pfx": self.FAKE_PFX_B64},
                    "outcome": {**empty,
                                "shadowcred": {"pfx_path": "shadow.pfx", "pfx_password": self.FAKE_PFX_PW},
                                "changes": [{"kind": "shadowcred", "object": spec.shadow_target or "",
                                             "value": "", "revert_hint": "remove the added key credential"}]}}
        if s == "adcs_esc8":
            return {"hashes": [], "pfx": {"administrator.pfx": self.FAKE_PFX_B64},
                    "outcome": {**empty, "adcs": {"cert_id": "7", "pfx_path": "administrator.pfx"}}}
        if s == "sccm_policies":
            return {"hashes": [], "pfx": {},
                    "outcome": {**empty, "sccm_naa": [{"username": self.FAKE_NAA_USER,
                                                       "password": self.FAKE_NAA_PW}]}}
        if s == "sccm_dp":
            return {"hashes": [], "pfx": {}, "outcome": {**empty, "sccm_dp": {"packages": 3, "files": 12}}}
        return {"hashes": [], "pfx": {}, "outcome": empty}

    async def cancel_all(self) -> None:
        self.cancelled += 1

    async def info(self) -> dict:
        return {
            "reachable": True,
            "tools": {"nmap": "Nmap version 7.95 (fake)"},
            "interfaces": [{"name": "eth1", "state": "UP", "addresses": ["10.213.77.2/24"]}],
            "egress": {
                "locked": True, "selected": "10.213.77.0/24", "interface": "eth1",
                "addresses": ["10.213.77.2/24"], "problem": "", "blocked_packets": 0,
            },
            "routes": [
                {"dst": "10.213.77.0/24", "dev": "eth1", "gateway": None},
                {"dst": "10.213.250.0/29", "dev": "eth0", "gateway": None},
                {"dst": "192.168.50.0/24", "dev": "eth2", "gateway": None},
            ],
        }


class _RoomyLedger(lockout.Ledger):
    """A ledger that has been told what went before, and holds a read, made a moment ago, in
    which the domain said lockout is off. It still writes every login down."""

    def seeded(self) -> bool:
        return True

    def read_limit(self, scope: str):
        return lockout.Limit(0, 0, "read")


class _AnyShortName(dict):
    """Every short domain name is known, as if scope.yaml had declared it."""

    def get(self, key, default=None):
        return f"{key}.test"


@pytest.fixture(autouse=True)
def roomy_lockout(request, monkeypatch, tmp_path: Path):
    """Most tests are not about the lockout governor. For them every runner is built over a real
    ledger file whose domains all have room: the governor runs, counts and writes as it ships,
    and lets every login through. These are stand-ins for two sources of facts (what the domain
    said, what the operator declared), put in by the tests; the runner has no setting that does
    this.

    A test marked `real_lockout` gets the governor with nothing stood in: a real ledger that has
    been seeded with no history, so the policy must be read or declared. With
    `real_lockout(seeded=False)` the ledger is left new."""
    marker = request.node.get_closest_marker("real_lockout")
    path = tmp_path / "runner-ledger" / lockout.LEDGER_NAME

    def open_governor(settings):
        governor = lockout.Governor(path)
        if marker is None:
            governor.ledger.__class__ = _RoomyLedger
        elif marker.kwargs.get("seeded", True):
            governor.ledger.seed([], complete=True)
        return governor

    monkeypatch.setattr(_runner_module, "open_governor", open_governor)
    if marker is None:
        real = lockout.Declared.from_scope.__func__
        monkeypatch.setattr(lockout.Declared, "from_scope", classmethod(
            lambda cls, config: lockout.Declared(real(cls, config).domains, _AnyShortName(), real(cls, config).local)))
    return path


@pytest.fixture(autouse=True)
def isolated_cli_auth(tmp_path: Path, monkeypatch):
    """Keep tests off the host's own Codex/Claude sign-in files and env tokens, so a test
    that needs a signed-in subscription sets one up itself instead of passing only on a
    signed-in workstation."""
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "empty-codex-home"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "empty-claude-home"))
    for name in ("CODEX_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
                 "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENROUTER_API_KEY", "AWS_BEARER_TOKEN_BEDROCK",
                 "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def any_model(request, monkeypatch):
    """Most tests are not about which models a provider offers. For them every model is one the
    provider offers, and no endpoint is asked for its list: the save rule runs as it ships and
    lets every model through. This stands in for a fact (what the provider lists), put in by the
    tests; the assistant has no setting that does this.

    A test marked `real_models` gets the rule with nothing stood in: curated lists as they are,
    and for a list read from an endpoint the test gives the brain its own stand-in transport."""
    if request.node.get_closest_marker("real_models") is not None:
        return
    from turboharness import assistant, model_list

    async def no_endpoint(*args, **kwargs):
        raise model_list.ModelListError("tests ask no endpoint for its models")

    monkeypatch.setattr(model_list, "fetch", no_endpoint)
    monkeypatch.setattr(
        assistant.Brain, "model_check",
        lambda self, provider_name, model: {"state": "verified", "verified": True, "source": "curated",
                                            "reason": "", "checked_at": None})


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    # Tests run as a client engagement, the strict default; the demo file is a lab.
    scope = DEMO_SCOPE.read_text(encoding="utf-8").replace("kind: lab", "kind: client")
    (engagement / "scope.yaml").write_text(scope, encoding="utf-8")
    return Settings(
        engagement_dir=engagement,
        data_dir=tmp_path / "data",
        control_net="10.213.250.0/29",
    )


@pytest.fixture
def runner() -> FakeRunner:
    return FakeRunner()
