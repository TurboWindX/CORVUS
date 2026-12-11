"""Typed wrapper around Responder (lgandx/Responder): the LLMNR / NBT-NS / mDNS poisoner and its
authentication-capture servers, run as a SESSION of the relay subsystem (a persistent listener on
the runner, proposed, approved and stopped like a relay; see tools/relay.py and
playbooks/relay_session.py).

THREE MODES, and the difference between them is what the process is ALLOWED TO ANSWER:

  listen   Responder's analyze mode (-A) with every server off. The poisoners listen and write
           down who asked for which name; nothing is answered, on any port. Passive.
  capture  analyze mode (-A) with the capture servers on: SMB, HTTP(S), LDAP, DNS, RPC, RDP,
           WinRM, Kerberos, MSSQL, FTP, POP, IMAP, SMTP, SNMP, MQTT. No name request is answered,
           so a host comes here only because it was made to (coerce, relay_coerce, mssql coerce)
           or already points here. What it sends is a challenge/response, written with a FIXED
           challenge so it can be cracked (hashcat 5600 / 5500).
  poison   the poisoners answer, and ONLY the hosts named in `targets` (Responder's own
           RespondTo list, by address; optionally RespondToName by name). Every other host on the
           link is left alone. There is no "answer everybody": a poisoner answers whatever asks
           on the segment, and a host outside the engagement's scope asks too.

WHAT IS DELIBERATELY NOT PASSED: DHCP and DHCPv6 poisoning, router advertisements (--rdnss,
--dnssl), the WPAD rogue proxy's forced authentication (-F) and proxy auth (-P), Basic auth (-b),
the LM and ESS downgrades, serving an executable or a page. Each is a visible prompt on a user's
desktop, a network disruption, or code served to a host; none has a place in a governed run. -w
(the WPAD rogue proxy) is the one option kept, off by default, poison mode only, under the same
target list.

INTERFACES ARE READ FROM THE SOURCE, not remembered: Responder.py at commit 424fbe5 (3.2.2.0),
settings.py (every key of Responder.conf it reads, and that it reads the file from its OWN
directory), utils.py (RespondToThisIP: an address list is matched exactly after expansion;
RespondToThisName), the poisoners (a request from a host outside RespondTo is dropped before it
is logged), main() (which server binds which port) and utils.SaveToDb (the two SQLite tables
this module reads back). The configuration is not written from scratch: the upstream
Responder.conf is rewritten key by key, so a key this module does not know about stays as upstream
shipped it, and an override that no longer finds its key fails the start.

HYGIENE: a capture's challenge/response and any cleartext password are DEPOT material. They exist
in the session's own copy of the tool's directory (a workspace in memory, shredded with the
session) and in the process's output (which the runner keeps in RAM and never returns raw); what
crosses to the core is the payload of the stop, ingested by relay_session into the depot; what a
status poll sees is counts.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import sqlite3
from pathlib import Path

# Where the image puts the tool, and the venv that runs it: Responder's utils.py exits at import
# without netifaces and aioquic (whatever the configuration says), and its RDP server needs pyasn1.
RESPONDER_TREE = Path("/opt/responder")
RESPONDER_PYTHON = "/opt/responder-venv/bin/python"

MODES = ("listen", "capture", "poison")
# the relay Scenario values that run Responder, by mode
SCENARIO_PREFIX = "responder_"
MAX_TARGET_ENTRIES = 4096      # entries the RespondTo list may hold (a range is one entry)
MAX_TARGET_ADDRESSES = 65536   # and the addresses those entries expand to: Responder expands the
                               # list in memory, an address at a time (settings.ExpandIPRanges)
MAX_ROWS = 2000                # rows read back per table

# The challenge every client is sent in capture and poison mode: the one The Hacker Recipes names,
# so the responses crack as one hashcat job (-m 5600). Written in Responder.conf, not on the command line.
FIXED_CHALLENGE = "1122334455667788"

# The servers whose binds need nothing beyond the standard library and pyasn1.
CAPTURE_SERVERS = ("HTTP", "HTTPS", "SMB", "RDP", "Kerberos", "FTP", "POP", "SMTP", "IMAP",
                   "LDAP", "DCERPC", "WINRM", "SNMP", "MQTT", "MYSQL", "SQL", "DNS")
ALL_SERVERS = CAPTURE_SERVERS + ("QUIC",)
POISONERS = ("LLMNR", "NBTNS", "MDNS")

_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,63}$")
_KEY = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=(.*)$")     # Serve-Exe, DHCPv6_Domain: not only letters and digits
_SECTION = re.compile(r"^\s*\[([^\]]+)\]\s*$")
# what Responder writes in its `type` column, and what the depot calls it
_NTLM = {"NTLMv2": "netntlmv2", "NTLMv2-SSP": "netntlmv2", "NTLMv1": "netntlmv1", "NTLMv1-SSP": "netntlmv1"}
CLEARTEXT = ("Cleartext", "Basic", "AUTH-PLAIN", "AUTH-LOGIN", "PLAIN-SASL", "APOP")


def mode_of(scenario: str) -> str:
    """The Responder mode a relay scenario runs, or "" when it is not a Responder scenario."""
    value = str(scenario or "")
    return value[len(SCENARIO_PREFIX):] if value.startswith(SCENARIO_PREFIX) else ""


def is_responder(scenario: str) -> bool:
    return mode_of(scenario) in MODES


def respond_to(networks: list[str]) -> str:
    """The address list Responder answers, in its own notation (`RespondTo`): single addresses,
    and octet-aligned ranges written as `10.20.1.0-255`. A range that is not octet-aligned is
    written out address by address. IPv4 only: the poisoners' IPv6 side is not driven from here."""
    entries: list[str] = []
    addresses = 0
    for text in networks:
        net = ipaddress.ip_network(str(text).strip(), strict=True)
        if net.version != 4:
            raise ValueError(f"Responder targets are IPv4 addresses or ranges, not {text}")
        addresses += net.num_addresses
        if net.prefixlen % 8 == 0 and net.prefixlen < 32:
            parts = []
            for i, octet in enumerate(net.network_address.exploded.split(".")):
                parts.append(octet if net.prefixlen - 8 * i >= 8 else "0-255")
            entries.append(".".join(parts))
        else:
            if net.num_addresses > 256:
                raise ValueError(f"{text} is not octet-aligned and too long to write out: split it")
            entries += [str(a) for a in net]
        if len(entries) > MAX_TARGET_ENTRIES or addresses > MAX_TARGET_ADDRESSES:
            raise ValueError(f"too many addresses to answer (more than {MAX_TARGET_ADDRESSES}): name fewer targets")
    if not entries:
        raise ValueError("a poisoning session names the hosts it may answer: at least one address in scope")
    return ", ".join(dict.fromkeys(entries))


def names_list(names: list[str]) -> str:
    out = []
    for name in names:
        name = str(name or "").strip()
        if not _NAME.match(name):
            raise ValueError(f"names: NetBIOS or host names (letters, digits, dot, dash, underscore), not {name!r}")
        out.append(name.upper())
    return ", ".join(dict.fromkeys(out))


def render_conf(upstream: str, mode: str, *, targets: list[str] | None = None,
                names: list[str] | None = None) -> str:
    """The upstream Responder.conf with this session's values. Every key the mode has an opinion
    about is replaced where it stands; everything else, comments included, is left as shipped.
    Raises when an override finds no key: a new upstream layout is not run half-configured."""
    if mode not in MODES:
        raise ValueError(f"unknown Responder mode: {mode}")
    servers_on = mode != "listen"
    core: dict[str, str] = {name: "On" for name in POISONERS}
    core["DHCPv6"] = "Off"
    for name in ALL_SERVERS:
        core[name] = "On" if (servers_on and name in CAPTURE_SERVERS) else "Off"
    core["Challenge"] = FIXED_CHALLENGE if servers_on else "Random"
    core["RespondTo"] = respond_to(targets or []) if mode == "poison" else ""
    core["RespondToName"] = names_list(names or []) if mode == "poison" else ""
    core["AutoIgnoreAfterSuccess"] = "Off"          # keep answering a host after one capture
    core["CaptureMultipleCredentials"] = "On"       # upstream's default: more than one account per host
    overrides = {
        "Responder Core": core,
        "DHCPv6 Server": {"DHCPv6_Domain": "", "SendRA": "Off"},
        "HTTP Server": {"Serve-Always": "Off", "Serve-Exe": "Off", "Serve-Html": "Off",
                        "WPADScript": "", "HTMLToInject": ""},
        "HTTPS Server": {},
        "Kerberos": {"KerberosMode": "CAPTURE"},
    }
    out, section, seen = [], "", set()
    for line in upstream.splitlines():
        found = _SECTION.match(line)
        if found:
            section = found.group(1)
        else:
            key = _KEY.match(line)
            if key and key.group(1) in overrides.get(section, {}):
                name = key.group(1)
                line = f"{name} = {overrides[section][name]}"
                seen.add((section, name))
        out.append(line)
    missing = sorted(key for key in {(s, k) for s, table in overrides.items() for k in table} - seen)
    if missing:
        raise ValueError(f"Responder.conf has no key(s) {missing}: the tool changed, this wrapper is behind it")
    return "\n".join(out) + "\n"


def build_argv(tree: Path, *, interface: str, mode: str, wpad: bool = False) -> list[str]:
    """The argument vector: the script from the session's OWN copy of the tool (Responder reads its
    configuration, its database and its logs from the directory the script is in)."""
    if mode not in MODES:
        raise ValueError(f"unknown Responder mode: {mode}")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,15}", interface or ""):
        raise ValueError("Responder needs the name of the interface it listens on")
    if wpad and mode != "poison":
        raise ValueError("the WPAD rogue proxy is an option of the poisoning mode only")
    # forward slashes whatever the host: this vector is built where the tool runs (Linux), and a
    # path written here must read the same when the module is exercised elsewhere
    argv = [RESPONDER_PYTHON, f"{tree}/Responder.py".replace("\\", "/"), "-I", interface, "-v"]
    if mode != "poison":
        argv.append("-A")          # analyze mode: the poisoners log and never answer
    if wpad:
        argv.append("-w")
    return argv


def stage(tree: Path, upstream_conf: str, mode: str, *, targets: list[str] | None = None,
          names: list[str] | None = None) -> None:
    """Put the session's copy of the tool in place: the tree, copied, with its configuration
    rewritten. The copy is what is run; nothing under RESPONDER_TREE is written to."""
    shutil.copytree(RESPONDER_TREE, tree)
    for stale in ("Responder.db", "Responder.db-wal", "Responder.db-shm"):
        (tree / stale).unlink(missing_ok=True)
    shutil.rmtree(tree / "logs", ignore_errors=True)
    (tree / "Responder.conf").write_text(
        render_conf(upstream_conf, mode, targets=targets, names=names), encoding="utf-8")


def _rows(db: sqlite3.Connection, table: str, columns: str) -> list[tuple]:
    return db.execute(f"SELECT {columns} FROM {table} ORDER BY timestamp DESC LIMIT {MAX_ROWS + 1}").fetchall()


def read_session(tree: Path) -> dict:
    """What the session's database holds: every name request it heard (and whether it answered)
    and every authentication its servers captured. The second list holds SECRETS: it goes to the
    core's ingest and nowhere else."""
    path = tree / "Responder.db"
    empty = {"requests": [], "captures": [], "truncated": False}
    if not path.is_file():
        return empty
    db = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)
    try:
        requests = [
            {"at": at, "poisoner": poisoner, "ip": ip, "name": name[:255], "answered": answered == "0"}
            for at, poisoner, ip, name, answered in _rows(db, "Poisoned", "timestamp, Poisoner, SentToIp, ForName, AnalyzeMode")
        ]
        captures = [
            {"at": at, "module": module, "type": kind[:32], "client": client[:64], "hostname": host[:255],
             "user": user[:255], "cleartext": plain[:1024], "fullhash": full[:4096]}
            for at, module, kind, client, host, user, plain, full
            in _rows(db, "responder", "timestamp, module, type, client, hostname, user, cleartext, fullhash")
        ]
    finally:
        db.close()
    truncated = len(requests) > MAX_ROWS or len(captures) > MAX_ROWS
    return {"requests": requests[:MAX_ROWS], "captures": captures[:MAX_ROWS], "truncated": truncated}


def summarize(session: dict) -> dict:
    """A status poll's view of a session: counts, and the names asked for. No capture, ever."""
    requests = session.get("requests") or []
    by_poisoner: dict[str, int] = {}
    for row in requests:
        by_poisoner[str(row.get("poisoner") or "?")] = by_poisoner.get(str(row.get("poisoner") or "?"), 0) + 1
    asked: dict[str, int] = {}
    for row in requests:
        name = str(row.get("name") or "")[:63]
        if name:
            asked[name] = asked.get(name, 0) + 1
    captures = session.get("captures") or []
    by_type: dict[str, int] = {}
    for row in captures:
        by_type[str(row.get("type") or "?")] = by_type.get(str(row.get("type") or "?"), 0) + 1
    hosts = {str(row.get("ip") or "") for row in requests if row.get("ip")}
    return {
        "requests": len(requests), "answered": sum(1 for r in requests if r.get("answered")),
        "by_poisoner": by_poisoner, "asking_hosts": len(hosts),
        "names": sorted(asked.items(), key=lambda kv: (-kv[1], kv[0]))[:40],
        "captures": len(captures), "by_type": by_type,
        "captured_hosts": len({r.get("client") for r in captures if r.get("client")}),
        "truncated": bool(session.get("truncated")),
    }


def classify(capture: dict) -> tuple[str, str]:
    """('password' | 'hash' | '', depot hash type or '') for one capture row. Read off the `type`
    Responder wrote, never guessed from the text.

    Not filed, on purpose: the Kerberos pre-auth rows (type AS-REQ). This Responder writes them as
    `$krb5pa$23$user$realm$dummy$cipher`, which is not a row the depot's parsers know, so a crack
    would not find them; they are counted as unfiled at ingest and stay in the session's raw
    artifact for the operator."""
    kind = str(capture.get("type") or "")
    if kind in _NTLM and capture.get("fullhash"):
        return "hash", _NTLM[kind]
    if kind in CLEARTEXT and capture.get("cleartext"):
        return "password", ""
    return "", ""
