"""Ask a domain's directory what it counts against accounts, for the lockout governor.

The governor's ledger knows what this harness sent. It cannot know the wrong passwords typed by
an account's own user or sent by another tool. The directory does: each account has a count of
wrong passwords (badPwdCount) and the time it was locked (lockoutTime), and the domain head holds
the policy (lockoutThreshold, lockOutObservationWindow, lockoutDuration). This script reads them
over LDAP with a login that is already known to work, and prints one JSON object.

It reads and never writes. It is run by the runner as a child, like every tool: the question,
with the login, arrives on standard input (never on the command line), and the answer is

    {"policy": {"threshold": 5, "window_s": 1800, "duration_s": 1800},
     "accounts": {"alice": {"bad": 2, "locked": false}, ...}}

The module is also the adapter the runner imports: argv(), question() and parse().

NOT VERIFIED against a real domain controller. Open points, to settle on the lab range before
this is relied on: that these attributes read as described with an ordinary account; that
badPwdCount is kept per domain controller and not replicated (so one controller's answer can be
lower than another's); how a locked account's count appears; and fine-grained password policies,
which give some accounts a stricter limit than the domain's and are not read here. Whatever this
returns can only raise the governor's count, and if it fails the ledger stands alone.
"""

from __future__ import annotations

import json
import pathlib
import sys
import time
from dataclasses import dataclass

MAX_ACCOUNTS = 20000
_BATCH = 40
# 100-nanosecond intervals between 1601-01-01 and 1970-01-01, and per second
_EPOCH_GAP, _TICKS = 116444736000000000, 10_000_000


# -- the adapter (imported by the runner) ----------------------------------------------------------

IMPACKET_PY = "/opt/impacket/bin/python"  # the runner image's interpreter that has impacket


def argv() -> list[str]:
    """This file, run by the interpreter that has impacket (as pullfile.py and shareclass.py are)."""
    return [IMPACKET_PY, str(pathlib.Path(__file__).resolve())]


def question(dc: str, domain: str, reader: dict, accounts: list[str]) -> str:
    """The child's standard input. It holds the reader's secret and is never logged."""
    return json.dumps({
        "dc": dc, "domain": domain, "username": reader["username"],
        "password": reader.get("password"), "nt_hash": reader.get("nt_hash"),
        "accounts": accounts[:MAX_ACCOUNTS],
    })


@dataclass
class Answer:
    threshold: int | None
    window_s: int | None
    accounts: dict[str, tuple[int, bool]]  # name -> (wrong passwords counted, locked now)


def parse(stdout: str) -> Answer | None:
    """The child's answer, or None if it is not exactly what this script prints. Every number is
    checked: a count that is not a small non-negative integer is not believed."""
    try:
        data = json.loads(stdout.strip().splitlines()[-1])
        policy = data.get("policy") or {}
        threshold, window = policy.get("threshold"), policy.get("window_s")
        if threshold is not None and not (isinstance(threshold, int) and 0 <= threshold <= 999):
            return None
        if window is not None and not (isinstance(window, int) and 0 <= window <= 99999 * 60):
            return None
        accounts: dict[str, tuple[int, bool]] = {}
        for name, row in (data.get("accounts") or {}).items():
            bad, locked = row.get("bad"), row.get("locked")
            if not (isinstance(bad, int) and 0 <= bad <= 100000 and isinstance(locked, bool)):
                return None
            accounts[str(name).lower()] = (bad, locked)
        return Answer(threshold, window, accounts)
    except (ValueError, IndexError, AttributeError, TypeError):
        return None


# -- the script (run in the runner's image, where impacket is) --------------------------------------

def _seconds(interval: int) -> int:
    """An AD interval (negative, in 100 ns) as seconds. 0 stays 0."""
    return abs(int(interval)) // _TICKS


def _escape(value: str) -> str:
    return "".join(f"\\{ord(c):02x}" if c in "\\*()\x00" else c for c in value)


def _attributes(entry) -> dict[str, str]:
    out: dict[str, str] = {}
    for attribute in entry["attributes"]:
        values = attribute["vals"]
        if len(values):
            out[str(attribute["type"]).lower()] = str(values[0])
    return out


def _entries(connection, search_filter: str, attributes: list[str], base: str | None = None):
    from impacket.ldap import ldapasn1

    kwargs = {"searchFilter": search_filter, "attributes": attributes, "sizeLimit": 0}
    if base is not None:
        kwargs["searchBase"] = base
    for item in connection.search(**kwargs):
        if isinstance(item, ldapasn1.SearchResultEntry):
            yield _attributes(item)


def read(ask: dict) -> dict:
    from impacket.ldap import ldap

    domain = ask["domain"]
    base = ",".join(f"DC={part}" for part in domain.split("."))
    connection = ldap.LDAPConnection(f"ldap://{ask['dc']}", base, ask["dc"])
    connection.login(ask["username"], ask.get("password") or "", domain, "", ask.get("nt_hash") or "")

    policy: dict = {}
    for head in _entries(connection, "(objectClass=domain)",
                         ["lockoutThreshold", "lockOutObservationWindow", "lockoutDuration"], base):
        if "lockoutthreshold" in head and "lockoutobservationwindow" in head:
            policy = {"threshold": int(head["lockoutthreshold"]),
                      "window_s": _seconds(head["lockoutobservationwindow"]),
                      "duration_s": _seconds(head.get("lockoutduration", 0))}
        break

    now_ticks = int(time.time() * _TICKS) + _EPOCH_GAP
    duration = policy.get("duration_s", 0) * _TICKS
    accounts: dict = {}
    names = [str(name) for name in ask.get("accounts") or []][:MAX_ACCOUNTS]
    for start in range(0, len(names), _BATCH):
        batch = names[start:start + _BATCH]
        wanted = "".join(f"(sAMAccountName={_escape(name)})" for name in batch)
        for row in _entries(connection, f"(|{wanted})", ["sAMAccountName", "badPwdCount", "lockoutTime"]):
            if "samaccountname" not in row:
                continue
            locked_at = int(row.get("lockouttime", 0) or 0)
            # locked while lockoutTime is set and its duration has not passed; a duration of 0
            # means "until an administrator unlocks it"
            locked = locked_at > 0 and (duration == 0 or locked_at + duration > now_ticks)
            accounts[row["samaccountname"].lower()] = {"bad": int(row.get("badpwdcount", 0) or 0), "locked": locked}
    return {"policy": policy, "accounts": accounts}


def main() -> int:
    try:
        ask = json.loads(sys.stdin.read())
        print(json.dumps(read(ask)))
        return 0
    except Exception as exc:  # noqa: BLE001 -- any failure is "no answer"; the text names no secret
        print(f"lockout_read: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
