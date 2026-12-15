"""What the host says about the fence on the uplink of the VM this core runs in.

Only for a core inside the Hyper-V VM of `vantage/hyperv/`. The fence is a set of rules on the
virtual switch, outside the VM: nothing in here can see it. The host script that sets it
(`Set-UplinkFence.ps1`) reads the rules back and writes what it read into the VM, to a file on a
memory file system, so the file is gone at every start of the VM and an old report cannot outlive
the machine it was written for.

It is a report, not a measurement: the core shows it with its age and never decides anything on
it. What leaves this module is typed (a state out of three, addresses, a flag, a time); no text
of the file reaches the GUI or the assistant.
"""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path

MAX_BYTES = 8192
MAX_GATEWAYS = 16
# fenced: the fence's rules, and only they. open: no rule at all.
# other: rules that are not the fence's; the uplink is to be taken as open.
STATES = ("fenced", "open", "other")


def _missing(reason: str) -> dict:
    return {"reported": False, "reason": reason}


def read(path: Path, now: datetime | None = None) -> dict:
    """The report at `path`. Never raises: no file and a file that cannot be trusted are answers.

    `reason` is "none" (no report since the VM started) or "unreadable" (a file is there and is
    not a report this version understands).
    """
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return _missing("none")
    except OSError:
        return _missing("unreadable")
    if len(raw) > MAX_BYTES:
        return _missing("unreadable")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return _missing("unreadable")
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1:
        return _missing("unreadable")

    state = data.get("state")
    gateways = data.get("gateways")
    dhcp = data.get("dhcp")
    written = data.get("written_at")
    if state not in STATES or not isinstance(dhcp, bool) or not isinstance(written, str):
        return _missing("unreadable")
    if not isinstance(gateways, list) or len(gateways) > MAX_GATEWAYS:
        return _missing("unreadable")
    addresses = []
    for gateway in gateways:
        if not isinstance(gateway, str):
            return _missing("unreadable")
        try:
            addresses.append(str(ipaddress.IPv4Address(gateway)))
        except ValueError:
            return _missing("unreadable")
    try:
        written_at = datetime.strptime(written, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return _missing("unreadable")
    # a fence with no gateway, or an open uplink with one, is not something the script writes
    if (state == "fenced") != bool(addresses):
        return _missing("unreadable")

    now = now or datetime.now(timezone.utc)
    return {
        "reported": True,
        "state": state,
        "gateways": addresses,
        "dhcp": dhcp,
        "written_at": written_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        # the host's clock wrote it, the VM's reads it: a report from "the future" is aged zero
        "age_s": max(0, int((now - written_at).total_seconds())),
    }
