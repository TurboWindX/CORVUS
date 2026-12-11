"""The Kerberos username check: ask a domain controller which of a list of candidate names exist.

Why this exists: where no anonymous listing works (no null session, no anonymous LDAP bind), the
KDC still answers a request for a ticket-granting ticket differently for a name it knows. So a list
of candidate names becomes a user list, and every route that needs one (an AS-REP roast, a password
spray) can start. It is the lab author's own step for the two domains of GOAD v2 that refuse
anonymous listing (part 2 of the walkthrough: `nmap -p 88 --script=krb5-enum-users`).

WHAT IT RUNS: the script that ships with nmap in the runner image
(/usr/share/nmap/scripts/krb5-enum-users.nse, read 2026-12-10). It takes the realm from
krb5-enum-users.realm and the names from unpwdb's userdb file; for each it sends an AS-REQ with no
password and reads the answer (a name the KDC knows answers "pre-authentication required", or an
AS-REP; a name it does not know answers "principal unknown"); it checks the realm first with the
name "nmap" and gives up on a wrong one; and it prints what it found as

    | krb5-enum-users:
    | Discovered Kerberos principals
    |     administrator@TEST
    |_    mysql@TEST

and nothing at all when no candidate is known. One thread is started per candidate, which is why
the list is capped. Nothing is locked out: no password is ever sent. Nothing is recovered.

HYGIENE: no secret goes in or comes out. The candidate names are the caller's data and the names
the KDC knows are account names (metadata). The runner writes the candidate list into the job's
workspace, which is shredded with it. None of this has been compared with a real domain
controller's output.
"""

from __future__ import annotations

import re

CANDIDATES_FILE = "candidates.txt"   # where the runner writes the list, inside the job's workspace
MAX_CANDIDATES = 2000
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_PRINCIPAL = re.compile(r"^([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+)$")
_PORT_CLOSED = re.compile(r"^88/(?:tcp|udp)\s+(?:closed|filtered|tcpwrapped)\b", re.M)


def build_kerberos_argv(dc_ip: str, domain: str, userfile: str) -> list[str]:
    """The exact nmap argument vector for the Kerberos username check. No shell, no credential.
    userfile is the runner-written list of candidates (unpwdb reads one name per line)."""
    return ["nmap", "-Pn", "-n", "-p", "88", "--script", "krb5-enum-users", "--script-args",
            f"krb5-enum-users.realm={domain.upper()},userdb={userfile}", dc_ip]

def parse_kerberos_users(text: str) -> dict:
    """What the script said. users: the names the KDC knows, as it printed them, without the realm.
    error: why it printed nothing under the script's name, or None when it simply knew none of the
    names (a run that found nothing, not a run that could not ask)."""
    out: dict = {"users": [], "error": None}
    started = False
    for line in text.splitlines():
        # nmap prints a script's output behind "| " and "|_ " on its last line: take that off
        line = _ANSI.sub("", line).strip().lstrip("|_/\\ ").strip()
        if line.startswith("Discovered Kerberos principals"):
            started = True
            continue
        if started and (m := _PRINCIPAL.match(line)):
            out["users"].append(m.group(1))
    if started:
        return out
    lowered = text.lower()
    for needle, why in (("invalid kerberos realm", "the domain controller does not know that realm: check domain"),
                        ("no kerberos realm", "no realm was given to the script"),
                        ("failed to load unpwdb", "the candidate list could not be read"),
                        ("failed to resolve", "the domain controller's address could not be used")):
        if needle in lowered:
            out["error"] = why
            return out
    if _PORT_CLOSED.search(text):
        out["error"] = "the domain controller's port 88 is not open from here"
    elif "nmap done" not in lowered:
        out["error"] = "nmap did not finish"
    return out


