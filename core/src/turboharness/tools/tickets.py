"""A Kerberos ticket as a login: pass-the-ticket (The Hacker Recipes ad/movement/kerberos/pass-the/ptt).

A ticket the harness holds in the depot (forged by ticketer, requested by getST, taken by
raiseChild, dumped from a session) is a credential cache file, base64'd. To log in with it the
runner writes it into the job's workspace as `krb5ccache`; from then on every tool that job starts
finds it through `KRB5CCNAME` (runner.tool_env sets the variable only when that file exists), and
shreds it with the workspace. No ticket is ever on a command line.

The request field is `ccache_b64` and the plan field `ticket_id`: a plan names the depot item, and
the engine reveals it at run time exactly as it reveals a password.

WHAT WAS READ OFF A REAL KERBEROS EXCHANGE (a throwaway MIT KDC on a private docker network, the
runner image, 2026-12-09; no domain controller was available):
  * impacket's examples read the ticket from the file `KRB5CCNAME` names. With the variable unset
    they have nothing to log in with ("CCache file is not found" / "Getting TGT for user").
  * `-dc-ip <address>` is what makes a Kerberos request reach the KDC without any DNS. Without it
    impacket looks the realm's name up in DNS and fails ("[Errno Connection error (LAB.LOCAL:88)]
    [Errno -5] No address associated with hostname"). The runner resolves no name, so every
    Kerberos login names the domain controller by address.
  * `-target-ip <address>` is how an example connects to an address while the ticket names the host
    by its DNS name (psexec, smbexec, wmiexec, secretsdump.py document it; atexec and dcomexec do
    not, so they cannot take a ticket here).
  * NetExec documents `--kdcHost`, `-k`, `--use-kcache` and `--dns-server` for smb, wmi, winrm and
    ldap.

NOT ESTABLISHED THERE: impacket's Kerberos exchanges did not succeed against that KDC. getTGT.py
(a password to a TGT) got an AS-REP whose encrypted part did not decode as EncASRepPart, and
getST.py with a TGT that MIT's own kinit had written was refused with KRB_AP_ERR_INAPP_CKSUM; with
pyasn1 0.5.1, 0.6.0 and 0.6.5, and with NetExec's own impacket (0.14.0.dev), the same. Whether
that is the MIT KDC or impacket is unknown: a Windows domain controller is the only thing that can
say. So pass-the-ticket is built on its mechanics being right and is NOT proven end to end: it is
the first thing to try on a lab.
"""

from __future__ import annotations

import base64
import binascii
import re

MAGIC = b"\x05\x04"  # every credential cache file starts with its version: 0x05 0x04
MAX_CCACHE = 4 * 1024 * 1024  # decoded bytes: a full session's cache is kilobytes
# What a plan is previewed with: a cache's first bytes and a marker, never a ticket.
STAND_IN = base64.b64encode(MAGIC + b"turboharness-stand-in").decode("ascii")
_FQDN = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?"
                   r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)+\.?\Z")


def ccache_bytes(value: str) -> bytes:
    """The credential cache's bytes, or ValueError saying what is wrong with `value`."""
    try:
        raw = base64.b64decode(value.strip(), validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("ccache_b64: a Kerberos credential cache, base64-encoded") from None
    if not raw.startswith(MAGIC):
        raise ValueError("ccache_b64: not a Kerberos credential cache (it does not begin with 05 04)")
    if len(raw) > MAX_CCACHE:
        raise ValueError(f"ccache_b64: larger than {MAX_CCACHE // 1024} KB")
    return raw


def check_fqdn(value: str) -> str:
    """A host's DNS name, which is what a ticket names it by. No address (a ticket does not name
    an address), and nothing a tool would read as anything else."""
    value = value.strip().rstrip(".").lower()
    if not _FQDN.fullmatch(value) or value.replace(".", "").isdigit():
        raise ValueError("hostname: the host's DNS name (name.domain.tld), as the ticket names it")
    return value
