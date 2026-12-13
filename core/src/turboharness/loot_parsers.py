"""Turn tool output into loot records.

Pure functions: text in, a list of Parsed out.  Nothing here stores anything or
decides what is true; the depot merges the records and keeps the provenance.

Parsers: secretsdump (impacket), NetExec, Snaffler (plain, TSV and JSON log),
Certipy, and a generic list of hashes (Responder, GetUserSPNs, GetNPUsers,
Rubeus, shadow files, pwdump lines).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"
EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"

PARSERS = ("auto", "secretsdump", "netexec", "snaffler", "certipy", "hashes")

# hash type -> (hashcat mode, what it is).  None: hashcat has no mode for it.
HASH_TYPES: dict[str, tuple[int | None, str]] = {
    "nt": (1000, "NT hash"),
    "lm": (3000, "LM hash"),
    "netntlmv1": (5500, "NetNTLMv1 challenge/response"),
    "netntlmv2": (5600, "NetNTLMv2 challenge/response"),
    "dcc2": (2100, "Domain cached credentials 2 (mscash2)"),
    "krb5tgs_rc4": (13100, "Kerberoast, RC4 (etype 23)"),
    "krb5tgs_aes128": (19600, "Kerberoast, AES128 (etype 17)"),
    "krb5tgs_aes256": (19700, "Kerberoast, AES256 (etype 18)"),
    "krb5asrep_rc4": (18200, "AS-REP roast, RC4 (etype 23)"),
    "krb5asrep_aes128": (32100, "AS-REP roast, AES128 (etype 17)"),
    "krb5asrep_aes256": (32200, "AS-REP roast, AES256 (etype 18)"),
    "krb5pa_rc4": (7500, "Kerberos pre-auth, RC4 (etype 23)"),
    "krb5pa_aes128": (19800, "Kerberos pre-auth, AES128 (etype 17)"),
    "krb5pa_aes256": (19900, "Kerberos pre-auth, AES256 (etype 18)"),
    "md5crypt": (500, "md5crypt ($1$)"),
    "sha256crypt": (7400, "sha256crypt ($5$)"),
    "sha512crypt": (1800, "sha512crypt ($6$)"),
    "bcrypt": (3200, "bcrypt"),
    # DPAPI masterkey rows. Both modes take format version 1 and 2; the MODE follows the row's
    # CONTEXT. Read in the parsers themselves (hashcat 6.2.6 and 8.1.0 alike: src/modules/
    # module_15300.c, module_15310.c): "context != 1 && context != 2" is refused by 15300, and
    # "context != 3" by 15310. dploot writes three rows per masterkey, contexts 1, 2 and 3.
    "dpapimk_ctx12": (15300, "DPAPI masterkey, context 1 and 2"),
    "dpapimk_ctx3": (15310, "DPAPI masterkey, context 3"),
    "dpapimk_unsupported": (None, "DPAPI masterkey row with a context hashcat has no mode for"),
    # The names used before this was read in hashcat's source; same modes, so items stored with
    # them still resolve and still export.
    "dpapimk_v1": (15300, "DPAPI masterkey, context 1 and 2"),
    "dpapimk_v2": (15310, "DPAPI masterkey, context 3"),
    "yescrypt": (None, "yescrypt ($y$); use John the Ripper"),
    # Timeroast (NetExec's timeroast module): hashcat's mode 31300 arrived in 7.0.0 and the runner
    # has 6.2.6, so these are kept for export and never picked by a crack plan.
    "sntp_ms": (None, "SNTP-MS (timeroast); hashcat 7.0 mode 31300, newer than the runner's"),
    "unknown": (None, "not recognised"),
}

_ETYPE = {"23": "rc4", "17": "aes128", "18": "aes256"}
_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
_KRB = re.compile(r"^\$krb5(tgs|asrep|pa)\$(\d+)\$")
_KRB_TGS_WHO = re.compile(r"^\$krb5tgs\$\d+\$\*?([^$*]+)\$([^$*]+)\$")
_KRB_ASREP_WHO = re.compile(r"^\$krb5asrep\$(?:\d+\$)?([^@:$]+)@([^:$]+):")
_KRB_PA_WHO = re.compile(r"^\$krb5pa\$\d+\$([^$]+)\$([^$]+)\$")
_NETNTLMV2 = re.compile(r"^([^:]*)::([^:]*):[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+$")
_NETNTLMV1 = re.compile(r"^([^:]*)::([^:]*):[0-9a-fA-F]{0,48}:[0-9a-fA-F]{48}:[0-9a-fA-F]{16}$")
_DCC2 = re.compile(r"^\$DCC2\$\d+#([^#]+)#[0-9a-fA-F]{32}$")
# $DPAPImk$<format version>*<context>*<sid>*<cipher>*<digest>*... (dploot lib/masterkey.py generate_hash)
_DPAPIMK = re.compile(
    r"^\$DPAPImk\$\d+\*(?P<context>\d+)\*(?P<sid>[^*]+)\*(?P<cipher>[^*]+)\*(?P<digest>[^*]+)\*", re.I)
_CRYPT = (("$1$", "md5crypt"), ("$5$", "sha256crypt"), ("$6$", "sha512crypt"), ("$y$", "yescrypt"),
          ("$2a$", "bcrypt"), ("$2b$", "bcrypt"), ("$2x$", "bcrypt"), ("$2y$", "bcrypt"))


@dataclass
class Parsed:
    """One loot record a parser recognised. Fields are filled as the parser found them."""

    kind: str  # password | hash | key | ticket | certificate | token | file | share | other
    value: str = ""
    account: str = ""
    realm: str = ""
    hash_type: str = ""
    label: str = ""
    context: str = ""
    found_on: list[str] = field(default_factory=list)
    works_on: list[dict] = field(default_factory=list)  # {"asset", "service", "privilege"}
    tags: list[str] = field(default_factory=list)
    meta: dict[str, str] = field(default_factory=dict)
    valid: bool = False  # the tool itself showed that it works
    line: int = 0


def identify_hash(value: str) -> tuple[str, str, str]:
    """(hash type, account, realm) for a self-describing hash, or ("", "", "")."""
    value = value.strip()
    match = _KRB.match(value)
    if match:
        family, etype = match.group(1), _ETYPE.get(match.group(2))
        if etype is None:
            return "unknown", "", ""
        who = {"tgs": _KRB_TGS_WHO, "asrep": _KRB_ASREP_WHO, "pa": _KRB_PA_WHO}[family].match(value)
        account, realm = (who.group(1), who.group(2)) if who else ("", "")
        return f"krb5{family}_{etype}", account, realm
    match = _DCC2.match(value)
    if match:
        return "dcc2", match.group(1), ""
    match = _NETNTLMV2.match(value)
    if match:
        return "netntlmv2", match.group(1), match.group(2)
    match = _NETNTLMV1.match(value)
    if match:
        return "netntlmv1", match.group(1), match.group(2)
    for prefix, name in _CRYPT:
        if value.startswith(prefix):
            return name, "", ""
    m = _DPAPIMK.match(value)
    if m:
        # Keyed on the CONTEXT (the second field), not on the first: that is what selects the mode.
        # Keyed on the first, as this was, two of every three rows dploot writes got a mode that
        # refuses them, and a v2 masterkey could never be cracked from an export.
        kind = {"1": "dpapimk_ctx12", "2": "dpapimk_ctx12", "3": "dpapimk_ctx3"}.get(m.group("context"))
        if kind is None:
            return "dpapimk_unsupported", m.group("sid"), ""
        return kind, m.group("sid"), ""
    return "", "", ""


def hashcat_mode(hash_type: str) -> int | None:
    """The hashcat mode for a hash type, or None when hashcat has no mode for it."""
    return HASH_TYPES.get(hash_type, (None, ""))[0]


# -- secretsdump and friends ------------------------------------------------

_WHO = r"(?:(?P<realm>[^\\/:\s]+)[\\/])?(?P<user>[^:\\/]+)"
_PWDUMP = re.compile(rf"^{_WHO}(?::(?P<rid>\d+))?:(?P<lm>[0-9a-fA-F]{{32}}):(?P<nt>[0-9a-fA-F]{{32}}):::(?P<rest>.*)$")
_KERB_KEY = re.compile(
    rf"^{_WHO}:(?P<etype>aes256-cts-hmac-sha1-96|aes128-cts-hmac-sha1-96|des-cbc-md5|des-cbc-crc|rc4_hmac)"
    r":(?P<key>[0-9a-fA-F]+)$"
)
_MACHINE_HEX = re.compile(rf"^{_WHO}:plain_password_hex:(?P<hex>[0-9a-fA-F]+)$")
_DCC2_LINE = re.compile(rf"^{_WHO}:(?P<hash>\$DCC2\$\d+#[^#]+#[0-9a-fA-F]{{32}})(?::.*)?$")
_DPAPI = re.compile(r"^(?P<name>dpapi_machinekey|dpapi_userkey|NL\$KM)\s*:\s*(?P<key>(?:0x)?[0-9a-fA-F]{16,})$")
_CLEARTEXT_NTDS = re.compile(rf"^{_WHO}:CLEARTEXT:(?P<pw>.+)$")
_CLEARTEXT = re.compile(r"^(?:(?P<realm>[^\\/:\s]+)\\)?(?P<user>\(Unknown User\)|[^:\\/]+):(?P<pw>.+)$")
_USER_HASH = re.compile(r"^(?P<user>[^:$\s][^:$]*):(?P<hash>\$[^:\s]+)(?::.*)?$")
_HISTORY = re.compile(r"_history\d+$")
_HEXDUMP = re.compile(r"^(?:\[|0x|[0-9A-Fa-f]{4}\s{2,})")
_SECTIONS = (
    ("local sam", "sam"),
    ("cached domain logon", "cached"),
    ("lsa secrets", "lsa"),
    ("domain credentials", "ntds"),
    ("ntds", "ntds"),
    ("kerberos keys", "kerberos"),
    ("cleartext passwords", "cleartext"),
)


def _account_tags(user: str) -> list[str]:
    """Tags for an account name: machine for a `$` name (also before `_historyN`), history for a history row."""
    tags = []
    if user.endswith("$") or _HISTORY.sub("", user).endswith("$"):
        tags.append("machine")
    if _HISTORY.search(user):
        tags.append("history")
    return tags


def _dump_line(text: str, section: str, marker: str, cleartext: bool) -> list[Parsed]:
    """One line of secretsdump-style output (without any tool prefix)."""
    match = _PWDUMP.match(text)
    if match:
        user, realm = match["user"], match["realm"] or ""
        tags = _account_tags(user)
        if "status=disabled" in match["rest"].lower():
            tags.append("disabled")
        meta = {"rid": match["rid"]} if match["rid"] else {}
        if section:
            meta["dump"] = section
        nt, lm = match["nt"].lower(), match["lm"].lower()
        out = [
            Parsed("hash", nt, user, realm, "nt", tags=tags + (["blank"] if nt == EMPTY_NT else []), meta=dict(meta))
        ]
        if lm != EMPTY_LM and lm.strip("0"):
            out.append(Parsed("hash", lm, user, realm, "lm", tags=list(tags), meta=dict(meta)))
        return out
    match = _MACHINE_HEX.match(text)
    if match:
        return [
            Parsed("password", match["hex"].lower(), match["user"], match["realm"] or "",
                   label="machine account password, hex of UTF-16LE", tags=["machine"])
        ]
    match = _KERB_KEY.match(text)
    if match:
        return [
            Parsed("key", match["key"].lower(), match["user"], match["realm"] or "", match["etype"],
                   label="Kerberos key", tags=_account_tags(match["user"]))
        ]
    match = _DCC2_LINE.match(text)
    if match:
        return [Parsed("hash", match["hash"], match["user"], match["realm"] or "", "dcc2")]
    match = _DPAPI.match(text)
    if match:
        return [Parsed("key", match["key"], label=match["name"], hash_type="dpapi" if "dpapi" in match["name"] else "")]
    match = _CLEARTEXT_NTDS.match(text)
    if match:
        return [
            Parsed("password", match["pw"], match["user"], match["realm"] or "",
                   label="reversible encryption (NTDS)", tags=_account_tags(match["user"]))
        ]

    hash_type, account, realm = identify_hash(text)
    if hash_type:
        return [Parsed("hash", text, account, realm, hash_type)]
    match = _USER_HASH.match(text)
    if match:
        hash_type, account, realm = identify_hash(match["hash"])
        if hash_type:
            return [Parsed("hash", match["hash"], account or match["user"], realm, hash_type)]

    if cleartext and section in ("lsa", "cleartext") and not _HEXDUMP.match(text):
        match = _CLEARTEXT.match(text)
        if match and len(match["pw"]) <= 256:
            user = "" if match["user"].startswith("(") else match["user"]
            return [
                Parsed("password", match["pw"], user, match["realm"] or "",
                       label=f"LSA secret {marker}".strip(), tags=_account_tags(user))
            ]
    return []


def _section_of(header: str, current: str) -> str:
    """The secretsdump section named by a `[*]` header, or current when the header names none."""
    low = header.lower()
    if "dumping" in low or "grabbed" in low:
        for needle, name in _SECTIONS:
            if needle in low:
                return name
        return ""
    return current


def parse_secretsdump(text: str, cleartext: bool = True) -> list[Parsed]:
    """Parse secretsdump-style output; returns one Parsed per recognised record with its 1-based line."""
    out, section, marker = [], "", ""
    for number, raw in enumerate(text.splitlines(), 1):
        line = _ANSI.sub("", raw).strip()
        if not line:
            continue
        if line.startswith(("[*]", "[+]", "[-]", "[!]")):
            body = line[3:].strip()
            section = _section_of(body, section)
            # inside LSA secrets, "[*] _SC_MSSQL" or "[*] DefaultPassword" names the next secret
            marker = body if section == "lsa" and " " not in body else ""
            continue
        for item in _dump_line(line, section, marker, cleartext):
            item.line = number
            out.append(item)
    return out


def parse_hashes(text: str) -> list[Parsed]:
    """One hash per line; no guessing at clear-text passwords."""
    out = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        found = _dump_line(line, "", "", cleartext=False)
        if not found and _HEX32.match(line):
            found = [Parsed("hash", line.lower(), hash_type="nt", meta={"note": "bare 32 hex, taken as NT"})]
        for item in found:
            item.line = number
            out.append(item)
    return out


# -- NetExec ----------------------------------------------------------------

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_NXC = re.compile(
    r"(?:^|\s)(?P<proto>SMB|LDAP|LDAPS|WINRM|MSSQL|SSH|RDP|FTP|WMI|VNC|NFS)\s+(?P<host>\S+)\s+(?P<port>\d{1,5})"
    r"\s+(?P<name>\S+)\s+(?P<rest>.*)$"
)
_NXC_OK = re.compile(r"^\[\+\]\s+(?:(?P<realm>[^\\/:\s]+)\\)?(?P<user>[^:\s\\]*):(?P<secret>.*)$")
_NXC_TAIL = re.compile(r"\s+(?:\((?:Pwn3d!|admin|Guest)\)|(?:Linux|Windows)?\s*-?\s*Shell access!?)\s*$", re.I)


def parse_netexec(text: str) -> list[Parsed]:
    """Parse NetExec output; returns Parsed records for working sessions and for hashes or passwords per host."""
    out, section = [], {}
    for number, raw in enumerate(text.splitlines(), 1):
        match = _NXC.search(_ANSI.sub("", raw).rstrip())
        if not match:
            continue
        host, proto, rest = match["host"], match["proto"].lower(), match["rest"].strip()
        if rest.startswith(("[*]", "[-]", "[!]")):
            section[host] = _section_of(rest[3:], "")
            continue
        if rest.startswith("[+]"):
            section[host] = _section_of(rest[3:], "")
            if section[host] or "dumping" in rest.lower():
                continue
            ok = _NXC_OK.match(rest)
            if not ok:
                continue
            secret, admin, guest = ok["secret"], False, False
            while True:
                tail = _NXC_TAIL.search(secret)
                if not tail:
                    break
                admin = admin or "pwn3d" in tail.group(0).lower() or "admin" in tail.group(0).lower()
                guest = guest or "guest" in tail.group(0).lower()
                secret = secret[: tail.start()]
            secret = secret.strip()
            # a Guest session accepts any password, and an empty one is a null session: neither is a credential
            if guest or not secret or not ok["user"]:
                continue
            works = [{"asset": host, "service": proto, "privilege": "admin" if admin else "user"}]
            nt = secret.split(":")[-1]
            if _HEX32.match(nt) and all(_HEX32.match(part) for part in secret.split(":")):
                item = Parsed("hash", nt.lower(), ok["user"], ok["realm"] or "", "nt", works_on=works, valid=True)
            else:
                item = Parsed("password", secret, ok["user"], ok["realm"] or "", works_on=works, valid=True)
            item.tags, item.line = _account_tags(ok["user"]), number
            out.append(item)
            continue
        for item in _dump_line(rest, section.get(host, ""), "", cleartext=True):
            item.found_on, item.line = [host], number
            out.append(item)
    return out


# -- Snaffler ---------------------------------------------------------------

_SNAFFLER = re.compile(
    r"\[(?P<who>[^\]\t]*@[^\]\t]*)\][ \t]+(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\dZ)[ \t]+\[(?P<type>File|Share|Dir)\][ \t]+(?P<body>.*)$"
)
_SNAFFLER_FILE = re.compile(
    r"^\{(?P<triage>\w+)\}<(?P<rule>[^|]*)\|(?P<access>[RWM]*)\|(?P<matched>.*)\|(?P<size>[^|>]*)"
    r"\|(?P<modified>\d{4}-\d\d-\d\d \d\d:\d\d:\d\dZ)>\((?P<path>.*?)\)(?: (?P<context>.*))?$"
)
_SNAFFLER_SHARE = re.compile(r"^\{(?P<triage>\w+)\}<(?P<path>[^>]*)>\((?P<access>[RWM]*)\)\s?(?P<comment>.*)$")
_SNAFFLER_DIR = re.compile(r"^\{(?P<triage>\w+)\}\((?P<path>.*)\)$")
_UNC_HOST = re.compile(r"^\\\\([^\\]+)\\")


def _unc_host(path: str) -> list[str]:
    """The host part of a UNC path as a one-element list, or an empty list when the path is not UNC."""
    match = _UNC_HOST.match(path)
    return [match.group(1)] if match else []


def _snaffler_file(
    triage: str,
    rule: str,
    access: str,
    matched: str,
    size: str,
    modified: str,
    path: str,
    context: str,
    who: str,
) -> Parsed:
    """Build a Parsed file record from the fields of a Snaffler File line; value is the context, label the path."""
    path = path.replace("#_as_#", " (as ") + (")" if "#_as_#" in path else "")
    return Parsed(
        "file",
        value=context.replace("\\r", "").replace("\\n", "\n").strip(),
        label=path,
        found_on=_unc_host(path),
        tags=[triage.lower()],
        meta={k: v for k, v in {"rule": rule, "triage": triage, "access": access, "matched": matched,
                                "size": size, "modified": modified, "snaffled_as": who}.items() if v},
    )


def parse_snaffler(text: str) -> list[Parsed]:
    """Parse Snaffler plain, TSV or JSON-log output; returns Parsed records for files, shares and directories."""
    lines = text.splitlines()
    if text.lstrip().startswith("{"):  # JSON log: {"entries": [{"message": "<the plain line>"}, ...]}
        try:
            lines = [str(entry.get("message", "")) for entry in json.loads(text).get("entries", [])]
        except (ValueError, AttributeError):
            pass
    out = []
    for number, raw in enumerate(lines, 1):
        match = _SNAFFLER.search(raw.rstrip("\r\n"))
        if not match:
            continue
        kind, body, who = match["type"], match["body"], match["who"]
        item = None
        if "\t" in body:  # TSV (-y): every field is separated by a tab
            f = body.split("\t")
            if kind == "File" and len(f) >= 10:
                item = _snaffler_file(f[0], f[1], "".join(f[2:5]), f[5], f[6], f[7], f[8] + f[9], "\t".join(f[10:]), who)
            elif kind == "Share" and len(f) >= 2:
                item = Parsed("share", label=f[1], found_on=_unc_host(f[1]), tags=[f[0].lower()],
                              meta={"access": f[2] if len(f) > 2 else "", "triage": f[0]})
            elif kind == "Dir" and len(f) >= 2:
                item = Parsed("share", label=f[1], found_on=_unc_host(f[1]), tags=[f[0].lower(), "dir"],
                              meta={"triage": f[0]})
        elif kind == "File":
            m = _SNAFFLER_FILE.match(body)
            if m:
                item = _snaffler_file(m["triage"], m["rule"], m["access"], m["matched"], m["size"], m["modified"],
                                      m["path"], m["context"] or "", who)
        elif kind == "Share":
            m = _SNAFFLER_SHARE.match(body)
            if m:
                item = Parsed("share", label=m["path"], found_on=_unc_host(m["path"]), tags=[m["triage"].lower()],
                              meta={"access": m["access"], "comment": m["comment"], "triage": m["triage"]})
        else:
            m = _SNAFFLER_DIR.match(body)
            if m:
                item = Parsed("share", label=m["path"], found_on=_unc_host(m["path"]),
                              tags=[m["triage"].lower(), "dir"], meta={"triage": m["triage"]})
        if item is not None:
            item.meta = {k: v for k, v in item.meta.items() if v}
            item.line = number
            out.append(item)
    return out


# -- Certipy ----------------------------------------------------------------

_CERTIPY_HASH = re.compile(r"Got hash for '(?P<who>[^']+)':\s*(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32})")
_CERTIPY_PRINCIPAL = re.compile(r"(?:Using principal:\s*|with UPN\s+)'?(?P<who>[^'\s]+@[^'\s]+)")
_CERTIPY_FILE = re.compile(
    r"(?:Saved|Wrote|Saving|Writing) (?P<what>certificate and private key|credential cache|private key|certificate)"
    r" to '(?P<file>[^']+)'"
)


def _split_upn(who: str) -> tuple[str, str]:
    """Split user@realm at the first @; returns (account, realm), with realm empty when there is no @."""
    account, _, realm = who.partition("@")
    return account, realm


def parse_certipy(text: str) -> list[Parsed]:
    """Parse Certipy output; returns Parsed records for recovered NT hashes and for saved files."""
    out, principal = [], ""
    for number, raw in enumerate(text.splitlines(), 1):
        line = _ANSI.sub("", raw)
        match = _CERTIPY_PRINCIPAL.search(line)
        if match:
            principal = match["who"].strip("'")
        match = _CERTIPY_HASH.search(line)
        if match:
            account, realm = _split_upn(match["who"])
            out.append(Parsed("hash", match["nt"].lower(), account, realm, "nt", label="from certificate (PKINIT)",
                              tags=_account_tags(account), line=number))
            continue
        match = _CERTIPY_FILE.search(line)
        if match:
            account, realm = _split_upn(principal)
            kind = "ticket" if "cache" in match["what"] else "certificate"
            out.append(Parsed(kind, match["file"], account, realm, label=match["file"],
                              meta={"note": "the file is on the machine where Certipy ran"}, line=number))
    return out


# -- entry point ------------------------------------------------------------

def detect(text: str) -> str:
    """Name the parser that fits the text: snaffler, certipy, netexec, secretsdump or hashes."""
    sample = "\n".join(text.splitlines()[:400])
    if re.search(r"\[(File|Share|Dir)\][ \t]+\{?\w+", sample) and "@" in sample:
        return "snaffler"
    if sample.lstrip().startswith("{") and '"entries"' in sample:
        return "snaffler"
    if "Certipy" in sample or "Got hash for '" in sample:
        return "certipy"
    if _NXC.search(_ANSI.sub("", sample.splitlines()[0] if sample else "")) or len(
        [1 for line in sample.splitlines() if _NXC.search(_ANSI.sub("", line))]
    ) >= 2:
        return "netexec"
    if "[*]" in sample or any(_PWDUMP.match(line.strip()) for line in sample.splitlines()[:50]):
        return "secretsdump"
    return "hashes"


def parse(parser: str, text: str) -> tuple[str, list[Parsed]]:
    """(parser actually used, records)."""
    if parser not in PARSERS:
        raise ValueError(f"parser: {' | '.join(PARSERS)}")
    used = detect(text) if parser == "auto" else parser
    function = {
        "secretsdump": parse_secretsdump,
        "netexec": parse_netexec,
        "snaffler": parse_snaffler,
        "certipy": parse_certipy,
        "hashes": parse_hashes,
    }[used]
    return used, function(text)
