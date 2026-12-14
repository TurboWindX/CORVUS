"""The lockout governor: a count, per account, of the logins this harness has sent.

A domain locks an account after a number of wrong passwords inside a time window. A job that
stays under that number proves nothing about the job after it: three approved jobs in a row, one
wrong password each, lock every account they share. Nothing a single job can see prevents that,
so the count is kept here, outside any job and outside the model, and every job that logs in is
held to it by the runner before it sends anything.

It is a limiter. It can make the harness send less, and nothing else:

  * a login is written to the ledger BEFORE it is sent, and stays counted for the whole
    observation window unless that same job comes back with positive proof that the login was
    accepted. "No error" is not proof. A proven login stops counting; it erases nothing else;
  * a count read from the domain (badPwdCount) can raise what the ledger says, never lower it;
  * no limit known for an account's domain, an account or domain that cannot be named, a ledger
    that cannot be read, a ledger that is new and has not been told what was sent before: nothing
    is sent for that account;
  * two jobs that log in to one domain take turns.

What is stored: account name, domain (or host, for a local account), the kind of secret (the word
"password", never the value), the job's id and the time. Never a password, a hash or a key.

NOT VERIFIED against a real domain controller: which failed logins raise badPwdCount (NTLM,
Kerberos pre-authentication, an LDAP bind, a logon forwarded by a member server, a ticket or a
certificate). The governor does not decide that question: it counts every login alike. The
tests run against fakes with an injected clock.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from pydantic import BaseModel

# One more wrong password must still leave this many attempts before the threshold. With 1, the
# count after a send is at most threshold - 1: the account is never taken to its last attempt.
MARGIN = 1
# How long a policy read from a domain controller is believed. After that it is read again, or
# the declared limit applies, or nothing is sent.
POLICY_MAX_AGE_S = 3600
# The longest observation window a domain can set (99,999 minutes). A window that could not be
# read is taken to be this long: the count then simply does not expire.
MAX_WINDOW_S = 99999 * 60
# Rows older than this are dropped when the ledger is opened. No window is that long.
KEEP_S = MAX_WINDOW_S + 86400
LEDGER_NAME = "lockout.sqlite"

DOMAIN, HOST = "domain:", "host:"


class LockoutError(Exception):
    """The governor will not let this login be sent. The text is safe to show: it names accounts
    and domains, never a secret."""


class LedgerError(LockoutError):
    """The ledger cannot be read or written, or is new and unseeded."""


class Unidentified(LockoutError):
    """The request logs in, and the account or its domain cannot be named."""


# -- who a request logs in as --------------------------------------------------------------------

# A field of a request that holds the secret of a login, and the word the ledger keeps for it.
LOGIN_SECRETS: dict[str, str] = {
    "password": "password",
    "nt_hash": "hash",
    "lm_hash": "hash",
    "user_nthash": "hash",
    "aes_key": "key",
    "ccache_b64": "ticket",
    "certificate_b64": "certificate",
    "secret": "password",
}
# Fields whose names look like a login's secret and are not one: the reason is the whole entry.
# The no-bypass test reads both tables: a field it cannot place in either fails the test.
NOT_A_LOGIN: dict[str, str] = {
    "new_password": "the value a write sets on another account, not what the job logs in with",
    "new_nt_hash": "the value a write sets on another account",
    "original_nt_hash": "the value a revert puts back",
    "computer_password": "the password given to a machine account the job creates",
    "nthash": "the key a ticket is forged with, offline",
    "hashes": "hashes to crack offline",
    "ticket_path": "where a ticket is written",
    "additional_ticket": "a ticket presented beside the login, not the login",
    "credential_id": "the depot's name for a secret, not the secret",
    "key_size": "a size",
    "user_names": "names looked for in files",
    "auth": "the kind of web authentication",
    "auth_name": "the name of a header",
    "auth_method": "how the login is made",
    "authenticate": "a switch",
    "use_ccache": "a switch",
    "secret_env": "the name of a variable",
    "local_auth": "a switch: the account lives on the host, not in a domain",
    "auth_user": "the name of the account a ticket request logs in as",
    "hash_type": "the kind of a hash, for the cracker",
    "secret_account": "whose secret a plugin is given: a name",
    "secret_domain": "the domain of that account: a name",
    "reader_password": "the login a spray reads the directory's counters with; counted as the reader's own login",
    "reader_nt_hash": "the same, as an NT hash",
}
# Models that are read by their own rule instead of the general one.
_LOGIN_USER_FIELD = {"TicketerRequest": "auth_user"}
_LOGIN_SECRET_FIELDS = {"TicketerRequest": ("password", "user_nthash")}
_DC_FIELDS = ("dc_ip", "domain_controller")
_HOST_FIELDS = ("host", "target")

_DOWNLEVEL = re.compile(r"^(?P<domain>[^\\/@]+)[\\/](?P<name>[^\\/]+)$")
_UPN = re.compile(r"^(?P<name>[^@\\/]+)@(?P<domain>[^@\\/]+)$")
_DNS = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
_NAME_OK = re.compile(r"^[^\x00-\x1f\x7f]{1,256}$")


@dataclass(frozen=True, order=True)
class Account:
    """One row of the count: an account, in the place that counts its failures. `scope` is
    `domain:<dns name>` or, for an account that lives on one machine, `host:<address>`."""

    scope: str
    name: str

    def label(self) -> str:
        where = self.scope.split(":", 1)[1]
        return f"{where}\\{self.name}" + (" (local)" if self.scope.startswith(HOST) else "")


@dataclass(frozen=True)
class Limit:
    """What a domain allows: `threshold` wrong passwords inside `window_s` seconds. A threshold
    of 0 means the domain says lockout is off, and is only ever read, never declared."""

    threshold: int
    window_s: int
    source: str  # "read", "declared", or "read+declared"

    def public(self) -> dict:
        return {"threshold": self.threshold, "window_s": self.window_s, "source": self.source}


@dataclass(frozen=True)
class Declared:
    """What the operator wrote in scope.yaml (`lockout:`). The runner reads the file itself."""

    domains: dict[str, Limit]
    short_names: dict[str, str]
    local: Limit | None

    @classmethod
    def from_scope(cls, config: Any) -> "Declared":
        domains: dict[str, Limit] = {}
        short: dict[str, str] = {}
        for raw, entry in (getattr(config, "domains", None) or {}).items():
            name = canonical_domain(raw)
            domains[name] = Limit(entry.threshold, entry.window_minutes * 60, "declared")
            if getattr(entry, "netbios", None):
                short[entry.netbios.strip().lower()] = name
        local = getattr(config, "local_accounts", None)
        return cls(domains, short, Limit(local.threshold, local.window_minutes * 60, "declared") if local else None)

    @classmethod
    def nothing(cls) -> "Declared":
        return cls({}, {}, None)

    def for_scope(self, scope: str) -> Limit | None:
        return self.local if scope.startswith(HOST) else self.domains.get(scope[len(DOMAIN):])


@dataclass(frozen=True)
class Login:
    """Who one request logs in as. `many` is a spray: its accounts are judged one by one, and the
    ones without room are left out. `read_from` is the address the request itself names as the
    domain controller, the only place a policy is read from. `secrets` never leaves the runner's
    memory: it is there to be starred out of error text and to make the reader's login."""

    accounts: tuple[Account, ...]
    kind: str
    many: bool = False
    read_from: str | None = None
    protocol: str = "smb"
    secrets: frozenset[str] = frozenset()
    # A login that may read the directory's own counters: `reader` is one a spray was given for
    # the purpose, `own` is the job's own (used only once the ledger has seen it accepted). Each
    # is {"username", "password" or "nt_hash", "kind", "secrets"}; it stays in the runner's memory.
    reader: dict | None = None
    own: dict | None = None
    attempts: int = 1

    @property
    def scopes(self) -> list[str]:
        return sorted({account.scope for account in self.accounts})


def canonical_domain(value: str) -> str:
    return value.strip().rstrip(".").lower()


def _domain_scope(raw: str, declared: Declared) -> str:
    """`domain:<dns name>` for what a request calls the domain. One domain under two names would
    be two counts, so a short (NetBIOS) name is accepted only when scope.yaml says which domain
    it is."""
    name = canonical_domain(raw)
    if not name:
        raise Unidentified("the login names no domain")
    if "." not in name:
        full = declared.short_names.get(name)
        if full is None:
            raise Unidentified(
                f"the domain is given by its short name {name!r}, and scope.yaml does not say which domain that is "
                "(lockout.domains.<dns name>.netbios)")
        name = full
    if not _DNS.match(name):
        raise Unidentified("the login's domain is not a DNS name")
    return DOMAIN + name


def _account_name(raw: str) -> str:
    name = raw.strip().lower()
    if not name or not _NAME_OK.match(name):
        raise Unidentified("the login names no account")
    return name


def accounts_for(username: str, domain: str | None, *, local_host: str | None, declared: Declared) -> list[Account]:
    """The count rows one login touches. A name that carries its own domain (`DOM\\user`,
    `user@dom`) is counted there, and also under the request's `domain` when that differs: which
    of the two the tool sends is not decided here, and a second row can only make the harness
    send less."""
    username = username.strip()
    embedded = None
    if found := _DOWNLEVEL.match(username) or _UPN.match(username):
        embedded, username = found.group("domain"), found.group("name")
    name = _account_name(username)
    if local_host and not embedded:
        return [Account(HOST + local_host.strip().lower(), name)]
    scopes = []
    if embedded:
        scopes.append(_domain_scope(embedded, declared))
    if domain and domain.strip() not in ("", "."):
        scope = _domain_scope(domain, declared)
        if scope not in scopes:
            scopes.append(scope)
    if not scopes:
        raise Unidentified(f"the login as {name!r} names no domain, and is not marked as a local account")
    return [Account(scope, name) for scope in scopes]


def account_name(raw_user: str) -> str:
    """Normalized bare lower-cased account name (stripping downlevel DOMAIN\\ or UPN @domain)."""
    text = raw_user.strip()
    if found := _DOWNLEVEL.match(text) or _UPN.match(text):
        text = found.group("name")
    return text.lower()


def _attempt_count(request: BaseModel) -> int:
    """Upper bound on authentication attempts a single job may send per account."""
    kind = type(request).__name__
    if kind == "PluginRequest":
        return max(1, len(getattr(request, "targets", None) or ()))
    if kind == "SnaffleRequest":
        return max(1, len(getattr(request, "hosts", None) or ()))
    if kind == "GppRequest":
        return max(1, len(getattr(request, "modules", None) or ()))
    if kind == "FileReadRequest":
        return max(1, len(getattr(request, "files", None) or ()))
    return 1


def _set(request: BaseModel, name: str) -> Any:
    value = getattr(request, name, None)
    return value if value not in (None, "", False) else None


def _hash_forms(value: str) -> set[str]:
    return {value, value.lower(), value.upper()}


def login_of(request: Any, declared: Declared) -> Login | None:
    """The login a runner request would send, or None when it sends none (no secret on it).
    Raises Unidentified when it holds a secret and the account cannot be named: that request is
    refused, because a login that cannot be counted cannot be limited.

    The rule is general on purpose: it reads the fields a request has, by name, so a playbook
    added later is governed without anyone remembering to say so. The few models that need a
    rule of their own are named here and nowhere else."""
    if not isinstance(request, BaseModel):
        return None
    kind_of_model = type(request).__name__
    if kind_of_model == "WebRequest":
        return _web_login(request, declared)
    if kind_of_model == "PluginRequest":
        return _plugin_login(request, declared)
    nested = getattr(request, "login", None)
    if isinstance(nested, BaseModel):  # a request that wraps another's login (pullfile)
        inner = login_of(nested, declared)
        if inner is None:
            return None
        hosts = getattr(nested, "hosts", None) or ()
        return Login(inner.accounts, inner.kind, many=inner.many, read_from=inner.read_from,
                     protocol=inner.protocol, secrets=inner.secrets, reader=inner.reader,
                     own=inner.own, attempts=max(inner.attempts, len(hosts)))

    secret_fields = _LOGIN_SECRET_FIELDS.get(kind_of_model, tuple(LOGIN_SECRETS))
    held = [(name, _set(request, name)) for name in secret_fields if _set(request, name)]
    if not held:
        return None
    kinds = {LOGIN_SECRETS[name] for name, _ in held}
    kind = next(k for k in ("password", "hash", "key", "certificate", "ticket") if k in kinds)
    secrets: set[str] = set()
    for name, value in held:
        secrets |= _hash_forms(str(value)) if LOGIN_SECRETS[name] in ("hash", "key") else {str(value)}

    read_from = next((str(v) for f in _DC_FIELDS if (v := _set(request, f))), None)
    protocol = str(getattr(getattr(request, "protocol", None), "value", "") or "smb")
    domain = _set(request, "domain")
    users = getattr(request, "users", None)
    if isinstance(users, list) and users:  # a spray: one secret, many accounts
        accounts = [a for user in users for a in accounts_for(user, domain, local_host=None, declared=declared)]
        return Login(tuple(dict.fromkeys(accounts)), kind, many=True, read_from=read_from,
                     protocol=protocol, secrets=frozenset(secrets),
                     reader=_reader(_set(request, "reader_username"), _set(request, "reader_password"),
                                    _set(request, "reader_nt_hash")))
    username = _set(request, _LOGIN_USER_FIELD.get(kind_of_model, "username"))
    if username is None:
        raise Unidentified("the request holds a login's secret and names no account")
    local_host = None
    if _set(request, "local_auth"):
        local_host = next((str(v) for f in _HOST_FIELDS if (v := _set(request, f))), None)
        if local_host is None:
            raise Unidentified("a local account, and the request names no host")
    accounts = accounts_for(str(username), domain, local_host=local_host, declared=declared)
    own = None if local_host else _reader(accounts[0].name, _set(request, "password"), _set(request, "nt_hash"))
    return Login(tuple(accounts), kind, read_from=read_from, protocol=protocol, secrets=frozenset(secrets),
                 own=own, attempts=_attempt_count(request))


def _reader(username: Any, password: Any, nt_hash: Any) -> dict | None:
    """A login the directory can be asked with: a name and a password or an NT hash."""
    if not username or not (password or nt_hash):
        return None
    name = str(username).strip()
    if found := _DOWNLEVEL.match(name) or _UPN.match(name):
        name = found.group("name")
    secrets = {str(password)} if password else _hash_forms(str(nt_hash))
    return {"username": name, "password": str(password) if password else None,
            "nt_hash": None if password else str(nt_hash), "kind": "password" if password else "hash",
            "secrets": secrets}


def _web_login(request: Any, declared: Declared) -> Login | None:
    """HTTP Basic sends a name and a password, and the server behind it is often the domain (IIS,
    Exchange, ADFS). A name that carries a domain is counted there. A bare name is counted on the
    host; when the core says the directory knows an account of that name, it is counted on that
    domain as well. Bearer, Cookie and header credentials are tokens, not password guesses, and
    are not counted. A password sent in a form body is not recognised as a login at all."""
    if getattr(getattr(request, "auth", None), "value", None) != "basic" or not _set(request, "secret"):
        return None
    username = _set(request, "username")
    if username is None:
        raise Unidentified("HTTP Basic authentication without a user name")
    host = web_host(request)
    if host is None:
        raise Unidentified("HTTP Basic authentication, and the request names no host")
    accounts = accounts_for(str(username), None, local_host=host, declared=declared)
    if all(a.scope.startswith(HOST) for a in accounts):
        for known in getattr(request, "directory_domains", None) or []:
            accounts += accounts_for(str(username), str(known), local_host=None, declared=declared)
    return Login(tuple(dict.fromkeys(accounts)), "password", secrets=frozenset({str(request.secret)}))


def web_host(request: Any) -> str | None:
    from urllib.parse import urlsplit

    url = _set(request, "url")
    if url:
        with contextlib.suppress(ValueError):
            if host := urlsplit(str(url)).hostname:
                return host.lower()
    targets = getattr(request, "targets", None) or []
    return str(targets[0]).lower() if len(targets) == 1 else None


def _plugin_login(request: Any, declared: Declared) -> Login | None:
    """A plugin is the operator's own program. Given a depot secret it may log in with it, and the
    runner cannot see as whom unless the request says so."""
    if not _set(request, "secret"):
        return None
    username = _set(request, "secret_account")
    if username is None:
        raise Unidentified(
            "the plugin is given a secret and the request does not say whose it is (secret_account), "
            "so its logins cannot be counted")
    host = next(iter(getattr(request, "targets", None) or []), None)
    domain = _set(request, "secret_domain")
    accounts = accounts_for(str(username), domain, local_host=None if domain else host, declared=declared)
    return Login(tuple(accounts), "password", secrets=frozenset({str(request.secret)}),
                 attempts=_attempt_count(request))


# -- the policy ----------------------------------------------------------------------------------

_WINDOW_LABEL = re.compile(r"\bReset[ \t]+Account[ \t]+Lockout[ \t]+Counter\b", re.I)
_WINDOW_VALUE = re.compile(r"[ \t]*:[ \t]*([0-9]{1,6})[ \t]*minutes?[ \t]*", re.I)


def parse_window(text: str) -> int | None:
    """The observation window, in seconds, from `nxc --pass-pol` output. Every line that names it
    must be complete and they must agree, as for the threshold. NOT VERIFIED: the wording of this
    line is not recorded in this repository. If NetExec words it differently this returns None,
    and without a declared window nothing is sent."""
    window = None
    for line in text.splitlines():
        label = _WINDOW_LABEL.search(line)
        if label is None:
            continue
        field = _WINDOW_VALUE.fullmatch(line, label.end())
        if field is None:
            return None
        value = int(field.group(1)) * 60
        if window is not None and value != window:
            return None
        window = value
    return window


def strictest(read: Limit | None, declared: Limit | None) -> Limit | None:
    """The limit that applies: the lower threshold and the longer window of what the domain said
    and what the operator declared. A declaration can never say "off", so a domain that reads as
    off is held to the declaration when there is one."""
    if read is None or declared is None:
        return read or declared
    threshold = declared.threshold if read.threshold == 0 else min(read.threshold, declared.threshold)
    return Limit(threshold, max(read.window_s, declared.window_s), "read+declared")


def room(count: int, limit: Limit, needed: int = 1) -> bool:
    """May `needed` more logins be sent to an account that stands at `count`?"""
    return limit.threshold == 0 or count + max(1, needed) <= limit.threshold - MARGIN


# -- the ledger ----------------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS attempts(
    id TEXT PRIMARY KEY, scope TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
    job TEXT NOT NULL, sent_at REAL NOT NULL, accepted INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS attempts_by_account ON attempts(scope, name, sent_at);
CREATE TABLE IF NOT EXISTS limits(
    scope TEXT PRIMARY KEY, threshold INTEGER NOT NULL, window_s INTEGER NOT NULL,
    read_at REAL NOT NULL, read_from TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS seen(
    scope TEXT NOT NULL, name TEXT NOT NULL, bad INTEGER NOT NULL, locked INTEGER NOT NULL,
    seen_at REAL NOT NULL, PRIMARY KEY(scope, name));
"""


def _iso(when: float) -> str:
    return datetime.fromtimestamp(when, timezone.utc).isoformat(timespec="seconds")


def _epoch(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    return datetime.fromisoformat(str(value)).timestamp()


@dataclass
class Decision:
    """What the ledger let through for one job. Everything in it may be shown and logged."""

    job: str
    at: float
    kind: str
    limits: dict[str, Limit]
    sent: list[Account]
    skipped: list[dict]
    accepted: list[Account]

    def public(self) -> dict:
        return {
            "job": self.job, "at": _iso(self.at), "kind": self.kind,
            "limits": {scope: limit.public() for scope, limit in self.limits.items()},
            "sent": [[a.scope, a.name] for a in self.sent],
            "skipped": self.skipped,
            "accepted": [[a.scope, a.name] for a in self.accepted],
        }


class Ledger:
    """The count, in one SQLite file the runner owns. Every method either answers from the file
    or raises LedgerError; none of them guesses."""

    def __init__(self, path: Path, clock=time.time) -> None:
        self.path = Path(path)
        self.clock = clock
        self._conn: sqlite3.Connection | None = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")  # a row is on the disk before the login is sent
            conn.executescript(_SCHEMA)
            if conn.execute("SELECT value FROM meta WHERE key='born'").fetchone() is None:
                conn.execute("INSERT INTO meta VALUES('born', ?)", (repr(self.clock()),))
            conn.execute("DELETE FROM attempts WHERE sent_at < ?", (self.clock() - KEEP_S,))
            conn.execute("DELETE FROM seen WHERE seen_at < ?", (self.clock() - KEEP_S,))
        except (sqlite3.Error, OSError) as exc:
            raise LedgerError(f"the attempt ledger cannot be opened ({type(exc).__name__})") from None
        self._conn = conn
        return conn

    def _run(self, sql: str, args: Iterable = ()) -> list:
        try:
            return self._db().execute(sql, tuple(args)).fetchall()
        except sqlite3.Error as exc:
            self.close()
            raise LedgerError(f"the attempt ledger cannot be read ({type(exc).__name__})") from None

    def close(self) -> None:
        if self._conn is not None:
            with contextlib.suppress(sqlite3.Error):
                self._conn.close()
            self._conn = None

    # -- has it been told what went before? ------------------------------------------------------

    def seeded(self) -> bool:
        return bool(self._run("SELECT 1 FROM meta WHERE key='seeded'"))

    def must_be_seeded(self) -> None:
        """A ledger that has just been made knows of nothing. That is true on the first day and
        equally true the day after its file was lost, and the ledger cannot tell which. So it
        lets nothing through until the core has replayed what the evidence log says was sent."""
        if not self.seeded():
            raise LedgerError(
                "the attempt ledger is new and has not been given the logins already on record. "
                "The core replays them from the evidence log when it next dispatches a job")

    def seed(self, records: Iterable[dict], *, complete: bool) -> int:
        """Add what earlier jobs sent, from the evidence log. It only ever adds: a row that is
        already here is left as it is, and nothing is marked accepted that the ledger itself
        holds as counted."""
        added = 0
        try:
            db = self._db()
            db.execute("BEGIN IMMEDIATE")
            for record in records:
                job, kind, at = str(record["job"]), str(record.get("kind") or "password"), _epoch(record["at"])
                accepted = {(str(s), str(n)) for s, n in record.get("accepted") or []}
                for scope, name in record.get("sent") or []:
                    row = (f"{job}:{scope}:{name}", str(scope), str(name), kind, job, at,
                           1 if (str(scope), str(name)) in accepted else 0)
                    added += db.execute("INSERT OR IGNORE INTO attempts VALUES(?,?,?,?,?,?,?)", row).rowcount
            if complete:
                db.execute("INSERT OR IGNORE INTO meta VALUES('seeded', ?)", (repr(self.clock()),))
            db.execute("COMMIT")
        except (sqlite3.Error, KeyError, TypeError, ValueError) as exc:
            with contextlib.suppress(sqlite3.Error):
                self._conn and self._conn.execute("ROLLBACK")
            raise LedgerError(f"the attempt ledger could not be seeded ({type(exc).__name__})") from None
        return added

    # -- what the domain said --------------------------------------------------------------------

    def remember_limit(self, scope: str, threshold: int, window_s: int, read_from: str) -> None:
        self._run("INSERT OR REPLACE INTO limits VALUES(?,?,?,?,?)",
                  (scope, int(threshold), int(window_s), self.clock(), read_from))

    def read_limit(self, scope: str) -> Limit | None:
        """The last policy read from this domain, while it is still believed."""
        rows = self._run("SELECT threshold, window_s, read_at FROM limits WHERE scope=?", (scope,))
        if not rows or self.clock() - rows[0][2] > POLICY_MAX_AGE_S:
            return None
        return Limit(rows[0][0], rows[0][1], "read")

    def observe(self, account: Account, bad: int, locked: bool) -> None:
        """What the domain itself said of an account just now: its count of wrong passwords, from
        its own users and other tools as well as from here, and whether it is locked."""
        self._run("INSERT OR REPLACE INTO seen VALUES(?,?,?,?,?)",
                  (account.scope, account.name, max(0, int(bad)), 1 if locked else 0, self.clock()))

    # -- the count -------------------------------------------------------------------------------

    def standing(self, account: Account, window_s: int) -> tuple[int, bool, float | None]:
        """(count, locked, when the count is free again if nothing more is sent).

        How a domain forgets wrong passwords is not settled here. It may drop each one a window
        after it was sent, or it may keep the whole count until a full window has passed with no
        new failure. The second forgets later, so that is what is counted: a login stays counted
        while the logins after it follow each other by less than a window, back from now. Under
        the first rule this counts too much, which is the safe side.

        The count is the larger of what was sent from here and what the domain said plus what was
        sent since: the ledger is a floor, and a read can only raise it."""
        now = self.clock()
        window = window_s or KEEP_S
        own = [row[0] for row in self._run(
            "SELECT sent_at FROM attempts WHERE scope=? AND name=? AND accepted=0 ORDER BY sent_at DESC",
            (account.scope, account.name))]
        seen = self._run("SELECT bad, locked, seen_at FROM seen WHERE scope=? AND name=?", (account.scope, account.name))
        bad, was_locked, seen_at = seen[0] if seen else (0, 0, None)
        events = [(sent, True) for sent in own]
        if seen_at is not None and (bad > 0 or was_locked):
            events.append((seen_at, False))  # the domain held a count then: the quiet period starts there at best
        counted: list[float] = []
        seen_counts, latest, cutoff = False, None, now - window
        for when, is_own in sorted(events, reverse=True):
            if when < cutoff:
                break
            latest = when if latest is None else latest
            cutoff = when - window
            if is_own:
                counted.append(when)
            else:
                seen_counts = True
        count = len(counted)
        if seen_counts:
            count = max(count, bad + sum(1 for sent in counted if sent > seen_at))
        return count, bool(seen_counts and was_locked), (latest + window if latest is not None and window_s else None)

    def proven(self, account: Account) -> bool:
        """Has a login as this account been accepted, as far as this ledger saw?"""
        return bool(self._run("SELECT 1 FROM attempts WHERE scope=? AND name=? AND accepted=1 LIMIT 1",
                              (account.scope, account.name)))

    def reserve(self, job: str, accounts: Iterable[Account], kind: str, limits: dict[str, Limit | None],
                reasons: dict[str, str] | None = None, *, attempts: int = 1) -> Decision:
        """Judge each account and write down the ones that may be sent, in one transaction that is
        on the disk when this returns. An account with no limit for its scope is skipped with the
        reason given for that scope."""
        self.must_be_seeded()
        now = self.clock()
        needed = max(1, int(attempts))
        decision = Decision(job, now, kind, {s: l for s, l in limits.items() if l is not None}, [], [], [])
        rows = []
        for account in accounts:
            limit = limits.get(account.scope)
            if limit is None:
                why = (reasons or {}).get(account.scope) or "no lockout limit is known for it"
                decision.skipped.append({"scope": account.scope, "name": account.name, "why": why, "free_at": None})
                continue
            count, locked, free_at = self.standing(account, limit.window_s)
            if locked:
                why = "the domain reports the account as locked"
            elif not room(count, limit, needed):
                more = "one more" if needed == 1 else f"{needed} more"
                why = (f"{count} of {limit.threshold} wrong passwords are counted against it in the window; "
                       f"{more} would leave fewer than {MARGIN} spare")
            else:
                decision.sent.append(account)
                for idx in range(needed):
                    row_id = f"{job}:{account.scope}:{account.name}" if idx == 0 else f"{job}:{account.scope}:{account.name}#{idx}"
                    rows.append((row_id, account.scope, account.name, kind, job, now, 0))
                continue
            decision.skipped.append({"scope": account.scope, "name": account.name, "why": why,
                                     "free_at": _iso(free_at) if free_at else None})
        try:
            db = self._db()
            db.execute("BEGIN IMMEDIATE")
            db.executemany("INSERT OR IGNORE INTO attempts VALUES(?,?,?,?,?,?,?)", rows)
            db.execute("COMMIT")
        except sqlite3.Error as exc:
            self.close()
            raise LedgerError(f"the attempt ledger cannot be written ({type(exc).__name__})") from None
        return decision

    def accept(self, decision: Decision, accounts: Iterable[Account]) -> None:
        """This job proved these logins were accepted: its own rows for them stop counting. No
        other row is touched. A success is not a reset."""
        sent = set(decision.sent)
        for account in accounts:
            if account in sent and account not in decision.accepted:
                self._run("UPDATE attempts SET accepted=1 WHERE job=? AND scope=? AND name=?",
                          (decision.job, account.scope, account.name))
                decision.accepted.append(account)


class Governor:
    """The ledger, and the queue in front of each domain."""

    def __init__(self, path: Path, clock=time.time) -> None:
        self.ledger = Ledger(path, clock)
        self._turns: dict[str, asyncio.Lock] = {}

    @contextlib.asynccontextmanager
    async def turn(self, scopes: Iterable[str]):
        """Hold every scope a job logs in to, in one fixed order, for as long as the job runs.
        Two jobs on one domain therefore never overlap, and each sees what the other sent."""
        held = []
        try:
            for scope in sorted(set(scopes)):
                lock = self._turns.setdefault(scope, asyncio.Lock())
                await lock.acquire()
                held.append(lock)
            yield
        finally:
            for lock in reversed(held):
                lock.release()
