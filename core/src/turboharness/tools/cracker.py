"""Crack the hashes the depot already holds, inside the runner, with hashcat (The Hacker Recipes
ad/movement/credentials/cracking; MITRE ATT&CK T1110.002, Password Cracking).

Nothing here touches a target. The hashes are read out of the depot when the plan runs, hashcat
works on them in the job's workspace against a wordlist, and each password it recovers goes back
to the core, which stores it in the depot at once.

NO TIME LIMIT, on purpose. hashcat can abort after N seconds (--runtime), and this does not ask
it to: a dictionary run should not be cut off, because the password that opens the domain may be
the last word of the list. A run ends the way hashcat ends -- every hash cracked, or the wordlist
exhausted -- or when the operator stops the plan. Because each password is reported the moment it
is written, stopping costs nothing of what was already found.

The wordlist is a straight run (attack mode 0) of a file in /opt/wordlists; the image carries
rockyou.txt. A named rule set may be applied on top of it. Rules multiply the candidates by the
number of rules in the set (best64: 64, dive: about 99,000), so a run with rules takes that many
times as long -- which is what "no time limit" is for.

HYGIENE: a hash is a secret (whatever opens it opens an account) and a recovered password is a
bigger one. Both ride the request and the job's result, between the core and the runner, and
nowhere else: hashcat reads the hashes from a file in the workspace and writes the passwords to a
file there; neither is on its command line, so the job's argv can be shown as it is.

INTERFACE VERIFIED in the runner image (hashcat 6.2.6, Debian's package; PoCL is the OpenCL):
  `hashcat --help`: -m/--hash-type, -a/--attack-mode, -r/--rules-file, -o/--outfile,
    --outfile-format ("1" hash, "2" plain: "1,2" writes hash:plain), --potfile-disable,
    --restore-disable, --logfile-disable, --status, --status-json, --status-timer,
    --machine-readable, -w/--workload-profile, -l/--limit (words), --runtime (seconds).
  Results are written to the outfile only, one `hash:plain` per line, each as soon as it is found.
    With "2" alone the line is the password and nothing says which hash it opened. Nothing
    crackable is printed on the standard output, which is what makes it safe to read as progress.
  With --status, the progress is a block of "Name.........: value" lines: one when the run starts,
    then one every --status-timer seconds, then a last one when hashcat ends ("Cracked" or
    "Exhausted"). hashcat's errors are printed on the standard output too, and its error output
    stays empty.
  Exit status: 0 when every hash was cracked, 1 when the wordlist ran out with hashes left (a
    normal end), -1 (255) when hashcat refused to run ("No hashes loaded"). A line it cannot parse
    is reported ("Token length exception: 1/3 hashes") and the rest are loaded.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..loot_parsers import HASH_TYPES, hashcat_mode
from ..policy.scope import ActionClass

ACTION_CLASS = ActionClass.intrusive  # password cracking is a credential attack
TOOL = "hashcat"

MAX_HASHES = 20000
WORDLIST_DIR = "/opt/wordlists"
RULES_DIR = "/usr/share/hashcat/rules"
STATUS_TIMER_S = 10

# The wordlists the image is known to carry. Any other file directly in WORDLIST_DIR can be named
# too (an operator's own list, mounted there): the name is checked here, the file by the runner.
WORDLISTS: dict[str, str] = {"rockyou.txt": "14,344,391 passwords, the most common ones first"}

# Rule sets shipped with the package in /usr/share/hashcat/rules (the build checks each is there).
RULES: dict[str, str] = {
    "best64": "best64.rule",
    "toggles1": "toggles1.rule",
    "toggles2": "toggles2.rule",
    "toggles3": "toggles3.rule",
    "toggles4": "toggles4.rule",
    "toggles5": "toggles5.rule",
    "leetspeak": "leetspeak.rule",
    "T0XlC": "T0XlC.rule",
    "dive": "dive.rule",
    "rockyou-30000": "rockyou-30000.rule",
}

# \Z, not $: $ also matches in front of a line break at the end, and a name is one line
_WORDLIST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.(txt|dict|lst|wordlist)\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_STATUS_LINE = re.compile(r"(?P<key>Status|Speed\.#\d+|Recovered|Progress)\.{2,}:\s*(?P<value>.*?)\s*$")
_SPEED = re.compile(r"^(\S+ [kMG]?H/s)")
_RECOVERED = re.compile(r"^(\d+)/(\d+) \(([\d.]+)%\) Digests \(total\)")
_PROGRESS = re.compile(r"^(\d+)/(\d+) \(([\d.]+)%\)")
_NOT_LOADED = re.compile(r"^\* [A-Za-z -]+: (\d+)/\d+ hashes", re.M)
# hashcat's --status-json reports the status as a number. Read off this version's runs: 5 is the
# wordlist exhausted, 6 every hash cracked. The text status says so in words and is preferred.
_JSON_STATUS = {5: "exhausted", 6: "cracked"}


class CrackHash(BaseModel):
    """One hash from the depot to crack. `value` is the hash as hashcat reads it -- a secret, since
    whatever opens it opens an account."""

    model_config = ConfigDict(extra="forbid")

    id: str                       # the depot item it came from
    hash_type: str                # the depot's name for the type (loot_parsers.HASH_TYPES)
    value: str
    account: str = ""
    realm: str = ""

    @field_validator("id")
    @classmethod
    def _named(cls, value: str) -> str:
        if not value or len(value) > 200:
            raise ValueError("the id of the depot item this hash came from")
        return value

    @field_validator("value")
    @classmethod
    def _one_line(cls, value: str) -> str:
        # One hash per line is hashcat's format: a line break inside a value would be a second hash.
        if not value or len(value) > 4096 or _CONTROL.search(value) or value != value.strip():
            raise ValueError("one hash on one line: no line break, no control character, no padding")
        return value

    @model_validator(mode="after")
    def _crackable(self):
        if hashcat_mode(self.hash_type) is None:
            raise ValueError(f"hashcat has no mode for a {self.hash_type or 'unknown'} hash")
        return self


def _check_wordlist(cls, value: str) -> str:
    # A file name, not a path: the runner opens WORDLIST_DIR / name, and nothing outside that
    # directory can be named.
    if not _WORDLIST.match(value):
        raise ValueError("the name of a wordlist file in the runner's wordlist directory (rockyou.txt)")
    return value


def _check_rules(cls, value: str | None) -> str | None:
    if value is not None and value not in RULES:
        raise ValueError("one of the rule sets the runner carries: " + ", ".join(sorted(RULES)))
    return value


def _check_target(cls, value: str) -> str:
    """Where the hashes came from. An address: the runner resolves nothing, and a name could not be
    checked against a scope policy built on addresses."""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError("the address the hashes came from, as an IP address") from None


class CrackRequest(BaseModel):
    """A runnable crack job: the hashes (their values included, so this never rides a plan or a
    log), the wordlist, an optional rule set, and the address the hashes came from -- the plan's
    policy target, which the runner checks against the scope policy before anything starts."""

    model_config = ConfigDict(extra="forbid")

    hashes: list[CrackHash] = Field(min_length=1, max_length=MAX_HASHES)
    target: str
    wordlist: str = "rockyou.txt"
    rules: str | None = None

    _wordlist = field_validator("wordlist")(classmethod(_check_wordlist))
    _rules = field_validator("rules")(classmethod(_check_rules))
    _address = field_validator("target")(classmethod(_check_target))


class CrackSpec(BaseModel):
    """What a crack plan is created with, and what is stored on it: the depot items to crack (ids
    only -- their values are revealed when the plan runs), the wordlist, the rule set and where the
    hashes came from."""

    model_config = ConfigDict(extra="forbid")

    loot_ids: list[str] = Field(min_length=1, max_length=MAX_HASHES)
    target: str
    wordlist: str = "rockyou.txt"
    rules: str | None = None

    _wordlist = field_validator("wordlist")(classmethod(_check_wordlist))
    _rules = field_validator("rules")(classmethod(_check_rules))
    _address = field_validator("target")(classmethod(_check_target))

    @field_validator("loot_ids")
    @classmethod
    def _named(cls, value: list[str]) -> list[str]:
        if any(not item or len(item) > 200 for item in value) or len(set(value)) != len(value):
            raise ValueError("the ids of depot items, each once")
        return value

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self, revealed: list[dict]) -> CrackRequest:
        """The runnable request, from the depot items as they were revealed. A hash cracked since
        the plan was created is left out: there is nothing left to find in it. None left is an error
        that says so."""
        hashes = [
            CrackHash(id=str(item["id"]), hash_type=str(item.get("hash_type", "")),
                      value=str(item.get("value", "")), account=str(item.get("account", "")),
                      realm=str(item.get("realm", "")))
            for item in revealed if not item.get("cracked")
        ]
        if not hashes:
            raise ValueError("every hash this plan was created for was cracked since it was created")
        return CrackRequest(hashes=hashes, target=self.target, wordlist=self.wordlist, rules=self.rules)


def by_mode(request: CrackRequest) -> dict[int, list[CrackHash]]:
    """The request's hashes grouped by hashcat mode (one run per mode), in mode order."""
    groups: dict[int, list[CrackHash]] = {}
    for item in request.hashes:
        groups.setdefault(hashcat_mode(item.hash_type), []).append(item)
    return dict(sorted(groups.items()))


def hashfile(items: list[CrackHash]) -> str:
    """The file hashcat reads: one hash per line, a hash several accounts share written once."""
    lines: dict[str, str] = {}
    for item in items:
        lines.setdefault(item.value.lower(), item.value)
    return "\n".join(lines.values()) + "\n"


def build_argv(request: CrackRequest, mode: int, *, hashfile: str | Path, outfile: str | Path) -> list[str]:
    """hashcat's command line for one mode. No secret is on it: the hashes are in `hashfile` and
    the passwords go to `outfile`, both inside the job's workspace."""
    argv = [
        TOOL,
        "-m", str(mode),
        "-a", "0",                        # a straight run of the wordlist
        "-w", "4",                        # the whole processor: the run is the only thing that matters
        "--potfile-disable",              # each run finds everything again; nothing is kept to reuse
        "--restore-disable",
        "--logfile-disable",
        "--status",
        "--status-timer", str(STATUS_TIMER_S),
        "--outfile-format", "1,2",        # hash:plain
        "-o", str(outfile),
        str(hashfile),
        f"{WORDLIST_DIR}/{request.wordlist}",
    ]
    if request.rules:
        argv += ["-r", f"{RULES_DIR}/{RULES[request.rules]}"]
    return argv


def render_commands(request: CrackRequest) -> str:
    """The command the plan shows: one hashcat run per mode, with the workspace files as names.
    The runner is a Linux container, so the names are always joined with a slash."""
    return " && ".join(
        " ".join(build_argv(request, mode, hashfile=f"<workspace>/hashes-{mode}.txt",
                            outfile=f"<workspace>/cracked-{mode}.txt"))
        for mode in by_mode(request)
    )


def wordlists() -> list[str]:
    """The wordlists this runner carries (what /info says): the files that can be named."""
    directory = Path(WORDLIST_DIR)
    if not directory.is_dir():
        return []
    return sorted(p.name for p in directory.iterdir() if p.is_file() and _WORDLIST.match(p.name))


def missing_files(request: CrackRequest) -> str:
    """Why the job cannot run, when the image lacks the wordlist or the rule set it names. Empty
    when both are there. Said before anything starts, in words of our own: hashcat's complaint
    about a missing file is easy to misread for a failure of the hashes."""
    problems = []
    if not (Path(WORDLIST_DIR) / request.wordlist).is_file():
        problems.append(f"no wordlist named {request.wordlist} in the runner's {WORDLIST_DIR}")
    if request.rules and not (Path(RULES_DIR) / RULES[request.rules]).is_file():
        problems.append(f"the runner's hashcat does not carry the rule set {request.rules}")
    return "; ".join(problems)


def new_result() -> dict:
    """A crack job's result as it starts. `cracked` holds secrets: {id, hash, password} per depot
    item cracked, filled in as hashcat writes them. `attempts` is metadata, one per hashcat run.
    `live` is the last progress report. `closed` says the runner has read hashcat's outfile for
    the last time."""
    return {"cracked": [], "attempts": [], "live": {}, "closed": False}


class Outfile:
    """Reads hashcat's outfile as it grows, and adds what is new to the job's result."""

    def __init__(self, path: Path, items: list[CrackHash], result: dict) -> None:
        self.path, self.result = path, result
        self.at = 0  # how much of the file has been read
        self.by_value: dict[str, list[CrackHash]] = {}
        for item in items:
            self.by_value.setdefault(item.value.lower(), []).append(item)

    def poll(self) -> int:
        """Adds the lines hashcat wrote since the last call. Returns how many that were."""
        try:
            with open(self.path, "rb") as handle:
                handle.seek(self.at)
                data = handle.read()
        except OSError:
            return 0
        cut = data.rfind(b"\n") + 1  # a line hashcat is still writing is left for the next read
        if not cut:
            return 0
        self.at += cut
        lines = 0
        for raw in data[:cut].splitlines():
            text = raw.decode("utf-8", errors="replace").rstrip("\r")
            lowered = text.lower()
            # The hash comes first, then ':', then the password. A hash may contain ':' itself
            # (NetNTLMv2), so the text before EACH ':' is tried against the hashes in the job.
            for at in (i for i, char in enumerate(text) if char == ":"):
                if hits := self.by_value.get(lowered[:at]):
                    # The password is taken as hashcat wrote it: one with unusual bytes is written
                    # as $HEX[...], which the depot decodes when it stores the password.
                    for item in hits:
                        self.result["cracked"].append({"id": item.id, "hash": item.value, "password": text[at + 1:]})
                    lines += 1
                    break
        return lines


def read_status(line: str, live: dict) -> None:
    """Read one line of hashcat's standard output into `live` (in place): its status, speed, how
    many hashes are recovered, and how far along the wordlist it is. With --status those are the
    "Name.........: value" lines; the JSON line of --status-json is understood as well. Anything
    else -- the start-up banner, the key prompt -- is ignored."""
    line = line.strip()
    if line.startswith("{"):
        try:
            data = json.loads(line)
        except ValueError:
            return
        if isinstance(data, dict):
            devices = data.get("devices") or []
            first = devices[0] if devices and isinstance(devices[0], dict) else {}
            speed = first.get("speed")
            code = data.get("status")
            # Only what this line says is updated, as with the text lines: a field it leaves out
            # keeps the last value known.
            if isinstance(code, int):
                live["status"] = _JSON_STATUS.get(code, "running")
            if isinstance(speed, (int, float)):
                live["speed"] = _speed(speed)
            if pair := _pair(data.get("recovered_hashes")):
                live["recovered"] = pair
            if pair := _pair(data.get("progress")):
                live["progress"] = pair
        return
    match = _STATUS_LINE.search(line)
    if not match:
        return
    key, value = match["key"], match["value"]
    if key == "Status":
        live["status"] = value.split(" (")[0].lower()
    elif key == "Speed.#1" and (speed := _SPEED.match(value)):
        live["speed"] = speed[1]
    elif key == "Recovered" and (found := _RECOVERED.match(value)):
        live["recovered"] = [int(found[1]), int(found[2])]
    elif key == "Progress" and (done := _PROGRESS.match(value)):
        live["progress"] = [int(done[1]), int(done[2])]


def _pair(value) -> list[int]:
    """[done, total] out of a JSON status field, or [] when it is not one."""
    if isinstance(value, (list, tuple)) and len(value) == 2 and all(isinstance(n, (int, float)) for n in value):
        return [int(value[0]), int(value[1])]
    return []


def _speed(candidates: float) -> str:
    """A rate in hashcat's own units."""
    for unit, size in (("GH/s", 1e9), ("MH/s", 1e6), ("kH/s", 1e3)):
        if candidates >= size:
            return f"{candidates / size:.1f} {unit}"
    return f"{candidates:.0f} H/s"


def summarize(stdout: str, mode: int, items: list[CrackHash]) -> dict:
    """How one hashcat run went, from its whole standard output: metadata only. `ended` says
    hashcat ran to its end -- every hash cracked, or the wordlist exhausted. Without it the run
    did not happen (hashcat refused every hash), and its own words say why."""
    live: dict = {}
    for line in stdout.splitlines():
        read_status(line, live)
    status = str(live.get("status", ""))
    return {
        "mode": mode,
        "name": HASH_TYPES.get(items[0].hash_type, (None, ""))[1],
        "hashes": len(items),
        "unique": len(hashfile(items).splitlines()),
        "status": status,
        "ended": status in ("cracked", "exhausted"),
        "recovered": live.get("recovered", []),
        "speed": live.get("speed", ""),
        # lines hashcat could not read (a malformed hash): they are still uncracked, and will be
        # on every later run unless someone looks at them
        "not_loaded": sum(int(count) for count in _NOT_LOADED.findall(stdout)) if status else 0,
    }


def error_text(stdout: str) -> str:
    """hashcat's own words about a run that did not happen. It prints them on the standard output."""
    lines = [line.strip() for line in stdout.splitlines() if line.strip() and not line.strip().startswith("{")]
    return "hashcat did not run: " + (" | ".join(lines)[-600:] or "it printed nothing")
