"""Playbook engine: intent -> plan -> operator approval -> steps -> evidence.

A plan only ever contains the part of the request the scope policy allows.
Nothing runs before an operator approves the plan, and every step is checked
against the policy again at the moment it starts.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import importlib
import ipaddress
import json
import logging
import socket
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path

import yaml
from pydantic import BaseModel, ValidationError

log = logging.getLogger(__name__)

from .. import crowfence
from ..depot import REVEAL_MAX, DepotError
from ..evidence.log import EvidenceLog
from ..models import CoverageEntry, Plan, PlanStatus, StepState, StepStatus, Transport
from ..policy.scope import _SEVERITY, ActionClass, Partition, Piece, ScopeEngine, Verdict, parse_target
from ..egress import egress_problem
from ..runner_client import Runner, RunnerError
from ..store import Store
from ..tools import certipy, nmap, netexec, pullfile, sharphound, tickets
from . import acting


class PlaybookError(ValueError):
    pass


def _forms(values) -> set[str]:
    """Every way a tool may show a secret: as it is, stripped, lower-cased, upper-cased."""
    shown = {str(value).strip() for value in values}
    return {form for value in shown if value for form in (value, value.lower(), value.upper())}


class StepDef(BaseModel):
    id: str
    title: str
    tool: str
    mode: nmap.NmapMode | None = None  # an nmap step has a mode; a collection step does not
    targets_from: str = "plan.targets"
    ports_from: str | None = None


class Tradecraft(BaseModel):
    """Operator tradecraft for a playbook: when to reach for it and what it chains to.

    Served on demand by the `playbook` MCP tool so a tool's own description can stay a thin
    interface contract (params and hard rules). This is the single source of truth: the prose
    that used to be duplicated -- and left to drift -- in the MCP tool docstring lives here,
    next to the recipe it describes. Every field is optional; a playbook with none is still valid.
    """

    when: str = ""  # the situation that calls for this playbook
    prerequisites: list[str] = []  # what must already be true or held before it runs
    selection: list[str] = []  # how to choose the variant/params (e.g. which ESC -> which options)
    chain: list[str] = []  # what the result is good for; what commonly follows
    cautions: list[str] = []  # footguns, revert/cleanup, where output lands


class PlaybookDef(BaseModel):
    id: str
    title: str
    description: str = ""
    action_class: ActionClass
    steps: list[StepDef]
    tradecraft: Tradecraft | None = None


# Playbook definitions whose id is not the acting kind that runs them (the first ones predate the
# registry), and the definitions that are not acting plans at all.
_ACTING_KIND_OF = {"collection": "collect", "recon_asrep": "enum", "adcs_find": "certipy_find",
                   "adcs_exploit": "certipy_esc", "adcs_adwrite": "certipy_adwrite",
                   "web_probe": "web", "web_map": "web", "web_request": "web"}
_NOT_ACTING = ("network_scan", "relay", "responder")  # prefixes: the nmap scan; the relay subsystem (relay:<scenario>); Responder sessions


def load_acting_tools() -> list[str]:
    """Import every acting tool module -- acting_<tool>.py in this package: each registers its
    descriptor on import -- and return the registered kinds.

    The engine owns this, so the registry is complete whichever entrypoint builds a PlaybookEngine
    (the API, the MCP endpoint, a test, a future CLI). It used to be filled as a side effect of
    whatever the entrypoint happened to import: a plan of a kind nobody had imported failed at run
    time, after approval, with "no acting descriptor"."""
    for entry in sorted(resources.files("turboharness.playbooks").iterdir(), key=lambda e: e.name):
        if entry.name.startswith("acting_") and entry.name.endswith(".py"):
            importlib.import_module(f"{__package__}.{entry.name[:-3]}")
    return acting.kinds()


load_acting_tools()  # at import, so the registry is complete before any engine is built


def check_acting_tools(playbooks: dict[str, PlaybookDef]) -> None:
    """Every playbook definition must have the tool that runs it. A definition without one would
    create plans that fail only at run time, after approval; this fails at start-up instead."""
    missing = []
    for definition in playbooks.values():
        playbook = definition.id
        if playbook.startswith(_NOT_ACTING):
            continue
        if acting.get(_ACTING_KIND_OF.get(playbook, playbook)) is None:
            missing.append(playbook)
    if missing:
        raise RuntimeError(f"playbooks without the tool that runs them: {', '.join(sorted(missing))}")


def load_playbooks() -> dict[str, PlaybookDef]:
    found: dict[str, PlaybookDef] = {}
    for entry in resources.files("turboharness.playbooks").joinpath("defs").iterdir():
        if entry.name.endswith(".yaml"):
            definition = PlaybookDef.model_validate(yaml.safe_load(entry.read_text("utf-8")))
            found[definition.id] = definition
    return found


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _came_back_empty(kind: str, result: dict) -> str:
    """What a finished plan went looking for and did not get ("" when it got some, or when nothing
    was sought). Only the tools where an empty result can hide a refused login: a spray that found
    no valid password, or a certificate search that found no vulnerable template, found an answer."""
    key, sought = _SOUGHT.get(kind, ("", ""))
    if not key or not isinstance(result, dict):
        return ""
    value = result.get(key)
    if isinstance(value, (list, dict)):
        count = len(value)
    else:
        try:
            count = int(value or 0)
        except (TypeError, ValueError):
            return ""
    return sought if count == 0 else ""


# kind -> (the count on the result, what it counts)
_SOUGHT = {
    "kerberoast": ("hashes", "service-account hashes"),
    "enum": ("users", "domain users"),
    "gpp": ("found", "Group Policy credentials"),
    "spider": ("interesting", "interesting files"),
    "dcsync": ("accounts", "account hashes"),
    "lsass": ("accounts", "credentials"),
    "dpapi": ("secrets_found", "secrets"),
    "secretsdump": ("records_found", "account records"),
    "trust_abuse": ("hashes_found", "account hashes"),
    "pullfile": ("taken", "files"),  # a pull that took none of its files: refused by quota, disk or a login
}


class PlaybookEngine:
    def __init__(
        self,
        scope: Callable[[], ScopeEngine],
        store: Store,
        evidence: EvidenceLog,
        runner: Runner,
        raw_dir: Path,
        max_addresses: int = 65536,
    ) -> None:
        self._scope = scope
        self.store = store
        self.evidence = evidence
        self.runner = runner
        self.raw_dir = raw_dir
        self.max_addresses = max_addresses
        self.playbooks = load_playbooks()
        load_acting_tools()
        check_acting_tools(self.playbooks)
        self.autonomy = None  # set by the harness; decides what may run without the operator
        self.depot = None  # set by the harness; reveals the collection credential at run time
        self.directory = None  # set by the harness; a finished collection is ingested into it
        self._dns_resolver: Callable[[str], list[str]] | None = None  # injectable for tests
        self._tasks: dict[str, asyncio.Task] = {}
        self.session_starts: set[asyncio.Event] = set()
        # The plan queue has one door: a plan a crow proposes outside its slice is refused there.
        crowfence.install(store, evidence)
        # What is being sent right now, per plan: for the operator's eyes, never stored.
        # Port numbers and addresses in it are provisional until the step's result is read.
        self.activity: dict[str, dict] = {}

    @contextlib.contextmanager
    def starting_session(self):
        """Make approvals visible to shutdown before the first remote await."""
        if self.store.kill_switch:
            raise PlaybookError("kill switch is engaged")
        finished = asyncio.Event()
        self.session_starts.add(finished)
        try:
            yield
        finally:
            self.session_starts.remove(finished)
            finished.set()

    # -- planning ------------------------------------------------------------

    def resolve_hostname(self, hostname: str) -> list[str]:
        """Resolve a hostname at request time from known engagement state, falling back to DNS.

        Lookup order:
        1. Already discovered hosts in `store.hosts` (matches FQDN or short hostname).
        2. Collected Active Directory computer objects in `directory` (when loaded).
        3. System DNS (`socket.getaddrinfo`) or injected `_dns_resolver`.
        """
        needle = hostname.strip().lower().rstrip(".")
        if not needle:
            return []
        short = needle.split(".", 1)[0]
        found: list[str] = []

        def _add(raw_ip: str) -> None:
            with contextlib.suppress(ValueError):
                norm = str(ipaddress.ip_address(raw_ip.strip()))
                if norm not in found:
                    found.append(norm)

        # 1. Known scanned hosts
        for addr, host in self.store.hosts.items():
            names = {str(h).strip().lower().rstrip(".") for h in (host.get("hostnames") or []) if h}
            names |= {n.split(".", 1)[0] for n in list(names) if "." in n}
            if needle in names or ("." not in needle and short in names):
                _add(addr)

        # 2. Collected AD computer objects
        ad = self.directory
        if ad is not None and getattr(ad, "loaded", False):
            for item in (ad.data.get("objects") or {}).values():
                if item.get("t") != "computer" or not item.get("address"):
                    continue
                cname = str(item.get("name") or "").strip().lower().rstrip(".")
                if not cname:
                    continue
                if cname == needle or ("." not in needle and cname.split(".", 1)[0] == short):
                    _add(str(item["address"]))

        if found:
            return found

        # 3. System DNS (or test override)
        if self._dns_resolver is not None:
            for ip in self._dns_resolver(needle):
                _add(ip)
            return found
        try:
            infos = socket.getaddrinfo(needle, None, type=socket.SOCK_STREAM)
        except OSError:
            return []
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                _add(str(sockaddr[0]))
        return found

    def create_plan(
        self,
        playbook_id: str,
        targets: list[str],
        profile: nmap.Profile = nmap.Profile.careful,
        transport: Transport = Transport.execute,
        requested_by: str = "brain",
        port_range: nmap.PortRange = nmap.PortRange.top,
    ) -> Plan:
        definition = self.playbooks.get(playbook_id)
        if definition is None:
            raise PlaybookError(f"unknown playbook: {playbook_id}")
        if not targets:
            raise PlaybookError("no targets given")

        engine = self._scope()
        partitions, allowed = [], []
        resolved_hostnames: dict[str, list[str]] = {}
        for target in targets:
            try:
                parsed = parse_target(target)
            except ValueError as exc:
                raise PlaybookError(str(exc)) from exc
            if isinstance(parsed, str):
                # Enforce hostname-level scope BEFORE touching DNS (never resolve an excluded name).
                decision = engine.evaluate(parsed, definition.action_class)
                if decision.verdict is Verdict.deny:
                    partitions.append(
                        Partition(
                            target=parsed,
                            action=definition.action_class,
                            pieces=[
                                Piece(
                                    network=parsed,
                                    tier=decision.tier,
                                    verdict=Verdict.deny,
                                    rule=decision.rule,
                                )
                            ],
                        )
                    )
                    continue
                ips = self.resolve_hostname(parsed)
                if not ips:
                    raise PlaybookError(
                        f"hostname {parsed!r} could not be resolved to an IP address; "
                        "run dns_resolve or pass its IP address directly"
                    )
                resolved_hostnames[parsed] = ips
                for ip in ips:
                    part = engine.partition(ip, definition.action_class)
                    partitions.append(part)
                    allowed += [ipaddress.ip_network(n) for n in part.networks(Verdict.allow)]
            else:
                try:
                    part = engine.partition(target, definition.action_class)
                except ValueError as exc:
                    raise PlaybookError(str(exc)) from exc
                partitions.append(part)
                allowed += [ipaddress.ip_network(n) for n in part.networks(Verdict.allow)]
        if len({n.version for n in allowed}) > 1:
            raise PlaybookError("IPv4 and IPv6 targets need separate plans")
        allowed = list(ipaddress.collapse_addresses(allowed))

        note = ""
        status = PlanStatus.pending_approval
        if not allowed:
            status, note = PlanStatus.blocked, "Nothing in the request is allowed by the scope policy."
        elif sum(n.num_addresses for n in allowed) > self.max_addresses:
            status = PlanStatus.blocked
            note = f"Range larger than {self.max_addresses} addresses; split the request."
        elif len(allowed) > nmap.MAX_TARGETS:
            status = PlanStatus.blocked
            note = "Too many separate ranges; split the request."
        if resolved_hostnames:
            summary = ", ".join(f"{h} -> {', '.join(ips)}" for h, ips in resolved_hostnames.items())
            res_note = f"Resolved at request time: {summary}."
            note = f"{note} {res_note}".strip() if note else res_note

        plan = Plan(
            id=f"plan-{uuid.uuid4().hex[:8]}",
            playbook=definition.id,
            title=f"{definition.title}: {', '.join(targets)}",
            action_class=definition.action_class,
            transport=transport,
            profile=profile,
            port_range=port_range,
            requested_targets=[p.target for p in partitions],
            targets=[str(n) for n in allowed],
            scope=partitions,
            status=status,
            steps=[StepState(**step.model_dump()) for step in definition.steps],
            note=note,
            requested_by=requested_by,
            created=_now(),
        )
        if status is PlanStatus.pending_approval:
            # Preview of the first command; later ones depend on earlier results.
            first = plan.steps[0]
            first.request = self._build_request(plan, first)
            first.output_file = f"{plan.id}-{first.id}.xml"
            first.command = nmap.render_command(first.request, first.output_file)
        self.store.plans[plan.id] = plan
        self.store.save()
        self.evidence.append(
            "plan_created",
            {
                "plan": plan.id,
                "playbook": plan.playbook,
                "requested": plan.requested_targets,
                "allowed": plan.targets,
                "transport": transport.value,
                "profile": profile.value,
                "ports": port_range.value,
                "status": status.value,
                "scope": [p.model_dump(mode="json") for p in partitions],
                **({"resolved_hostnames": resolved_hostnames} if resolved_hostnames else {}),
            },
            operator=requested_by,
        )
        # A plan from the assistant may be covered by a mandate the operator signed.
        if status is PlanStatus.pending_approval and requested_by == "brain" and self.autonomy is not None:
            approver, plan.autonomy = self.autonomy.decide(plan)
            self.store.save()
            if approver:
                self.approve(plan.id, approver)
                self.autonomy.used(approver, plan)
        return plan

    def create_collection(
        self,
        domain_controller_ip: str,
        domain: str,
        username: str,
        credential_id: str,
        methods: list | None = None,
        auth_method: sharphound.AuthMethod = sharphound.AuthMethod.auto,
        dc_hostname: str | None = None,
        global_catalog: str | None = None,
        dns_tcp: bool = False,
        use_ldaps: bool = False,
        ldap_channel_binding: bool = False,
        output_prefix: str | None = None,
        requested_by: str = "brain",
    ) -> Plan:
        """A SharpHound collection as a plan: the DC's address is the policy target, so scope,
        autonomy and the egress lock govern it like a scan. The secret is not stored; the step
        keeps only the depot credential id, revealed at run time."""
        if "collection" not in self.playbooks:
            raise PlaybookError("the collection playbook is not available")
        try:
            spec = sharphound.CollectionSpec(
                domain=domain,
                username=username,
                credential_id=credential_id,
                nameserver=domain_controller_ip,  # validated as an IP; also the collector's -ns
                methods=methods or list(sharphound.DEFAULT_METHODS),
                auth_method=auth_method,
                domain_controller=dc_hostname,
                global_catalog=global_catalog,
                dns_tcp=dns_tcp,
                use_ldaps=use_ldaps,
                ldap_channel_binding=ldap_channel_binding,
                output_prefix=output_prefix,
            )
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc

        action_class = spec.action_class()
        dc = spec.nameserver
        engine = self._scope()
        try:
            part = engine.partition(dc, action_class)
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc
        allowed = part.networks(Verdict.allow)

        status, note = PlanStatus.pending_approval, ""
        if not allowed:
            status, note = PlanStatus.blocked, f"The scope policy does not allow collecting from {dc}."

        step = StepState(
            id="collect", title="SharpHound collection", tool="sharphound",
            targets_from="plan.targets", collect=spec,
        )
        if status is PlanStatus.pending_approval:
            step.command = self.preview("collect", spec)
        plan = Plan(
            id=f"plan-{uuid.uuid4().hex[:8]}",
            playbook="collection",
            title=f"SharpHound collection: {spec.domain} via {dc}",
            kind="collect",
            action_class=action_class,
            transport=Transport.execute,  # collection runs on the runner, never by hand here
            profile=nmap.Profile.careful,
            requested_targets=[part.target],
            targets=[str(n) for n in allowed],
            scope=[part],
            status=status,
            steps=[step],
            note=note,
            requested_by=requested_by,
            created=_now(),
        )
        self.store.plans[plan.id] = plan
        self.store.save()
        self.evidence.append(
            "plan_created",
            {
                "plan": plan.id, "playbook": "collection", "kind": "collect",
                "requested": plan.requested_targets, "allowed": plan.targets,
                "domain": spec.domain, "methods": spec.method_label(),
                "action_class": action_class.value, "credential_id": credential_id, "status": status.value,
                "scope": [part.model_dump(mode="json")],
            },
            operator=requested_by,
        )
        if status is PlanStatus.pending_approval and requested_by == "brain" and self.autonomy is not None:
            approver, plan.autonomy = self.autonomy.decide(plan)
            self.store.save()
            if approver:
                self.approve(plan.id, approver)
                self.autonomy.used(approver, plan)
        return plan

    def create_enum(
        self,
        domain_controller_ip: str,
        domain: str,
        user_source: str = netexec.Mode.rid_brute,
        candidates: list[str] | None = None,
        requested_by: str = "brain",
    ) -> Plan:
        """Unauthenticated enum + AS-REP roast as a plan: the DC's address is the policy target,
        so scope, autonomy and the egress lock govern it like a scan. Nothing authenticates, so
        there is no secret to reveal; any AS-REP hash it finds is written to the depot."""
        if "recon_asrep" not in self.playbooks:
            raise PlaybookError("the recon_asrep playbook is not available")
        try:
            spec = netexec.ReconSpec(domain_controller=domain_controller_ip, domain=domain,
                                     user_source=user_source, candidates=list(candidates or []))
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc

        action_class = spec.action_class()
        dc = spec.domain_controller
        engine = self._scope()
        try:
            part = engine.partition(dc, action_class)
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc
        allowed = part.networks(Verdict.allow)

        status, note = PlanStatus.pending_approval, ""
        if not allowed:
            status, note = PlanStatus.blocked, f"The scope policy does not allow enumerating {dc}."

        step = StepState(
            id="enum", title="Unauthenticated enum + AS-REP roast", tool="netexec",
            targets_from="plan.targets", recon=spec,
        )
        if status is PlanStatus.pending_approval:
            step.command = self.preview("enum", spec)
        plan = Plan(
            id=f"plan-{uuid.uuid4().hex[:8]}",
            playbook="recon_asrep",
            title=f"Enum + AS-REP roast: {spec.domain} via {dc}",
            kind="enum",
            action_class=action_class,
            transport=Transport.execute,
            profile=nmap.Profile.careful,
            requested_targets=[part.target],
            targets=[str(n) for n in allowed],
            scope=[part],
            status=status,
            steps=[step],
            note=note,
            requested_by=requested_by,
            created=_now(),
        )
        self.store.plans[plan.id] = plan
        self.store.save()
        self.evidence.append(
            "plan_created",
            {
                "plan": plan.id, "playbook": "recon_asrep", "kind": "enum",
                "requested": plan.requested_targets, "allowed": plan.targets,
                "domain": spec.domain, "user_source": user_source,
                "action_class": action_class.value, "status": status.value,
                "scope": [part.model_dump(mode="json")],
            },
            operator=requested_by,
        )
        if status is PlanStatus.pending_approval and requested_by == "brain" and self.autonomy is not None:
            approver, plan.autonomy = self.autonomy.decide(plan)
            self.store.save()
            if approver:
                self.approve(plan.id, approver)
                self.autonomy.used(approver, plan)
        return plan

    def create_certipy(
        self,
        dc_ip: str,
        domain: str,
        username: str,
        credential_id: str,
        dc_only: bool = False,
        use_ldaps: bool = True,
        requested_by: str = "brain",
    ) -> Plan:
        """ADCS vulnerability enumeration as a plan: authenticate to AD CS with a depot credential
        and list the templates/CAs open to an ESC class. The DC's address is the policy target, so
        scope, the autonomy level/mandate and the egress lock govern it like a scan. Read-only; the
        credential is revealed only at run time and is never written to the plan or the log."""
        if "adcs_find" not in self.playbooks:
            raise PlaybookError("the adcs_find playbook is not available")
        try:
            spec = certipy.CertipyFindSpec(
                dc_ip=dc_ip, domain=domain, username=username,
                credential_id=credential_id, dc_only=dc_only, use_ldaps=use_ldaps,
            )
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc

        action_class = spec.action_class()
        dc = spec.dc_ip
        engine = self._scope()
        try:
            part = engine.partition(dc, action_class)
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc
        allowed = part.networks(Verdict.allow)

        status, note = PlanStatus.pending_approval, ""
        if not allowed:
            status, note = PlanStatus.blocked, f"The scope policy does not allow enumerating {dc}."

        step = StepState(
            id="find", title="ADCS vulnerability enumeration", tool="certipy",
            targets_from="plan.targets", acting=spec.model_dump(mode="json"),
        )
        if status is PlanStatus.pending_approval:
            step.command = self.preview("certipy_find", spec)
        plan = Plan(
            id=f"plan-{uuid.uuid4().hex[:8]}",
            playbook="adcs_find",
            title=f"ADCS find: {spec.domain} via {dc}",
            kind="certipy_find",
            action_class=action_class,
            transport=Transport.execute,
            profile=nmap.Profile.careful,
            requested_targets=[part.target],
            targets=[str(n) for n in allowed],
            scope=[part],
            status=status,
            steps=[step],
            note=note,
            requested_by=requested_by,
            created=_now(),
        )
        self.store.plans[plan.id] = plan
        self.store.save()
        self.evidence.append(
            "plan_created",
            {
                "plan": plan.id, "playbook": "adcs_find", "kind": "certipy_find",
                "requested": plan.requested_targets, "allowed": plan.targets,
                "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
                "action_class": action_class.value, "status": status.value,
                "scope": [part.model_dump(mode="json")],
            },
            operator=requested_by,
        )
        if status is PlanStatus.pending_approval and requested_by == "brain" and self.autonomy is not None:
            approver, plan.autonomy = self.autonomy.decide(plan)
            self.store.save()
            if approver:
                self.approve(plan.id, approver)
                self.autonomy.used(approver, plan)
        return plan

    def _keep_host_facts(self, runner, plan: Plan) -> None:
        """What NetExec said about a host on the way to this plan's result -- its name, its domain,
        whether it requires SMB signing, whether it is a domain controller -- is kept on the host's
        record whatever became of the plan: it is printed before any login is tried, so a plan whose
        login was refused still leaves it. Never a reason for a plan to fail."""
        drain = getattr(runner, "drain_host_facts", None)
        if drain is None:
            return
        try:
            facts = drain()
        except Exception:  # noqa: BLE001
            return
        if facts:
            with contextlib.suppress(Exception):
                self.store.note_smb_hosts(facts, source=plan.id)

    def _keep_lockout(self, runner, plan: Plan) -> None:
        """What the runner's lockout governor decided for this plan's jobs goes into the evidence
        log, whatever became of the plan: which limit applied and whether it was read from the
        domain or declared, which accounts a login was sent to, which were skipped and why, which
        logins were proven accepted. Names, counts and times only. It is the record a lost ledger
        is rebuilt from. Never a reason for a plan to fail."""
        drain = getattr(runner, "drain_lockout", None)
        if drain is None:
            return
        try:
            records = drain()
            for record in records:
                self.evidence.append("lockout", {"plan": plan.id, **record})
            if records:  # the plan's ingest reads them: a spray that tried nothing says so
                kept = self.__dict__.setdefault("lockout_records", {})
                kept[plan.id] = records
                for old in list(kept)[:-64]:
                    del kept[old]
        except Exception:  # noqa: BLE001
            return

    async def _seed_lockout(self, runner) -> None:
        """A runner whose ledger is new lets no login through until it has been given the logins
        on record. The core replays them from this engagement's evidence log. It can only add to
        the runner's count. If this fails the runner still refuses, which is the safe end."""
        state, seed = getattr(runner, "lockout_state", None), getattr(runner, "seed_lockout", None)
        if state is None or seed is None:
            return
        try:
            if (await state()).get("seeded"):
                return
            keys = ("job", "at", "kind", "sent", "accepted")
            records = [{key: record["payload"][key] for key in keys if key in record["payload"]}
                       for record in self.evidence.read() if record.get("kind") == "lockout"]
            await seed([record for record in records if "job" in record and "at" in record])
        except Exception:  # noqa: BLE001
            return

    SERVED = ("pulled", "kept")  # a file row's status when the runner will hand the file over

    async def _take_files(self, plan: Plan, step: StepState, desc, raw):
        """Take a finished job's files into the depot, and say on each row what became of it.

        The result carries files as rows only (id, size, digest, where it was); the bytes are
        fetched one by one from the runner and sealed as they arrive, never whole in memory and
        never through the result. Before a file is fetched its size is set against the
        engagement's quota and the disk, and its digest against what the depot already holds (a
        file pulled twice is one item with two sources, and nothing is fetched the second time).
        The runner is told to let go of the job's files at the end, however this went: they are
        in the clear on its disk until then.

        Nothing here fails the plan. A file that was not taken in is a row that says why, which
        the plan's result carries and the operator reads; what the tool found is still its result.
        What is recorded of a file is its name, size and digest, never its content."""
        if not isinstance(raw, dict) or not isinstance(raw.get("files"), list) or not raw["files"]:
            return raw
        rows = [dict(row) if isinstance(row, dict) else {"status": "error", "why": "a row the core cannot read"}
                for row in raw["files"]]
        for row in rows:
            row.setdefault("file_kept", False)
        job_id = str(raw.get("job_id") or "")
        served = [row for row in rows if row.get("status") in self.SERVED]
        if served and not job_id:
            for row in served:
                row["file_why"] = "the runner named the file but not the job that holds it"
            served = []
        if job_id:
            try:
                for row in served:
                    row.update(await self._take_file(plan, desc, job_id, row))
            finally:
                try:
                    await self.runner.release_files(job_id)
                except Exception as exc:
                    # Never copy a runner response body into logs or mask a transfer failure.
                    error = type(exc).__name__
                    log.error("Failed to release runner files for plan %s step %s (%s)", plan.id, step.id, error)
                    with contextlib.suppress(Exception):
                        self.evidence.append("job_files_release_failed", {
                            "plan": plan.id, "step": step.id, "job": job_id, "error": error,
                        })
        self.evidence.append("job_files", {
            "plan": plan.id, "step": step.id, "tool": desc.tool, "files": len(rows),
            "taken": [row["loot_id"] for row in rows if row.get("file_kept")],
            "not_taken": [str(row.get("file_why") or row.get("why") or "")[:200] for row in rows if not row.get("file_kept")],
        })
        return {**raw, "files": rows}

    async def _take_file(self, plan: Plan, desc, job_id: str, row: dict) -> dict:
        """One file row: what became of the file (`file_kept`, and `loot_id` or `file_why`)."""
        if self.depot is None:
            return {"file_why": "no depot to keep it in"}
        size, digest = row.get("size"), str(row.get("sha256") or "").lower()
        try:
            size = int(size)
            if size < 0 or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError
        except (TypeError, ValueError):
            return {"file_why": "the runner's row names no size or no digest, so nothing was taken"}
        refused = self.depot.file_room(size)
        if refused:
            return {"file_why": refused}
        what = dict(name=str(row.get("name") or "file")[:512], size=size, sha256=digest,
                    kind="kept" if row.get("status") == "kept" else "pulled", path=str(row.get("path") or "")[:1024],
                    found_on=str(row.get("host") or "")[:256], tool=desc.tool, operator="runner", origin=plan.kind,
                    note=str(row.get("rules") or "")[:400])
        try:
            if self.depot.has_file(digest) is not None:
                view, _ = await asyncio.to_thread(self.depot.add_file, iter(()), **what)
                return {"file_kept": True, "loot_id": view["id"], "file_why": "already in the depot: one more source on its item"}
            async with await self.runner.job_file(job_id, str(row.get("id"))) as held:
                if held.size != size or (held.sha256 and held.sha256 != digest):
                    return {"file_why": "what the runner offers is not the file its row announced: nothing was taken"}
                view, _ = await asyncio.to_thread(self.depot.add_file, held.chunks, **what)
            return {"file_kept": True, "loot_id": view["id"]}
        except (RunnerError, DepotError) as exc:
            # the runner's words are about its own file and job; the depot's about size and digest
            return {"file_why": f"not taken in: {exc}"[:300]}

    async def _run_acting(self, plan_id: str) -> None:
        """Run one acting plan (collect, enum, certipy_find, or any registered tool) through the
        shared lifecycle. The per-tool parts come from its `acting.Acting` descriptor; everything
        else -- the guards, the single reveal, the two evidence sites and the hygiene checks -- is
        here, the same for every tool. This is the ONLY code that calls evidence.append for an
        acting plan, so a tool cannot route around the step_started/step_finished projection."""
        plan = self._get(plan_id)
        desc = acting.get(plan.kind)
        step = plan.steps[0]
        secret: dict = {}  # filled at the reveal; the failure path below keeps it out of every error text
        try:
            if desc is None:
                raise PlaybookError(f"no acting descriptor for plan kind {plan.kind!r}")
            if self.depot is None:
                raise PlaybookError(f"{plan.kind} needs the depot")
            if desc.needs_directory and self.directory is None:
                raise PlaybookError(f"{plan.kind} needs the directory layer")
            plan.status = PlanStatus.running

            stop = self.autonomy.still_valid(plan) if self.autonomy is not None else None
            if stop:
                self._finish(plan, PlanStatus.cancelled, stop)
                self.store.save()
                return

            # Scope may have changed since approval; abort only if a target got WORSE than the
            # verdict it was approved at (see _scope_worsened) -- not by re-requiring `allow`,
            # which would re-block an in-scope intrusive target's already-approved `ask`.
            engine = self._scope()
            worsened = self._scope_worsened(engine, plan.scope, plan.action_class, plan.targets)
            if worsened:
                raise PlaybookError(worsened)

            # Egress lock: the runner checks it too, but asking first gives a clear reason.
            info = await self.runner.info()
            blocked = egress_problem(engine.config.egress.adapter, info)
            if blocked:
                raise PlaybookError(f"Egress lock: {blocked} Nothing was sent.")
            lock = info.get("egress", {})

            # The secret, if any, revealed only now, held only in this local, passed straight to the
            # runner request. It is never written to the plan, the step, or the evidence log.
            spec = desc.spec_of(step)
            if desc.reveal_many:
                request = self._reveal_many(plan, spec, secret)
            else:
                # A tool may take a credential only optionally (a check that runs as a null session
                # unless a login is named): nothing named, nothing revealed.
                if desc.reveal and getattr(spec, "ticket_id", None):
                    # A Kerberos ticket (pass-the-ticket): the depot item is the credential cache.
                    ticket = self.depot.reveal([spec.ticket_id], f"{plan.kind}:{plan.id}")[0]
                    if ticket.get("kind") != "ticket":
                        item = self.depot.items.get(spec.ticket_id)
                        raise PlaybookError(
                            f"{plan.kind} cannot use depot item {spec.ticket_id} (a "
                            f"{(item.kind.value if item else ticket.get('kind'))}): a ticket login names a ticket")
                    secret = {"ccache_b64": str(ticket.get("value", ""))}
                elif desc.reveal and getattr(spec, "certificate_id", None):
                    # A certificate (pass-the-certificate): the depot item is the PFX, base64.
                    certificate = self.depot.reveal([spec.certificate_id], f"{plan.kind}:{plan.id}")[0]
                    if certificate.get("kind") != "certificate":
                        item = self.depot.items.get(spec.certificate_id)
                        raise PlaybookError(
                            f"{plan.kind} cannot use depot item {spec.certificate_id} (a "
                            f"{(item.kind.value if item else certificate.get('kind'))}): "
                            "a certificate login names a certificate")
                    secret = {"certificate_b64": str(certificate.get("value", ""))}
                elif desc.reveal and getattr(spec, "credential_id", None):
                    revealed = self.depot.reveal([spec.credential_id], f"{plan.kind}:{plan.id}")[0]
                    secret = self._secret_kwargs(revealed)
                named: dict = {}
                reader_id = getattr(spec, "reader_id", None)
                if desc.reveal and reader_id and reader_id in self.depot.items:
                    # A second login, for the lockout governor's read of the directory. Its secret
                    # joins `secret` (so it is starred out of any error text); its account name is
                    # a name, and is passed beside it.
                    reader = self.depot.reveal([reader_id], f"{plan.kind}:{plan.id}")[0]
                    keyword = self._secret_keyword(reader.get("kind"), reader.get("hash_type", ""))
                    if keyword in ("password", "nt_hash"):
                        secret[f"reader_{keyword}"] = str(reader.get("value", ""))
                        named["reader_username"] = self.depot.items[reader_id].account
                request = desc.build_request(spec, **secret, **named)

            # Hygiene, structural: whatever a tool's masking does, nothing that is about to be recorded
            # may contain the revealed secret -- the command, and the fields the tool itself adds to
            # the step_started record (its argv among them). Checked in each form a tool may show the
            # secret in (tools lower-case a hash before they use it). Refuse to log rather than leak.
            masked = desc.masked_command(request)
            extra = desc.started_extra(spec, request)
            recorded = masked + json.dumps(extra, default=str)
            for form in _forms(secret.values()):
                if len(form) >= 4 and form in recorded:
                    raise PlaybookError("refusing to record a command that still contains the revealed secret")

            step.request = None  # a request may hold the secret; never persist it
            step.command = masked
            step.started = _now()
            step.status = StepStatus.running
            self.store.save()
            self.evidence.append(
                "step_started",
                {
                    "plan": plan.id, "step": step.id, "tool": desc.tool,
                    **extra,
                    "egress": {"adapter": lock.get("interface"), "addresses": lock.get("addresses", [])},
                    "tools": info.get("tools", {}),
                },
            )
            self.activity[plan.id] = {
                "plan": plan.id, "title": plan.title, "step": step.id, "step_title": step.title,
                "mode": desc.mode, "targets": list(plan.targets), "started": step.started.isoformat(),
                "percent": None, "task": desc.mode, "open": {}, "finished": [],
            }
            # A tool that pulls files is told what the engagement's quota still has room for, so it
            # refuses a file by its size before reading it, instead of spending its disk and its
            # time on one the depot was always going to refuse. The depot's own check stays.
            if self.depot is not None and "file_budget_bytes" in getattr(type(request), "model_fields", ()):
                request.file_budget_bytes = pullfile.file_budget(self.depot)
            await self._seed_lockout(self.runner)
            try:
                if desc.live is None:
                    raw = await desc.run(self.runner, request)
                else:
                    # What the tool reports while it runs joins `secret`: a recovered password is
                    # starred out of any error text like the hashes it came from.
                    raw = await desc.run(
                        self.runner, request,
                        live=lambda state: secret.update(desc.live(self, plan, step, state) or {}),
                    )
            finally:
                self.activity.pop(plan.id, None)
                self._keep_host_facts(self.runner, plan)
                self._keep_lockout(self.runner, plan)

            # A job that holds files (pulled off a share, or kept because a share rule hit them)
            # hands them over here, before the ingest reads the result: each is streamed from the
            # runner and sealed into the depot, and its row comes back saying what became of it.
            # A file is data the job fetched, not the tool's output, so this is the one place.
            raw = await self._take_files(plan, step, desc, raw)

            # ingest is the single place the raw output is handled: it does every depot/directory
            # write and returns only safe, projected fields. raw is not used again below.
            outcome = desc.ingest(self, plan, step, raw)

            step.outputs = {}
            step.result, evidence = outcome.project(empty=_came_back_empty(plan.kind, outcome.result))
            if sought := step.result.get("came_back_empty"):
                # Done, with nothing of what it went for. These tools print a refused login and
                # exit 0, so this is also what a refusal looks like: say so on the plan rather
                # than let an empty result read as "there was nothing to find".
                plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") +
                             f"It came back with no {sought}. That is either nothing there to find, or a login "
                             "the tool did not say was refused: read this step's evidence "
                             "(evidence_search) before concluding.")
            step.status, step.finished = StepStatus.done, _now()
            if outcome.untested:
                plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") + outcome.untested)
            elif (quality := step.result.get("completeness")) and quality["state"] != "complete":
                # An execution finishing is not proof that its read covered the requested data.
                if not sought:
                    reason = quality["reason"].replace("_", " ")
                    note = f"Read result {quality['state']} ({reason}). No completed check recorded."
                    plan.note = " | ".join(filter(None, [plan.note, note]))
            else:
                self.store.coverage.append(
                    CoverageEntry(
                        check=desc.coverage_check, targets=list(plan.targets), ports=outcome.coverage_ports,
                        profile="careful", plan=plan.id, step=step.id, at=step.finished,
                    )
                )
            self._finish(plan, PlanStatus.done)
            self.store.save()
            self.evidence.append(
                "step_finished",
                {
                    "plan": plan.id, "step": step.id, "source": "runner", "tool": desc.tool,
                    **evidence,
                },
                operator="runner",
            )
            self.evidence.append("plan_finished", {"plan": plan.id, "status": plan.status.value})
        except asyncio.CancelledError:
            self._finish(plan, PlanStatus.cancelled, "cancelled")
            self.store.save()
            self.evidence.append("plan_finished", {"plan": plan.id, "status": "cancelled"})
            raise
        except Exception as exc:
            # Anything: the plan must end. An error type this did not list used to leave the plan
            # "running" for good (a parser meeting a shape it did not expect raised a TypeError after
            # the tool had already run), and the core polled it forever.
            if not isinstance(exc, (RunnerError, PlaybookError, ValueError)):
                log.exception("acting plan %s failed inside the harness", plan.id)
            failure = self._failure_text(exc, secret)
            step.error = failure
            self._finish(plan, PlanStatus.failed, failure)
            self.store.save()
            self.evidence.append("plan_finished", {"plan": plan.id, "status": "failed", "error": failure})
        finally:
            self._tasks.pop(plan_id, None)
            self.activity.pop(plan_id, None)

    def _get(self, plan_id: str) -> Plan:
        plan = self.store.plans.get(plan_id)
        if plan is None:
            raise PlaybookError(f"unknown plan: {plan_id}")
        return plan

    # -- operator decisions --------------------------------------------------

    def approve(self, plan_id: str, operator: str) -> Plan:
        plan = self._get(plan_id)
        if plan.status is not PlanStatus.pending_approval:
            raise PlaybookError(f"plan is {plan.status.value}, not pending approval")
        if self.store.kill_switch:
            raise PlaybookError("kill switch is engaged")
        plan.status, plan.decided_by, plan.decided = PlanStatus.approved, operator, _now()
        self.store.save()
        self.evidence.append("plan_approved", {"plan": plan.id}, operator=operator)
        self._tasks[plan.id] = asyncio.get_running_loop().create_task(self._run(plan.id))
        return plan

    def reject(self, plan_id: str, operator: str) -> Plan:
        plan = self._get(plan_id)
        if plan.status is not PlanStatus.pending_approval:
            raise PlaybookError(f"plan is {plan.status.value}, not pending approval")
        plan.status, plan.decided_by, plan.decided = PlanStatus.rejected, operator, _now()
        self.store.save()
        self.evidence.append("plan_rejected", {"plan": plan.id}, operator=operator)
        return plan

    async def submit_output(self, plan_id: str, step_id: str, text: str, operator: str) -> Plan:
        """Render transport: the operator brings back the output of a step."""
        plan = self._get(plan_id)
        step = next((s for s in plan.steps if s.id == step_id), None)
        if step is None:
            raise PlaybookError(f"unknown step: {step_id}")
        if plan.status is not PlanStatus.waiting_output or step.status is not StepStatus.waiting_output:
            raise PlaybookError("this step is not waiting for output")
        try:
            self._ingest(plan, step, text, operator)
        except nmap.NmapParseError as exc:
            raise PlaybookError(f"output rejected: {exc}") from exc
        plan.status = PlanStatus.running
        await self._run(plan.id)
        return plan

    async def kill(self, operator: str) -> None:
        self.engage_kill_switch(operator)
        await self.cancel_running()

    def engage_kill_switch(self, operator: str) -> None:
        self.store.kill_switch = True
        self.store.save()
        self.evidence.append("kill_switch", {"engaged": True}, operator=operator)

    async def cancel_running(self) -> None:
        for task in list(self._tasks.values()):
            task.cancel()
        try:
            await self.runner.cancel_all()
        finally:
            # Close local work even when remote cleanup must be retried.
            for plan in self.store.plans.values():
                if plan.status in (PlanStatus.waiting_output, PlanStatus.approved, PlanStatus.running):
                    self._finish(plan, PlanStatus.cancelled, "kill switch")
            self.store.save()

    async def cancel(self, plan_id: str, operator: str) -> Plan:
        """Stop one plan: what it is running ends, what it had not started is skipped."""
        plan = self._get(plan_id)
        if plan.status not in (
            PlanStatus.pending_approval, PlanStatus.approved, PlanStatus.running, PlanStatus.waiting_output
        ):
            raise PlaybookError(f"plan is {plan.status.value}: nothing to stop")
        self.evidence.append("plan_cancelled", {"plan": plan.id}, operator=operator)
        task = self._tasks.get(plan_id)
        if task is not None:
            task.cancel()  # _run records the outcome; the runner client stops the tool
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        else:
            self._finish(plan, PlanStatus.cancelled, "stopped by the operator")
            self.store.save()
        return plan

    def release(self, operator: str) -> None:
        self.store.kill_switch = False
        self.store.save()
        self.evidence.append("kill_switch", {"engaged": False}, operator=operator)

    def recover(self) -> None:
        """After a restart, nothing is running any more; say so."""
        for plan in self.store.plans.values():
            if plan.status in (PlanStatus.approved, PlanStatus.running):
                self._finish(plan, PlanStatus.failed, "interrupted by restart")
        self.store.save()

    # -- execution -----------------------------------------------------------

    def _resolve(self, plan: Plan, ref: str) -> list:
        if ref == "plan.targets":
            return list(plan.targets)
        parts = ref.split(".")
        if len(parts) == 3 and parts[0] == "steps":
            for step in plan.steps:
                if step.id == parts[1]:
                    return list(step.outputs.get(parts[2], []))
        raise PlaybookError(f"bad reference in playbook: {ref}")

    def _build_request(self, plan: Plan, step: StepState) -> nmap.NmapRequest | None:
        targets = self._resolve(plan, step.targets_from)
        ports = self._resolve(plan, step.ports_from) if step.ports_from else []
        if not targets or (step.ports_from and not ports):
            return None
        return nmap.NmapRequest(
            mode=step.mode,
            targets=targets,
            ports=ports[: nmap.MAX_PORTS],
            profile=plan.profile,
            port_range=(
                plan.port_range if step.mode is nmap.NmapMode.port_scan else nmap.PortRange.top
            ),
        )

    def _finish(self, plan: Plan, status: PlanStatus, note: str = "") -> None:
        plan.status, plan.finished = status, _now()
        if note:
            plan.note = note
        for step in plan.steps:
            if step.status in (StepStatus.running, StepStatus.waiting_output):
                step.status = (
                    StepStatus.cancelled if status is PlanStatus.cancelled else StepStatus.failed
                )
            elif step.status is StepStatus.pending:
                step.status = StepStatus.skipped

    async def _run(self, plan_id: str) -> None:
        if acting.get(self._get(plan_id).kind) is not None:
            await self._run_acting(plan_id)
            return
        plan = self._get(plan_id)
        step: StepState | None = None
        try:
            plan.status = PlanStatus.running
            for step in plan.steps:
                if step.status in (StepStatus.done, StepStatus.skipped):
                    continue
                request = self._build_request(plan, step)
                if request is None:
                    self._finish(plan, PlanStatus.done, f"Nothing to do from step '{step.id}' on.")
                    break
                stop = self.autonomy.still_valid(plan) if self.autonomy is not None else None
                if stop:
                    self._finish(plan, PlanStatus.cancelled, stop)
                    break

                # Scope may have changed since approval; abort only if a target got WORSE than the
                # verdict it was approved at (see _scope_worsened) -- not by re-requiring `allow`.
                engine = self._scope()
                worsened = self._scope_worsened(engine, plan.scope, plan.action_class, request.targets)
                if worsened:
                    raise PlaybookError(worsened)

                step.request = request
                step.output_file = f"{plan.id}-{step.id}.xml"
                step.command = nmap.render_command(request, step.output_file)
                step.started = _now()

                if plan.transport is Transport.render:
                    step.status, plan.status = StepStatus.waiting_output, PlanStatus.waiting_output
                    self.store.save()
                    self.evidence.append(
                        "step_rendered",
                        {"plan": plan.id, "step": step.id, "command": step.command},
                    )
                    return

                # The runner checks this itself before sending anything; asking first gives a clear reason.
                info = await self.runner.info()
                blocked = egress_problem(engine.config.egress.adapter, info)
                if blocked:
                    raise PlaybookError(f"Egress lock: {blocked} Nothing was sent.")
                lock = info.get("egress", {})

                step.status = StepStatus.running
                self.store.save()
                self.evidence.append(
                    "step_started",
                    {
                        "plan": plan.id,
                        "step": step.id,
                        "argv": nmap.build_argv(request),
                        # which adapter, and which of our addresses, this step left through
                        "egress": {"adapter": lock.get("interface"), "addresses": lock.get("addresses", [])},
                        # exact tool versions, so a result can be tied to what produced it
                        "tools": info.get("tools", {}),
                    },
                )
                entry = self.activity[plan.id] = {
                    "plan": plan.id, "title": plan.title, "step": step.id, "step_title": step.title,
                    "mode": step.mode.value, "targets": list(request.targets), "started": step.started.isoformat(),
                    "percent": None, "task": "", "open": {}, "finished": [],
                }

                def progress(live: dict, entry: dict = entry) -> None:
                    entry.update({key: live[key] for key in ("percent", "task", "open", "finished") if key in live})

                stored, stop = False, None
                try:
                    if step.mode is nmap.NmapMode.host_discovery:
                        text, stored, stop = await self._sweep(plan, step, request, entry)
                    else:
                        text = await self.runner.run_nmap(request, progress=progress)
                finally:
                    self.activity.pop(plan.id, None)
                if stop:  # the mandate behind this plan ended between two parts of the sweep
                    self._finish(plan, PlanStatus.cancelled, stop)
                    break
                self._ingest(plan, step, text, "runner", stored=stored)
            else:
                self._finish(plan, PlanStatus.done)
            self.store.save()
            self.evidence.append("plan_finished", {"plan": plan.id, "status": plan.status.value})
        except asyncio.CancelledError:
            self._finish(plan, PlanStatus.cancelled, "cancelled")
            self.store.save()
            self.evidence.append("plan_finished", {"plan": plan.id, "status": "cancelled"})
            raise
        except Exception as exc:  # noqa: BLE001 -- never leave a plan wedged in running on unexpected I/O errors
            if step is not None:
                step.error = str(exc)
            self._finish(plan, PlanStatus.failed, str(exc))
            self.store.save()
            self.evidence.append(
                "plan_finished", {"plan": plan.id, "status": "failed", "error": str(exc)}
            )
        finally:
            self._tasks.pop(plan_id, None)
            self.activity.pop(plan_id, None)

    # -- collection ----------------------------------------------------------

    @staticmethod
    def _scope_worsened(engine: ScopeEngine, scope, action_class, targets) -> str | None:
        """A reason if any target's scope verdict got WORSE than at approval, else None.

        The run-time recheck is not "is every target still `allow`". Approval already answered the
        verdict each target had then -- stored per-network in plan.scope: an in-scope intrusive
        target is an `ask` the operator (or an autonomy mandate) resolved, and re-requiring `allow`
        would re-block the very ask that was approved. The recheck's real job is to catch scope
        that DEGRADED since approval: a target narrowed to `deny`, or moved to a tier whose verdict
        is now `ask` when the approval was granted at `allow` (so a mandate's auto-`allow` cannot
        silently run an action that now demands a human `ask`). A verdict equal to or better than
        the approved one proceeds; a strictly worse one (higher severity) aborts. A target with no
        approved piece falls back to requiring `allow` -- the strict default."""
        approved = {piece.network: piece.verdict for part in scope for piece in part.pieces}
        for target in targets:
            decision = engine.evaluate(target, action_class)
            prior = approved.get(target)
            worse = (
                _SEVERITY[decision.verdict] > _SEVERITY[prior]
                if prior is not None
                else decision.verdict is not Verdict.allow
            )
            if worse:
                return f"{target} is no longer allowed ({decision.rule}: {decision.reason})"
        return None

    @staticmethod
    def _secret_keyword(kind: str | None, hash_type: str = "") -> str:
        """The keyword a tool's request takes for a depot item of this kind.

        Metadata only -- the item's kind and hash type, never its value -- so it is as usable when a
        plan is created (before anything is revealed) as when the plan runs."""
        if kind == "password":
            return "password"
        if kind == "hash" and hash_type == "nt":
            return "nt_hash"
        if kind == "key":
            return "aes_key"
        if kind == "ticket":
            return "ccache_b64"  # a Kerberos credential cache; the runner writes it into the job's workspace
        raise PlaybookError(
            f"a {kind or 'unknown'}" + (f"/{hash_type}" if hash_type else "")
            + " is not something a tool can log in with: that is a password, an NT hash, "
            "a 128/256-bit AES key or a Kerberos ticket"
        )

    @classmethod
    def _secret_kwargs(cls, revealed: dict) -> dict:
        """A revealed depot item -> the one secret keyword to_request() needs."""
        keyword = cls._secret_keyword(revealed.get("kind"), revealed.get("hash_type", ""))
        value = str(revealed.get("value", ""))
        if keyword == "aes_key":
            value = value.strip()
            if len(value) not in (32, 64):
                raise PlaybookError(
                    f"depot item {revealed.get('id')} is a key of {len(value)} characters; "
                    "an AES key is 32 (AES-128) or 64 (AES-256) hex characters")
        return {keyword: value}

    def _reveal_many(self, plan: Plan, spec, secret: dict):
        """Reveal the list of depot items a plan was created for, and build its request from them
        (the crack tool, with the hashes it selected). An item removed from the depot since the plan
        was created is skipped rather than failing the whole plan. Every value revealed goes into
        `secret`: the dictionary the failure path stars out of every error text."""
        ids = [loot_id for loot_id in getattr(spec, "loot_ids", []) or [] if loot_id in self.depot.items]
        if not ids:
            raise PlaybookError("none of the depot items this plan was created for is in the depot any more")
        revealed: list[dict] = []
        for at in range(0, len(ids), REVEAL_MAX):
            revealed += self.depot.reveal(ids[at : at + REVEAL_MAX], f"{plan.kind}:{plan.id}")
        secret.update({str(item["id"]): str(item.get("value", "")) for item in revealed})
        return acting.get(plan.kind).build_request(spec, revealed)

    def preview(self, kind: str, spec) -> str:
        """The masked command shown for a plan that is being created -- and the creation-time check
        that the plan can run.

        The tool's request is built from the spec here, so every rule its model enforces applies
        before anything is approved, not after. And it is built with a stand-in of the SAME KIND as
        the depot item the plan names. The preview used to assume a password: a plan naming a
        password for a tool that takes only a key (ticketer) was created, approved, and refused at
        run time. Nothing is revealed for this; the depot's metadata is enough to choose the
        stand-in. Which secret kinds a tool accepts is not declared anywhere: the tool's own request
        model decides, by accepting the keyword or not.

        Raises PlaybookError when the plan could not run. Returns the masked command."""
        desc = acting.get(kind)
        if desc is None:
            raise PlaybookError(f"no acting tool for {kind!r}")
        # whichever depot item the plan names: a login, a ticket, or a certificate
        credential_id = (getattr(spec, "credential_id", None) or getattr(spec, "ticket_id", None)
                         or getattr(spec, "certificate_id", None))
        if desc.reveal_many:
            # The stand-in for a list: one harmless value for every item the plan names, each with
            # the type the depot says that item is. Nothing is revealed for this either.
            stand_in = {self._STAND_IN_HASH: self._STAND_IN_HASH}
            revealed = []
            for loot_id in getattr(spec, "loot_ids", []) or []:
                item = self.depot.items.get(loot_id) if self.depot else None
                if item is None:
                    raise PlaybookError(f"unknown depot item: {loot_id}")
                revealed.append({"id": loot_id, "kind": item.kind.value, "hash_type": item.hash_type,
                                 "value": self._STAND_IN_HASH})
            try:
                request = desc.build_request(spec, revealed)
            except ValueError as exc:
                # name the item when the plan names exactly one; the tool's own reason otherwise
                named = revealed[0]["id"] if len(revealed) == 1 else None
                raise PlaybookError(self._refusal(kind, named, exc)) from None
        else:
            if getattr(spec, "certificate_id", None):
                # a certificate login names a certificate, and anything else is refused by name
                if self.depot is None or self.depot.items.get(spec.certificate_id) is None:
                    raise PlaybookError(f"unknown depot item: {spec.certificate_id}")
                named = self.depot.items[spec.certificate_id]
                if named.kind.value != "certificate":
                    raise PlaybookError(
                        f"{kind} cannot use depot item {spec.certificate_id} (a {named.kind.value}): "
                        "a certificate login names a certificate")
                stand_in = dict(self._STAND_IN["certificate_b64"])
            elif getattr(spec, "ticket_id", None):
                if self.depot is None or self.depot.items.get(spec.ticket_id) is None:
                    raise PlaybookError(f"unknown depot item: {spec.ticket_id}")
                named = self.depot.items[spec.ticket_id]
                if named.kind.value != "ticket":
                    raise PlaybookError(
                        f"{kind} cannot use depot item {spec.ticket_id} (a {named.kind.value}): "
                        "a ticket login names a ticket")
                stand_in = dict(self._STAND_IN["ccache_b64"])
            else:
                stand_in = self._stand_in(kind, credential_id)
            try:
                request = desc.build_request(spec, **stand_in)
            except ValueError as exc:
                raise PlaybookError(self._refusal(kind, credential_id, exc)) from None  # no secret in a stand-in
        masked = desc.masked_command(request)
        if getattr(request, "use_ccache", False) and not getattr(request, "ccache_b64", None):
            # A tool that asks for a ticket without one in the request could never log in: the
            # runner puts a ticket where the tool reads it (KRB5CCNAME) only from ccache_b64.
            raise PlaybookError(f"{kind} asks for a ticket login without the ticket: a harness defect in its request")
        # The stand-in doubles as a canary. Nothing real has been revealed yet, so this is the one
        # moment a broken masker can be caught without exposing anything: a tool that does not star
        # its secret shows the stand-in here, and the plan is refused before it exists -- not after
        # approval, at the run-time guard.
        if any(value and value in masked for value in stand_in.values()):
            raise PlaybookError(f"{kind} does not mask the secret in its command; refusing to create the plan")
        return masked

    def _refusal(self, kind: str, credential_id: str | None, exc: Exception) -> str:
        """Why a plan could not run, for the operator: the tool, the depot item it names and that
        item's kind when the secret is what the tool cannot take, and what the tool's model refused."""
        detail = self._failure_text(exc, {})
        item = self.depot.items.get(credential_id) if credential_id and self.depot else None
        if item is not None:
            what = item.kind.value + (f"/{item.hash_type}" if item.hash_type else "")
            return f"{kind} cannot use depot item {credential_id} (a {what}): {detail}"
        return f"{kind} cannot run this plan: {detail}"

    # What stands in for the secret while a plan is only being created: a harmless value of the
    # right kind for each keyword a tool can be given.
    _STAND_IN = {"password": {"password": "(from depot)"},
                 "nt_hash": {"nt_hash": "0" * 32},
                 "aes_key": {"aes_key": "0" * 32},
                 "ccache_b64": {"ccache_b64": tickets.STAND_IN},  # a cache's first bytes and a marker
                 "certificate_b64": {"certificate_b64": "Y2VydGlmaWthdGUtc3RhbmQtaW4tbm90LWEtcGZ4"}}  # not a real PFX
    # ...and for a tool that takes a list of depot hashes (crack): one per hash the plan names.
    _STAND_IN_HASH = "0" * 32

    def _stand_in(self, kind: str, credential_id: str | None) -> dict:
        """The secret keyword the plan names a depot item for, with a stand-in value in it. A plan
        that names no depot item (an unauthenticated tool) gets no secret; one that names an item
        that does not exist, or of a kind nothing can log in with, is refused here."""
        if not credential_id:
            return {}
        if self.depot is None or self.depot.items.get(credential_id) is None:
            raise PlaybookError(f"unknown depot item: {credential_id}")
        item = self.depot.items[credential_id]
        try:
            keyword = self._secret_keyword(item.kind.value, item.hash_type)
        except PlaybookError as exc:
            raise PlaybookError(f"{kind} cannot use depot item {credential_id}: {exc}") from None
        return dict(self._STAND_IN[keyword])

    @staticmethod
    def _failure_text(exc: Exception, secret: dict) -> str:
        """What is recorded when an acting plan fails. An error can quote what it rejected: a
        pydantic ValidationError prints the input value -- here, the revealed secret -- and the
        runner's stderr can echo a tool's command line. A validation error is therefore rendered
        from its locations and messages only, and any other text has the secret starred out, in
        each of the forms a tool may print it in. An unexpected error type is named, so a plan's
        failure says what happened instead of only that something did."""
        if isinstance(exc, ValidationError):
            text = "; ".join(
                f"{'.'.join(str(part) for part in err.get('loc', ()))}: {err.get('msg', '')}"
                for err in exc.errors(include_url=False, include_input=False, include_context=False)
            ) or "the request was rejected"
        elif isinstance(exc, (RunnerError, PlaybookError)):
            text = str(exc)
        else:
            text = f"{type(exc).__name__}: {exc}"
        for form in _forms(secret.values()):
            text = text.replace(form, "********")
        return text

    async def _sweep(
        self, plan: Plan, step: StepState, request: nmap.NmapRequest, entry: dict
    ) -> tuple[str, bool, str | None]:
        """Host discovery as several nmap runs over parts of the range, so that live hosts
        are stored, and seen on the graph, while the sweep is still going. Returns the joined
        output, whether the hosts are already stored, and a reason if it had to stop early.
        Each run's own output is kept."""
        parts = nmap.sweep_parts(request.targets)
        if len(parts) < 2:
            text = await self.runner.run_nmap(request, progress=lambda live: entry.update(percent=live.get("percent")))
            return text, False, None
        allowed = [ipaddress.ip_network(t) for t in plan.targets]
        folder = self.raw_dir / plan.id
        folder.mkdir(parents=True, exist_ok=True)
        texts = []
        for number, targets in enumerate(parts, start=1):
            # Re-check scope and autonomy between sweep chunks so mid-sweep exclusions or
            # window closures stop remaining parts immediately.
            if number > 1:
                worsened = self._scope_worsened(self._scope(), plan.scope, plan.action_class, targets)
                if worsened:
                    return "", True, worsened
            stop = self.autonomy.still_valid(plan) if self.autonomy is not None and number > 1 else None
            if stop:
                return "", True, stop
            entry["part"] = {"n": number, "of": len(parts), "targets": targets[:3]}

            def progress(live: dict, done: int = number - 1) -> None:
                entry["percent"] = round(100 * (done + (live.get("percent") or 0) / 100) / len(parts), 1)

            text = await self.runner.run_nmap(nmap.NmapRequest(**{**request.model_dump(), "targets": targets}), progress=progress)
            up = [
                host for host in nmap.parse_xml(text).hosts
                if host.state == "up" and any(
                    ipaddress.ip_address(host.address) in net
                    for net in allowed if net.version == ipaddress.ip_address(host.address).version
                )
            ]
            self.store.upsert_hosts(up, source=plan.id, step=step.id, check=step.mode.value)
            (folder / f"{step.id}.part{number}.xml").write_text(text, encoding="utf-8")
            self.evidence.append(
                "step_part",
                {
                    "plan": plan.id, "step": step.id, "part": number, "of": len(parts), "targets": targets,
                    "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "hosts_up": len(up),
                },
            )
            texts.append(text)
            entry["percent"] = round(100 * number / len(parts), 1)
        return nmap.join_xml(texts), True, None

    def _ingest(self, plan: Plan, step: StepState, text: str, source: str, stored: bool = False) -> None:
        result = nmap.parse_xml(text)

        raw = self.raw_dir / plan.id / f"{step.id}.xml"
        raw.parent.mkdir(parents=True, exist_ok=True)
        raw.write_text(text, encoding="utf-8")

        # Only hosts inside the approved targets count, whatever the file contains.
        allowed = [ipaddress.ip_network(t) for t in plan.targets]
        inside = [
            h
            for h in result.hosts
            if any(
                ipaddress.ip_address(h.address) in net
                for net in allowed
                if net.version == ipaddress.ip_address(h.address).version
            )
        ]
        dropped = len(result.hosts) - len(inside)
        result.hosts = inside
        if not stored:  # a sweep in parts has stored its hosts part by part already
            self.store.upsert_hosts(
                [h for h in inside if h.state == "up"], source=plan.id, step=step.id, check=step.mode.value
            )

        if step.mode is nmap.NmapMode.host_discovery:
            step.outputs = {"alive_hosts": result.alive_hosts()}
        elif step.mode is nmap.NmapMode.port_scan:
            step.outputs = {
                "hosts_with_open_ports": result.hosts_with_open_ports(),
                "open_ports": result.open_ports(),
            }
        step.result = {
            "hosts_up": len(result.alive_hosts()),
            "open_ports": len(result.open_ports()),
            "outside_plan_dropped": dropped,
            "summary": result.summary,
        }
        step.status, step.finished = StepStatus.done, _now()
        if step.request is not None:
            self.store.coverage.append(
                CoverageEntry(
                    check=step.mode.value,
                    targets=list(step.request.targets),
                    ports=step.request.port_label(),
                    profile=plan.profile.value,
                    plan=plan.id,
                    step=step.id,
                    at=step.finished,
                )
            )
        self.store.save()
        self.evidence.append(
            "step_finished",
            {
                "plan": plan.id,
                "step": step.id,
                "source": source,
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "raw": str(raw.relative_to(self.raw_dir.parent)).replace("\\", "/"),
                **step.result,
            },
            operator=source,
        )
