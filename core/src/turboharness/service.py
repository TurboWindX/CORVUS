"""Wires the pieces of one engagement together."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import re
from collections.abc import Callable

from . import plugins as plugin_sdk
from . import vantage_report
from .auth import ClientToken, OperatorAuth
from .autonomy import AutonomyService
from .coverage import _covers, coverage_report
from .depot import Depot
from .directory import Directory
from .egress import egress_problem
from .engagements import EngagementError, EngagementManager, seed_engagements_dir
from .evidence.log import EvidenceLog
from .exploration import build_exploration_graph, exploration_digest
from .findings import FindingService
from .gate_client import (AssistantGateClient, GateClient, PivotSshClient, UnixAssistantGateClient, UnixGateClient,
                          UnixPivotSshClient)
from .intel import IntelCache, IntelService
from .knowledge import default_pack
from .models import FindingStatus, StepStatus
from .murder import TERMINAL_CROW_STATUSES, CrowTokenRegistry
from .pivot_models import PivotStatus
from .pivot_store import PivotStore
from .playbooks.engine import PlaybookEngine
from .playbooks import pivot_session, relay_session
from .policy.scope import ActionClass, ScopeConfig, ScopeEngine, Tier, Verdict, load_scope
from .relay_store import RelayStore
from .runner_client import HttpRunner, Runner
from .settings import Settings
from .store import Store


MAX_GRAPH_PRINCIPALS = 150


def computers_vs_scope(directory, store, scope, where) -> dict:
    """The collected computers against what was scanned and what is in scope.

    `where(sid)` is a computer's address, or "" when none is known. What comes out: how many
    computers have an address; which of those were never port-scanned and are in scope (addresses,
    ready for a scan); and which sit outside the engagement's scope. The owner's own diagnosis of
    a run that found no credential: "we haven't even found all the hosts"."""
    scanned = {address for address, host in store.hosts.items() if host.get("ports")}

    def signed_off(address: str) -> bool:
        """Whether a scan of this address runs without asking. An address no scope entry matches is
        an `ask` for a scan: not excluded, but not signed off either."""
        try:
            return scope.evaluate(address, ActionClass.active_safe).verdict is Verdict.allow
        except ValueError:
            return False

    def order(sid: str) -> tuple:
        try:
            return (0, int(ipaddress.ip_address(where(sid))), "")
        except ValueError:
            return (1, 0, directory.name(sid))

    computers = [sid for sid, item in directory.data["objects"].items() if item["t"] == "computer" and where(sid)]
    unscanned = sorted((c for c in computers if where(c) not in scanned and signed_off(where(c))), key=order)
    outside = sorted((c for c in computers if not signed_off(where(c))), key=directory.name)
    return {
        "with_address": len(computers),
        "unscanned": {
            "total": len(unscanned), "addresses": [where(c) for c in unscanned[:200]],
            "sample": [f"{directory.name(c)} ({where(c)})" for c in unscanned[:5]],
        },
        "outside_scope": {"total": len(outside), "computers": [f"{directory.name(c)} ({where(c)})" for c in outside[:50]]},
    }


class Harness:
    def __init__(self, settings: Settings, runner: Runner | None = None, gate: GateClient | None = None,
                 pivot_ssh: PivotSshClient | None = None,
                 assistant_gate: AssistantGateClient | None = None) -> None:
        self.settings = settings
        self.manager = EngagementManager(settings, guard=self.ensure_idle, bind=self.rebind)
        self._stopping = False
        self.on_rebind: Callable[[], None] | None = None
        self.auth = OperatorAuth(settings.data_dir / "operator.auth")
        # the token of an MCP client of the operator's own, made in the GUI (auth.ClientToken)
        self.mcp_client = ClientToken(settings.data_dir / "mcp-client.token")
        self.runner: Runner = runner or HttpRunner(settings.runner_url)
        self.gate: GateClient = gate or UnixGateClient(settings.gate_ctl_sock)
        # the other end of an `ssh_tun` pivot: the pivot-ssh container, over its own private socket
        self.pivot_ssh: PivotSshClient = pivot_ssh or UnixPivotSshClient(settings.pivot_ctl_sock)
        # the assistant's own firewall: which ports of the operator's machine it may reach
        self.assistant_gate: AssistantGateClient = (
            assistant_gate or UnixAssistantGateClient(settings.assistant_gate_ctl_sock))
        self.knowledge = default_pack()
        self.intel_cache = IntelCache(settings.data_dir / "intel")
        active_dir = seed_engagements_dir(settings)
        self._bind(active_dir)

    def _bind(self, engagement_dir, *, publish: bool = False) -> ScopeConfig:
        scope_path = engagement_dir / "scope.yaml"
        config = load_scope(scope_path)
        if self.manager.multi and publish and config.engagement != engagement_dir.name:
            raise EngagementError("engagement name does not match its directory")

        data_dir = self.settings.data_dir / config.engagement
        store = Store(data_dir / "state.json")
        evidence = EvidenceLog(data_dir / "evidence.jsonl", config.engagement)
        self._flush_worker_events(store, evidence)
        playbooks = PlaybookEngine(
            scope=self.scope,
            store=store,
            evidence=evidence,
            runner=self.runner,
            raw_dir=data_dir / "raw",
            max_addresses=self.settings.max_plan_addresses,
        )
        playbooks.recover()
        autonomy = AutonomyService(store, evidence, self.scope, playbooks.playbooks)
        playbooks.autonomy = autonomy
        findings = FindingService(store, evidence, data_dir / "raw", self.knowledge)
        loot = Depot(data_dir, evidence, raw_text=findings.raw_text)
        directory = Directory(data_dir, evidence)
        # A collection plan reveals its credential from the depot and ingests into the directory.
        playbooks.depot = loot
        playbooks.directory = directory
        # Relay sessions (persistent listeners) live in their own store, injected like the depot.
        relays = RelayStore(data_dir / "relays.json")
        # Governed pivot sessions live in their own store, reconciled with gate on start/sync.
        pivots = PivotStore(data_dir / "pivots.json")
        # acting plans that reach the gate (a relay's Perch forwarder) use these, like runner/depot
        playbooks.gate = self.gate
        playbooks.pivots = pivots
        playbooks.plugins_dir = self.settings.plugins_dir
        # beside scope.yaml, where the runner reads it too: it applies the same trust rule itself
        playbooks.approved_plugins_path = scope_path.parent / plugin_sdk.APPROVED_NAME
        intel = IntelService(self.intel_cache, data_dir)
        # No await between preflight and publication. Prepare every fallible
        # dependency before changing either the shared pointer or the live binding.
        if publish:
            self.manager.publish_active(config.engagement)
        if hasattr(self, "crows"):
            self.crows.revoke_all()
        self.crows = CrowTokenRegistry()
        self.scope_path, self._scope_mtime, self._engine = scope_path, 0.0, None
        self.dir, self.store, self.evidence = data_dir, store, evidence
        self.playbooks, self.autonomy, self.findings = playbooks, autonomy, findings
        self.loot, self.directory, self.intel = loot, directory, intel
        self.relays, self.pivots = relays, pivots
        return config

    def ensure_idle(self) -> None:
        """Reject a change before touching scope, credentials, or the active pointer."""
        if self._stopping:
            raise EngagementError("wait for emergency shutdown to finish")
        if self.store.shutdown_errors:
            raise EngagementError("retry the incomplete emergency shutdown before changing the engagement")
        running = [p.id for p in self.store.plans.values() if p.status.value in ("running", "approved")]
        if running:
            raise EngagementError(
                f"stop running plans before switching or resetting the engagement ({', '.join(running)})"
            )
        if self.playbooks.session_starts or self.relays.live() or self.pivots.live():
            raise EngagementError("stop live relays and pivots before changing the engagement")
        if self.crows.active_leases():
            raise EngagementError("stop active workers before changing the engagement")

    def rebind(self, engagement_dir=None, *, publish: bool = False) -> ScopeConfig:
        self.ensure_idle()
        target_dir = engagement_dir if engagement_dir is not None else self.manager.active_dir()
        config = self._bind(target_dir, publish=publish)
        if self.on_rebind:
            self.on_rebind()
        return config

    def scope(self) -> ScopeEngine:
        """Current policy engine; reloads when the scope file changes."""
        mtime = self.scope_path.stat().st_mtime
        if self._engine is None or mtime != self._scope_mtime:
            config = load_scope(self.scope_path)
            if self._engine is not None and config.engagement != self._engine.config.engagement:
                raise RuntimeError("engagement name changed; restart with a clean data directory")
            self._engine = ScopeEngine(config, kill_switch=lambda: self.store.kill_switch)
            if self._scope_mtime:
                self.evidence.append("scope_reloaded", {"file": str(self.scope_path)})
            self._scope_mtime = mtime
        return self._engine

    @property
    def config(self) -> ScopeConfig:
        return self.scope().config

    @property
    def stopping(self) -> bool:
        return self._stopping

    async def kill(self, operator: str, *, assistant_call=None) -> list[str]:
        """Deny immediately. Failure of any one shutdown step must not skip the others."""
        if self._stopping:
            return ["shutdown already in progress"]
        self._stopping = True
        errors = []

        @contextlib.contextmanager
        def attempt(component: str):
            if component in errors:
                errors.remove(component)
            try:
                yield
            except Exception as exc:
                if component not in errors:
                    errors.append(component)
                # Exceptions from services may contain secrets.
                logging.getLogger(__name__).error("Kill switch failed for %s (%s)", component, type(exc).__name__)
                with contextlib.suppress(Exception):
                    self.evidence.append("kill_switch_error", {"component": component}, operator=operator)

        async def stop_sessions():
            with attempt("pivots"):
                await pivot_session.stop_all(self, operator, reason="kill switch")
            with attempt("relays"):
                await relay_session.stop_all(self.playbooks, self.relays, self.runner)

        try:
            # A crash during teardown must leave a visible warning on restart.
            self.store.shutdown_errors = ["interrupted shutdown"]
            with attempt("persistence"):
                self.playbooks.engage_kill_switch(operator)
            with attempt("worker leases"):
                self.crows.revoke_all()
            starting = tuple(self.playbooks.session_starts)
            await stop_sessions()
            with attempt("mandates"):
                self.autonomy.revoke_all(operator, "kill switch")
            with attempt("jobs"):
                await self.playbooks.cancel_running()
            if assistant_call:
                with attempt("assistant"):
                    await assistant_call("POST", "/stop")
                with attempt("assistant workers"):
                    await assistant_call("POST", "/murder/stop", json={})
            if starting:
                # A remote approval already in flight could finish after the first sweep.
                with attempt("pending approvals"):
                    async with asyncio.timeout(15):
                        for finished in starting:
                            await finished.wait()
                await stop_sessions()
            self.store.shutdown_errors = errors
            with attempt("shutdown status"):
                self.store.save()
            return errors
        finally:
            self._stopping = False

    @staticmethod
    def _flush_worker_events(store: Store, evidence: EvidenceLog) -> None:
        """Replay committed events after a crash on either side of the log append."""
        for event in store.pending_worker_events:
            if not evidence.has_worker_completion(event):
                evidence.append("crow_finished", event, operator="brain")
        # The next save clears the persisted batch. Until then replay is idempotent.
        store.pending_worker_events.clear()

    def record_murder_views(self, payload: dict | None) -> dict:
        """Reconcile finished crow views: revoke leases, roll spend into budget once, persist to DB."""
        if not isinstance(payload, dict):
            return {}
        # The assistant retains history across switches. A group name is reusable,
        # so require both identifiers to match a local lease or a persisted row.
        with self.store._lock:
            if self.store.pending_worker_events:
                self._flush_worker_events(self.store, self.evidence)
                self.store.save()
            return self._reconcile_workers(payload)

    def _reconcile_workers(self, payload: dict) -> dict:
        previous = {
            (mid, c["id"]): c for mid, group in self.store.murders.items()
            for c in group.get("crows", []) if isinstance(c, dict) and c.get("id")
        }
        owned = set(previous) | {(c.murder_id, c.crow_id) for c in self.crows.active_leases()}
        selected = {}
        for view in payload.get("crows") or []:
            if not isinstance(view, dict):
                continue
            key = (str(view.get("murder_id") or ""), str(view.get("id") or ""))
            if key not in owned:
                continue
            # A slow poll may return a running snapshot after a terminal one.
            old = previous.get(key) or {}
            if old.get("status") in TERMINAL_CROW_STATUSES and view.get("status") not in TERMINAL_CROW_STATUSES:
                continue
            selected[key] = view
        views = list(selected.values())
        result = {
            "murders": len({mid for mid, _ in selected}),
            "active": sum(c.get("status") == "running" for c in views),
            "queued": sum(c.get("status") == "queued" for c in views),
            "ended": sum(c.get("status") in TERMINAL_CROW_STATUSES for c in views),
            "crows": views,
        }
        if not views:
            return result

        self.crows.reconcile_views(views)
        totals = dict(self.store.usage)
        events = []
        for key, view in selected.items():
            if view.get("status") not in TERMINAL_CROW_STATUSES:
                continue
            if previous.get(key, {}).get("status") in TERMINAL_CROW_STATUSES:
                continue
            cost_known = bool(view.get("cost_known", True))
            raw_cost = view.get("cost_usd")
            known_cost = round(float(raw_cost), 6) if (cost_known and raw_cost is not None) else None
            self.autonomy.add_crow_usage(
                totals,
                cost_usd=known_cost or 0.0,
                usage=view.get("usage") if isinstance(view.get("usage"), dict) else None,
            )
            events.append(
                {
                    "murder": view.get("murder_id"),
                    "crow": view.get("id"),
                    "name": view.get("name"),
                    "runtime": view.get("runtime") or "claude_cli",
                    "status": view.get("status"),
                    "reason": str(view.get("reason") or "")[:300],
                    "calls": int(view.get("calls") or 0),
                    "plans": list(view.get("plans") or []),
                    "cost_usd": known_cost,
                    "cost_known": cost_known,
                    "usage_estimated": bool(view.get("usage_estimated", False)),
                }
            )

        grouped: dict[str, list[dict]] = {}
        for v in views:
            mid = str(v.get("murder_id") or "")
            if not mid:
                continue
            v_cost_known = bool(v.get("cost_known", True))
            v_raw_cost = v.get("cost_usd")
            grouped.setdefault(mid, []).append(
                {
                    "id": v.get("id"),
                    "murder_id": mid,
                    "name": v.get("name"),
                    "runtime": v.get("runtime") or "claude_cli",
                    "status": v.get("status"),
                    "reason": v.get("reason") or "",
                    "calls": int(v.get("calls") or 0),
                    "tool_names": list(v.get("tool_names") or []),
                    "addresses": list(v.get("addresses") or []),
                    "tools": list(v.get("tools") or []),
                    "plans": list(v.get("plans") or []),
                    "cost_usd": round(float(v_raw_cost), 6) if (v_cost_known and v_raw_cost is not None) else None,
                    "cost_known": v_cost_known,
                    "usage_estimated": bool(v.get("usage_estimated", False)),
                    "usage": dict(v.get("usage") or {}),
                    "started": v.get("started"),
                    "finished": v.get("finished"),
                    "report": str(v.get("report") or "")[:4000],
                }
            )
        changes = {}
        for mid, crow_list in grouped.items():
            existing = self.store.murders.get(mid) or {}
            by_id = {c["id"]: c for c in existing.get("crows", []) if isinstance(c, dict) and c.get("id")}
            by_id.update({c["id"]: c for c in crow_list})
            updated = {
                "id": mid,
                "created_at": existing.get("created_at") or crow_list[0].get("started") or "",
                "crows": list(by_id.values()),
            }
            if updated != existing:
                changes[mid] = updated
        if changes:
            # Commit the terminal markers and updated totals in one SQLite transaction.
            self.store.murders.update(changes)
            self.store.usage = totals
            self.store.pending_worker_events.extend(events)
            self.store.save()
            self._flush_worker_events(self.store, self.evidence)
        return result

    # -- views ---------------------------------------------------------------

    def coverage(self) -> dict:
        return coverage_report(self.scope(), self.store)

    def status_line(self) -> str:
        """One line, counted now from stored state. Sent with every answer to the assistant,
        so that no number in its replies has to come from memory."""
        report = self.coverage()
        plans: dict[str, int] = {}
        for plan in self.store.plans.values():
            plans[plan.status.value] = plans.get(plan.status.value, 0) + 1
        findings: dict[str, int] = {}
        for finding in self.store.findings.values():
            findings[finding.status.value] = findings.get(finding.status.value, 0) + 1
        up = sum(1 for host in self.store.hosts.values() if host.get("state") == "up")
        parts = [
            f"[{self.config.engagement}] coverage {report['verdict']}, {len(report['gaps'])} gaps",
            f"hosts up {up}",
            f"plans {len(self.store.plans)}: {plans.get('running', 0) + plans.get('approved', 0)} running, "
            f"{plans.get('pending_approval', 0) + plans.get('waiting_output', 0)} waiting on operator",
            f"findings {findings.get('proposed', 0)} proposed, {findings.get('confirmed', 0)} confirmed",
            f"depot {'locked' if self.loot.locked else str(len(self.loot.items)) + ' items'}",
            f"autonomy L{self.autonomy.level}",
        ]
        if self.directory.loaded:
            kinds = [item["t"] for item in self.directory.data["objects"].values()]
            held = len(self.directory.held(self.loot.items.values()))
            parts.insert(-1, f"directory {kinds.count('user')} users, {kinds.count('computer')} computers, {held} held accounts")
        if self.store.kill_switch:
            parts.append("KILL SWITCH ON")
        return " | ".join(parts)

    def objective(self) -> dict:
        """The engagement's objective as the harness counts it (mission.objective_status): domain
        admin reached or not, per collected domain, and by what. Metadata only, so it is counted
        with the depot locked and nothing is revealed."""
        from .mission import objective_status  # local import: mission stays a leaf module

        ad = self.directory
        return objective_status(
            list(self.store.plans.values()),
            ad.domains() if ad.loaded else [],
            ad.held_admins(self.loot.items.values()) if ad.loaded else [],
        )

    def campaign(self) -> dict:
        """Where the work stands in the assessment loop (mission.campaign): map, a first login,
        enumeration, the routes, targeted checks of single vulnerabilities, the report. Counted by
        mission.count_campaign from stored state and the depot's metadata, so it is counted with the
        depot locked and nothing is revealed. A record, never a gate: it says when a Zerologon or a
        noPac check is due, and refuses nothing."""
        from .mission import count_campaign  # local import: mission stays a leaf module

        try:
            reached = bool(self.objective().get("reached"))
        except (AttributeError, KeyError, TypeError):
            reached = False
        return count_campaign(self.store, self.loot, self.directory, objective_reached=reached)

    def resume_brief(self) -> dict:
        """Where the work stands, from stored state only. For a session that lost its context."""
        report = self.coverage()
        waiting_for = {
            "pending_approval": "operator approval",
            "waiting_output": "operator to run the command and upload the output",
            "approved": "start",
            "running": "the runner",
        }
        config = self.config
        return {
            # What this work is and who allowed it, from the engagement file. Context, not permission.
            "engagement": {
                "name": config.engagement,
                "kind": config.kind.value,
                "window": config.window.model_dump(mode="json"),
                "authorization": config.authorization.model_dump() if config.authorization.recorded else None,
                "note": (
                    "Recorded by the operator in the engagement file. It says what the work is for and who "
                    "allowed it. It allows nothing by itself: the scope verdict for each target and action decides."
                ),
            },
            "coverage_verdict": report["verdict"],
            "coverage_statement": report["statement"],
            "gaps_total": len(report["gaps"]),
            "gap_counts": report["gap_counts"],
            # the stop condition, counted by the harness: reached, or what is missing
            "objective": self.objective(),
            # where the work stands in the assessment loop, and whether single-vulnerability checks are due
            "campaign": self.campaign(),
            # dead ends and open hypotheses from stored state so fresh sessions never repeat closed paths
            "exploration": exploration_digest(self.store),
            "next_gaps": report["gaps"][:20],
            "unfinished_plans": [
                {"plan_id": p.id, "title": p.title, "status": p.status.value, "waiting_for": waiting_for[p.status.value]}
                for p in sorted(self.store.plans.values(), key=lambda p: p.created)
                if p.status.value in waiting_for
            ],
            "failed_plans": [
                {"plan_id": p.id, "title": p.title, "errors": [s.error for s in p.steps if s.error][:3]}
                for p in sorted(self.store.plans.values(), key=lambda p: p.created, reverse=True)
                if p.status.value == "failed"
            ][:5],
            "findings_waiting_for_operator": [
                {"finding_id": f.id, "title": f.title, "asset": f.asset}
                for f in self.store.findings.values()
                if f.status.value == "proposed"
            ],
            "active_mandates": [m["name"] for m in self.autonomy.status()["mandates"] if m["state"] == "active"],
            "depot": "locked (operator has to sign in to the GUI)" if self.loot.locked else f"{len(self.loot.items)} items",
            # what happened to the engagement, newest last. The brain's own tool calls are
            # recorded too (assistant_tool, the trace), but a session that lost its context wants
            # what became of its plans, not its own polling.
            "last_events": [
                {"at": r["ts"], "what": r["kind"], "by": r["operator"], "plan": r["payload"].get("plan")}
                for r in self.evidence.read(200) if r["kind"] != "assistant_tool"
            ][-15:],
        }

    def graph(self) -> dict:
        """The stored graph, plus what is being scanned at this moment (provisional, not stored)."""
        graph = self._graph()
        running = []
        for entry in self.playbooks.activity.values():
            nets = []
            for target in entry["targets"]:
                with contextlib.suppress(ValueError):
                    nets.append(ipaddress.ip_network(target, strict=False))
            seen = entry.get("open") or {}
            finished = set(entry.get("finished") or [])
            for node in graph["nodes"]:
                if node["kind"] == "vantage":
                    node["activity"] = {"mode": entry["mode"], "plan": entry["plan"]}
                if node["kind"] != "host":
                    continue
                address = ipaddress.ip_address(node["label"])
                # a sweep looks for hosts not known yet: the ones on the graph are not what it is busy with
                if entry["mode"] != "host_discovery" and any(address in net for net in nets if net.version == address.version):
                    node["activity"] = {"mode": entry["mode"], "plan": entry["plan"], "done": node["label"] in finished}
                    node["live_ports"] = len(seen.get(node["label"], []))
            running.append({
                "plan": entry["plan"], "title": entry["title"], "step": entry["step"], "step_title": entry["step_title"],
                "mode": entry["mode"], "started": entry["started"], "percent": entry.get("percent"), "task": entry.get("task", ""),
                "targets": entry["targets"][:6], "target_count": len(entry["targets"]), "part": entry.get("part"),
                "addresses": sum(net.num_addresses for net in nets),
                "hosts_finished": len(finished), "open_ports_seen": sum(len(ports) for ports in seen.values()),
            })
        graph["activity"] = running
        return graph

    def _graph(self) -> dict:
        nodes = [{"id": "vantage:runner", "kind": "vantage", "label": "Nest"}]
        edges = []
        loot = self.loot.host_counts()
        ad = self.directory
        computers: dict[str, str] = {}  # computer object -> the host node it is
        active_pivots = [p for p in self.pivots.list() if p.status is PivotStatus.active and p.targets]
        by_id = {p.id: p for p in active_pivots}
        # A pivot reached over the egress adapter hangs off the runner; a hop past the first hangs
        # off the pivot it rides, so a chain reads as one.
        pivot_nets: list[tuple[str, list]] = []
        for p in active_pivots:
            pnode_id = f"pivot:{p.id}"
            nodes.append({
                "id": pnode_id,
                "kind": "pivot",
                "label": f"Perch · {p.agent_addr}",
                "interface": p.interface,
                "agent_addr": p.agent_addr,
                "cidrs": list(p.targets),
                "via_pivot": p.via_pivot or None,
            })
            nets = []
            for cidr in p.targets:
                with contextlib.suppress(ValueError):
                    nets.append(ipaddress.ip_network(cidr, strict=False))
            pivot_nets.append((pnode_id, nets))
        for address in sorted(self.store.hosts, key=lambda a: ipaddress.ip_address(a)):
            host = self.store.hosts[address]
            if host.get("state") != "up":
                continue
            host_id = f"host:{address}"
            computer = ad.computer_for(self._names(host)) if ad.loaded else None
            if computer:
                computers[computer] = host_id
            nodes.append(
                {
                    "id": host_id,
                    "kind": "host",
                    "label": address,
                    "hostnames": host.get("hostnames", []),
                    "mac": host.get("mac", ""),
                    "open_ports": sum(1 for p in host.get("ports", {}).values() if p.get("state") == "open"),
                    "loot": sum(loot.get(name, 0) for name in self._names(host)),
                    "port_scans": sorted(
                        {c.ports for c in self.store.coverage if c.check == "port_scan" and _covers(c.targets, address)}
                    ),
                    **({"directory": self._computer_brief(computer)} if computer else {}),
                }
            )
            addr_obj = ipaddress.ip_address(address)
            vantage_parent = "vantage:runner"
            holders = [pnode_id for pnode_id, nets in pivot_nets
                       if any(addr_obj.version == n.version and addr_obj in n for n in nets)]
            if holders:
                vantage_parent = holders[-1]
            edges.append({"source": vantage_parent, "target": host_id})
            for key, port in sorted(host.get("ports", {}).items(), key=lambda kv: kv[1]["port"]):
                if port.get("state") != "open":
                    continue
                service_id = f"svc:{address}:{key}"
                nodes.append(
                    {
                        "id": service_id,
                        "kind": "service",
                        "label": key,
                        "service": port.get("service", ""),
                        "product": " ".join(
                            x for x in (port.get("product"), port.get("version")) if x
                        ),
                    }
                )
                edges.append({"source": host_id, "target": service_id})
        known = {node["id"] for node in nodes}
        for p in active_pivots:
            pnode_id = f"pivot:{p.id}"
            if p.via_pivot and p.via_pivot in by_id:
                # a hop past the first: its jump host is not a host the runner saw, it is an address
                # of the pivot it rides
                edges.append({"source": f"pivot:{p.via_pivot}", "target": pnode_id})
            else:
                hop_src = f"host:{p.agent_addr}" if f"host:{p.agent_addr}" in known else "vantage:runner"
                edges.append({"source": hop_src, "target": pnode_id})
        for finding in self.store.findings.values():
            if finding.status is FindingStatus.dismissed:
                continue
            host, port = finding.asset.rsplit(":", 1) if "/" in finding.asset else (finding.asset, "")
            parent = f"svc:{host}:{port}" if port and f"svc:{host}:{port}" in known else f"host:{host}"
            if parent not in known:
                continue
            nodes.append(
                {
                    "id": f"finding:{finding.id}",
                    "kind": "finding",
                    "label": finding.title,
                    "severity": finding.severity.value,
                    "status": finding.status.value,
                }
            )
            edges.append({"source": parent, "target": f"finding:{finding.id}"})
        if not ad.loaded:
            return {"nodes": nodes, "edges": edges}

        # Directory layer: accounts we hold a usable secret for and where they are
        # local administrator; privileged accounts with a session on a scanned host.
        held = ad.held(self.loot.items.values())
        shown: dict[str, dict] = {}
        hidden = 0

        def principal(sid: str) -> str | None:
            nonlocal hidden
            if sid not in shown:
                if len(shown) >= MAX_GRAPH_PRINCIPALS:
                    hidden += 1
                    return None
                brief = ad._brief(sid)
                shown[sid] = {
                    "id": f"principal:{sid}", "kind": "principal", "label": brief["name"],
                    "principal_type": brief["type"], "tier_zero": brief["tier_zero"],
                    "held": len(held.get(sid, [])), "admin_on_total": len(ad.admin_on(sid)),
                }
            return shown[sid]["id"]

        for sid in sorted(held, key=ad.name):
            node_id = principal(sid)
            for computer in ad.admin_on(sid):
                if node_id and computer in computers:
                    edges.append({"source": node_id, "target": computers[computer], "kind": "admin"})
        for computer, host_id in computers.items():
            for user in ad.data["sessions"].get(computer, []):
                if ad.is_tier_zero(user):
                    node_id = principal(user)
                    if node_id:
                        edges.append({"source": node_id, "target": host_id, "kind": "session"})
        nodes += shown.values()
        total = sum(1 for item in ad.data["objects"].values() if item["t"] == "computer")
        return {
            "nodes": nodes,
            "edges": edges,
            "directory": {
                "computers": total,
                "matched_hosts": len(computers),
                "held_accounts": len(held),
                "principals_not_shown": hidden,
            },
        }

    def _computer_brief(self, sid: str) -> dict:
        view = self.directory.computer_view(sid)
        return {
            "name": view["name"], "os": view["os"], "domain_controller": view["domain_controller"],
            "unconstrained_delegation": view["unconstrained_delegation"], "laps": view["laps"],
            "sessions": len(view["sessions"]), "local_admins": len(view["local_groups"]["admin"]),
        }

    def directory_host(self, record: dict) -> dict | None:
        """The directory's view of a scanned host, with the accounts we hold that are administrator on it."""
        ad = self.directory
        sid = ad.computer_for(self._names(record)) if ad.loaded else None
        if sid is None:
            return None
        held = ad.held(self.loot.items.values())
        admins = [
            {"sid": s, "name": ad.name(s), "loot": ids} for s, ids in sorted(held.items(), key=lambda kv: ad.name(kv[0]))
            if sid in ad.admin_on(s)
        ]
        return {**ad.computer_view(sid), "held_admins": admins}

    def escalation_paths(self, goal: str | None = None) -> dict:
        """Read-only: routes from a held credential to domain admin, from the stored data. A step
        that names a computer gets its address when a scanned host was matched to it."""
        from .paths import escalation_paths

        ad = self.directory
        held = ad.held(self.loot.items.values()) if ad.loaded else {}
        names = {a: self._names(h) for a, h in self.store.hosts.items() if h.get("state") == "up"}
        addresses = {sid: a for a, n in names.items() if (sid := ad.computer_for(n))}
        # and what the directory resolved: a step that names a computer gets its address whether
        # or not the computer was scanned
        for sid, item in ad.data["objects"].items():
            if item.get("address"):
                addresses.setdefault(sid, item["address"])
        return escalation_paths(ad, held, goal or None, addresses)

    def directory_summary(self) -> dict:
        """Counts and lists from the directory data, plus what the accounts we hold open up."""
        ad = self.directory
        summary = ad.summary()
        if not ad.loaded:
            return summary
        names = {a: self._names(h) for a, h in self.store.hosts.items() if h.get("state") == "up"}
        matched = {sid: a for a, n in names.items() if (sid := ad.computer_for(n))}
        held = ad.held(self.loot.items.values())
        def where(computer: str) -> str:
            """A computer's address: where a scan found it, else where the directory resolved it."""
            return matched.get(computer) or ad.data["objects"].get(computer, {}).get("address", "")

        summary["scanned_hosts_matched"] = len(matched)
        summary["scanned_hosts_not_in_directory"] = sorted(set(names) - set(matched.values()), key=ipaddress.ip_address)[:100]
        summary["computers"] = self._computers(where)
        summary["held_accounts"] = [
            {
                "name": ad.name(sid), "sid": sid, "loot": ids, "tier_zero": ad.is_tier_zero(sid),
                "admin_on_total": len(targets := ad.admin_on(sid)),
                "admin_on": [{"computer": ad.name(c), "address": where(c)} for c in targets[:50]],
            }
            for sid, ids in sorted(held.items(), key=lambda kv: ad.name(kv[0]))
        ]
        # passwords read out of share files or output for accounts nothing can log in as yet:
        # candidates for a spray, kept apart from the held accounts above
        summary["candidate_accounts"] = [
            {"name": ad.name(sid), "sid": sid, "loot": ids}
            for sid, ids in sorted(ad.candidates(self.loot.items.values()).items(), key=lambda kv: ad.name(kv[0]))
        ][:200]
        # certificates the depot holds for accounts nothing can log in as yet: one cert_auth each
        with_login = {item.account.strip().lower() for item in self.loot.items.values()
                      if ad.held([item])}
        certificates: dict[str, list[str]] = {}
        for item in self.loot.items.values():
            if item.kind.value == "certificate" and item.account and item.account.strip().lower() not in with_login:
                certificates.setdefault(item.account, []).append(item.id)
        summary["certificates"] = {"total": len(certificates), "accounts": [
            {"name": account, "loot": ids} for account, ids in sorted(certificates.items())][:100]}
        zero_sessions = [
            {"computer": ad.name(c), "address": where(c), "accounts": sorted(ad.name(u) for u in users if ad.is_tier_zero(u))}
            for c, users in ad.data["sessions"].items()
            if any(ad.is_tier_zero(u) for u in users) and not ad.data["objects"].get(c, {}).get("dc")
        ]
        summary["tier_zero_sessions_outside_domain_controllers"] = {
            "total": len(zero_sessions), "computers": sorted(zero_sessions, key=lambda z: z["computer"])[:50],
        }
        return summary

    def _computers(self, where) -> dict:
        """The collected computers against what was scanned and what is in scope."""
        return computers_vs_scope(self.directory, self.store, self.scope(), where)

    @staticmethod
    def _names(host: dict) -> set[str]:
        """Every name loot may know this host by: address, hostnames and their short forms."""
        names = {host["address"].lower()} | {h.lower() for h in host.get("hostnames", [])}
        return names | {n.split(".")[0] for n in names if ":" not in n and not n.replace(".", "").isdigit()}

    def host_detail(self, address: str) -> dict | None:
        """Everything known about one host: parsed facts, history, coverage,
        findings, and the raw tool output that mentions it."""
        try:
            address = str(ipaddress.ip_address(address.strip()))
        except ValueError:
            return None
        record = self.store.hosts.get(address)
        if record is None:
            return None

        checks = [c.model_dump(mode="json") for c in self.store.coverage if _covers(c.targets, address)]
        findings = [
            f.model_dump(mode="json")
            for f in self.store.findings.values()
            if f.asset == address or f.asset.startswith(f"{address}:")
        ]
        gaps = [
            g for g in self.coverage()["gaps"] if g["target"] == address or g["target"].startswith(f"{address}:")
        ]
        plans = [
            {"id": p.id, "title": p.title, "status": p.status.value, "created": p.created.isoformat()}
            for p in (self.store.plans.get(pid) for pid in record.get("sources", []))
            if p is not None
        ]

        # The untouched tool output for this host, so nothing the parser skipped is lost.
        raw, wanted = [], re.compile(rf'<address addr="{re.escape(address)}"')
        for plan in plans:
            for step in self.store.plans[plan["id"]].steps:
                path = self.dir / "raw" / plan["id"] / f"{step.id}.xml"
                if step.status is not StepStatus.done or not path.is_file():
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                blocks = [m.group(0) for m in re.finditer(r"<host[ >].*?</host>", text, re.S)]
                for block in blocks:
                    if wanted.search(block):
                        raw.append(
                            {
                                "plan": plan["id"],
                                "step": step.id,
                                "file": f"raw/{plan['id']}/{step.id}.xml",
                                "excerpt": block[:20000],
                            }
                        )
        return {
            "host": record,
            "plans": plans,
            "checks": checks,
            "gaps": gaps,
            "findings": findings,
            "loot": self.loot.for_host(self._names(record)),
            "directory": self.directory_host(record),
            "raw": raw,
        }

    async def network(self) -> dict:
        """What the runner can reach, compared with what the scope says."""
        info = await self.runner.info()
        engine = self.scope()
        control = (
            ipaddress.ip_network(self.settings.control_net) if self.settings.control_net else None
        )
        routes, has_default = [], False
        for route in info.get("routes", []):
            dst = route.get("dst", "")
            if dst == "default":
                has_default = True
                continue
            try:
                net = ipaddress.ip_network(dst, strict=False)
            except ValueError:
                continue
            if control is not None and net.version == control.version and net.overlaps(control):
                continue
            routes.append(net)

        def reachable(net) -> bool:
            return has_default or any(r.version == net.version and r.overlaps(net) for r in routes)

        in_scope = [ipaddress.ip_network(c) for c in engine.config.in_scope.cidrs]
        outside = []
        for net in routes:
            for piece in engine.partition(str(net), ActionClass.active_safe).pieces:
                if piece.tier is Tier.unknown:
                    outside.append(piece.network)
        status = {
            "vantage": {"id": "runner", "kind": "local-runner", **info},
            "default_route": has_default,
            "egress": {
                "adapter": engine.config.egress.adapter,
                "problem": egress_problem(engine.config.egress.adapter, info),
            },
            "overlay": {
                "in_scope_reachable": [str(n) for n in in_scope if reachable(n)],
                "in_scope_no_route": [str(n) for n in in_scope if not reachable(n)],
                "reachable_not_in_scope": outside,
            },
            "kill_switch": self.store.kill_switch,
        }
        # Inside the vendor-VPN VM only: what the host reported of the fence on the VM's uplink.
        # Shown, never decided on (the egress problem above does not read it).
        if self.settings.vantage_report is not None:
            status["uplink_fence"] = vantage_report.read(self.settings.vantage_report)
        return status
