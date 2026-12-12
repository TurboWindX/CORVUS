"""Where the engagement stands, as the program counts it — not a wizard.

The GUI's Mission panel shows this. It is a record, not a script: a compact
readiness strip, then a ledger of the live hosts with what has been tried on each
and how it turned out, then a short list of suggested next steps derived from the
current state (never a fixed sequence of rungs). Every number comes from stored
state at this moment; nothing here is the model's opinion.

A suggested step (and a per-host attempt's origin) is one of three kinds:

  plan   targets and port range for a scan the operator can create with one click
         (it still waits for approval like any other plan)
  ask    a message to send to the assistant
  view   a page of the GUI to open

`chips` are short messages offered above the prompt, chosen from the same numbers.

One order is kept, the assessment loop's (see `campaign` below): map, a first login,
enumeration, the routes, checks of single vulnerabilities, the report. That is not a sequence of
rungs a plan has to climb -- nothing is refused -- it is the order an assessor works in, and the
record says when the work has reached the step at which a check for one vulnerability is worth
its noise.
"""

from __future__ import annotations

import ipaddress

from .models import FindingStatus, PlanStatus

MAX_TARGETS_IN_ONE_STEP = 64  # a button never creates a plan with more separate targets than this
MAX_ATTEMPTS_PER_HOST = 6  # the ledger keeps the newest few per host; the Plans tab has them all


def objective_status(plans: list, domains: list[dict], held_admins: list[dict]) -> dict:
    """Whether the engagement's objective is reached, per collected domain, counted from stored
    state and from nothing else.

    The objective is domain admin on every domain the collection knows. It is recognized the two
    ways the assistant's guide defines it: a `dcsync` plan for that domain ended done, or an
    account the depot holds a secret for is local administrator on one of that domain's domain
    controllers. `domains` is Directory.domains() and `held_admins` Directory.held_admins(); both
    are metadata, so this reveals nothing and runs locked.

    With no domain collected the goal cannot be judged: `reached` is false and the line says so,
    because an empty list of domains is not an engagement that is finished.

    A dcsync plan counts only when it brought something back. The run ends `done` on a refused
    login too (the tool prints the refusal and exits 0), so "done" alone would say domain admin
    was reached by a dump that returned nothing: its result has to hold at least one account."""
    rows = []
    for domain in domains:
        name = str(domain.get("name", "")).lower().rstrip(".")
        how = sorted(
            ({"by": "dcsync", "plan": plan.id, "when": _when(plan)}
             for plan in plans
             if plan.status is PlanStatus.done and plan.kind == "dcsync" and _dumped(plan)
             and str((plan.steps[0].acting or {}).get("domain", "") if plan.steps else "").lower().rstrip(".") == name),
            key=lambda row: row["when"], reverse=True)
        controllers = {str(sid) for sid in domain.get("domain_controllers", [])}
        for account in held_admins:
            on = sorted(controllers & {str(sid) for sid in account.get("admin_on", [])})
            if on:
                how.append({"by": "local administrator on a domain controller",
                            "account": account.get("name", ""), "computers": on[:5]})
        rows.append({"domain": name, "domain_admin": bool(how), "how": how})
    reached = bool(rows) and all(row["domain_admin"] for row in rows)
    if not rows:
        line = "No domain collected yet: the goal (domain admin) cannot be judged."
    else:
        line = "Objective " + ("reached: " if reached else "not reached: ") + "; ".join(
            f"{row['domain']}: {'domain admin' if row['domain_admin'] else 'not yet'}" for row in rows)
    return {
        "goal": "domain admin on every collected domain",
        "reached": reached,
        "domains": rows,
        "line": line,
    }

# How a plan's status reads in the ledger.
_OUTCOME = {
    PlanStatus.done: "ok",
    PlanStatus.failed: "failed",
    PlanStatus.blocked: "blocked",
    PlanStatus.rejected: "blocked",
    PlanStatus.cancelled: "cancelled",
}


def _covers(targets: list[str], address: str) -> bool:
    """Does a plan's target set (hosts and/or CIDRs) include this address."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    for t in targets:
        try:
            if ip in ipaddress.ip_network(t, strict=False):
                return True
        except ValueError:
            continue
    return False


def _when(plan) -> str:
    moment = plan.finished or plan.decided or plan.created
    return moment.isoformat() if moment else ""


def _dumped(plan) -> bool:
    """Whether a finished dcsync plan's result holds at least one account. `accounts` is the count
    the ingest puts on the step; anything that is not a positive number counts as nothing."""
    try:
        return int(((getattr(plan.steps[0], "result", None) or {}).get("accounts"))) > 0
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return False


def _attempt(plan) -> dict:
    """One row of a host's ledger: what was tried, how it ended, when, and why if it failed."""
    outcome = _OUTCOME.get(plan.status, "running")
    detail = ""
    if outcome == "failed":
        detail = next((s.error for s in plan.steps if s.error), "") or plan.note
    elif plan.note:
        detail = plan.note
    return {
        "plan": plan.id,
        "technique": plan.title or plan.playbook or plan.kind,
        "kind": plan.kind,
        "outcome": outcome,
        "at": _when(plan),
        "detail": (detail or "")[:200],
    }


def mission_report(
    *,
    coverage: dict,
    plans: list,
    findings: list,
    directory_loaded: bool,
    directory_matched: int,
    in_scope: list[str],
    egress: dict,
    assistant: dict,
    kill_switch: bool,
    kind: str = "client",
    authorization: dict | None = None,
    objective: dict | None = None,
    harness_issues: int = 0,
) -> dict:
    ranges, hosts = coverage.get("ranges", []), coverage.get("hosts", [])
    waiting = [p.id for p in plans if p.status in (PlanStatus.pending_approval, PlanStatus.waiting_output)]
    running = [p.id for p in plans if p.status in (PlanStatus.approved, PlanStatus.running)]
    busy = bool(waiting or running)

    # --- Readiness: can anything be sent, and is there somebody to talk to -------------
    way_out = not egress.get("problem")
    checks = [
        {"label": f"Scope: {len(in_scope)} range(s), {sum(r['testable_addresses'] for r in ranges)} addresses", "ok": bool(in_scope)},
        {"label": f"Way out: {egress.get('adapter') or 'none selected'}" + ("" if way_out else f" ({egress.get('problem')})"), "ok": way_out},
    ]
    recorded = authorization or {}
    if recorded.get("purpose") and recorded.get("authorized_by"):
        label = f"Authorization: {recorded['authorized_by']}" + (f" ({recorded['reference']})" if recorded.get("reference") else "")
        checks.append({"label": label, "ok": True})
    elif kind == "client":
        checks.append({"label": "Authorization: none recorded in scope.yaml (purpose, authorized_by)", "ok": False})
    if assistant.get("configured"):
        signed = bool(assistant.get("signed_in"))
        checks.append({"label": "Assistant: signed in" if signed else "Assistant: not signed in (Connect-Harness.ps1 -Login)", "ok": signed})
    if kill_switch:
        checks.append({"label": "Kill switch is engaged", "ok": False})
    ready = all(check["ok"] for check in checks[:2]) and not kill_switch
    setup = {
        "ok": all(c["ok"] for c in checks),
        "ready": ready,
        "checks": checks,
        "summary": "Ready to send." if ready else "Nothing can be sent yet.",
        "fix": None if way_out else {"kind": "view", "label": "Open the Network page", "view": "Network"},
    }

    # --- Discovery numbers (kept as a one-line header, not a phase) ---------------------
    total = sum(r["testable_addresses"] for r in ranges)
    swept = sum(r["swept_addresses"] for r in ranges)
    not_swept = [r["range"] for r in ranges if r["testable_addresses"] and r["swept_addresses"] < r["testable_addresses"]]
    discovery = {
        "swept": swept,
        "total": total,
        "live": len(hosts),
        "line": f"{swept} of {total} address(es) checked · {len(hosts)} live host(s)",
    }

    # --- The ledger: each live host, its state, and what has been tried on it ----------
    partly = [h["address"] for h in hosts if not h["all_ports_scanned"]]
    unknown = sum(len(h["services_not_identified"]) for h in hosts)
    ledger = []
    for h in hosts:
        address = h["address"]
        unids = len(h["services_not_identified"])
        if h["all_ports_scanned"] and unids == 0:
            state = "enumerated"
        elif h["open_ports"] or h["all_ports_scanned"]:
            state = "scanned"
        else:
            state = "new"
        touched = sorted(
            (p for p in plans if _covers(p.targets, address)),
            key=_when,
            reverse=True,
        )
        ledger.append({
            "address": address,
            "state": state,
            "open_ports": h["open_ports"],
            "services_unknown": unids,
            "attempts": [_attempt(p) for p in touched[:MAX_ATTEMPTS_PER_HOST]],
            "attempt_count": len(touched),
        })

    # --- Suggestions: derived from the state above, ordered most useful first ----------
    proposed = sum(1 for f in findings if f.status is FindingStatus.proposed)
    confirmed = sum(1 for f in findings if f.status is FindingStatus.confirmed)
    suggestions: list[dict] = []

    def _gate(step: dict) -> dict:
        if step["kind"] == "plan" and (not ready or busy):
            step["disabled"] = "A plan is already waiting or running." if busy and ready else "Nothing can be sent yet."
        return step

    if not way_out:
        suggestions.append({"kind": "view", "label": "Fix the way out", "view": "Network", "hint": "no egress adapter is ready"})
    if not_swept:
        suggestions.append(_gate({
            "kind": "plan",
            "label": f"Discover {', '.join(not_swept[:2])}{' …' if len(not_swept) > 2 else ''}",
            "hint": "live hosts, then their common ports and services",
            "targets": not_swept[:MAX_TARGETS_IN_ONE_STEP], "ports": "top",
        }))
    if partly:
        suggestions.append(_gate({
            "kind": "plan",
            "label": f"Scan all ports on {len(partly)} host(s)",
            "hint": "all 65535 TCP ports, then services on what is open",
            "targets": partly[:MAX_TARGETS_IN_ONE_STEP], "ports": "all",
        }))
    if hosts and not directory_loaded and assistant.get("configured"):
        suggestions.append({
            "kind": "ask", "label": "Collect the directory",
            "hint": "SharpHound from a domain controller, then load it on the graph",
            "text": "Collect SharpHound from the domain controller for this range and load the collection, "
                    "so the graph shows the directory. Say which DC you used and what came back.",
        })
    if proposed:
        suggestions.append({"kind": "view", "label": f"Review {proposed} proposed finding(s)", "view": "Findings"})
    elif hosts and assistant.get("configured"):
        suggestions.append({
            "kind": "ask", "label": "Ask for findings",
            "text": "Go through what has been scanned and propose findings, each tied to evidence. Say what you could not judge.",
        })
    if objective and objective.get("reached"):
        # The stop condition, said by the harness and not by the model: the unattended run has
        # nothing left to do but report.
        suggestions.insert(0, {
            "kind": "ask", "label": "The objective is reached: report",
            "text": "The harness counts the objective as reached: " + objective["line"]
                    + " Stop proposing plans. Write the report: hosts found and ranges not covered, the accounts"
                    " held (names, never values), the routes taken with plan ids, what failed and why.",
        })

    # --- Chips above the prompt (assistant-driven moves) --------------------------------
    chips = []
    if not hosts and not busy:
        chips += [{"label": "Scan the scope", "text": "Scan everything in scope: live hosts, common ports, services."},
                  {"label": "What is in scope?", "text": "What is in scope and what is excluded? Is the way out ready?"}]
    if hosts:
        chips += [{"label": "What did we find?", "text": "Summarise what the scans found so far, host by host, most interesting first."},
                  {"label": "What next?", "text": "What is still not covered, and what would you do next? Propose the plan if one is worth running."}]
    if directory_loaded:
        chips.append({"label": "Who is admin where?", "text": "From the directory data: which accounts we hold are local administrator on which hosts, and which privileged accounts have sessions on scanned hosts?"})
        chips.append({"label": "Route to domain admin", "text": "Call escalation_paths. If there is a route, lay it out step by step and propose the first step as a plan. If not, say what is missing (a credential, session or admin collection)."})
        chips.append({"label": "Objective reached?", "text": "Call objective_status: is domain admin reached for each domain, and by what? If not, say what is missing."})
    chips.append({"label": "Coverage", "text": "What is the coverage verdict and what are the gaps?"})

    return {
        "ready": ready,
        "verdict": coverage.get("verdict", ""),
        "setup": setup,
        "discovery": discovery,
        "hosts": ledger,
        "suggestions": suggestions[:6],
        "directory": {"loaded": directory_loaded, "matched": directory_matched},
        "objective": objective,
        "findings": {"proposed": proposed, "confirmed": confirmed},
        "unidentified_services": unknown,
        "waiting": waiting,
        "running": running,
        "harness_issues": int(harness_issues),
        "chips": chips[:5],
    }


# -- the assessment loop, as a record -----------------------------------------------------------------
# An internal assessment runs as a loop: map the environment, establish baseline posture and look
# for a first login, enumerate with it, take the routes that open, and only then reach for targeted
# checks of single vulnerabilities. A check for one CVE (Zerologon, noPac) is loud, narrow and rare
# on a maintained network: proposed before the cheaper steps are finished, it is a guess.
#
# This is the same kind of record as the rest of the module: counted from stored state, never a
# script that runs steps, and nothing here refuses a plan. It says which step the work is at, what
# is cheap and still undone there, and whether the single-vulnerability checks are due yet.

PHASES = ("map", "foothold", "enumerate", "routes", "targeted", "report")
PHASE_MEANING = {
    "map": "the hosts, their addresses, ports and roles",
    "foothold": "a first login: anonymous reads, roasting, spraying, files on shares",
    "enumerate": "what the login can read and where it can go",
    "routes": "the routes the enumeration opened",
    "targeted": "checks of single vulnerabilities, when nothing cheaper is left",
    "report": "the objective is reached: report it",
}
# the cheap steps of a phase, by the plan kind that runs them
PHASE_STEPS = {
    "foothold": [("enum", "anonymous listing of users and shares (netexec)"),
                 ("recon_asrep", "accounts that answer without pre-authentication (recon_asrep)")],
    "enumerate": [("kerberoast", "service accounts to roast (kerberoast)"),
                  ("collect", "the directory collected (collect_directory)"),
                  ("ldap_enum", "LDAP reads: quota, LAPS, descriptions (ldap_enum)"),
                  ("certipy_find", "the certificate services (adcs_find)"),
                  ("delegation", "delegation relationships (delegation, operation enum)")],
}
# the checks of one vulnerability: due only at the targeted step
TARGETED_KINDS = ("nopac", "zerologon")


def campaign(
    *,
    scans_done: int,
    held_login: bool,
    done_kinds: set[str],
    uncracked: int = 0,
    spray_candidates: int = 0,
    paths_total: int | None = None,
    objective_reached: bool = False,
) -> dict:
    """Where the work stands in the loop, counted from stored state.

    scans_done: finished scans. held_login: the depot holds something that opens an account (a
    password, an NT hash, a key or a ticket). done_kinds: the kinds of the plans that finished with
    something. uncracked / spray_candidates: hashes waiting for crack, passwords waiting for spray.
    paths_total: the routes the held accounts open (None when no collection is loaded).
    objective_reached: mission.objective_status said so. Nothing is revealed: counts and kinds."""
    done = set(done_kinds)
    if scans_done <= 0:
        phase = "map"
    elif objective_reached:
        phase = "report"
    elif paths_total:
        phase = "routes"
    else:
        phase = "foothold" if not held_login else "enumerate"
    undone = [(kind, what) for kind, what in PHASE_STEPS.get(phase, ()) if kind not in done]
    if phase == "foothold" and uncracked > 0 and "crack" not in done:
        undone.append(("crack", f"{uncracked} hashes to crack (crack)"))
    if phase == "enumerate" and uncracked > 0 and "crack" not in done:
        undone.append(("crack", f"{uncracked} hashes to crack (crack)"))
    if spray_candidates > 0 and "spray" not in done and phase in ("foothold", "enumerate"):
        undone.append(("spray", f"{spray_candidates} untested passwords to try (spray)"))
    # a phase with nothing cheap left is finished: the work moves on
    if phase == "foothold" and not undone:
        phase = "enumerate" if held_login else "targeted"
    if phase == "enumerate" and not undone:
        phase = "targeted"
        undone = []
    if phase == "targeted" and paths_total:
        phase = "routes"

    due = phase == "targeted"
    if due:
        why = ("the map is done and nothing cheaper is left open: a check of one vulnerability is "
               "the next thing worth trying")
    elif phase == "report":
        why = "the objective is reached: there is nothing left to check"
    else:
        why = (f"the work is at step {PHASES.index(phase) + 1} of {len(PHASES)} ({PHASE_MEANING[phase]})"
               + (": " + "; ".join(what for _, what in undone) + " still to do" if undone else "")
               + ". A check for one vulnerability is loud, narrow and rare on a maintained network: "
               "propose one only when the operator asks for it, or when that step is reached")
    next_step = ("report to the operator and stop (objective_status says what was reached)" if phase == "report"
                 else "; ".join(what for _, what in undone) if undone
                 else PHASE_MEANING[phase])
    if phase == "map":
        next_step = "scan: hosts, addresses, ports and roles (scan_plan)"
    elif phase == "routes":
        next_step = f"{paths_total} route(s) are open from the held accounts (escalation_paths names their first steps)"
    return {
        "phase": phase,
        "step": PHASES.index(phase) + 1,
        "of": len(PHASES),
        "next": next_step,
        "undone": [kind for kind, _ in undone],
        "targeted_checks": {"kinds": list(TARGETED_KINDS), "allowed": due, "why": why},
        "objective_reached": bool(objective_reached),
    }


def count_campaign(store, depot, directory, *, objective_reached: bool = False) -> dict:
    """The loop's record, counted off the store, the depot's metadata and the loaded directory.

    The same count serves the harness (resume_brief) and plan creation (the note on a check that is
    proposed before its turn), so both need only what they hold. Nothing is revealed: kinds, counts
    and statuses of items, never a value."""
    from .depot import LootKind, LootStatus
    from .models import PlanStatus
    from .paths import escalation_paths

    plans = list(store.plans.values())
    done = [p for p in plans if p.status is PlanStatus.done]
    scans_done = sum(1 for p in done if p.playbook == "network_scan")
    done_kinds = {p.kind for p in done
                  if p.kind and not (p.steps and (p.steps[0].result or {}).get("came_back_empty"))}

    def usable(item) -> bool:
        """Something that opens an account: a password or NT hash that worked somewhere, a key, a
        ticket. An untested password or an uncracked hash is a candidate, not a login."""
        if item.kind is LootKind.password or (item.kind is LootKind.hash and item.hash_type == "nt"):
            return item.status is LootStatus.valid
        return item.kind in (LootKind.key, LootKind.ticket)

    items = list(depot.items.values()) if depot is not None else []
    held_login = any(usable(i) for i in items)
    uncracked = 0
    if depot is not None:
        for row in depot.summary().get("hashes", []):
            try:
                uncracked += int(row.get("to_crack") or 0)
            except (AttributeError, TypeError, ValueError):
                pass
    spray_candidates = sum(1 for i in items
                           if i.kind is LootKind.password and i.status is LootStatus.untested)
    paths_total = None
    if directory is not None and directory.loaded:
        paths_total = len(escalation_paths(directory, directory.held(items))["paths"])
    return campaign(scans_done=scans_done, held_login=held_login, done_kinds=done_kinds,
                    uncracked=uncracked, spray_candidates=spray_candidates, paths_total=paths_total,
                    objective_reached=objective_reached)
