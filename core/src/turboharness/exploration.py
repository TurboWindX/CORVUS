"""Dual-graph Exploration & Dead-End Ledger.

Complements the Asset Graph (`store.hosts`) by deterministically tracking:
  - every plan attempt across hosts/targets and its outcome (`progress`, `confirmed`,
    `ruled_out`, `empty`, `failed`, `blocked`),
  - dead ends (patched single-CVE checks, repeated failures, empty listings),
  - explicit operator/brain hypotheses and ruled-out notes persisted in SQLite.

Every record stays anchored to its `plan_id` and never includes secret values.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from .models import Plan, PlanStatus
from .store import Store


VALID_NOTE_STATUS = frozenset({"open", "confirmed", "ruled_out", "blocked"})


class ExplorationError(ValueError):
    pass


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _norm_target(raw: str) -> str:
    val = raw.strip()
    return val[:-3] if val.endswith("/32") else val


def _classify_plan(plan: Plan) -> tuple[str, str, bool]:
    """Return (outcome, summary, is_dead_end) from deterministic plan/step metadata."""
    status = plan.status
    if status in (PlanStatus.blocked, PlanStatus.rejected):
        return ("blocked", plan.note or "Blocked or rejected by policy/operator", False)
    if status is PlanStatus.cancelled:
        return ("failed", plan.note or "Cancelled before completion", False)
    if status is PlanStatus.failed:
        err = next((s.error for s in plan.steps if s.error), "") or plan.note or "Step failed"
        return ("failed", err[:240], False)
    if status is not PlanStatus.done:
        return ("in_progress", f"Status: {status.value}", False)

    # Completed plan: classify by structured step results
    first_result = plan.steps[0].result if plan.steps else {}
    if plan.kind in ("zerologon", "nopac"):
        vuln = first_result.get("vulnerable")
        if vuln is True:
            return ("confirmed", f"{plan.kind} reported vulnerable", False)
        if vuln is False:
            return ("ruled_out", f"{plan.kind} reported not vulnerable / patched", True)
        return ("empty", f"{plan.kind} returned no conclusive verdict", False)

    if first_result.get("came_back_empty"):
        sought = str(first_result.get("came_back_empty"))
        return ("empty", f"Returned no {sought}", True)

    if plan.kind == "scan":
        parts = []
        for s in plan.steps:
            r = s.result or {}
            if s.id == "discovery" and "hosts_up" in r:
                parts.append(f"{r['hosts_up']} hosts up")
            elif s.id == "services" and "open_ports" in r:
                parts.append(f"{r['open_ports']} open ports identified")
            elif s.id == "ports" and "open_ports" in r and not any(st.id == "services" for st in plan.steps):
                parts.append(f"{r['open_ports']} open ports")
        return ("progress", ", ".join(parts) or "Scan completed", False)

    # Generic completed acting/collection/crack plan
    counts = [f"{k}={v}" for k, v in first_result.items() if isinstance(v, int) and v > 0]
    if counts:
        return ("progress", ", ".join(counts[:5]), False)
    return ("progress", f"{plan.kind} completed", False)


def build_exploration_graph(store: Store, *, host_filter: str = "") -> dict[str, Any]:
    """Compute the full Exploration & Dead-End view from stored plans, findings, and notes."""
    target_host = _norm_target(host_filter) if host_filter.strip() else ""

    plans = sorted(store.plans.values(), key=lambda p: p.finished or p.decided or p.created, reverse=True)
    attempts: list[dict[str, Any]] = []
    dead_ends: list[dict[str, Any]] = []
    by_host: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"host": "", "attempts": [], "dead_ends": [], "notes": [], "findings": 0}
    )
    failure_counts: dict[tuple[str, str], list[str]] = defaultdict(list)

    for plan in plans:
        targets = [_norm_target(t) for t in (plan.targets or plan.requested_targets)]
        if not targets:
            targets = ["engagement"]
        if target_host and target_host not in targets:
            continue

        outcome, summary, is_dead_end = _classify_plan(plan)
        at = (plan.finished or plan.decided or plan.created).isoformat()
        mode_hint = ""
        if plan.steps:
            s0 = plan.steps[0]
            if s0.recon and isinstance(s0.recon, dict) and s0.recon.get("user_source"):
                mode_hint = str(s0.recon["user_source"])
            elif s0.acting and isinstance(s0.acting, dict) and s0.acting.get("operation"):
                mode_hint = str(s0.acting["operation"])
            elif s0.mode:
                mode_hint = str(s0.mode)

        row = {
            "id": f"attempt:{plan.id}",
            "plan_id": plan.id,
            "kind": plan.kind,
            "mode": mode_hint,
            "title": plan.title,
            "targets": targets,
            "status": plan.status.value,
            "outcome": outcome,
            "summary": summary,
            "requested_by": plan.requested_by,
            "at": at,
            "is_dead_end": is_dead_end,
        }
        attempts.append(row)

        for t in targets:
            bucket = by_host[t]
            bucket["host"] = t
            bucket["attempts"].append(row)
            if outcome == "failed":
                failure_counts[(t, plan.kind)].append(plan.id)
            if is_dead_end:
                de = {
                    "id": f"deadend:{plan.id}:{t}",
                    "asset": t,
                    "kind": plan.kind,
                    "mode": mode_hint,
                    "outcome": outcome,
                    "reason": summary,
                    "plan_id": plan.id,
                    "at": at,
                    "source": "auto",
                }
                dead_ends.append(de)
                bucket["dead_ends"].append(de)

    # Repeated failures (2+ failed runs of same kind on same asset) become explicit dead ends
    for (asset, kind), pids in failure_counts.items():
        if len(pids) >= 2:
            de = {
                "id": f"deadend:repeat:{kind}:{asset}",
                "asset": asset,
                "kind": kind,
                "mode": "",
                "outcome": "failed_repeatedly",
                "reason": f"{kind} failed {len(pids)} times on {asset} ({', '.join(pids[:3])}) — precondition missing; do not retry blindly",
                "plan_id": pids[0],
                "at": _now_iso(),
                "source": "auto",
            }
            dead_ends.append(de)
            by_host[asset]["dead_ends"].append(de)

    # Merge explicit persisted exploration notes (hypotheses / ruled-out items)
    notes: list[dict[str, Any]] = []
    for note in sorted(store.exploration_notes.values(), key=lambda n: str(n.get("updated_at") or ""), reverse=True):
        asset = _norm_target(str(note.get("asset") or "engagement"))
        if target_host and asset != target_host:
            continue
        notes.append(note)
        bucket = by_host[asset]
        bucket["host"] = asset
        bucket["notes"].append(note)
        if note.get("status") == "ruled_out":
            de = {
                "id": f"deadend:note:{note['id']}",
                "asset": asset,
                "kind": str(note.get("kind") or "note"),
                "mode": "",
                "outcome": "ruled_out",
                "reason": str(note.get("reason") or note.get("title") or ""),
                "plan_id": str(note.get("plan_id") or ""),
                "at": str(note.get("updated_at") or ""),
                "source": "note",
            }
            dead_ends.append(de)
            bucket["dead_ends"].append(de)

    # Attach finding counts per host
    for finding in store.findings.values():
        host = finding.asset.split(":", 1)[0]
        if target_host and host != target_host:
            continue
        if host in by_host:
            by_host[host]["findings"] += 1

    host_rows = sorted(by_host.values(), key=lambda h: (len(h["dead_ends"]) > 0, len(h["attempts"]), h["host"]), reverse=True)
    counts = {
        "attempts": len(attempts),
        "progress": sum(1 for a in attempts if a["outcome"] == "progress"),
        "confirmed": sum(1 for a in attempts if a["outcome"] == "confirmed"),
        "empty": sum(1 for a in attempts if a["outcome"] == "empty"),
        "ruled_out": sum(1 for a in attempts if a["outcome"] == "ruled_out"),
        "failed": sum(1 for a in attempts if a["outcome"] == "failed"),
        "dead_ends": len(dead_ends),
        "notes": len(notes),
    }
    return {
        "counts": counts,
        "dead_ends": dead_ends,
        "attempts": attempts,
        "notes": notes,
        "by_host": host_rows,
    }


def record_exploration_note(
    store: Store,
    *,
    asset: str,
    kind: str,
    status: str,
    title: str,
    reason: str = "",
    plan_id: str = "",
    author: str = "operator",
) -> dict[str, Any]:
    """Persist an explicit hypothesis or ruled-out dead-end note in SQLite."""
    status = (status or "").strip().lower()
    if status not in VALID_NOTE_STATUS:
        raise ExplorationError(f"status must be one of {sorted(VALID_NOTE_STATUS)}")
    asset_clean = _norm_target(asset or "engagement")
    title_clean = (title or "").strip()[:160]
    if not title_clean:
        raise ExplorationError("title is required")
    nid = f"exp-{uuid.uuid4().hex[:8]}"
    record = {
        "id": nid,
        "asset": asset_clean,
        "kind": (kind or "hypothesis").strip()[:48],
        "status": status,
        "title": title_clean,
        "reason": (reason or "").strip()[:500],
        "plan_id": (plan_id or "").strip()[:64],
        "author": author,
        "updated_at": _now_iso(),
    }
    store.exploration_notes[nid] = record
    store.save()
    return record


def exploration_digest(store: Store, limit: int = 15) -> dict[str, Any]:
    """Compact digest embedded in `resume_brief` so fresh sessions never repeat dead ends."""
    graph = build_exploration_graph(store)
    return {
        "counts": graph["counts"],
        "dead_ends": [
            {
                "asset": d["asset"],
                "kind": d["kind"],
                "mode": d["mode"],
                "outcome": d["outcome"],
                "reason": d["reason"],
                "plan_id": d["plan_id"],
            }
            for d in graph["dead_ends"][:limit]
        ],
        "open_notes": [
            {
                "id": n["id"],
                "asset": n["asset"],
                "title": n["title"],
                "status": n["status"],
                "reason": n["reason"],
            }
            for n in graph["notes"][:limit]
            if n.get("status") == "open"
        ],
    }
