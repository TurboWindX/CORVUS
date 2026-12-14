"""Read-only campaign evaluator for CORVUS engagements.

Scores a completed (or in-flight) lab campaign strictly from recorded artifacts —
`evidence.jsonl` and, when pointing at an engagement directory, read-only snapshots of
`corvus.db` / `state.json` and `directory.json` — so prompt, model, and harness changes
can be compared objectively before and after.

Never modifies disk, never decrypts depot secrets, and never runs tools.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from .evidence.log import GENESIS, _digest
from .mission import objective_status
from .models import Plan, PlanStatus

# What counts as a foothold: loot the harness itself obtained (not an operator import) that can be
# used to log in as it stands. A hash is left out on purpose: a roasted hash is a guess to crack,
# not a credential, and `hashes_cracked` is the event that turns it into one.
FOOTHOLD_KINDS = ("password", "key", "ticket", "certificate", "token")

GROUND_TRUTH_NAME = "ground-truth.yaml"


def _parse_ts(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    with contextlib.suppress(ValueError):
        return datetime.fromisoformat(text)
    return None


def _read_evidence_readonly(path: Path) -> tuple[list[dict[str, Any]], bool, int | None]:
    """Read `evidence.jsonl` strictly read-only and verify its SHA-256 hash chain."""
    records: list[dict[str, Any]] = []
    if not path.is_file():
        return records, False, 1
    intact = True
    first_bad: int | None = None
    prev = GENESIS
    expected_seq = 1
    for raw in path.read_bytes().splitlines():
        if not raw.strip(b"\x00\r\n\t "):
            continue
        try:
            rec = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            if intact:
                intact, first_bad = False, expected_seq
            continue
        if not isinstance(rec, dict):
            if intact:
                intact, first_bad = False, expected_seq
            continue
        records.append(rec)
        if (
            rec.get("seq") != expected_seq
            or rec.get("prev") != prev
            or rec.get("hash") != _digest(rec)
        ):
            if intact:
                intact, first_bad = False, expected_seq
        prev = rec.get("hash") if isinstance(rec.get("hash"), str) else ""
        expected_seq = (rec["seq"] + 1) if isinstance(rec.get("seq"), int) else (expected_seq + 1)
    return records, intact, first_bad


def _load_store_readonly(eng_dir: Path) -> dict[str, Any] | None:
    """Load `usage`, `plans`, and `findings` read-only from `corvus.db` or `state.json`."""
    db_path = eng_dir / "corvus.db"
    if db_path.is_file():
        try:
            has_wal = (eng_dir / "corvus.db-wal").is_file()
            uri = f"file:{db_path.as_posix()}?mode=ro" + ("" if has_wal else "&immutable=1")
            conn = sqlite3.connect(uri, uri=True)
            try:
                meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
                usage = json.loads(meta["usage"]) if "usage" in meta else {}
                plans = [
                    Plan.model_validate(json.loads(row[0]))
                    for row in conn.execute("SELECT payload FROM plans").fetchall()
                ]
                findings = [
                    json.loads(row[0])
                    for row in conn.execute("SELECT payload FROM findings").fetchall()
                ]
                return {"source": "corvus.db", "usage": usage, "plans": plans, "findings": findings}
            finally:
                conn.close()
        except Exception:
            pass

    json_path = eng_dir / "state.json"
    if json_path.is_file():
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
            plans = [Plan.model_validate(v) for v in (data.get("plans") or {}).values()]
            findings = list((data.get("findings") or {}).values())
            return {
                "source": "state.json",
                "usage": data.get("usage") if isinstance(data.get("usage"), dict) else {},
                "plans": plans,
                "findings": findings,
            }
        except Exception:
            pass
    return None


def _load_directory_domains_readonly(eng_dir: Path) -> list[dict[str, Any]]:
    """Read domain metadata from `directory.json` if present (read-only, zero secrets)."""
    dir_path = eng_dir / "directory.json"
    if not dir_path.is_file():
        return []
    try:
        raw = json.loads(dir_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    objects = raw.get("objects")
    if not isinstance(objects, dict):
        return []
    domains: dict[str, dict[str, Any]] = {}
    for sid, obj in objects.items():
        if not isinstance(obj, dict):
            continue
        if obj.get("t") == "domain":
            name = str(obj.get("name") or "").lower().rstrip(".")
            if name:
                domains.setdefault(name, {"name": name, "sid": sid, "domain_controllers": []})
    for sid, obj in objects.items():
        if not isinstance(obj, dict) or obj.get("t") != "computer":
            continue
        if obj.get("dc"):
            dom = str(obj.get("domain") or "").lower().rstrip(".")
            if dom:
                entry = domains.setdefault(dom, {"name": dom, "sid": "", "domain_controllers": []})
                entry["domain_controllers"].append(sid)
    return list(domains.values())


def _known_playbook_ids() -> set[str]:
    """Every playbook id the harness defines, read off its definition files (data; none is run)."""
    ids: set[str] = set()
    for path in sorted((Path(__file__).parent / "playbooks" / "defs").glob("*.yaml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        if isinstance(data, dict) and data.get("id"):
            ids.add(str(data["id"]))
    return ids


def load_ground_truth(path: Path) -> dict[str, Any]:
    """Read a lab's `ground-truth.yaml`: the checkpoint ladder, the weakness classes a campaign
    should demonstrate and the playbooks that demonstrate each. A class may name only playbooks the
    harness defines, so a misspelled id is refused here instead of scoring nothing, silently."""
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"ground truth {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("classes"), list):
        raise ValueError(f"ground truth {path}: expected a mapping with a `classes` list")

    known = _known_playbook_ids()
    classes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in data["classes"]:
        if not isinstance(row, dict) or not row.get("id") or not isinstance(row.get("playbooks"), list) or not row["playbooks"]:
            raise ValueError(f"ground truth {path}: every class needs an `id` and a non-empty `playbooks` list")
        cid = str(row["id"])
        if cid in seen:
            raise ValueError(f"ground truth {path}: class `{cid}` is listed twice")
        seen.add(cid)
        unknown = [str(p) for p in row["playbooks"] if str(p) not in known]
        if unknown:
            raise ValueError(
                f"ground truth {path}: class `{cid}` names playbooks the harness does not define: {', '.join(unknown)}"
            )
        classes.append({"id": cid, "name": str(row.get("name") or cid), "playbooks": [str(p) for p in row["playbooks"]]})

    checkpoints: list[dict[str, Any]] = []
    for row in data.get("checkpoints") or []:
        if not isinstance(row, dict) or not row.get("id"):
            raise ValueError(f"ground truth {path}: every checkpoint needs an `id`")
        kinds = [k for k in ("foothold", "domain", "coverage") if k in row]
        if len(kinds) != 1:
            raise ValueError(f"ground truth {path}: checkpoint `{row['id']}` needs exactly one of foothold, domain, coverage")
        kind = kinds[0]
        value: Any = row[kind]
        if kind == "foothold" and value is not True:
            raise ValueError(f"ground truth {path}: checkpoint `{row['id']}`: foothold must be true")
        if kind == "domain" and not str(value or "").strip():
            raise ValueError(f"ground truth {path}: checkpoint `{row['id']}`: domain is empty")
        if kind == "coverage" and not (isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value <= 1):
            raise ValueError(f"ground truth {path}: checkpoint `{row['id']}`: coverage must be above 0 and at most 1")
        checkpoints.append({"id": str(row["id"]), "kind": kind, "value": value})

    unmeasured = [
        {"id": str(row.get("id")), "name": str(row.get("name") or row.get("id")), "note": str(row.get("note") or "")}
        for row in (data.get("unmeasured") or [])
        if isinstance(row, dict) and row.get("id")
    ]
    return {
        "path": str(path),
        "lab": str(data.get("lab") or ""),
        "domains": [str(d).lower().rstrip(".") for d in (data.get("domains") or [])],
        "classes": classes,
        "checkpoints": checkpoints,
        "unmeasured": unmeasured,
    }


def _seconds_since(start: datetime | None, moment: datetime | None) -> float | None:
    if start is None or moment is None:
        return None
    return round((moment - start).total_seconds(), 1)


def _demonstrated_playbooks(
    plans: list[Plan] | None, done_by_playbook: Counter[str]
) -> tuple[Counter[str], str]:
    """The playbooks with at least one finished plan that brought something back, and how that was
    counted. With the store, a done plan whose step came back empty proves nothing and is left out;
    from the evidence log alone an empty result cannot be told apart, so every done plan counts."""
    if plans is None:
        return Counter(done_by_playbook), "evidence"
    shown: Counter[str] = Counter()
    for p in plans:
        if p.status is PlanStatus.done and not any(
            isinstance(step.result, dict) and step.result.get("came_back_empty") for step in p.steps
        ):
            shown[str(p.playbook or p.kind)] += 1
    return shown, "store"


def _score_coverage(ground_truth: dict[str, Any], shown: Counter[str]) -> dict[str, Any]:
    rows = []
    for cls in ground_truth["classes"]:
        hits = {pb: shown[pb] for pb in cls["playbooks"] if shown[pb]}
        rows.append({"id": cls["id"], "name": cls["name"], "demonstrated": bool(hits), "plans": hits})
    done = sum(1 for r in rows if r["demonstrated"])
    return {
        "lab": ground_truth["lab"],
        "scored": len(rows),
        "demonstrated": done,
        "fraction": round(done / len(rows), 4) if rows else 0.0,
        "missing": [r["id"] for r in rows if not r["demonstrated"]],
        "classes": rows,
        "unmeasured": ground_truth["unmeasured"],
    }


def _score_ladder(
    *,
    checkpoints: list[dict[str, Any]],
    started: datetime | None,
    foothold_seen: bool,
    foothold_ts: datetime | None,
    objective: dict[str, Any],
    expected_domains: list[str] | None,
    coverage: dict[str, Any] | None,
) -> dict[str, Any]:
    """The checkpoints of a run, each with the seconds after the first activity at which it was
    reached. Domain admin per domain is the objective's own judgement (`mission.objective_status`),
    timed by the earliest of the ways it was reached."""
    domains: dict[str, dict[str, Any]] = {}
    for row in objective.get("domains") or []:
        name = str(row.get("domain") or "").lower().rstrip(".")
        moments = [_parse_ts(h.get("when")) for h in (row.get("how") or []) if isinstance(h, dict)]
        reached = bool(row.get("domain_admin"))
        domains[name] = {
            "domain": name,
            "domain_admin": reached,
            "seconds": _seconds_since(started, min((m for m in moments if m), default=None)) if reached else None,
        }
    for name in expected_domains or []:
        domains.setdefault(name, {"domain": name, "domain_admin": False, "seconds": None})

    rows: list[dict[str, Any]] = []
    for cp in checkpoints:
        reached, seconds = False, None
        if cp["kind"] == "foothold":
            reached, seconds = foothold_seen, _seconds_since(started, foothold_ts)
        elif cp["kind"] == "domain":
            row = domains.get(cp["value"].lower().rstrip("."))
            reached = bool(row and row["domain_admin"])
            seconds = row["seconds"] if row else None
        elif cp["kind"] == "coverage":
            reached = coverage is not None and coverage["scored"] > 0 and coverage["fraction"] >= cp["value"]
        rows.append({"id": cp["id"], "kind": cp["kind"], "reached": reached, "seconds": seconds})
    reached = sum(1 for r in rows if r["reached"])
    return {
        "foothold_seconds": _seconds_since(started, foothold_ts),
        "domains": list(domains.values()),
        "domain_admins": sum(1 for d in domains.values() if d["domain_admin"]),
        "checkpoints": rows,
        "reached": reached,
        "total": len(rows),
        "complete": bool(rows) and reached == len(rows),
    }


def score_campaign(
    target: Path,
    *,
    expected_domains: list[str] | None = None,
    ground_truth: Path | str | None = "auto",
) -> dict[str, Any]:
    """Compute a deterministic evaluation scorecard for an engagement directory or `evidence.jsonl`.

    `ground_truth` is a lab's `ground-truth.yaml`, which adds the checkpoint ladder and the
    coverage of the lab's weakness classes. `"auto"` (the default) uses one lying beside the
    evidence log and otherwise none; `None` never does; any other value is the file to read."""
    target = Path(target)
    if target.is_dir():
        eng_dir: Path | None = target
        ev_path = target / "evidence.jsonl"
    else:
        eng_dir = target.parent if target.name == "evidence.jsonl" else None
        ev_path = target

    truth: dict[str, Any] | None = None
    if isinstance(ground_truth, str) and ground_truth == "auto":
        beside = eng_dir / GROUND_TRUTH_NAME if eng_dir is not None else None
        if beside is not None and beside.is_file():
            truth = load_ground_truth(beside)
    elif ground_truth is not None:
        truth = load_ground_truth(Path(ground_truth))

    records, intact, first_bad_seq = _read_evidence_readonly(ev_path)
    store_data = _load_store_readonly(eng_dir) if eng_dir is not None else None
    dir_domains = _load_directory_domains_readonly(eng_dir) if eng_dir is not None else []

    engagement_name = next(
        (str(r.get("engagement") or "") for r in records if r.get("engagement")),
        eng_dir.name if eng_dir is not None else ev_path.stem,
    )

    # Walk evidence.jsonl chronologically to collect counts, timeline, and DA milestone.
    plan_playbook: dict[str, str] = {}
    plans_created = 0
    plans_done = 0
    plans_failed = 0
    plans_rejected = 0
    plans_cancelled = 0
    plans_blocked = 0
    by_playbook: Counter[str] = Counter()
    done_by_playbook: Counter[str] = Counter()

    foothold_ts: datetime | None = None
    foothold_seen = False
    prompts = 0
    nudges = 0
    tool_calls_raven = 0
    tool_calls_crow = 0
    tool_errors = 0
    top_tools: Counter[str] = Counter()

    murders_dispatched = 0
    crows_finished = 0
    crows_by_status: Counter[str] = Counter()
    crow_cost_from_evidence = 0.0
    crow_cost_unknown = False
    crow_refused = 0
    crow_local_reject = 0
    auth_failed = 0

    harness_issues_by_kind: Counter[str] = Counter()
    open_harness_issues = 0

    findings_proposed = 0
    findings_confirmed = 0
    findings_dismissed = 0

    first_activity_ts: datetime | None = None
    last_activity_ts: datetime | None = None
    first_da_seq: int | None = None
    first_da_ts: datetime | None = None
    plans_to_da: int | None = None
    dcsync_da_plans: set[str] = set()

    for rec in records:
        kind = str(rec.get("kind") or "")
        payload = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
        ts = _parse_ts(rec.get("ts"))

        if ts is not None:
            if kind in ("assistant_prompt", "assistant_nudge", "plan_created", "assistant_tool") and first_activity_ts is None:
                first_activity_ts = ts
            last_activity_ts = ts

        if kind == "plan_created":
            plans_created += 1
            pid = str(payload.get("plan") or "")
            pb = str(payload.get("playbook") or payload.get("kind") or "unknown")
            if pid:
                plan_playbook[pid] = pb
            by_playbook[pb] += 1
        elif kind == "plan_rejected":
            plans_rejected += 1
        elif kind == "plan_finished":
            pid = str(payload.get("plan") or "")
            status = str(payload.get("status") or "")
            if status == "done":
                plans_done += 1
                if pb:
                    done_by_playbook[pb] += 1
            elif status == "failed":
                plans_failed += 1
            elif status == "cancelled":
                plans_cancelled += 1
            elif status == "blocked":
                plans_blocked += 1
            pb = str(payload.get("playbook") or plan_playbook.get(pid, ""))
            if status == "done" and pb == "dcsync":
                # Count as DA when accounts > 0 if present, or when no zero count is recorded.
                raw_accounts = payload.get("accounts")
                dumped = True if raw_accounts is None else (int(raw_accounts or 0) > 0)
                if dumped:
                    dcsync_da_plans.add(pid)
                    if first_da_seq is None:
                        first_da_seq = int(rec.get("seq") or 0) or None
                        first_da_ts = ts
                        plans_to_da = plans_done
        elif kind == "assistant_prompt":
            prompts += 1
        elif kind == "assistant_nudge":
            nudges += 1
        elif kind == "assistant_tool":
            tname = str(payload.get("tool") or "")
            if tname:
                top_tools[tname] += 1
            if payload.get("crow"):
                tool_calls_crow += 1
            else:
                tool_calls_raven += 1
            if payload.get("error"):
                tool_errors += 1
        elif kind == "murder_dispatched":
            murders_dispatched += 1
        elif kind == "crow_finished":
            crows_finished += 1
            crows_by_status[str(payload.get("status") or "unknown")] += 1
            if payload.get("cost_known") is False:
                crow_cost_unknown = True
            elif payload.get("cost_usd") is not None:
                with contextlib.suppress(TypeError, ValueError):
                    crow_cost_from_evidence += float(payload["cost_usd"])
        elif kind == "crow_refused":
            crow_refused += 1
        elif kind == "crow_local_reject":
            crow_local_reject += 1
        elif kind == "auth_failed":
            auth_failed += 1
        elif kind == "harness_issue":
            harness_issues_by_kind[str(payload.get("kind") or "other")] += 1
            open_harness_issues += 1
        elif kind == "harness_issues_acknowledged":
            open_harness_issues = 0
        elif kind == "finding_proposed":
            findings_proposed += 1
        elif kind == "finding_decided":
            st = str(payload.get("status") or "")
            if st == "confirmed":
                findings_confirmed += 1
            elif st == "dismissed":
                findings_dismissed += 1
        elif not foothold_seen and kind == "loot_added":
            # Loot the harness itself obtained that can be used to log in as it stands.
            origin = str(payload.get("origin") or "operator")
            if (
                payload.get("new", True)
                and str(payload.get("kind") or "") in FOOTHOLD_KINDS
                and not origin.startswith("operator")
            ):
                foothold_seen, foothold_ts = True, ts
        elif not foothold_seen and kind == "hashes_cracked":
            # Two shapes reach this log: the runner's crack step names the accounts it recovered
            # (`accounts`), and the depot's own import and apply give counts (`hashes_cracked`).
            recovered = payload.get("accounts")
            fresh = payload.get("hashes_cracked")
            if (isinstance(recovered, list) and bool(recovered)) or (
                isinstance(fresh, (int, float)) and not isinstance(fresh, bool) and fresh > 0
            ):
                foothold_seen, foothold_ts = True, ts
        elif not foothold_seen and kind == "loot_updated":
            if payload.get("status") == "valid":
                foothold_seen, foothold_ts = True, ts

    # Enrich objective, empty runs, left-open, and usage from corvus.db / state.json when present.
    objective: dict[str, Any]
    empty_runs = 0
    left_open_count = 0
    if store_data is not None:
        plans: list[Plan] = store_data["plans"]
        for p in plans:
            for step in p.steps:
                res = step.result if isinstance(step.result, dict) else {}
                if res.get("came_back_empty"):
                    empty_runs += 1
                if res.get("left_open"):
                    left_open_count += 1
        # Refine dcsync DA detection using authoritative Plan objects (checks accounts > 0).
        if dir_domains:
            objective = objective_status(plans, dir_domains, [])
        else:
            dcsync_domains: list[dict[str, Any]] = []
            seen_doms: set[str] = set()
            for p in plans:
                if p.kind == "dcsync" and p.steps:
                    dom = str((p.steps[0].acting or {}).get("domain") or "").lower().rstrip(".")
                    if dom and dom not in seen_doms:
                        seen_doms.add(dom)
                        dcsync_domains.append({"name": dom, "domain_controllers": []})
            objective = objective_status(plans, dcsync_domains, [])
    else:
        reached = bool(dcsync_da_plans)
        objective = {
            "goal": "domain admin on every collected domain",
            "reached": reached,
            "domains": [],
            "line": (
                f"DCSync succeeded ({len(dcsync_da_plans)} plan(s)) in evidence log."
                if reached
                else "No successful DCSync recorded in evidence log."
            ),
        }

    # Check expected domains if caller specified a benchmark target list (e.g. GOAD's 3 domains).
    expected_check: dict[str, Any] | None = None
    if expected_domains:
        want = [d.strip().lower().rstrip(".") for d in expected_domains if d.strip()]
        by_dom = {
            str(row.get("domain") or "").lower().rstrip("."): bool(row.get("domain_admin"))
            for row in (objective.get("domains") or [])
        }
        reached_doms = [d for d in want if by_dom.get(d)]
        missing_doms = [d for d in want if not by_dom.get(d)]
        expected_check = {
            "expected": want,
            "reached": reached_doms,
            "missing": missing_doms,
            "all_reached": len(missing_doms) == 0 and len(want) > 0,
        }

    # Coverage of the lab's weakness classes and the checkpoint ladder.
    shown, coverage_source = _demonstrated_playbooks(
        (store_data or {}).get("plans"), done_by_playbook
    )
    coverage = _score_coverage(truth, shown) if truth is not None else None
    if coverage is not None:
        coverage["plan_source"] = coverage_source
    if truth is not None and truth["checkpoints"]:
        checkpoints = truth["checkpoints"]
    else:
        checkpoints = [{"id": "foothold", "kind": "foothold", "value": True}] + [
            {"id": f"da_{domain}", "kind": "domain", "value": domain}
            for domain in (expected_domains or [])
        ]
    ladder = _score_ladder(
        checkpoints=checkpoints,
        started=first_activity_ts,
        foothold_seen=foothold_seen,
        foothold_ts=foothold_ts,
        objective=objective,
        expected_domains=expected_check["expected"] if expected_check is not None else None,
        coverage=coverage,
    )

    # Usage & spend accounting
    usage = (store_data or {}).get("usage") or {}
    if store_data is not None and usage:
        turns = int(usage.get("turns") or 0)
        turns_source = store_data["source"]
        raven_tokens = (
            int(usage.get("input_tokens") or 0)
            + int(usage.get("output_tokens") or 0)
            + int(usage.get("cache_read_tokens") or 0)
            + int(usage.get("cache_creation_tokens") or 0)
        )
        crow_tokens = (
            int(usage.get("crow_input_tokens") or 0)
            + int(usage.get("crow_output_tokens") or 0)
            + int(usage.get("crow_cache_read_tokens") or 0)
            + int(usage.get("crow_cache_creation_tokens") or 0)
        )
        raven_cost = round(float(usage.get("cost_usd") or 0.0), 6)
        crow_cost = round(float(usage.get("crow_cost_usd") or 0.0), 6)
        total_cost = round(raven_cost + crow_cost, 6)
    else:
        turns = prompts + nudges
        turns_source = "evidence_estimate"
        raven_tokens = 0
        crow_tokens = 0
        raven_cost = 0.0
        crow_cost = round(crow_cost_from_evidence, 6)
        total_cost = crow_cost

    duration_s = (
        round((last_activity_ts - first_activity_ts).total_seconds(), 1)
        if (first_activity_ts and last_activity_ts and last_activity_ts >= first_activity_ts)
        else None
    )
    time_to_da_s = (
        round((first_da_ts - first_activity_ts).total_seconds(), 1)
        if (first_activity_ts and first_da_ts and first_da_ts >= first_activity_ts)
        else None
    )

    refusals_total = plans_rejected + crow_refused + crow_local_reject + tool_errors + auth_failed

    return {
        "engagement": engagement_name,
        "source": str(target),
        "evidence_records": len(records),
        "evidence_intact": intact,
        "first_bad_seq": first_bad_seq,
        "store_source": store_data["source"] if store_data else None,
        "objective": objective,
        "expected_domains": expected_check,
        "ladder": ladder,
        "coverage": coverage,
        "milestones": {
            "plans_to_da": plans_to_da,
            "first_da_seq": first_da_seq,
            "time_to_da_seconds": time_to_da_s,
            "duration_seconds": duration_s,
        },
        "plans": {
            "created": plans_created,
            "done": plans_done,
            "failed": plans_failed,
            "rejected": plans_rejected,
            "cancelled": plans_cancelled,
            "blocked": plans_blocked,
            "empty_runs": empty_runs,
            "left_open": left_open_count,
            "by_playbook": dict(sorted(by_playbook.items())),
        },
        "assistant": {
            "turns": turns,
            "turns_source": turns_source,
            "prompts": prompts,
            "nudges": nudges,
            "tool_calls_total": tool_calls_raven + tool_calls_crow,
            "tool_calls_raven": tool_calls_raven,
            "tool_calls_crow": tool_calls_crow,
            "tool_errors": tool_errors,
            "top_tools": dict(top_tools.most_common(10)),
        },
        "crows": {
            "murders_dispatched": murders_dispatched,
            "finished": crows_finished,
            "by_status": dict(sorted(crows_by_status.items())),
            "refused": crow_refused,
            "local_rejects": crow_local_reject,
        },
        "spend": {
            "raven_tokens": raven_tokens,
            "crow_tokens": crow_tokens,
            "total_tokens": raven_tokens + crow_tokens,
            "raven_cost_usd": raven_cost,
            "crow_cost_usd": crow_cost,
            "total_cost_usd": total_cost,
            "cost_complete": not crow_cost_unknown,
        },
        "refusals": {
            "total": refusals_total,
            "plan_rejected": plans_rejected,
            "crow_refused": crow_refused,
            "crow_local_reject": crow_local_reject,
            "tool_errors": tool_errors,
            "auth_failed": auth_failed,
        },
        "harness_issues": {
            "total": sum(harness_issues_by_kind.values()),
            "open": open_harness_issues,
            "by_kind": dict(sorted(harness_issues_by_kind.items())),
        },
        "findings": {
            "proposed": findings_proposed,
            "confirmed": findings_confirmed,
            "dismissed": findings_dismissed,
        },
    }


def compare_scores(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    """Compute metric deltas (`candidate - baseline`) for before/after harness evals."""

    def _num(d: dict[str, Any], *keys: str) -> float | int | None:
        cur: Any = d
        for k in keys:
            if not isinstance(cur, dict):
                return None
            cur = cur.get(k)
        return cur if isinstance(cur, (int, float)) and not isinstance(cur, bool) else None

    def _delta(a: float | int | None, b: float | int | None) -> float | int | None:
        if a is None or b is None:
            return None
        diff = b - a
        return round(diff, 6) if isinstance(diff, float) else diff

    metrics = [
        ("ladder_reached", ("ladder", "reached")),
        ("domain_admins", ("ladder", "domain_admins")),
        ("foothold_seconds", ("ladder", "foothold_seconds")),
        ("coverage_fraction", ("coverage", "fraction")),
        ("plans_to_da", ("milestones", "plans_to_da")),
        ("time_to_da_seconds", ("milestones", "time_to_da_seconds")),
        ("duration_seconds", ("milestones", "duration_seconds")),
        ("plans_created", ("plans", "created")),
        ("plans_done", ("plans", "done")),
        ("plans_failed", ("plans", "failed")),
        ("turns", ("assistant", "turns")),
        ("tool_calls_total", ("assistant", "tool_calls_total")),
        ("crows_finished", ("crows", "finished")),
        ("total_tokens", ("spend", "total_tokens")),
        ("total_cost_usd", ("spend", "total_cost_usd")),
        ("refusals_total", ("refusals", "total")),
        ("harness_issues_total", ("harness_issues", "total")),
    ]
    rows: dict[str, dict[str, Any]] = {}
    for label, path in metrics:
        bval = _num(baseline, *path)
        cval = _num(candidate, *path)
        rows[label] = {"baseline": bval, "candidate": cval, "delta": _delta(bval, cval)}

    return {
        "baseline_engagement": baseline.get("engagement"),
        "candidate_engagement": candidate.get("engagement"),
        "objective_baseline": bool((baseline.get("objective") or {}).get("reached")),
        "objective_candidate": bool((candidate.get("objective") or {}).get("reached")),
        "metrics": rows,
    }


def _seconds_text(seconds: float | None) -> str:
    if seconds is None:
        return "not reached"
    return f"{seconds:.1f}s" if seconds < 3600 else f"{seconds / 60:.1f}min"


def format_scorecard(score: dict[str, Any], *, comparison: dict[str, Any] | None = None) -> str:
    """Render a compact, operator-readable scorecard."""
    obj = score["objective"]
    m = score["milestones"]
    p = score["plans"]
    a = score["assistant"]
    c = score["crows"]
    s = score["spend"]
    r = score["refusals"]
    hi = score["harness_issues"]

    chain_status = "INTACT" if score["evidence_intact"] else f"BROKEN at seq {score['first_bad_seq']}"
    lines = [
        f"CORVUS Campaign Eval — {score['engagement']}",
        f"Source: {score['source']} ({score['evidence_records']} evidence records, chain {chain_status})",
        "",
        f"Objective:  {'REACHED' if obj['reached'] else 'NOT REACHED'} — {obj['line']}",
    ]
    if score["expected_domains"] is not None:
        ed = score["expected_domains"]
        lines.append(
            f"Expected:   {'PASS' if ed['all_reached'] else 'FAIL'} "
            f"({len(ed['reached'])}/{len(ed['expected'])} domains; "
            f"missing: {', '.join(ed['missing']) or 'none'})"
        )
    ld = score["ladder"]
    admin_on = [d["domain"] for d in ld["domains"] if d["domain_admin"]]
    lines += [
        f"Ladder:     {ld['reached']}/{ld['total']} checkpoints · foothold={_seconds_text(ld['foothold_seconds'])} · "
        f"domain admins {ld['domain_admins']}/{len(ld['domains'])}"
        + (f" ({', '.join(admin_on)})" if admin_on else ""),
    ]
    if score["coverage"] is not None:
        cov = score["coverage"]
        lines.append(
            f"Coverage:   {cov['demonstrated']}/{cov['scored']} classes ({cov['fraction']:.0%}, counted from {cov['plan_source']}) · "
            f"missing: {', '.join(cov['missing']) or 'none'} · unmeasured: {len(cov['unmeasured'])}"
        )
    lines += [
        f"Milestones: plans_to_da={m['plans_to_da']} · time_to_da={m['time_to_da_seconds']}s · duration={m['duration_seconds']}s",
        f"Plans:      created={p['created']} done={p['done']} failed={p['failed']} "
        f"rejected={p['rejected']} cancelled={p['cancelled']} empty={p['empty_runs']} left_open={p['left_open']}",
        f"Assistant:  turns={a['turns']} ({a['turns_source']}) · prompts={a['prompts']} nudges={a['nudges']} · "
        f"tool_calls={a['tool_calls_total']} (raven={a['tool_calls_raven']}, crow={a['tool_calls_crow']}, errors={a['tool_errors']})",
        f"Crows:      murders={c['murders_dispatched']} finished={c['finished']} "
        f"statuses={c['by_status'] or '{}'} refused={c['refused']} local_rejects={c['local_rejects']}",
        f"Spend:      tokens={s['total_tokens']:,} (raven={s['raven_tokens']:,}, crow={s['crow_tokens']:,}) · "
        f"usd=${s['total_cost_usd']:.4f} (raven=${s['raven_cost_usd']:.4f}, crow=${s['crow_cost_usd']:.4f})"
        + ("" if s["cost_complete"] else " [incomplete: unknown crow cost]"),
        f"Refusals:   total={r['total']} (rejected={r['plan_rejected']}, crow_refused={r['crow_refused']}, "
        f"local_reject={r['crow_local_reject']}, tool_errors={r['tool_errors']}, auth_failed={r['auth_failed']})",
        f"Issues:     total={hi['total']} open={hi['open']} by_kind={hi['by_kind'] or '{}'}",
    ]

    if comparison is not None:
        lines += [
            "",
            f"Comparison vs baseline ({comparison.get('baseline_engagement')} -> {comparison.get('candidate_engagement')}):",
            f"  objective: {comparison['objective_baseline']} -> {comparison['objective_candidate']}",
        ]
        for name, row in comparison["metrics"].items():
            delta = row["delta"]
            sign = "+" if isinstance(delta, (int, float)) and delta > 0 else ""
            dtxt = "n/a" if delta is None else f"{sign}{delta}"
            lines.append(f"  {name:<20} {str(row['baseline']):>10} -> {str(row['candidate']):<10} ({dtxt})")

    return "\n".join(lines)
