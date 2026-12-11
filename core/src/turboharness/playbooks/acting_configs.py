"""The built-in, non-intrusive acting descriptors: collect, enum, certipy_find.

Each is registered into the open `acting` registry at import time. Importing this module is
what makes those plan kinds runnable; the engine imports it once. Intrusive tools register
their own descriptors from their own modules the same way, without touching this file.

Every `ingest` here is the single place its tool's raw output is handled: it does the
depot/directory writes and returns an `IngestResult` of safe fields only (see acting.py).
"""

from __future__ import annotations

from ..store import CoverageEntry  # noqa: F401  (kept for parity; coverage is written by the engine)
from ..tools import certipy, netexec, sharphound
from . import acting
from .acting import Acting, IngestResult


# -- collect: BloodHound CE collection, revealed credential in, zip -> directory ---------------

def _collect_ingest(engine, plan, step, zip_bytes) -> IngestResult:
    record = engine.directory.import_archive(zip_bytes, f"{plan.id}.zip", operator=f"collect:{plan.id}")
    counts = sharphound.collection_summary(zip_bytes).counts
    raw = engine.raw_dir / plan.id
    raw.mkdir(parents=True, exist_ok=True)
    (raw / f"{step.id}.zip").write_bytes(zip_bytes)
    total = sum(counts.values())
    return IngestResult(
        evidence={"sha256": record["sha256"], "objects": counts, "total": total},
        result={"objects": counts, "total": total, "sha256": record["sha256"], "kept_as": record["kept_as"]},
        coverage_ports=step.collect.method_label(),
    )


acting.register(Acting(
    kind="collect",
    tool="sharphound",
    mode="collection",
    coverage_check="collection",
    reveal=True,
    needs_directory=True,
    spec_of=lambda step: step.collect,
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: sharphound.render_command(request),
    started_extra=lambda spec, request: {
        "argv": sharphound.build_argv(request, mask=True),  # secret masked
        "methods": spec.method_label(),
        "credential_id": spec.credential_id,
    },
    run=lambda runner, request: runner.run_collection(request),
    ingest=_collect_ingest,
))


# -- enum: unauthenticated enum + AS-REP roast, no secret in, hashes -> depot ------------------

def _enum_ingest(engine, plan, step, result) -> IngestResult:
    users = result.get("users", [])
    hashes = result.get("hashes", [])
    found_on = plan.targets[0] if plan.targets else step.recon.domain_controller
    accounts = []
    for item in hashes:
        # raw $krb5asrep$ line straight into the depot, which classifies the etype; hash_type=""
        # lets identify_hash set it. The value never leaves this function toward the evidence log.
        engine.depot.add_manual(
            "hash", item["hash"], account=item.get("account", ""), realm=item.get("realm", ""),
            hash_type="", origin=f"enum:{plan.id}", tool="netexec", found_on=found_on,
        )
        accounts.append(item.get("account", ""))
    raw = engine.raw_dir / plan.id
    raw.mkdir(parents=True, exist_ok=True)
    # what the listing's tool said: all of it (bounded) to the artifact, and, when nothing came of
    # the run, a short sample on the plan so a refusal and an empty domain read differently
    said = str(result.get("tool_said") or "")
    (raw / f"{step.id}.txt").write_text(
        "users:\n" + "\n".join(users) + "\n\nasrep accounts:\n" + "\n".join(accounts) + "\n"
        + ("\n--- what the tool said ---\n" + said + "\n" if said else ""),
        encoding="utf-8",
    )
    safe_accounts = sorted(set(accounts))
    body: dict = {"users": len(users), "hashes": len(hashes), "accounts": safe_accounts}
    evidence = dict(body)
    if step.recon.user_source == netexec.Mode.kerberos:
        # how many names were asked, and which the KDC said exist: on the plan for what comes next
        # (a spray takes them as its accounts). Names, not secrets; the evidence log keeps counts.
        try:
            asked = int(result.get("asked") or 0)
        except (TypeError, ValueError):
            asked = 0
        body.update(asked=asked, known_users=[u for u in users if isinstance(u, str) and u][:netexec.MAX_CANDIDATES])
        evidence.update(asked=asked)
    if not users and said:
        # the target's text: a short sample on the plan, the length only in the evidence log
        body["tool_said"] = "\n".join(said.splitlines()[-12:])
        evidence["tool_said_lines"] = len(said.splitlines())
    return IngestResult(evidence=evidence, result=body, coverage_ports=step.recon.user_source)


acting.register(Acting(
    kind="enum",
    tool="netexec",
    mode="enum",
    coverage_check="enum",
    reveal=False,
    needs_directory=False,
    spec_of=lambda step: step.recon,
    build_request=lambda spec, **secret: spec,  # the spec is itself the runner request (unauth)
    masked_command=lambda spec: netexec.render_command(spec, spec.user_source),
    started_extra=lambda spec, request: {
        "argv": netexec.build_argv(spec, spec.user_source),  # no secret in an unauth run
        "user_source": spec.user_source,
    },
    run=lambda runner, request: runner.run_enum(request),
    ingest=_enum_ingest,
))


# -- certipy_find: ADCS vulnerability enumeration, revealed credential in, findings recorded ----

def _certipy_ingest(engine, plan, step, findings) -> IngestResult:
    # run_certipy returns names + ESC ids only (no certificate or key material), so every field
    # here is safe to record. No depot/directory write: the escalation edges live on the plan.
    templates = [
        {"kind": f.get("kind", "template"), "name": f.get("name", ""), "escs": list(f.get("escs", []))}
        for f in findings
    ]
    raw = engine.raw_dir / plan.id
    raw.mkdir(parents=True, exist_ok=True)
    lines = [f"{t['kind']} {t['name']}: {', '.join(t['escs'])}" for t in templates]
    (raw / f"{step.id}.txt").write_text("ADCS vulnerable:\n" + "\n".join(lines) + "\n", encoding="utf-8")
    body = {"vulnerable": len(templates), "templates": templates}
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="find")


acting.register(Acting(
    kind="certipy_find",
    tool="certipy",
    mode="adcs_find",
    coverage_check="certipy_find",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: certipy.CertipyFindSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: certipy.render_command(request),
    started_extra=lambda spec, request: {
        "argv": certipy.build_argv(request, mask=True),  # secret masked
        "credential_id": spec.credential_id,
    },
    run=lambda runner, request: runner.run_certipy(request),
    ingest=_certipy_ingest,
))
