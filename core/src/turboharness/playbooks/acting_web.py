"""The internal web/API inspection acting config (web_probe / web_map / web_request), registered
from its own module.

One plan kind (`web`), three playbooks (`web_probe`, `web_map`, `web_request`) and one MCP tool:
the mode is the request's. The runner runs the pure-Python module (tools/web.py) — no external
binary and no shell.

HYGIENE, structural:
  * An injected Depot credential is revealed at run time, carried only in the runner request and
    scrubbed (raw / percent-encoded / base64 forms) from everything the runner returns.
  * What is stored is the sanitized result: a .json and a readable .txt under raw/<plan>/, so
    evidence_search can quote it verbatim. The IngestResult carries only counts and metadata —
    no response body, no credential.
"""

from __future__ import annotations

import ipaddress
import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, web
from ..tools.nmap import HostResult, PortResult
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _build_request(spec: web.WebSpec, **secret):
    if spec.auth is web.AuthKind.none:
        return spec.to_request()
    if set(secret) - {"password"}:
        raise ValueError(f"web auth {spec.auth.value} takes a Depot password, not "
                         + ", ".join(sorted(set(secret) - {"password"})))
    value = str(secret.get("password") or "")
    if not value:
        raise ValueError(f"web auth {spec.auth.value} needs a Depot password")
    return spec.to_request(secret=value)


def _safe_summary(row: dict, *, with_body: bool = False) -> dict:
    tls = row.get("tls") or {}
    return {
        "url": row.get("url", ""), "address": row.get("address", ""), "port": row.get("port"),
        "scheme": row.get("scheme", ""), "path": row.get("path", ""), "status": row.get("status"),
        "title": row.get("title"), "server": row.get("server", ""), "powered_by": row.get("powered_by", ""),
        "product": row.get("product", ""), "version": row.get("version", ""),
        "auth_schemes": row.get("auth_schemes", []), "sso_redirect": row.get("sso_redirect"),
        "security_headers": row.get("security_headers", {}),
        "tls": {key: tls.get(key) for key in ("subject", "issuer", "sans", "not_after")} if tls else None,
        "redirects": row.get("redirects", []), "blocked_redirects": row.get("blocked_redirects", []),
        **({"body_snippet": str(row.get("body_snippet") or "")[:4096]} if with_body else {}),
        "truncated": bool(row.get("truncated")), "error": row.get("error"),
    }


def _web_ingest(engine, plan, step, raw) -> IngestResult:
    raw = raw if isinstance(raw, dict) else {}
    mode = str(raw.get("mode") or step.acting.get("mode") or "")
    rows = [row for row in (raw.get("results") or []) if isinstance(row, dict)]
    summaries = [_safe_summary(row) for row in rows]
    details = [_safe_summary(row, with_body=True) for row in rows]
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(json.dumps({**raw, "results": details}, indent=2),
                                            encoding="utf-8")

    lines = [f"web {mode}: {len(summaries)} result(s); requests: {raw.get('requests', 0)}"]
    for row in details:
        head = f"{row.get('url') or row.get('address')} [{row.get('status', 'no answer')}]"
        if row.get("title"):
            head += f" title={row['title']!r}"
        for field in ("server", "powered_by", "product", "version"):
            if row.get(field):
                head += f" {field}={row[field]}"
        if row.get("auth_schemes"):
            head += " auth=" + ",".join(row["auth_schemes"])
        if row.get("sso_redirect"):
            head += f" redirect={row['sso_redirect']}"
        if row.get("error"):
            head += f" error={row['error']}"
        lines.append(head)
        tls = row.get("tls") or {}
        if tls:
            lines.append(f"  tls subject={tls.get('subject')} sans={','.join(tls.get('sans') or [])} "
                         f"not_after={tls.get('not_after')}")
        for hop in row.get("blocked_redirects") or []:
            lines.append(f"  redirect_blocked_out_of_scope {hop.get('to')} ({hop.get('why')})")
        if row.get("body_snippet"):
            lines.append("  body: " + str(row["body_snippet"]).replace("\n", "\\n"))
    (raw_dir / f"{step.id}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Host/service metadata: an answered probe or map row is an open HTTP(S) service.
    hosts: dict[str, HostResult] = {}
    for row in rows:
        address = str(row.get("address") or "")
        port = row.get("port")
        if not address or not isinstance(port, int) or row.get("error") or row.get("status") is None:
            continue
        try:
            ipaddress.ip_address(address)
        except ValueError:
            continue
        host = hosts.setdefault(address, HostResult(address=address, state="up"))
        tls = row.get("tls") or {}
        sans = [str(name) for name in (tls.get("sans") or []) if str(name)]
        host.hostnames += [name for name in sans if name not in host.hostnames]
        host.ports.append(PortResult(
            port=int(port), protocol="tcp", state="open",
            service="https" if row.get("scheme") == "https" else "http",
            product=str(row.get("product") or ""), version=str(row.get("version") or ""),
            extrainfo=str(row.get("server") or "")[:200],
            tunnel="ssl" if row.get("scheme") == "https" else "", method="probed",
            scripts={"web": json.dumps(_safe_summary(row))[:4000]},
        ))
    if hosts:
        engine.store.upsert_hosts(list(hosts.values()), source=plan.id, step=step.id, check=f"web:{mode}")

    blocked = sum(len(row.get("blocked_redirects") or []) for row in summaries)
    evidence = {"mode": mode, "results": len(summaries), "requests": int(raw.get("requests") or 0),
                "blocked_redirects": blocked, "truncated": bool(raw.get("truncated"))}
    result = {"mode": mode, "results": summaries, **{k: evidence[k] for k in
              ("requests", "blocked_redirects", "truncated")}}
    return IngestResult(evidence=evidence, result=result, coverage_ports=f"web:{mode}")


acting.register(Acting(
    kind="web",
    tool="web_inspect",
    mode="web",
    coverage_check="web",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: web.WebSpec(**step.acting),
    build_request=_build_request,
    masked_command=lambda request: web.render_command(request),
    started_extra=lambda spec, request: {
        "mode": spec.mode.value, "targets": len(spec.targets), "url": spec.url,
        "method": spec.method.upper(), "auth": spec.auth.value,
        "credential_id": spec.credential_id,
    },
    run=lambda runner, request: runner.run_web(request),
    ingest=_web_ingest,
))


def _directory_domains(engine, auth, username) -> list[str]:
    """For HTTP Basic with a bare user name: the domains whose collected directory holds an account
    of that name. The runner's lockout governor counts the login on each of them, because a web
    server's Basic authentication is often the domain's. A name that carries its own domain
    (DOM\\user, user@dom) needs no help; nothing collected, nothing added."""
    name = str(username or "").strip().lower()
    directory = getattr(engine, "directory", None)
    if str(auth).strip().lower() != "basic" or not name or "\\" in name or "@" in name or directory is None:
        return []
    domains: list[str] = []
    try:
        for sid in getattr(directory, "_by_sam", {}).get(name, []):
            domain = directory.domain_of(sid)
            if domain and "." in domain and domain not in domains:
                domains.append(domain)
    except Exception:  # noqa: BLE001 -- a hint: without it the login is still counted on the host
        return []
    return domains[:16]


def create_web(
    engine,
    mode: str,
    targets: list[str] | None = None,
    url: str | None = None,
    *,
    ports: list[int] | None = None,
    paths: list[str] | None = None,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | None = None,
    auth: str = "none",
    auth_name: str | None = None,
    username: str | None = None,
    credential_id: str | None = None,
    timeout_s: int = web.TIMEOUT_S,
    requested_by: str = "brain",
) -> Plan:
    """Propose one web inspection plan. The mode picks the playbook (web_probe/web_map/
    web_request); every target address is scope-checked, and the result is a governed,
    non-following HTTP client that re-checks each redirect hop against the plan's network set."""
    from .engine import PlaybookError

    playbook = f"web_{str(mode).strip().lower()}"
    if playbook not in engine.playbooks:
        raise PlaybookError(f"the {playbook} playbook is not available")
    if str(mode).strip().lower() == "probe" and not ports:
        # ports the scan already found, when there are any: else tools/web.py's defaults
        found: list[int] = []
        for target in targets or []:
            try:
                address = web.target_parts(target)[0]
            except ValueError:
                continue
            record = engine.store.hosts.get(address) or {}
            for key, row in (record.get("ports") or {}).items():
                service = str(row.get("service") or "").lower()
                if service.startswith("http") and row.get("state") == "open":
                    number = int(row.get("port") or key.split("/")[0])
                    if number not in found:
                        found.append(number)
        ports = found[:web.MAX_PORTS] or None
    try:
        spec = web.WebSpec(
            mode=mode, targets=list(targets or []), ports=list(ports or []),
            paths=list(paths or []), url=url, method=method, headers=dict(headers or {}),
            body=body, auth=auth, auth_name=auth_name, username=username,
            credential_id=credential_id, timeout_s=timeout_s,
            directory_domains=_directory_domains(engine, auth, username),
        )
    except ValueError as exc:
        raise PlaybookError(str(exc).replace("Value error, ", "")) from exc

    action_class = spec.action_class()
    matters = [web.target_parts(t)[0] for t in spec.targets] if spec.targets else [
        web.target_parts(spec.url or "")[0]]
    scope = engine._scope()
    partitions, allowed, requested = [], [], []
    for target in matters:
        try:
            part = scope.partition(target, action_class)
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc
        partitions.append(part)
        allowed += [str(net) for net in part.networks(Verdict.allow) + part.networks(Verdict.ask)]
        requested.append(part.target)
    spec = spec.model_copy(update={"allowed_networks": allowed[:256]})

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow a web inspection of {', '.join(matters)}."

    step = StepState(
        id="web", title=f"Web {spec.mode.value}: {url or ', '.join(spec.targets)}", tool="web_inspect",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("web", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook=playbook,
        title=f"Web {spec.mode.value}: {url or ', '.join(spec.targets)}",
        kind="web",
        action_class=action_class,
        transport=Transport.execute,
        profile=nmap.Profile.careful,
        requested_targets=requested,
        targets=[str(n) for n in allowed],
        scope=partitions,
        status=status,
        steps=[step],
        note=note,
        requested_by=requested_by,
        created=_now(),
    )
    engine.store.plans[plan.id] = plan
    engine.store.save()
    engine.evidence.append(
        "plan_created",
        {"plan": plan.id, "playbook": playbook, "kind": "web", "mode": spec.mode.value,
         "requested": plan.requested_targets, "allowed": plan.targets, "url": spec.url,
         "targets": spec.targets, "method": spec.method.upper(), "auth": spec.auth.value,
         "credential_id": credential_id, "action_class": action_class.value,
         "status": status.value, "scope": [p.model_dump(mode="json") for p in partitions]},
        operator=requested_by,
    )
    if status is PlanStatus.pending_approval and requested_by == "brain" and engine.autonomy is not None:
        approver, plan.autonomy = engine.autonomy.decide(plan)
        engine.store.save()
        if approver:
            engine.approve(plan.id, approver)
            engine.autonomy.used(approver, plan)
    return plan
