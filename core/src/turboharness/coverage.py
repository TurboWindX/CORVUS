"""Coverage: what has been checked, and what has not.

Computed from the coverage ledger (one entry per completed step) against the
scope and the discovered hosts.  The gaps list is what an operator, or an
unattended loop, would look at to decide the next step and to know when a
phase is finished.
"""

from __future__ import annotations

import ipaddress

from .policy.scope import ActionClass, ScopeEngine, Verdict
from .store import Store


def _overlap_size(left: list, right: list) -> int:
    """Addresses present in both lists of networks."""
    total = 0
    for a in ipaddress.collapse_addresses(left):
        for b in ipaddress.collapse_addresses([n for n in right if n.version == a.version]):
            if a.overlaps(b):
                total += min(a.num_addresses, b.num_addresses)
    return total


def _covers(targets: list[str], address: str) -> bool:
    """Whether `address` falls inside any target network of the same IP version."""
    ip = ipaddress.ip_address(address)
    return any(
        ip in net
        for net in (ipaddress.ip_network(t, strict=False) for t in targets)
        if net.version == ip.version
    )


def coverage_report(engine: ScopeEngine, store: Store) -> dict:
    """Compare completed checks with scope and hosts; returns verdict, ranges, hosts, gaps and counts."""
    discovery = [c for c in store.coverage if c.check == "host_discovery"]
    port_scans = [c for c in store.coverage if c.check == "port_scan"]
    service_runs = [c for c in store.coverage if c.check == "service_detection"]
    swept_nets = [ipaddress.ip_network(t, strict=False) for c in discovery for t in c.targets]

    gaps: list[dict] = []

    ranges = []
    for cidr in engine.config.in_scope.cidrs:
        # Addresses we are allowed to test: the range minus exclusions.
        testable = [
            ipaddress.ip_network(n)
            for n in engine.partition(cidr, ActionClass.active_safe).networks(Verdict.allow)
        ]
        total = sum(n.num_addresses for n in testable)
        swept = _overlap_size(testable, swept_nets) if swept_nets and testable else 0
        ranges.append(
            {
                "range": cidr,
                "testable_addresses": total,
                "swept_addresses": swept,
                "percent": round(100 * swept / total, 1) if total else 0.0,
            }
        )
        if total and swept == 0:
            gaps.append({"kind": "range_not_swept", "target": cidr, "detail": f"0 of {total} addresses checked for live hosts"})
        elif total and swept < total:
            gaps.append({"kind": "range_partly_swept", "target": cidr, "detail": f"{swept} of {total} addresses checked for live hosts"})

    hosts = []
    for address in sorted(store.hosts, key=lambda a: ipaddress.ip_address(a)):
        record = store.hosts[address]
        if record.get("state") != "up":
            continue
        scans = [c for c in port_scans if _covers(c.targets, address)]
        port_sets = sorted({c.ports for c in scans})
        full = "all" in port_sets
        open_ports = [key for key, p in record.get("ports", {}).items() if p.get("state") == "open"]
        identified, unidentified = [], []
        for key in open_ports:
            number = key.split("/")[0]
            probed = any(
                _covers(c.targets, address) and number in c.ports.split(",") for c in service_runs
            )
            (identified if probed else unidentified).append(key)
        hosts.append(
            {
                "address": address,
                "port_scans": port_sets,
                "all_ports_scanned": full,
                "open_ports": len(open_ports),
                "services_identified": identified,
                "services_not_identified": unidentified,
            }
        )
        if not scans:
            gaps.append({"kind": "host_not_port_scanned", "target": address, "detail": "live host, ports never scanned"})
        elif not full:
            gaps.append(
                {
                    "kind": "ports_partly_scanned",
                    "target": address,
                    "detail": f"only {', '.join(port_sets)} scanned; other ports unknown",
                }
            )
        for key in unidentified:
            gaps.append({"kind": "service_not_identified", "target": f"{address}:{key}", "detail": "open port, no service detection run"})

    counts: dict[str, int] = {}
    for gap in gaps:
        counts[gap["kind"]] = counts.get(gap["kind"], 0) + 1
    # The program decides whether the network phase is covered; nobody declares it.
    if not store.coverage:
        verdict, statement = "nothing checked yet", "No check has completed. Nothing can be reported as tested."
    elif gaps:
        verdict = "not covered"
        statement = (
            f"{len(gaps)} gaps remain. Anything reported now must list them as not tested; "
            "the work is not complete."
        )
    else:
        verdict = "covered"
        statement = (
            "Every testable in-scope address was checked for live hosts, every live host had all ports "
            "scanned, and every open port had service detection. This covers discovery only: it says "
            "nothing about weaknesses."
        )
    return {
        "verdict": verdict,
        "statement": statement,
        "ranges": ranges,
        "hosts": hosts,
        "gaps": gaps,
        "gap_counts": counts,
        "checks_completed": len(store.coverage),
    }
