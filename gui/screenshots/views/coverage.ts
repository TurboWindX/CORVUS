import type { Coverage, Mission } from "../../src/api";
import { CIDR, mission } from "../fixtures.ts";
import type { Shot } from "../shot.ts";

/*
 * The coverage ledger as the core counts it (core/src/turboharness/coverage.py): the /24 minus the
 * excluded gateway is 255 testable addresses, all swept; the three Windows servers had every TCP
 * port scanned after the first top-1000 pass; WEB01 and FILE01 only had the top 1000, and two of
 * WEB01's open ports were never probed for a service. Each of those is a gap, so the verdict is
 * "not covered" and the statement is the core's own sentence for it.
 */

type Host = Coverage["hosts"][number];

const tcp = (...ports: number[]) => ports.map((port) => `${port}/tcp`);

function host(address: string, scans: string[], identified: string[], notIdentified: string[] = []): Host {
  return {
    address,
    port_scans: scans,
    all_ports_scanned: scans.includes("all"),
    open_ports: identified.length + notIdentified.length,
    services_identified: identified,
    services_not_identified: notIdentified,
  };
}

const hosts: Host[] = [
  host("10.42.10.10", ["all", "top-1000"], tcp(53, 88, 135, 139, 389, 445, 464, 593, 636, 3268, 3269, 5985, 9389, 49664)),
  host("10.42.10.11", ["all", "top-1000"], tcp(80, 135, 139, 443, 445, 3389, 5985, 49668)),
  host("10.42.10.12", ["all", "top-1000"], tcp(135, 139, 445, 1433, 3389, 5985, 47001, 49664, 49670)),
  host("10.42.10.15", ["top-1000"], tcp(22, 80, 443, 8080), tcp(8443, 9090)),
  host("10.42.10.20", ["top-1000"], tcp(135, 139, 445, 3389, 5985)),
];

const gaps: Coverage["gaps"] = hosts.flatMap((entry) => [
  ...(entry.all_ports_scanned
    ? []
    : [
        {
          kind: "ports_partly_scanned",
          target: entry.address,
          detail: `only ${entry.port_scans.join(", ")} scanned; other ports unknown`,
        },
      ]),
  ...entry.services_not_identified.map((port) => ({
    kind: "service_not_identified",
    target: `${entry.address}:${port}`,
    detail: "open port, no service detection run",
  })),
]);

const gapCounts: Record<string, number> = {};
for (const gap of gaps) gapCounts[gap.kind] = (gapCounts[gap.kind] ?? 0) + 1;

const coverage: Coverage = {
  verdict: "not covered",
  statement: `${gaps.length} gaps remain. Anything reported now must list them as not tested; the work is not complete.`,
  ranges: [{ range: CIDR, testable_addresses: 255, swept_addresses: 255, percent: 100.0 }],
  hosts,
  gaps,
  gap_counts: gapCounts,
  checks_completed: 11,
};

/** The same engagement a little earlier in its discovery: the mission says what the ledger says. */
const missionWithGaps: Mission = {
  ...mission,
  verdict: coverage.verdict,
  discovery: { swept: 255, total: 255, live: hosts.length, line: `255 of 255 address(es) checked · ${hosts.length} live host(s)` },
  hosts: mission.hosts.map((entry) => {
    const counted = hosts.find((item) => item.address === entry.address);
    return counted
      ? { ...entry, open_ports: counted.open_ports, services_unknown: counted.services_not_identified.length }
      : entry;
  }),
  unidentified_services: hosts.reduce((sum, entry) => sum + entry.services_not_identified.length, 0),
};

/** Coverage: the range swept, each live host's port scans and services, the gaps, the verdict. */
export const shot: Shot = {
  file: "coverage.png",
  title: "Coverage: what was tested and what was not",
  caption:
    "The ranges swept, each host's port scans and identified services, and the gaps that keep the verdict at **not covered**.",
  view: "Coverage",
  ready: [".coverage .gap-list li", ".coverage table .bar", ".coverage section:nth-of-type(3) tbody tr:nth-child(5)"],
  answers: {
    "/coverage": coverage,
    "/mission": missionWithGaps,
  },
};
