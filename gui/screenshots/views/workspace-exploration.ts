import type {
  ExplorationAttempt,
  ExplorationDeadEnd,
  ExplorationHostBucket,
  ExplorationNote,
  ExplorationPayload,
} from "../../src/api";
import { at, CIDR, DOMAIN, findings, plans } from "../fixtures.ts";
import type { Shot } from "../shot.ts";

const DC01 = "10.42.10.10";
const CA01 = "10.42.10.11";
const SQL01 = "10.42.10.12";
const WEB01 = "10.42.10.15";
const FILE01 = "10.42.10.20";
const CRACK_PLAN = "plan-812f0b10";
// The first sweep, as the Plans page has it: the range with the excluded gateway cut out of it.
// A plan's targets are those pieces, and the ledger files an attempt under each target as written.
const SWEEP_PLAN = "plan-7be110b1";
const SWEEP_PIECES = [
  "10.42.10.0",
  "10.42.10.2/31",
  "10.42.10.4/30",
  "10.42.10.8/29",
  "10.42.10.16/28",
  "10.42.10.32/27",
  "10.42.10.64/26",
  "10.42.10.128/25",
];

/** One plan as the ledger reads it; a plan with no target is an attempt on the engagement. */
function attempt(
  plan_id: string,
  time: string,
  kind: string,
  mode: string,
  title: string,
  targets: string[],
  outcome: ExplorationAttempt["outcome"],
  summary: string,
  more: Partial<ExplorationAttempt> = {},
): ExplorationAttempt {
  return {
    id: `attempt:${plan_id}`,
    plan_id,
    kind,
    mode,
    title,
    targets: targets.length ? targets : ["engagement"],
    status: outcome === "failed" ? "failed" : "done",
    outcome,
    summary,
    requested_by: "brain",
    at: at(time),
    is_dead_end: false,
    ...more,
  };
}

/** A plan of fixtures.ts, in the ledger: the two the other pictures show. */
function known(index: number, time: string, outcome: ExplorationAttempt["outcome"], summary: string): ExplorationAttempt {
  const plan = plans[index];
  return attempt(plan.id, time, plan.kind, "", plan.title, plan.requested_targets, outcome, summary, {
    status: plan.status,
    requested_by: plan.requested_by,
  });
}

// Newest first, as the core lists them. The ids and times of the plans the Plans page shows are its own.
const attempts: ExplorationAttempt[] = [
  known(0, "17:35", "in_progress", "Status: pending_approval"),
  attempt("plan-86c0d56d", "17:34", "scan", "host_discovery", `Network scan: ${WEB01}, ${FILE01}`, [WEB01, FILE01], "in_progress", "Status: running", {
    status: "running",
    requested_by: "operator",
  }),
  known(1, "17:34", "progress", "vulnerable=1"),
  attempt(CRACK_PLAN, "17:32", "crack", "", "Crack 2 Kerberoast hashes", [], "progress", "hashes=2"),
  attempt(
    "plan-80b7e20e",
    "17:31",
    "scan",
    "",
    "Network scan: 10.42.20.0/24",
    ["10.42.20.0/24"],
    "blocked",
    "Nothing in the request is allowed by the scope policy.",
    { status: "blocked" },
  ),
  attempt("plan-803c6a06", "17:30", "zerologon", "", `Zerologon check: ${DC01}`, [DC01], "ruled_out", "zerologon reported not vulnerable / patched", {
    is_dead_end: true,
  }),
  attempt(
    "plan-7fd9a1fa",
    "17:29",
    "ldap_enum",
    "",
    `LDAP enumeration: ${DOMAIN} via ${DC01}`,
    [DC01],
    "failed",
    "LDAP bind refused: strongerAuthRequired (the server requires signing)",
  ),
  attempt("plan-7f3a18f1", "17:28", "kerberoast", "", `Kerberoast: ${DOMAIN} via ${DC01}`, [DC01], "progress", "hashes=2"),
  attempt("plan-7e58c2ec", "17:26", "mssql", "priv", `MSSQL priv: ${SQL01}`, [SQL01], "progress", "output_bytes=412"),
  attempt("plan-7d51c4dc", "17:24", "collect", "", `SharpHound collection: ${DOMAIN} via ${DC01}`, [DC01], "progress", "total=132"),
  attempt(SWEEP_PLAN, "17:24", "scan", "host_discovery", `Network scan: ${CIDR}`, SWEEP_PIECES, "progress", "5 hosts up, 42 open ports identified", {
    requested_by: "operator",
  }),
];

function note(
  id: string,
  time: string,
  asset: string,
  status: ExplorationNote["status"],
  title: string,
  reason: string,
  plan_id = "",
): ExplorationNote {
  return {
    id,
    asset,
    kind: status === "ruled_out" ? "dead_end" : "hypothesis",
    status,
    title,
    reason,
    plan_id,
    author: "operator",
    updated_at: at(time),
  };
}

// Newest first.
const notes: ExplorationNote[] = [
  note(
    "exp-5d20c7a1",
    "17:35",
    CA01,
    "confirmed",
    "ESC1 on template MeridianWebAuth",
    "Domain Users enroll and supply the subject",
    plans[1].id,
  ),
  note(
    "exp-41b8e6f3",
    "17:34",
    WEB01,
    "open",
    "Tomcat partial PUT on :8080",
    "only if the default servlet is writable: read the config before proposing an exploit",
  ),
  note(
    "exp-3a97d0b2",
    "17:33",
    "engagement",
    "ruled_out",
    "Kerberoast of svc_backup",
    "svc_backup: Kerberoast hash not cracked, wordlist and rules exhausted",
    CRACK_PLAN,
  ),
  note(
    "exp-2c64f9e8",
    "17:33",
    DC01,
    "ruled_out",
    "SMB relay to DC01",
    "SMB signing required: a relayed NTLM login to DC01 is refused",
    SWEEP_PLAN,
  ),
];

/** The ledger as the core computes it from plans, notes and findings (exploration.py). */
function ledger(): ExplorationPayload {
  const dead_ends: ExplorationDeadEnd[] = [];
  const buckets = new Map<string, ExplorationHostBucket>();
  const bucket = (host: string) => {
    if (!buckets.has(host)) buckets.set(host, { host, attempts: [], dead_ends: [], notes: [], findings: 0 });
    return buckets.get(host)!;
  };
  for (const row of attempts) {
    for (const target of row.targets) {
      bucket(target).attempts.push(row);
      if (!row.is_dead_end) continue;
      const dead: ExplorationDeadEnd = {
        id: `deadend:${row.plan_id}:${target}`,
        asset: target,
        kind: row.kind,
        mode: row.mode,
        outcome: row.outcome,
        reason: row.summary,
        plan_id: row.plan_id,
        at: row.at,
        source: "auto",
      };
      dead_ends.push(dead);
      bucket(target).dead_ends.push(dead);
    }
  }
  for (const row of notes) {
    bucket(row.asset).notes.push(row);
    if (row.status !== "ruled_out") continue;
    const dead: ExplorationDeadEnd = {
      id: `deadend:note:${row.id}`,
      asset: row.asset,
      kind: row.kind,
      mode: "",
      outcome: "ruled_out",
      reason: row.reason,
      plan_id: row.plan_id,
      at: row.updated_at,
      source: "note",
    };
    dead_ends.push(dead);
    bucket(row.asset).dead_ends.push(dead);
  }
  for (const finding of findings) {
    const host = buckets.get(finding.asset.split(":")[0]);
    if (host) host.findings += 1;
  }
  // hosts with a dead end first, then by the number of attempts, then by name, all descending
  const by_host = [...buckets.values()].sort(
    (a, b) =>
      Number(b.dead_ends.length > 0) - Number(a.dead_ends.length > 0) ||
      b.attempts.length - a.attempts.length ||
      (a.host < b.host ? 1 : -1),
  );
  const count = (outcome: ExplorationAttempt["outcome"]) => attempts.filter((row) => row.outcome === outcome).length;
  return {
    counts: {
      attempts: attempts.length,
      progress: count("progress"),
      confirmed: count("confirmed"),
      empty: count("empty"),
      ruled_out: count("ruled_out"),
      failed: count("failed"),
      dead_ends: dead_ends.length,
      notes: notes.length,
    },
    dead_ends,
    attempts,
    notes,
    by_host,
    storage: {
      backend: "sqlite",
      journal_mode: "wal",
      counts: {
        plans: attempts.length,
        hosts: 5,
        coverage: 14,
        findings: findings.length,
        mandates: 1,
        exploration_notes: notes.length,
        murders: 1,
      },
    },
  };
}

/** The Workspace graph's second surface: what was tried on each host, how it ended, what is ruled out. */
export const shot: Shot = {
  file: "workspace-exploration.png",
  title: "Workspace: exploration and dead-end ledger",
  caption:
    "What was tried on each host and how it ended. Ruled-out paths are kept, so a new session does not try them again.",
  view: "Workspace",
  steps: ['.graph-toolbar .graph-view-seg button:has-text("Exploration")'],
  ready: [".exploration-pane .exploration-kpis", ".exploration-pane .exp-host-card", ".exploration-pane .exp-row .badge.failed"],
  answers: { "/exploration": ledger() },
};
