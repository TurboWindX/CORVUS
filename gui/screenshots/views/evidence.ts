import type { Evidence, EvidenceRecord } from "../../src/api";
import {
  ADAPTER,
  dispatch,
  DOMAIN,
  ENGAGEMENT,
  ESC1_PLAN,
  events,
  findings,
  murder,
  MURDER,
  network,
  plans,
  SQL_PLAN,
} from "../fixtures.ts";
import type { Shot } from "../shot.ts";

/*
 * The end of the engagement's evidence log, as GET /api/evidence gives it: newest first, each
 * record with the kind and the payload the core writes for it (the appends are in
 * core/src/turboharness: playbooks/engine.py, findings.py, autonomy.py, mcp_server.py, service.py,
 * api/app.py). It tells the last minutes the other pictures show: the operator's request, the
 * crows sent out, the crow's ADCS audit approved and run, the ESC1 finding proposed and confirmed,
 * the autonomy level raised, the exploitation plan left waiting.
 *
 * Every tool call of the assistant is a record of its own, so they are many: that is the log.
 * The hashes are of the right shape and chained, and of nothing: no log was ever written.
 */

/** A record as the log holds it: the page reads less than the core sends. */
type Logged = EvidenceRecord & { engagement: string; prev: string };

/** 64 hex characters derived from a name: a stand-in for a SHA-256, not one. */
function invented(name: string): string {
  let state = 2166136261;
  for (const char of name) state = Math.imul(state ^ char.charCodeAt(0), 16777619);
  let hex = "";
  while (hex.length < 64) {
    state = Math.imul(state ^ (state >>> 15), 2246822507) + 0x9e3779b9;
    hex += (state >>> 0).toString(16).padStart(8, "0");
  }
  return hex.slice(0, 64);
}

const [esc1Plan, findPlan] = plans;
const [esc1, signing] = findings;
const [sqlCrow, webCrow] = murder.crows;

/** Who the assistant's records are signed by: the name the plans and findings of the fixtures carry. */
const RAVEN = esc1Plan.requested_by;
const OPERATOR = "operator";
const SYSTEM = "system";
const RUNNER = "runner";

const CREDENTIAL = "loot-4b7e19c2a0";
const ACCOUNT = "svc_sql";

/** One call of a harness tool by the assistant, or by a crow on its behalf. */
const tool = (name: string, ms: number, extra: { plan?: string; crow?: string } = {}) => ({
  tool: name,
  plan: extra.plan ?? null,
  error: false,
  ...(extra.crow ? { crow: extra.crow, murder: MURDER } : {}),
  ms,
});

/** [time of day, who, kind, payload], oldest first: the order they were appended in. */
const appended: [string, string, string, Record<string, unknown>][] = [
  [
    "17:29:07.318",
    RAVEN,
    "finding_proposed",
    {
      finding: signing.id,
      title: signing.title,
      severity: signing.severity,
      asset: signing.asset,
      references: [],
      evidence: signing.evidence.map(({ plan, step }) => ({ plan, step, sha256: invented(`${plan}/${step}`) })),
    },
  ],
  ["17:29:07.341", RAVEN, "assistant_tool", tool("finding_propose", 23)],
  ["17:32:04.870", OPERATOR, "assistant_thread_created", { active: "t-esc1" }],
  ["17:32:11.052", OPERATOR, "assistant_prompt", { text: String(events[0].text), length: String(events[0].text).length }],
  ["17:32:24.506", RAVEN, "assistant_tool", tool("exploration_summary", 14)],
  [
    "17:33:02.190",
    RAVEN,
    "crow_dispatched",
    {
      murder: MURDER,
      crows: murder.crows.map((crow, index) => ({
        crow: crow.id,
        name: crow.name,
        addresses: crow.addresses,
        tools: [...dispatch.tasks[index].tools].sort(),
      })),
    },
  ],
  ["17:33:02.377", RAVEN, "assistant_tool", tool("murder_dispatch", 187)],
  ["17:33:14.905", RAVEN, "assistant_tool", tool("host_details", 9, { crow: sqlCrow.id })],
  ["17:33:20.614", RAVEN, "assistant_tool", tool("host_details", 8, { crow: sqlCrow.id })],
  ["17:33:26.208", RAVEN, "assistant_tool", tool("scope_check", 4, { crow: sqlCrow.id })],
  [
    "17:33:41.733",
    findPlan.requested_by,
    "plan_created",
    {
      plan: SQL_PLAN,
      playbook: findPlan.playbook,
      kind: "certipy_find",
      requested: findPlan.requested_targets,
      allowed: findPlan.targets,
      domain: DOMAIN,
      username: ACCOUNT,
      credential_id: CREDENTIAL,
      action_class: findPlan.action_class,
      status: "pending_approval",
      scope: findPlan.scope,
    },
  ],
  ["17:33:41.829", RAVEN, "assistant_tool", tool("adcs_find", 96, { plan: SQL_PLAN, crow: sqlCrow.id })],
  ["17:33:50.402", OPERATOR, "plan_approved", { plan: SQL_PLAN }],
  [
    "17:33:50.655",
    SYSTEM,
    "step_started",
    {
      plan: SQL_PLAN,
      step: findPlan.steps[0].id,
      tool: "certipy",
      argv: [
        "certipy", "find", "-u", `${ACCOUNT}@${DOMAIN}`, "-dc-ip", findPlan.requested_targets[0],
        "-vulnerable", "-stdout", "-enabled", "-hide-admins", "-timeout", "10", "-p", "********",
      ],
      credential_id: CREDENTIAL,
      egress: { adapter: ADAPTER, addresses: network.vantage.egress?.addresses ?? [] },
      tools: { nmap: "Nmap version 7.95 ( https://nmap.org )", hashcat: "v6.2.6" },
    },
  ],
  [
    "17:34:12.940",
    RUNNER,
    "step_finished",
    {
      plan: SQL_PLAN,
      step: findPlan.steps[0].id,
      source: RUNNER,
      tool: "certipy",
      vulnerable: 1,
      templates: [{ kind: "template", name: "MeridianWebAuth", escs: ["ESC1"] }],
    },
  ],
  ["17:34:12.951", SYSTEM, "plan_finished", { plan: SQL_PLAN, status: "done" }],
  [
    "17:34:24.480",
    RAVEN,
    "crow_finished",
    {
      murder: MURDER,
      crow: sqlCrow.id,
      name: sqlCrow.name,
      runtime: "claude_cli",
      status: sqlCrow.status,
      reason: "",
      calls: sqlCrow.calls,
      plans: sqlCrow.plans,
      cost_usd: sqlCrow.cost_usd,
      cost_known: true,
      usage_estimated: false,
    },
  ],
  ["17:34:31.066", RAVEN, "assistant_tool", tool("host_details", 11, { crow: webCrow.id })],
  [
    "17:34:52.774",
    RAVEN,
    "finding_proposed",
    {
      finding: esc1.id,
      title: esc1.title,
      severity: esc1.severity,
      asset: esc1.asset,
      references: [],
      evidence: esc1.evidence.map(({ plan, step }) => ({ plan, step, sha256: invented(`${plan}/${step}`) })),
    },
  ],
  ["17:34:52.815", RAVEN, "assistant_tool", tool("finding_propose", 41)],
  ["17:34:58.239", RAVEN, "assistant_tool", tool("intel_matches", 29, { crow: webCrow.id })],
  ["17:35:12.608", OPERATOR, "finding_decided", { finding: esc1.id, status: "confirmed" }],
  ["17:35:24.191", OPERATOR, "autonomy_level", { from: 1, to: 2 }],
  [
    "17:35:38.412",
    RAVEN,
    "plan_created",
    {
      plan: ESC1_PLAN,
      playbook: esc1Plan.playbook,
      kind: "certipy_esc",
      requested: esc1Plan.requested_targets,
      allowed: esc1Plan.targets,
      domain: DOMAIN,
      username: ACCOUNT,
      credential_id: CREDENTIAL,
      ca: "meridian-CA01-CA",
      template: "MeridianWebAuth",
      authenticate: true,
      action_class: esc1Plan.action_class,
      status: esc1Plan.status,
      scope: esc1Plan.scope,
    },
  ],
  ["17:35:38.554", RAVEN, "assistant_tool", tool("adcs_exploit", 142, { plan: ESC1_PLAN })],
];

/** The log had this many records before the ones kept here. */
const EARLIER = 162;

const chained: Logged[] = [];
let prev = invented(`${ENGAGEMENT}#${EARLIER}`);
for (const [time, operator, kind, payload] of appended) {
  const seq = EARLIER + chained.length + 1;
  const hash = invented(`${prev}#${seq}#${kind}`);
  chained.push({ seq, ts: `2026-12-10T${time}+00:00`, engagement: ENGAGEMENT, operator, kind, payload, prev, hash });
  prev = hash;
}

const evidence: Evidence = {
  intact: true,
  first_bad_seq: null,
  records: [...chained].reverse(),
  open_harness_issues: [],
};

/** Evidence: the chain verified, and the newest records of the log, of every kind the last minutes wrote. */
export const shot: Shot = {
  file: "evidence.png",
  title: "Evidence: hash-chained log",
  caption:
    "Every plan, approval, step, finding, autonomy change and assistant tool call, in an append-only log whose chain is verified.",
  view: "Evidence",
  ready: [".evidence .banner.ok", ".evidence tbody tr:nth-child(13) summary"],
  answers: {
    "/evidence": evidence,
  },
};
