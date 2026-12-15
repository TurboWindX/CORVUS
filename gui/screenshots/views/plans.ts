import type { ActionClass, Mission, Partition, Plan, Step } from "../../src/api";
import { CIDR, DOMAIN, ESC1_PLAN, at, mission, plans, step } from "../fixtures.ts";
import type { Shot } from "../shot.ts";

const DC = "10.42.10.10";
const SVC_SQL_PASSWORD = "loot-5c1e09a7b2"; // the depot item the authenticated plans log in with
const PORTSCAN_PLAN = "plan-86c0d56d";

/** One address, in scope and allowed: what most plans here run against. */
function inScope(address: string, action: ActionClass): Partition {
  return {
    target: address,
    action,
    pieces: [{ network: `${address}/32`, tier: "in_scope", verdict: "allow", rule: `in_scope:${CIDR}` }],
  };
}

/** A step as it is once it ran: the command it ran, what came back, when. */
function ran(base: Step, more: Partial<Step>): Step {
  return { ...base, ...more };
}

function plan(id: string, fields: Omit<Plan, "id" | "transport" | "profile" | "port_range" | "note"> & Partial<Plan>): Plan {
  return { id, transport: "execute", profile: "careful", port_range: "top", note: "", ...fields };
}

// The /24 with the gateway cut out of it: the scope policy splits the range around the excluded address.
const sweepPieces: Partition = {
  target: CIDR,
  action: "active_safe",
  pieces: [
    { network: "10.42.10.0/32", tier: "in_scope", verdict: "allow", rule: `in_scope:${CIDR}` },
    { network: "10.42.10.1/32", tier: "excluded", verdict: "deny", rule: "excluded:10.42.10.1/32" },
    ...["10.42.10.2/31", "10.42.10.4/30", "10.42.10.8/29", "10.42.10.16/28", "10.42.10.32/27", "10.42.10.64/26", "10.42.10.128/25"].map(
      (network) => ({ network, tier: "in_scope" as const, verdict: "allow" as const, rule: `in_scope:${CIDR}` }),
    ),
  ],
};

const waitingForOperator = "Waiting for the operator: autonomy level L2 (Supervised) does not run intrusive actions on its own.";
const noMandate = "Waiting for the operator: no active mandate.";

const queue: Plan[] = [
  // waiting: the ESC1 enrollment of the other pictures, with the sentence the core writes on it
  { ...plans[0], autonomy: waitingForOperator },

  // running: every port of two hosts the first sweep took the top ports of; the operator also named
  // the gateway, which the engagement excludes, and the scope policy cut it out of the plan
  plan(PORTSCAN_PLAN, {
    playbook: "network_scan",
    title: "Network scan: 10.42.10.1, 10.42.10.15, 10.42.10.20",
    kind: "scan",
    action_class: "active_safe",
    profile: "normal",
    port_range: "all",
    requested_targets: ["10.42.10.1", "10.42.10.15", "10.42.10.20"],
    targets: ["10.42.10.15/32", "10.42.10.20/32"],
    scope: [
      {
        target: "10.42.10.1",
        action: "active_safe",
        pieces: [{ network: "10.42.10.1/32", tier: "excluded", verdict: "deny", rule: "excluded:10.42.10.1/32" }],
      },
      inScope("10.42.10.15", "active_safe"),
      inScope("10.42.10.20", "active_safe"),
    ],
    status: "running",
    steps: [
      ran(step("discovery", "Host discovery", "nmap", "done"), {
        mode: "host_discovery",
        command: `nmap -n -oX ${PORTSCAN_PLAN}-discovery.xml -T3 -sn 10.42.10.15 10.42.10.20`,
        result: { hosts_up: 2, open_ports: 0, outside_plan_dropped: 0 },
        started: at("17:34"),
        finished: at("17:34"),
      }),
      ran(step("ports", "Port scan on live hosts", "nmap", "running"), {
        mode: "port_scan",
        targets_from: "discovery.alive_hosts",
        command: `nmap -n -oX ${PORTSCAN_PLAN}-ports.xml -T3 -Pn -sS --open -p- 10.42.10.15 10.42.10.20`,
        started: at("17:34"),
      }),
      ran(step("services", "Service detection on open ports", "nmap", "pending"), {
        mode: "service_detection",
        targets_from: "ports.hosts_with_open_ports",
        ports_from: "ports.open_ports",
      }),
    ],
    requested_by: "operator",
    decided_by: "operator",
    autonomy: "", // the operator's own plan: nothing was decided for them
    created: at("17:34"),
    decided: at("17:34"),
    finished: null,
  }),

  // done: the template audit of the other pictures, with what it found. A crow's proposal never runs
  // on its own: the operator approved it.
  {
    ...plans[1],
    decided_by: "operator",
    autonomy: "",
    steps: [ran(plans[1].steps[0], { result: { vulnerable: 1 }, started: at("17:33"), finished: at("17:34") })],
  },

  // blocked: a range the engagement does not cover; nothing of it runs
  plan("plan-80b7e20e", {
    playbook: "network_scan",
    title: "Network scan: 10.42.20.0/24",
    kind: "scan",
    action_class: "active_safe",
    requested_targets: ["10.42.20.0/24"],
    targets: [],
    scope: [
      {
        target: "10.42.20.0/24",
        action: "active_safe",
        pieces: [{ network: "10.42.20.0/24", tier: "unknown", verdict: "ask", rule: "no scope entry matches" }],
      },
    ],
    status: "blocked",
    steps: [],
    note: "Nothing in the request is allowed by the scope policy.",
    requested_by: "brain",
    decided_by: null,
    autonomy: "",
    created: at("17:31"),
    decided: null,
    finished: null,
  }),

  // done: service-account hashes, now in the depot
  plan("plan-7f3a18f1", {
    playbook: "kerberoast",
    title: `Kerberoast: ${DOMAIN} via ${DC}`,
    kind: "kerberoast",
    action_class: "intrusive",
    requested_targets: [DC],
    targets: [`${DC}/32`],
    scope: [inScope(DC, "intrusive")],
    status: "done",
    steps: [
      ran(step("roast", "Kerberoast (SPN-ticket roasting)", "netexec", "done"), {
        targets_from: "plan.targets",
        command: `nxc ldap ${DC} -u svc_sql -d ${DOMAIN} -p ******** --kdcHost ${DC} --kerberoasting /dev/stdout`,
        result: { hashes: 2, accounts: ["svc_backup", "svc_web"] },
        started: at("17:28"),
        finished: at("17:28"),
      }),
    ],
    requested_by: "brain",
    decided_by: "operator",
    autonomy: waitingForOperator,
    created: at("17:27"),
    decided: at("17:28"),
    finished: at("17:28"),
  }),

  // done: the directory, collected and loaded
  plan("plan-7d51c4dc", {
    playbook: "collection",
    title: `SharpHound collection: ${DOMAIN} via ${DC}`,
    kind: "collect",
    action_class: "active_safe",
    requested_targets: [DC],
    targets: [`${DC}/32`],
    scope: [inScope(DC, "active_safe")],
    status: "done",
    steps: [
      ran(step("collect", "SharpHound collection", "sharphound", "done"), {
        targets_from: "plan.targets",
        collect: {
          domain: DOMAIN,
          username: "svc_sql",
          credential_id: SVC_SQL_PASSWORD,
          nameserver: DC,
          methods: ["Default"],
          auth_method: "auto",
          domain_controller: null,
          global_catalog: null,
          dns_tcp: false,
          use_ldaps: false,
          ldap_channel_binding: false,
          output_prefix: null,
        },
        result: { objects: { users: 37, groups: 58, computers: 5, gpos: 4, ous: 6, containers: 21, domains: 1 }, total: 132 },
        started: at("17:22"),
        finished: at("17:24"),
      }),
    ],
    requested_by: "brain",
    decided_by: "operator",
    autonomy: noMandate,
    created: at("17:22"),
    decided: at("17:22"),
    finished: at("17:24"),
  }),

  // done: the first sweep of the range, the excluded gateway trimmed out of it
  plan("plan-7be110b1", {
    playbook: "network_scan",
    title: `Network scan: ${CIDR}`,
    kind: "scan",
    action_class: "active_safe",
    requested_targets: [CIDR],
    targets: sweepPieces.pieces.filter((piece) => piece.verdict === "allow").map((piece) => piece.network),
    scope: [sweepPieces],
    status: "done",
    steps: [
      ran(step("discovery", "Host discovery", "nmap", "done"), {
        mode: "host_discovery",
        result: { hosts_up: 5, open_ports: 0, outside_plan_dropped: 0 },
        started: at("17:18"),
        finished: at("17:19"),
      }),
      ran(step("ports", "Port scan on live hosts", "nmap", "done"), {
        mode: "port_scan",
        targets_from: "discovery.alive_hosts",
        result: { hosts_up: 5, open_ports: 42, outside_plan_dropped: 0 },
        started: at("17:19"),
        finished: at("17:21"),
      }),
      ran(step("services", "Service detection on open ports", "nmap", "done"), {
        mode: "service_detection",
        targets_from: "ports.hosts_with_open_ports",
        ports_from: "ports.open_ports",
        result: { hosts_up: 5, open_ports: 42, outside_plan_dropped: 0 },
        started: at("17:21"),
        finished: at("17:24"),
      }),
    ],
    requested_by: "operator",
    decided_by: "operator",
    autonomy: "",
    created: at("17:18"),
    decided: at("17:18"),
    finished: at("17:24"),
  }),
];

const missionNow: Mission = { ...mission, waiting: [ESC1_PLAN], running: [PORTSCAN_PLAN] };

/** Plans: the approval queue and what ran before it, newest first, each with its scope and steps. */
export const shot: Shot = {
  file: "plans.png",
  title: "Plans: approval queue and history",
  caption:
    "Every plan with the addresses it will run against, what the scope policy trimmed, and each step's command and result.",
  view: "Plans",
  height: 1478,
  ready: [".plans .card .decide .approve", ".plans .badge.running", ".plans .badge.blocked", ".plans .step.done"],
  answers: { "/plans": queue, "/mission": missionNow },
};
