import type { Partition, Plan, Step } from "../../src/api";
import { CIDR, DOMAIN, at, plans, step } from "../fixtures.ts";
import type { Shot } from "../shot.ts";

const DC = "10.42.10.10";
const SQL01 = "10.42.10.12";
const SVC_SQL_PASSWORD = "loot-5c1e09a7b2"; // svc_sql's password in the depot
const WEBAPP_PASSWORD = "loot-e07b4416c9"; // the SQL login of the web application, read on WEB01
const COMPUTER = "WKS-LAB03$"; // the machine account made for the delegation

function intrusive(address: string): Partition {
  return {
    target: address,
    action: "intrusive",
    pieces: [{ network: `${address}/32`, tier: "in_scope", verdict: "allow", rule: `in_scope:${CIDR}` }],
  };
}

/** A plan of one step that wrote to the directory or to SQL Server, finished, as the core keeps it. */
function wrote(
  id: string,
  kind: "delegation" | "addcomputer" | "mssql",
  title: string,
  stepTitle: string,
  when: string,
  fields: { host?: string; tool?: string; note?: string; acting: Step["acting"]; result: Step["result"] },
): Plan {
  const host = fields.host ?? DC;
  return {
    id,
    playbook: kind,
    title,
    kind,
    action_class: "intrusive",
    transport: "execute",
    profile: "careful",
    port_range: "top",
    requested_targets: [host],
    targets: [`${host}/32`],
    scope: [intrusive(host)],
    status: "done",
    steps: [
      {
        ...step(kind, stepTitle, fields.tool ?? "impacket", "done"),
        targets_from: "plan.targets",
        acting: fields.acting,
        result: fields.result,
        started: at(when),
        finished: at(when),
      },
    ],
    note: fields.note ?? "",
    requested_by: "brain",
    decided_by: "operator",
    autonomy: "Waiting for the operator: autonomy level L2 (Supervised) does not run intrusive actions on its own.",
    created: at(when),
    decided: at(when),
    finished: at(when),
  };
}

const login = { domain: DOMAIN, username: "svc_sql", dc_ip: DC, credential_id: SVC_SQL_PASSWORD };

// ---------------------------------------------------------------------------------------------
// Still in place: a delegation attack on WEB01 half way. The machine account exists, WEB01 trusts
// it, and the ticket that uses both has not been asked for yet.
// ---------------------------------------------------------------------------------------------

const computerAdded = wrote("plan-7a90c3ac", "addcomputer", `Machine account: create ${COMPUTER} via ${DC}`, "Machine account (create)", "17:11", {
  note:
    `A machine account, ${COMPUTER}, was created in the domain and is LEFT THERE. ` +
    "Take it out when it is no longer needed: addcomputer, operation delete.",
  acting: { ...login, operation: "add", computer_name: COMPUTER, method: "SAMR" },
  result: {
    operation: "add",
    added: true,
    computer: COMPUTER,
    password_stored: true,
    left_in_domain: true,
    manual_revert: `addcomputer.py ${DOMAIN}/svc_sql:******** -dc-ip ${DC} -delete -computer-name ${COMPUTER}`,
    error: null,
  },
});

const rbcdWritten = wrote("plan-7b05d1bd", "delegation", `Delegation: rbcd via ${DC}`, "Kerberos delegation (rbcd)", "17:14", {
  note: `RBCD left open on purpose: WEB01$ trusts ${COMPUTER} until a delegation rbcd_remove plan runs.`,
  acting: { ...login, operation: "rbcd", use_ccache: false, delegate_from: COMPUTER, delegate_to: "WEB01$", keep: true },
  result: {
    operation: "rbcd",
    wrote: true,
    already: false,
    delegate_from: COMPUTER,
    delegate_to: "WEB01$",
    change_kind: "rbcd",
    change_object: "WEB01$",
    reverted: true, // the core's word for "nothing is left that was not asked for": a kept write counts
    revert_failed: false,
    left_open: true,
    manual_revert: `rbcd.py ${DOMAIN}/svc_sql:******** -delegate-to WEB01$ -delegate-from ${COMPUTER} -action remove -dc-ip ${DC}`,
  },
});

// ---------------------------------------------------------------------------------------------
// Closed: a SQL login made sysadmin, used, and taken back off by the plan that undoes it
// ---------------------------------------------------------------------------------------------

const webapp = {
  host: SQL01,
  username: "webapp",
  credential_id: WEBAPP_PASSWORD,
  port: 1433,
  domain: null,
  local_auth: true,
  kdc_host: null,
  linked_server: null,
  command: null,
  listener_ip: null,
};

const sysadminMade = wrote("plan-77e4b07b", "mssql", `SQL Server: make the login sysadmin on ${SQL01}`, "SQL Server: make the login sysadmin", "16:44", {
  host: SQL01,
  tool: "netexec",
  note:
    `Changed, and left so on purpose: the login webapp was made a sysadmin of ${SQL01}. ` +
    "Take it back off once it has been used: mssql with operation rollback, the same arguments.",
  acting: { ...webapp, operation: "privesc" },
  result: {
    operation: "privesc",
    sysadmin: true,
    db_owner: false,
    impersonations: [{ who: "webapp", grantor: "sa", grantor_is: "" }],
    changed: true,
    error: null,
    left_so: true,
  },
});

const sysadminTakenBack = wrote("plan-78a1d68d", "mssql", `SQL Server: take the sysadmin role back off on ${SQL01}`, "SQL Server: take the sysadmin role back off", "16:58", {
  host: SQL01,
  tool: "netexec",
  acting: { ...webapp, operation: "rollback" },
  result: { operation: "rollback", sysadmin: false, db_owner: false, impersonations: [], changed: true, error: null },
});

/** The plans of the other pictures, and the writes above: newest first, as GET /plans lists them. */
const history: Plan[] = [...plans, rbcdWritten, computerAdded, sysadminTakenBack, sysadminMade];

/**
 * Left open: two directory writes kept for the step that follows them, each with the way to take
 * it back, and below them (the fold is opened) a SQL Server role that a later plan already took off.
 */
export const shot: Shot = {
  file: "left-open.png",
  title: "Left open: changes still in place",
  caption:
    "Changes made to the target that have not been undone, each with its revert command, and those a later plan closed.",
  view: "Left open",
  steps: [".left-open .closed-fold > summary"],
  ready: [".left-open > .left-open-card .command", ".closed-list .left-open-card"],
  answers: { "/plans": history },
};
