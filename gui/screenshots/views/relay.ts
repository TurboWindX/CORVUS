import type { CoerceRecord, Partition, RelaySession } from "../../src/api";
import { CIDR } from "../fixtures.ts";
import type { Shot } from "../shot.ts";

const LISTENER = "10.42.200.2"; // the runner's own address on wg0: where a coerced host is sent
const DC = "10.42.10.10";
const SQL01 = "10.42.10.12";
const FILE01 = "10.42.10.20";
const TRIGGER = "loot-5c1e09a7b2"; // the depot item (svc_sql's password) each coercion logs in with
const NEW_COMPUTER = "WKS-LAB07$";

/** The listening session's id: the page asks for it by name while it is up. */
export const LIVE_RELAY = "relay-7c20e4";

const second = (hhmmss: string) => `2026-12-10T${hhmmss}Z`;

function intrusive(address: string): Partition {
  return {
    target: address,
    action: "intrusive",
    pieces: [{ network: `${address}/32`, tier: "in_scope", verdict: "allow", rule: `in_scope:${CIDR}` }],
  };
}

function coercion(
  id: string,
  playbook: string,
  victim: string,
  method: CoerceRecord["method"],
  firedAt: string,
  vulnerable: string,
): CoerceRecord {
  return {
    id,
    victim,
    method,
    status: "fired",
    action_class: "intrusive",
    playbook,
    targets: [`${victim}/32`],
    scope: [intrusive(victim)],
    decided_by: "operator",
    credential_id: TRIGGER,
    fired_at: firedAt,
    note: `vulnerable: ${vulnerable}`,
  };
}

function session(
  id: string,
  scenario: RelaySession["scenario"],
  target: string,
  fields: Pick<RelaySession, "status" | "created" | "live" | "coercions" | "loot" | "changes"> & { addComputer?: string },
): RelaySession {
  const { addComputer, ...rest } = fields;
  return {
    id,
    scenario,
    playbook: `relay:${scenario}`,
    start_spec: {
      relay_target: target,
      scenario,
      listener_ip: LISTENER,
      targets: [],
      names: [],
      wpad: false,
      template: null,
      escalate_user: null,
      add_computer: addComputer ?? null,
      shadow_target: null,
      command: null,
      query: null,
      pivot_id: "",
      pivot_listen_addr: "",
      pivot_listen_port: 445,
      mitm6_domains: [],
      account: null,
      salt: null,
      timeout_s: 600,
      remove_mic: true,
    },
    action_class: "intrusive",
    listener_ip: LISTENER,
    runner_sid: id.replace("relay-", "rs-"),
    requested_target: target,
    targets: [`${target}/32`],
    scope: [intrusive(target)],
    pivot_id: "",
    pivot_listen_addr: "",
    pivot_listen_port: 0,
    pivot_listener_id: null,
    pivot_listener_removed: false,
    decided_by: "operator",
    credential_id: "",
    approved_by: "operator",
    exec_output: "",
    query_output: "",
    requested_by: "brain",
    note: "",
    ...rest,
  };
}

/**
 * Up now: FILE01's machine account, coerced to the listener and relayed to LDAP on DC01. It made a
 * computer account and let it act for FILE01 (RBCD): two directory writes, still in place. The
 * password of the new account reaches the depot when the listener is stopped.
 */
const rbcd = session(LIVE_RELAY, "ldap_rbcd", DC, {
  addComputer: NEW_COMPUTER,
  status: "listening",
  created: second("17:21:08"),
  live: { status: "listening", started: second("17:21:14"), landed: true, computer_added: true },
  coercions: [coercion("coerce-51ce7a", "relay:ldap_rbcd", FILE01, "Petitpotam", second("17:26:12"), "PetitPotam")],
  loot: [],
  changes: [
    {
      kind: "rbcd",
      object: "FILE01$",
      value: NEW_COMPUTER,
      when: second("17:26:31"),
      revert_hint: `clear msDS-AllowedToActOnBehalfOfOtherIdentity on FILE01$ (it now trusts ${NEW_COMPUTER} for S4U2Proxy)`,
      reverted: false,
    },
    {
      kind: "computer_added",
      object: NEW_COMPUTER,
      value: "",
      when: second("17:26:31"),
      revert_hint: `delete the computer account ${NEW_COMPUTER} from the directory`,
      reverted: false,
    },
  ],
});

/**
 * Stopped an hour ago: an authentication relayed to SQL01, which does not require SMB signing. The
 * page was not open while it listened, so nothing of the listener's state was kept: what it took is
 * the loot it left in the depot at the stop.
 */
const samDump = session("relay-2e91b7", "smb_dump", SQL01, {
  status: "stopped",
  created: second("16:38:52"),
  live: {},
  coercions: [coercion("coerce-0d47e1", "relay:smb_dump", FILE01, "All", second("16:41:05"), "PetitPotam, PrinterBug")],
  loot: [
    { kind: "hash", loot_id: "loot-91d4c07e3a", account: "Administrator", note: "" },
    { kind: "hash", loot_id: "loot-2ab86f105d", account: "sqladmin", note: "" },
  ],
  changes: [],
});

/** The relay sessions of the engagement, newest first, as GET /relays lists them. */
export const sessions: RelaySession[] = [rbcd, samDump];

/** Relay: a listener that is up with a relayed login that wrote to the directory, and one stopped with its loot. */
export const shot: Shot = {
  file: "relay.png",
  title: "Relay: NTLM relay listeners",
  caption:
    "A listener that is up, the coercion fired at it, and what the relayed login wrote to the directory, each with how to revert it.",
  view: "Relay",
  ready: [".relay-live.landed .badge.listening", ".coerce-form", ".plans .step.fired", ".badge.stopped", ".plans table.scope"],
  answers: { "/relays": { sessions }, [`/relay/${LIVE_RELAY}`]: rbcd },
};
