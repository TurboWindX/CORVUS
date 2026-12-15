import type { NetworkInfo, PivotSession } from "../../src/api";
import { ADAPTER, CIDR, at, network } from "../fixtures.ts";
import type { Answers, Shot } from "../shot.ts";
import { BACKUP_CIDR, STORAGE_CIDR, hops, labEngagement, labEngagements } from "./scope.ts";

/*
 * The network of the lab at the moment of the pictures, for the Network page and for the live gate
 * strip of Scope > Egress & VPN: the VPN hop is up, a pivot through FILE01 carries the storage
 * segment, and the backup segment waits for a second pivot the operator has not approved yet.
 */

const [lab] = hops;
const TUNNEL_ADDRESS = "10.42.200.2";

/** The gate's certificate, as agents are told to accept it: invented, of the right length. */
export const GATE_FINGERPRINT = "5ca1ab1e0ddba11c0ffee000decafbad5ca1ab1e0ddba11c0ffee000decafbad";

export const FILE01 = "10.42.10.20";
export const STORAGE_PIVOT = "pivot-7c21e9a4";
const BACKUP_HOST = "10.42.20.31";
// The agent is allowed to reconnect, so its command has no " -reconnect=false" at the end: with that
// (the default) the command is wider than the card at 1440 px and pushes the row past its edge.
const RECONNECT = true;
const agentArgs = `-connect ${TUNNEL_ADDRESS}:443 -accept-fingerprint ${GATE_FINGERPRINT}${RECONNECT ? "" : " -reconnect=false"}`;
const agentPath = "C:\\Windows\\Tasks\\agent.exe";

const pivotBase = {
  action_class: "intrusive",
  carrier: ADAPTER,
  listen_addr: TUNNEL_ADDRESS,
  fingerprint: GATE_FINGERPRINT,
  requested_by: "brain",
  agent_removed: false,
} as const;

export const pivots: { pivots: PivotSession[] } = {
  pivots: [
    {
      ...pivotBase,
      id: STORAGE_PIVOT,
      kind: "ligolo",
      playbook: "pivot:ligolo",
      status: "active",
      reconnect: RECONNECT,
      interface: "pivot0",
      agent_addr: FILE01,
      listen_port: 443,
      requested_cidrs: [STORAGE_CIDR],
      targets: [STORAGE_CIDR],
      excluded_cidrs: [],
      decided_by: "operator",
      approved_by: "operator",
      created: at("17:08"),
      started_at: at("17:11"),
      stopped_at: null,
      agent_info: {
        agent_id: "0a2f66c1",
        agent_name: "MERIDIAN\\svc_sql@FILE01",
        remote: `${FILE01}:49822`,
        connected_at: at("17:12"),
        rx_bytes: 3_418_204,
        tx_bytes: 912_660,
      },
      route_context: [
        "Ethernet adapter Ethernet0:   IPv4 Address 10.42.10.20   Subnet Mask 255.255.255.0   Default Gateway 10.42.10.1",
        "Ethernet adapter Ethernet1:   IPv4 Address 10.42.20.5    Subnet Mask 255.255.255.0   Default Gateway (none)",
      ].join("\n"),
      agent_path: agentPath,
      note: `Tunnel active on pivot0; traffic to ${STORAGE_CIDR} routed via ${FILE01}.`,
      agent_commands: { linux: `./agent ${agentArgs}`, windows: `.\\agent.exe ${agentArgs}` },
      cleanup_hint: `Stop any running ligolo-ng agent process and delete the agent binary at ${agentPath} on ${FILE01}.`,
    },
    {
      ...pivotBase,
      id: "pivot-b40d17f3",
      kind: "ssh",
      playbook: "pivot:ssh",
      status: "pending_approval",
      reconnect: false,
      interface: "",
      agent_addr: BACKUP_HOST,
      listen_port: 22,
      requested_cidrs: ["10.42.30.0/23"],
      targets: [BACKUP_CIDR],
      excluded_cidrs: ["10.42.31.0/24"],
      decided_by: null,
      approved_by: null,
      created: at("17:31"),
      started_at: null,
      stopped_at: null,
      agent_info: {},
      route_context: "",
      agent_path: "",
      note:
        "Waiting for the operator: pivot:ssh always requires direct operator approval (never covered by a mandate). " +
        `The host keys on this card were read by a scan that went through pivot ${STORAGE_PIVOT}: confirm the ` +
        "fingerprint against the host itself, not against this card.",
      agent_commands: {},
      cleanup_hint: `Nothing is left on ${BACKUP_HOST}: the tunnel was an SSH session (svc_backup@${BACKUP_HOST}:22), and it is closed.`,
      ssh_user: "svc_backup",
      ssh_port: 22,
      credential_id: "loot-4be19c07d2",
      via_pivot: STORAGE_PIVOT,
      // public keys and their fingerprints, invented: the text under the base64 says so
      host_keys: [
        {
          type: "ssh-ed25519",
          key: "AAAAC3NzaC1lZDI1NTE5AAAAIEV4YW1wbGVLZXlGb3JBU2NyZWVuc2hvdE9ubHkwMDAw",
          fingerprint: "SHA256:SW52ZW50ZWRGb3JTY3JlZW5zaG90c0VkMjU1MTlLZXk",
        },
        {
          type: "ecdsa-sha2-nistp256",
          key: "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEV4YW1wbGVLZXlGb3JBU2NyZWVuc2hvdE9ubHkwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw",
          fingerprint: "SHA256:SW52ZW50ZWRGb3JTY3JlZW5zaG90RWNkc2EyNTZLZXk",
        },
        {
          type: "ssh-rsa",
          key: "AAAAB3NzaC1yc2EAAAADAQABAAABAQEV4YW1wbGVLZXlGb3JBU2NyZWVuc2hvdE9ubHkwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw",
          fingerprint: "SHA256:SW52ZW50ZWRGb3JTY3JlZW5zaG90c1JzYTMwNzJLZXk",
        },
      ],
      host_key: {},
      agent_fingerprint: "",
    },
  ],
};

/** GET /network: the VPN up and carrying, the egress locked to its adapter, three in-scope ranges. */
export const labNetwork: NetworkInfo = {
  ...network,
  vantage: {
    ...network.vantage,
    tools: { nmap: "Nmap version 7.95 ( https://nmap.org )", hashcat: "v6.2.6" },
    interfaces: [
      { name: "eth0", state: "UP", addresses: ["172.30.7.3/24"] },
      { name: lab.adapter, state: "UNKNOWN", addresses: [`${TUNNEL_ADDRESS}/32`] },
      { name: "pivot0", state: "UNKNOWN", addresses: [] },
    ],
    routes: [
      { dst: CIDR, dev: lab.adapter, gateway: null },
      { dst: STORAGE_CIDR, dev: "pivot0", gateway: null },
    ],
    egress: {
      ...network.vantage.egress,
      locked: true,
      selected: ADAPTER,
      interface: ADAPTER,
      blocked_packets: 12,
      chain: [
        {
          name: lab.name,
          type: lab.type,
          adapter: lab.adapter,
          state: "connected",
          problem: "",
          remotes: ["198.51.100.44:51820/udp"],
          addresses: [`${TUNNEL_ADDRESS}/32`],
          removed_from_profile: ["DNS", "PostUp"],
          restarts: 0,
          rx_bytes: 44_871_520,
          tx_bytes: 8_930_276,
          log: ["[gate] starting, endpoint 198.51.100.44:51820/udp"],
        },
      ],
    },
  },
  overlay: {
    in_scope_reachable: [CIDR, STORAGE_CIDR],
    in_scope_no_route: [BACKUP_CIDR],
    reachable_not_in_scope: [],
  },
};

/** What every picture of this network answers with. */
export const networkAnswers: Answers = {
  "/engagement": labEngagement,
  "/engagements": labEngagements,
  "/network": labNetwork,
  "/pivots": pivots,
};

/** Network, its first section: the egress lock, the VPN chain, and scope against what is routed. */
export const shot: Shot = {
  file: "network.png",
  title: "Network: egress lock and reachability",
  caption:
    "Tool traffic locked to one adapter by a default-drop firewall, the VPN chain's state, and the scope set against what is routed.",
  view: "Network",
  ready: [".network .card.egress.sealed table.chain", ".network .overlay", ".tab-subnav-meta .badge.allow"],
  answers: networkAnswers,
};
