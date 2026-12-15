import type { Engagement, EngagementsPayload, ScopeConfigData, ScopeHop, VpnFileInfo } from "../../src/api";
import { ADAPTER, CIDR, DOMAIN, ENGAGEMENT, engagement, engagements, scopeConfig } from "../fixtures.ts";
import type { Shot } from "../shot.ts";

/*
 * The lab's scope as a signed-off one, for the pictures that show scope, egress, pivots and
 * mandates (scope-egress, network, network-pivots and autonomy read it from here). The server VLAN
 * of fixtures.ts stays what it is; behind it are two more in-scope segments that nothing routes
 * to from the VPN: storage behind FILE01, and backup behind a host of the storage segment.
 */
export const STORAGE_CIDR = "10.42.20.0/24";
export const BACKUP_CIDR = "10.42.30.0/24";

/** The VPN chain the gate brings up: one WireGuard hop, whose adapter is the egress adapter. */
export const hops: ScopeHop[] = [
  { name: "meridian-lab", type: "wireguard", config: "vpn/meridian-lab.conf", adapter: ADAPTER, auth: null },
];

export const vpnFiles: VpnFileInfo[] = [
  { name: "meridian-lab.conf", path: "vpn/meridian-lab.conf", size: 318, modified: "2026-12-07T08:12:41+00:00" },
];

export const labWindow = { not_before: "2026-12-07T08:00:00Z", not_after: "2026-12-18T18:00:00Z" };

export const labScope: ScopeConfigData = {
  ...scopeConfig,
  authorization: {
    purpose: "Internal Active Directory assessment of the Meridian lab range (AD CS, lateral movement)",
    authorized_by: "Lab owner, platform team",
    reference: "LAB-001 / RoE v2",
    contact: "lab-owner@meridian.example",
  },
  window: labWindow,
  egress: { adapter: ADAPTER, chain: hops },
  in_scope: { cidrs: [CIDR, STORAGE_CIDR, BACKUP_CIDR], domains: [DOMAIN, `*.${DOMAIN}`] },
  excluded: {
    cidrs: ["10.42.10.1/32", "10.42.10.250/32"],
    domains: [`vcenter.${DOMAIN}`, `ups01.${DOMAIN}`],
  },
  auth_dependency: { cidrs: [], domains: ["sso.meridian.example"] },
  third_party_infra: { cidrs: [], domains: ["*.edge-cdn.example", "meridian.helpdesk.example"] },
};

/** GET /engagement with that scope: what the rail, the header and the Network page read. */
export const labEngagement: Engagement = {
  ...engagement,
  window: labWindow,
  scope: {
    in_scope: labScope.in_scope,
    auth_dependency: labScope.auth_dependency,
    third_party_infra: labScope.third_party_infra,
    excluded: labScope.excluded,
  },
};

const chainSummary = hops.map((hop) => `${hop.name} (${hop.adapter})`).join(" -> ");

/** GET /engagements: the lab, active, beside a client engagement and a CTF that are not. */
export const labEngagements: EngagementsPayload = {
  ...engagements,
  engagements: [
    {
      name: "ctf-warmup",
      kind: "ctf",
      active: false,
      in_scope_cidrs: ["10.213.77.0/24"],
      in_scope_domains: [],
      excluded_cidrs: ["10.213.77.1/32", "10.213.77.2/32"],
      egress_mode: "adapter",
      egress_summary: "tun0",
      vpn_files: [],
      has_data: false,
    },
    {
      name: "larkspur-ext-q4",
      kind: "client",
      active: false,
      in_scope_cidrs: ["198.51.100.0/27"],
      in_scope_domains: ["*.larkspur.example"],
      excluded_cidrs: ["198.51.100.30/32"],
      egress_mode: "chain",
      egress_summary: "larkspur-vpn (tun0)",
      vpn_files: [
        { name: "larkspur-vpn.auth", path: "vpn/larkspur-vpn.auth", size: 27, modified: "2026-11-30T09:02:17+00:00" },
        { name: "larkspur-vpn.ovpn", path: "vpn/larkspur-vpn.ovpn", size: 4876, modified: "2026-11-30T09:02:03+00:00" },
      ],
      has_data: true,
    },
    {
      name: ENGAGEMENT,
      kind: "lab",
      active: true,
      in_scope_cidrs: labScope.in_scope.cidrs,
      in_scope_domains: labScope.in_scope.domains,
      excluded_cidrs: labScope.excluded.cidrs,
      egress_mode: "chain",
      egress_summary: chainSummary,
      vpn_files: vpnFiles,
      has_data: true,
    },
  ],
  detail: { config: labScope, yaml: "", vpn_files: vpnFiles, active: true },
};

/** Scope, its first section: the engagements, and what is in scope, excluded, and allowed only so far. */
export const shot: Shot = {
  file: "scope.png",
  title: "Scope: engagements and their limits",
  caption:
    "The engagements on this machine, and the active one's ranges, domains, hard exclusions, and login-only and passive-only tiers.",
  view: "Scope",
  steps: [".scope-editor details.fold > summary"],
  ready: [".eng-row.is-active.selected", ".scope-editor details.fold[open] textarea", ".scope-footer-bar"],
  answers: { "/engagement": labEngagement, "/engagements": labEngagements },
};
