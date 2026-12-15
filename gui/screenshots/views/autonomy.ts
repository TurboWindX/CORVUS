import type { AutonomyStatus, Engagement } from "../../src/api";
import { CIDR, SQL_PLAN, at, autonomy } from "../fixtures.ts";
import type { Shot } from "../shot.ts";
import { labEngagement, labEngagements } from "./scope.ts";

/** The playbooks the mandate form offers. The core lists all of its playbooks here (some fifty); these are
 *  the ones a mandate at L2 may name, which is what the form's ceiling allows. */
const playbooks: Engagement["playbooks"] = [
  { id: "network_scan", title: "Network scan", description: "Live hosts, open ports, services and versions.", action_class: "active_safe" },
  { id: "resolve", title: "Resolve computer names", description: "Ask the DC's DNS for every computer of the directory.", action_class: "active_safe" },
  { id: "web_probe", title: "Probe internal HTTP/HTTPS services", description: "Status, title, TLS certificate and headers.", action_class: "active_safe" },
  { id: "ldap_enum", title: "LDAP recon (NetExec ldap modules)", description: "Read a slice of the directory with one credential.", action_class: "auth_traverse" },
  { id: "adcs_find", title: "ADCS vulnerability enumeration", description: "Templates and CAs open to an ESC class.", action_class: "auth_traverse" },
  { id: "spider", title: "SMB share spider (Snaffler-style)", description: "List readable shares and classify the files.", action_class: "auth_traverse" },
];

const status: AutonomyStatus = {
  ...autonomy,
  mandates: [
    {
      id: "m-5d0c7e12",
      engagement_kind: "lab",
      name: "Enumeration sweep of the server VLAN",
      targets: [CIDR],
      playbooks: ["network_scan", "resolve", "web_probe", "ldap_enum", "adcs_find"],
      ceiling: "active_safe",
      max_profile: "normal",
      max_plans: 25,
      unlimited: false,
      plans_used: 7,
      plans: ["plan-6f20aafa", "plan-70c4d80d", "plan-7be110b1", "plan-7d91e3de", "plan-7f02b6fb", "plan-80a5c10c", SQL_PLAN],
      plans_left: 18,
      expires: at("20:40"),
      roe_reference: "LAB-001 / RoE v2, section 3 (automated enumeration)",
      created_by: "operator",
      created: at("16:40"),
      revoked: null,
      revoked_by: null,
      revoked_reason: "",
      state: "active",
    },
    {
      id: "m-2a9f4b06",
      engagement_kind: "lab",
      name: "Host discovery before the kickoff call",
      targets: [CIDR],
      playbooks: ["network_scan"],
      ceiling: "active_safe",
      max_profile: "careful",
      max_plans: 3,
      unlimited: false,
      plans_used: 3,
      plans: ["plan-5c1e07c0", "plan-5e88b2eb", "plan-61f3a91a"],
      plans_left: 0,
      expires: at("18:05"),
      roe_reference: "",
      created_by: "operator",
      created: at("14:05"),
      revoked: null,
      revoked_by: null,
      revoked_reason: "",
      state: "used_up",
    },
  ],
};

/** Autonomy: the four levels with L2 current and the spend against its cap. The form and the two mandates
 *  signed are further down the page than the picture reaches. */
export const shot: Shot = {
  file: "autonomy.png",
  title: "Autonomy: levels, budget and mandates",
  caption:
    "The four levels, the assistant's spend against its cap, and the signed mandates that say what may run unattended, where, and until when.",
  view: "Autonomy",
  height: 1680,
  ready: [".autonomy .level.current", ".autonomy .intel-kpis", ".autonomy .mandate-form label.check", ".autonomy article.card"],
  answers: {
    "/engagement": { ...labEngagement, playbooks },
    "/engagements": labEngagements,
    "/autonomy": status,
  },
};
