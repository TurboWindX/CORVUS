import type { DirectoryBrief, HostDetail, IntelMatchesPayload, LootItem, PortRecord } from "../../src/api";
import { at, CIDR, DOMAIN, findings, HOSTS, intelMatches } from "../fixtures.ts";
import type { Shot } from "../shot.ts";

/*
 * SQL01 as the panel beside the graph shows it. The ports are the ones the graph draws for it
 * (HOSTS in fixtures.ts), found by the first sweep of the range, which took the top 1000 ports:
 * that is the gap. The account that is administrator here is the SVC_SQL of the graph.
 *
 * The panel is longer than the page: what a scan may say and this one did not (MAC, OS guesses,
 * round trip, uptime) is left out, as the core leaves it out, so that the ports are in the picture.
 */
const SQL01 = HOSTS.find((host) => host.name === "SQL01")!;
const ADDRESS = SQL01.address;
const FQDN = `${SQL01.name}.${DOMAIN}`;
const REALM = DOMAIN.toUpperCase();
const DOMAIN_SID = "S-1-5-21-3072663084-364016917-1341370565";
const SWEEP = "plan-7be110b1"; // the plan the finding of fixtures.ts quotes
const MSSQL_PLAN = "plan-7e58c2ec";

// What the service scan said of each port beyond its product: version, extra info, CPE, a script.
const SEEN: Record<number, Partial<PortRecord>> = {
  445: {
    cpe: ["cpe:/o:microsoft:windows_server_2019"],
    ostype: "Windows",
    scripts: { "smb2-security-mode": "3:1:1: Message signing enabled but not required" },
  },
  1433: {
    version: "15.00.2000.00",
    extrainfo: "RTM",
    cpe: ["cpe:/a:microsoft:sql_server:2019"],
    scripts: { "ms-sql-info": "Version: Microsoft SQL Server 2019 RTM (15.00.2000.00); Named pipe: \\\\10.42.10.12\\pipe\\sql\\query" },
  },
  3389: {
    cpe: ["cpe:/o:microsoft:windows"],
    ostype: "Windows",
    scripts: { "rdp-ntlm-info": `Target_Name: MERIDIAN; DNS_Computer_Name: ${FQDN}; Product_Version: 10.0.17763` },
  },
};

const ports: Record<string, PortRecord> = Object.fromEntries(
  SQL01.ports.map(([port, service, product]): [string, PortRecord] => [
    `${port}/tcp`,
    {
      port,
      protocol: "tcp",
      state: "open",
      reason: "syn-ack",
      service,
      product,
      method: "probed",
      confidence: 10,
      first_seen: at("17:21"),
      last_seen: at("17:24"),
      sources: [SWEEP],
      ...SEEN[port],
    },
  ]),
);
const open = Object.keys(ports);

const brief = (rid: number, name: string, type: string, tier_zero = false): DirectoryBrief => ({
  sid: `${DOMAIN_SID}-${rid}`,
  name: `${name}@${REALM}`,
  type,
  tier_zero,
  enabled: true,
});
const svcSql = brief(1108, "SVC_SQL", "user"); // the SID the graph has for it

/** One depot item as a host's panel lists it: no secret value is in it. */
function loot(id: string, kind: LootItem["kind"], account: string, realm: string, time: string, more: Partial<LootItem>): LootItem {
  return {
    id,
    kind,
    account,
    realm,
    hash_type: "",
    hashcat_mode: null,
    hash_name: "",
    label: "",
    found_on: [],
    works_on: [],
    status: "untested",
    tags: [],
    meta: {},
    note: "",
    file: null,
    cracked_as: null,
    cracked: false,
    cracked_from: [],
    shared_by: 1,
    sources: [],
    sightings: 1,
    first_seen: at(time),
    last_seen: at(time),
    ...more,
  };
}

const svcSqlPassword = loot("loot-b4f08d61c5", "password", "svc_sql", "MERIDIAN", "17:26", {
  label: "cracked from krb5tgs_rc4 hash",
  found_on: ["10.42.10.10"],
  works_on: [{ asset: ADDRESS, service: "smb", privilege: "admin", at: at("17:27"), source: "netexec" }],
  status: "valid",
  cracked_from: ["loot-1e7a93b0c4"],
  sources: [{ origin: "crack:plan-5c08aeca", tool: "hashcat", file: "", line: null, at: at("17:26"), by: "runner" }],
});

const localAdministrator = loot("loot-41c7e09b35", "hash", "Administrator", "", "17:30", {
  hash_type: "nt",
  hashcat_mode: 1000,
  hash_name: "NT hash",
  found_on: [ADDRESS],
  meta: { rid: "500", dump: "sam" },
  sources: [{ origin: "secretsdump:plan-7a31f6af", tool: "secretsdump.py", file: "", line: null, at: at("17:30"), by: "runner" }],
});

const detail: HostDetail = {
  host: {
    address: ADDRESS,
    state: "up",
    reason: "echo-reply",
    hostnames: [FQDN],
    first_seen: at("17:19"),
    last_seen: at("17:24"),
    sources: [SWEEP],
    ports,
    observations: [
      { at: at("17:19"), plan: SWEEP, step: "discovery", check: "host_discovery", state: "up", open: [] },
      { at: at("17:21"), plan: SWEEP, step: "ports", check: "port_scan", state: "up", open },
      { at: at("17:24"), plan: SWEEP, step: "services", check: "service_detection", state: "up", open },
    ],
  },
  plans: [{ id: SWEEP, title: `Network scan: ${CIDR}`, status: "done", created: at("17:18") }],
  checks: [
    { check: "host_discovery", targets: [CIDR], ports: "", profile: "careful", plan: SWEEP, step: "discovery", at: at("17:19") },
    { check: "port_scan", targets: [CIDR], ports: "top-1000", profile: "careful", plan: SWEEP, step: "ports", at: at("17:21") },
    {
      check: "service_detection",
      targets: [CIDR],
      ports: SQL01.ports.map(([port]) => port).join(","),
      profile: "careful",
      plan: SWEEP,
      step: "services",
      at: at("17:24"),
    },
    { check: "mssql", targets: [`${ADDRESS}/32`], ports: "mssql:priv", profile: "careful", plan: MSSQL_PLAN, step: "mssql", at: at("17:26") },
  ],
  gaps: [{ kind: "ports_partly_scanned", target: ADDRESS, detail: "only top-1000 scanned; other ports unknown" }],
  findings: findings.filter((finding) => finding.asset === ADDRESS || finding.asset.startsWith(`${ADDRESS}:`)),
  loot: {
    found_here: [localAdministrator],
    found_here_total: 1,
    works_here: [svcSqlPassword],
    works_here_total: 1,
  },
  directory: {
    ...brief(1105, "SQL01", "computer"),
    name: FQDN.toUpperCase(),
    os: "Windows Server 2019 Standard",
    dn: `CN=SQL01,OU=Servers,${DOMAIN.split(".").map((part) => `DC=${part}`).join(",")}`,
    description: "",
    domain_controller: false,
    laps: false,
    unconstrained_delegation: false,
    delegates_to: [],
    local_groups: {
      admin: [brief(512, "DOMAIN ADMINS", "group", true), svcSql],
      rdp: [],
      dcom: [],
      psremote: [],
    },
    local_groups_collected: { admin: true, rdp: true, dcom: true, psremote: true },
    sessions: [svcSql],
    sessions_collected: true,
    groups: [],
    held_admins: [{ sid: svcSql.sid, name: svcSql.name, loot: [svcSqlPassword.id] }],
  },
  raw: [
    {
      plan: SWEEP,
      step: "services",
      file: `raw/${SWEEP}/services.xml`,
      excerpt:
        `<host starttime="1796923260" endtime="1796923440"><status state="up" reason="echo-reply"/>` +
        `<address addr="${ADDRESS}" addrtype="ipv4"/><hostnames><hostname name="${FQDN}" type="PTR"/></hostnames>` +
        `<ports><port protocol="tcp" portid="1433"><state state="open" reason="syn-ack"/>` +
        `<service name="ms-sql-s" product="Microsoft SQL Server 2019" version="15.00.2000.00" extrainfo="RTM" method="probed" conf="10"/>` +
        `</port></ports></host>`,
    },
  ],
};

/** GET /intel/matches?host=X: the matches of fixtures.ts on that host; all of them without a host. */
function matches(url: URL): IntelMatchesPayload {
  const host = url.searchParams.get("host");
  return host ? { ...intelMatches, matches: intelMatches.matches.filter((match) => match.host === host) } : intelMatches;
}

/** The Workspace with a host selected: what is known of SQL01, beside the graph. */
export const shot: Shot = {
  file: "workspace-host.png",
  title: "Workspace: host details",
  caption:
    "A host selected on the graph: what the scans and the directory say of it, the accounts held that are administrator there, its ports, what is not covered yet, its findings and the credentials that work on it.",
  view: "Workspace",
  height: 1400,
  steps: [`.react-flow__node.host:has-text("${ADDRESS}")`],
  ready: [".node-panel table.facts", ".node-panel .panel-item.held", ".node-panel details.fold summary", ".react-flow__node.finding"],
  answers: { [`/hosts/${ADDRESS}`]: detail, "/intel/matches": matches },
};
