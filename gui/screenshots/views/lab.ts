import type {
  LabAnsibleItem,
  LabBuild,
  LabCheck,
  LabConfig,
  LabDeployStatus,
  LabLayout,
  LabLogEntry,
  LabMachine,
  LabRange,
  LabRanges,
  LabSnapshots,
  LabTemplates,
} from "../../src/api";
import { DOMAIN, HOSTS } from "../fixtures.ts";
import type { Answers, Shot } from "../shot.ts";

/*
 * The Ludus range the engagement's hosts live on: range "meridian", number 42, so that VLAN 10 is
 * 10.42.10.0/24 (Ludus numbers a range's network 10.<range number>.<vlan>.<last octet>). The five
 * machines of fixtures.ts are on it, with a Kali box that is switched off: the work is done from
 * CORVUS, and a VM that is off answers no sweep, so the engagement knows five live hosts.
 */
export const RANGE_ID = "meridian";
const RANGE_NUMBER = 42;
const WINDOWS = "win2019-server-x64-template";
const KALI = "kali-x64-desktop-template";
const ROUTER = "debian-11-x64-server-template";

/** 2026-12-10T17:36:00Z, the fixtures' moment, in the seconds Ludus and the core count in. */
const NOW_S = 1796924160;
const minutesAgo = (minutes: number) => NOW_S - minutes * 60;

interface Machine {
  /** vm_name in the config, after `{{ range_id }}-`. */
  short: string;
  hostname: string;
  template: string;
  os: "windows" | "kali";
  vlan: number;
  octet: number;
  cpus: number;
  ram_gb: number;
  role: string;
  roles: string[];
  proxmoxID: number;
  on: boolean;
  system: string;
}

const octetOf = (name: string) => Number(HOSTS.find((host) => host.name === name)!.address.split(".")[3]);

function windows(name: string, cpus: number, ram_gb: number, role: string, roles: string[], proxmoxID: number): Machine {
  return {
    short: name.toLowerCase(),
    hostname: name,
    template: WINDOWS,
    os: "windows",
    vlan: 10,
    octet: octetOf(name),
    cpus,
    ram_gb,
    role,
    roles,
    proxmoxID,
    on: true,
    system: "Microsoft Windows Server 2019 Standard",
  };
}

const MACHINES: Machine[] = [
  windows("DC01", 4, 8, "primary-dc", ["meridian_lab.ad_content"], 421),
  windows("CA01", 2, 6, "member", ["badsectorlabs.ludus_adcs"], 422),
  windows("SQL01", 4, 8, "member", ["badsectorlabs.ludus_mssql", "meridian_lab.sql_service_account"], 423),
  windows("WEB01", 2, 6, "member", ["meridian_lab.tomcat", "meridian_lab.nginx_front"], 424),
  windows("FILE01", 2, 4, "member", ["meridian_lab.file_shares"], 425),
  {
    short: "kali",
    hostname: "kali",
    template: KALI,
    os: "kali",
    vlan: 10,
    octet: 99,
    cpus: 4,
    ram_gb: 8,
    role: "",
    roles: [],
    proxmoxID: 426,
    on: false,
    system: "Kali GNU/Linux Rolling",
  },
];

const vmName = (machine: Machine) => `${RANGE_ID}-${machine.short}`;
const address = (machine: Machine) => `10.${RANGE_NUMBER}.${machine.vlan}.${machine.octet}`;
const ROUTER_NAME = `${RANGE_ID}-router-debian11-x64`;

/** The range config as Ludus holds it: the text the Build section edits. */
const config = [
  "ludus:",
  ...MACHINES.flatMap((machine) => [
    `  - vm_name: "{{ range_id }}-${machine.short}"`,
    `    hostname: "${machine.hostname}"`,
    `    template: ${machine.template}`,
    `    vlan: ${machine.vlan}`,
    `    ip_last_octet: ${machine.octet}`,
    `    ram_gb: ${machine.ram_gb}`,
    `    cpus: ${machine.cpus}`,
    ...(machine.os === "windows"
      ? ["    windows:", "      sysprep: true", "    domain:", `      fqdn: ${DOMAIN}`, `      role: ${machine.role}`]
      : ["    linux: true", "    testing:", "      snapshot: false", "      block_internet: false"]),
    ...(machine.roles.length ? ["    roles:", ...machine.roles.map((role) => `      - ${role}`)] : []),
  ]),
  "",
  "router:",
  '  vm_name: "{{ range_id }}-router-debian11-x64"',
  '  hostname: "{{ range_id }}-router"',
  `  template: ${ROUTER}`,
  "  ram_gb: 2",
  "  cpus: 2",
  "",
  "network:",
  "  inter_vlan_default: REJECT",
  "  external_default: ACCEPT",
  "",
].join("\n");

function drawn(machine: Machine): LabMachine {
  return {
    name: vmName(machine),
    hostname: machine.hostname,
    template: machine.template,
    built: true,
    os: machine.os,
    vlan: machine.vlan,
    ip: address(machine),
    cpus: machine.cpus,
    ram_gb: machine.ram_gb,
    ram_min_gb: null,
    domain: machine.role ? { fqdn: DOMAIN, role: machine.role } : null,
    roles: machine.roles,
  };
}

const vlans = [...new Set(MACHINES.map((machine) => machine.vlan))].sort((a, b) => a - b);

const layout: LabLayout = {
  router: {
    name: ROUTER_NAME,
    hostname: `${RANGE_ID}-router`,
    template: ROUTER,
    built: true,
    cpus: 2,
    ram_gb: 2,
    ram_min_gb: null,
    roles: [],
  },
  vlans: vlans.map((vlan) => ({ vlan, vms: MACHINES.filter((machine) => machine.vlan === vlan).map(drawn) })),
  inter_vlan: "REJECT",
  external: "ACCEPT",
  rules: [],
};

const templates: LabTemplates["templates"] = [
  { name: ROUTER, built: true, status: "built" },
  { name: "debian-12-x64-server-template", built: true, status: "built" },
  { name: KALI, built: true, status: "built" },
  { name: WINDOWS, built: true, status: "built" },
  { name: "win2022-server-x64-template", built: true, status: "built" },
  { name: "win11-22h2-x64-enterprise-template", built: false, status: "not built" },
];

const check: LabCheck = {
  vms: MACHINES.length,
  ram_gb: MACHINES.reduce((sum, machine) => sum + machine.ram_gb, 0),
  cpus: MACHINES.reduce((sum, machine) => sum + machine.cpus, 0),
  templates: [WINDOWS, KALI].map((name) => ({ name, built: true, known: true })),
  layout,
};

const labConfig: LabConfig = {
  base_url: "https://10.77.0.5:8080",
  user_id: "",
  // of the right shape (the SHA-256 of a certificate, in hex) and of no certificate
  cert_sha256: "5c1e9a40d7b2f3865c1e9a40d7b2f3865c1e9a40d7b2f3865c1e9a40d7b2f386",
  range_id: RANGE_ID,
  has_api_key: true,
};

const range: LabRange = {
  range_id: RANGE_ID,
  name: "Meridian AD lab",
  state: "SUCCESS",
  number: RANGE_NUMBER,
  testing: false,
  allowed_ips: [],
  allowed_domains: [],
  vms: [
    {
      name: ROUTER_NAME,
      ip: `10.${RANGE_NUMBER}.10.254`,
      os: "Debian GNU/Linux 11 (bullseye)",
      poweredOn: true,
      proxmoxID: 420,
      router: true,
    },
    ...MACHINES.map((machine) => ({
      name: vmName(machine),
      // a VM that is off reports no address and no system
      ip: machine.on ? address(machine) : null,
      os: machine.on ? machine.system : null,
      poweredOn: machine.on,
      proxmoxID: machine.proxmoxID,
      router: false,
    })),
  ],
};

const ranges: LabRanges = {
  ranges: [
    {
      range_id: RANGE_ID,
      name: range.name,
      state: range.state,
      number: RANGE_NUMBER,
      vm_count: range.vms.length,
      testing: false,
      engagement: `lab-${RANGE_ID}`,
    },
    {
      range_id: "exch2019",
      name: "Exchange 2019 replica",
      state: "NEVER DEPLOYED",
      number: 43,
      vm_count: 0,
      testing: false,
      engagement: "lab-exch2019",
    },
  ],
  selected: RANGE_ID,
  unusable: 0,
};

/** One snapshot name on several VMs: Ludus lists a row for each VM that has it. */
function snapshot(name: string, description: string, time: number, ram: boolean, vms: LabRange["vms"]): LabSnapshots["snapshots"] {
  return vms.map((vm) => ({ name, vmid: vm.proxmoxID, vmname: vm.name, description, time, ram }));
}

const snapshots: LabSnapshots = {
  snapshots: [
    ...snapshot("clean", "As deployed, before any test", minutesAgo(32 * 60 + 24), false, range.vms),
    ...snapshot(
      "pre-esc1",
      "Before the certificate enrollment on CA01",
      minutesAgo(5),
      true,
      range.vms.filter((vm) => /-(dc01|ca01)$/.test(vm.name)),
    ),
  ],
};

const recap = (host: string, ok: number, changed: number, skipped: number) =>
  `${host.padEnd(26)} : ok=${String(ok).padEnd(4)} changed=${String(changed).padEnd(4)} unreachable=0    failed=0    ` +
  `skipped=${String(skipped).padEnd(4)} rescued=0    ignored=0`;
const stars = (title: string) => `${title} ${"*".repeat(Math.max(3, 79 - title.length))}`;

/** The end of the last deploy's log, as Ansible wrote it. */
const deployLog = [
  stars("TASK [badsectorlabs.ludus_mssql : Enable the TCP/IP protocol on 1433]"),
  `changed: [${RANGE_ID}-sql01]`,
  "",
  stars("TASK [meridian_lab.sql_service_account : Register the SPN of svc_sql]"),
  `changed: [${RANGE_ID}-sql01]`,
  "",
  stars("TASK [badsectorlabs.ludus_adcs : Install the certificate templates]"),
  `changed: [${RANGE_ID}-ca01]`,
  "",
  stars("TASK [meridian_lab.tomcat : Start the Tomcat service]"),
  `changed: [${RANGE_ID}-web01]`,
  "",
  stars("TASK [meridian_lab.file_shares : Create the shares]"),
  `changed: [${RANGE_ID}-file01]`,
  "",
  stars("PLAY RECAP"),
  recap("localhost", 9, 2, 4),
  recap(`${RANGE_ID}-ca01`, 61, 24, 12),
  recap(`${RANGE_ID}-dc01`, 74, 31, 9),
  recap(`${RANGE_ID}-file01`, 48, 17, 12),
  recap(`${RANGE_ID}-kali`, 22, 6, 15),
  recap(ROUTER_NAME, 37, 14, 6),
  recap(`${RANGE_ID}-sql01`, 66, 28, 11),
  recap(`${RANGE_ID}-web01`, 57, 22, 12),
  "",
].join("\n");

const build: LabBuild = {
  range_id: RANGE_ID,
  config,
  check,
  templates,
  blueprints: [
    { id: "meridian-ad", name: "Meridian AD lab", description: "One domain, a CA, SQL, web and file servers" },
    { id: "exchange-2019", name: "Exchange 2019 on a domain", description: "One DC, one Exchange server" },
  ],
  deploy: {
    range_id: RANGE_ID,
    started: minutesAgo(33 * 60 + 15),
    ended: minutesAgo(32 * 60 + 25),
    state: "SUCCESS",
    snapshot: "clean",
    snapshot_state: "taken",
    error: "",
    partial: false,
  },
  tags: ["custom-choco", "custom-groups", "dns-rewrites", "network", "share", "sysprep", "user-defined-roles", "vm-deploy"],
};

/** GET /lab/deploy?cursor=N: the log from the cursor on, which is all of it once and nothing after. */
function deploy(url: URL): LabDeployStatus {
  const first = (url.searchParams.get("cursor") ?? "0") === "0";
  return {
    range_id: RANGE_ID,
    state: range.state,
    vms: range.vms.length,
    deploy: build.deploy,
    log: first ? deployLog : "",
    cursor: deployLog.length,
  };
}

/** GET /lab/templates?cursor=N: no template is being built, so there is no build log to follow. */
function templatesStatus(url: URL): LabTemplates {
  return { templates, building: [], log: "", cursor: Number(url.searchParams.get("cursor") ?? "0") };
}

const ansible: { items: LabAnsibleItem[] } = {
  items: [
    { name: "badsectorlabs.ludus_adcs", version: "1.4.2", type: "role", global: true },
    { name: "badsectorlabs.ludus_mssql", version: "1.2.0", type: "role", global: true },
    { name: "meridian_lab.ad_content", version: "0.3.1", type: "role", global: false },
    { name: "meridian_lab.sql_service_account", version: "0.1.0", type: "role", global: false },
    { name: "meridian_lab.tomcat", version: "0.2.0", type: "role", global: false },
    { name: "meridian_lab.nginx_front", version: "0.1.2", type: "role", global: false },
    { name: "meridian_lab.file_shares", version: "0.2.4", type: "role", global: false },
    { name: "ansible.windows", version: "2.5.0", type: "collection", global: true },
  ],
};

const history: { history: LabLogEntry[] } = {
  history: [
    { id: "k3v9x1m2q7w4z8t", status: "success", start: "2026-12-09T08:21:14.402Z", end: "2026-12-09T09:10:52.117Z" },
    { id: "b7r2c5n8y1d6h4s", status: "error", start: "2026-12-09T07:48:03.951Z", end: "2026-12-09T07:55:40.288Z" },
  ],
};

/** What the Lab page asks for, in every section of it. */
export const labAnswers: Answers = {
  "/lab/config": labConfig,
  "/lab/ranges": ranges,
  "/lab/range": range,
  "/lab/snapshots": snapshots,
  "/lab/build": build,
  "/lab/deploy": deploy,
  "/lab/templates": templatesStatus,
  "/lab/ansible": ansible,
  "/lab/logs/history": history,
};

/** Lab, Range section: the deployed range drawn from its config, with each VM as Ludus has it. */
export const shot: Shot = {
  file: "lab.png",
  title: "Lab: Ludus ranges",
  caption:
    "A deployed Ludus range drawn from its config: the router, the VLAN, and each VM's template, size, address, domain role and power state.",
  view: "Lab",
  ready: [".lab-map .lab-map-router .lab-vm", ".lab-map-vlans .lab-vm-power", ".lab-nav-state .badge.allow"],
  answers: labAnswers,
};
