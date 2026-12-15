/*
 * What the core answers in the README screenshots: one invented lab engagement ("meridian-lab",
 * 10.42.10.0/24), served to the GUI by capture.mjs in place of a running stack. Nothing here is
 * from a real network. This file is what every picture shares; what one page alone asks for is
 * beside its picture, in views/.
 *
 * Every answer is typed against the GUI's own API types, and this folder is part of the
 * TypeScript project: when an endpoint's shape changes, `npm run build` fails here until the
 * fixture follows. Types are imported as types only, so Node runs this file as it is.
 */
import type {
  AssistantEvent,
  AssistantState,
  AuthState,
  AutonomyStatus,
  BudgetStatus,
  CrowRole,
  Engagement,
  EngagementsPayload,
  Finding,
  GraphData,
  GraphNode,
  IntelMatchesPayload,
  IntelStatus,
  LocalLLMStatus,
  Mission,
  ModelChoice,
  MurderStatus,
  NetworkInfo,
  PivotSession,
  Plan,
  ProviderInfo,
  RelaySession,
  ScopeConfigData,
  Step,
} from "../src/api";
import type { ModelList } from "../src/api.generated";
import type { HostLLMState } from "../src/localModels";
import type { McpTokenState } from "../src/mcpClient";
import type { Answers } from "./shot.ts";

/** The moment the screenshots are taken at: the page's clock starts from it. */
export const NOW = "2026-12-10T17:36:00Z";
export const at = (hhmm: string) => `2026-12-10T${hhmm}:00Z`;

export const ENGAGEMENT = "meridian-lab";
export const CIDR = "10.42.10.0/24";
export const DOMAIN = "meridian.local";
export const ADAPTER = "wg0";
/** The domain controller: the address an ADCS plan is checked against. */
export const DC = "10.42.10.10";
export const CA_NAME = "meridian-CA01-CA";
/** The name the core records for the assistant, on its plans, findings and evidence. */
export const ASSISTANT = "brain";
/** The crow that read the certificate templates. */
export const ADCS_CROW = "enum-adcs";
export const ESC1_PLAN = "plan-84a2f14f";
export const SQL_PLAN = "plan-81d3c91c";
export const MURDER = "murder-4f91a2";
export const CVE = "CVE-2025-24813";

// ---------------------------------------------------------------------------------------------
// Session, engagement, network
// ---------------------------------------------------------------------------------------------

export const auth: AuthState = { setup_required: false, authenticated: true };

export const engagement: Engagement = {
  name: ENGAGEMENT,
  kind: "lab",
  autonomy_level: 2,
  playbooks: [],
  window: { not_before: null, not_after: null },
  kill_switch: false,
  scope: {
    in_scope: { cidrs: [CIDR], domains: [DOMAIN] },
    excluded: { cidrs: ["10.42.10.1/32"], domains: [] },
  },
};

export const scopeConfig: ScopeConfigData = {
  engagement: ENGAGEMENT,
  kind: "lab",
  authorization: {
    purpose: "Internal Active Directory lab",
    authorized_by: "Lab owner",
    reference: "LAB-001",
    contact: "",
  },
  window: { not_before: null, not_after: null },
  egress: { adapter: ADAPTER, chain: [] },
  in_scope: { cidrs: [CIDR], domains: [DOMAIN] },
  excluded: { cidrs: ["10.42.10.1/32"], domains: [] },
  auth_dependency: { cidrs: [], domains: [] },
  third_party_infra: { cidrs: [], domains: [] },
};

export const engagements: EngagementsPayload = {
  active: ENGAGEMENT,
  multi: true,
  writable: true,
  locked_reason: "",
  engagements: [
    {
      name: ENGAGEMENT,
      kind: "lab",
      active: true,
      in_scope_cidrs: [CIDR],
      in_scope_domains: [DOMAIN],
      excluded_cidrs: ["10.42.10.1/32"],
      egress_mode: "adapter",
      egress_summary: ADAPTER,
      vpn_files: [],
      has_data: true,
    },
  ],
  detail: { config: scopeConfig, yaml: "", vpn_files: [], active: true },
};

export const network: NetworkInfo = {
  vantage: {
    id: "runner",
    kind: "container",
    reachable: true,
    interfaces: [{ name: ADAPTER, state: "up", addresses: ["10.42.200.2/32"] }],
    routes: [{ dst: CIDR, dev: ADAPTER, gateway: null }],
    running_jobs: 0,
    egress: {
      locked: true,
      selected: ADAPTER,
      interface: ADAPTER,
      addresses: ["10.42.200.2/32"],
      blocked_packets: 0,
      checked: at("17:35"),
      chain: [],
    },
  },
  egress: { adapter: ADAPTER, problem: null },
  default_route: false,
  overlay: { in_scope_reachable: [CIDR], in_scope_no_route: [], reachable_not_in_scope: [] },
  kill_switch: false,
};

export const pivots: { pivots: PivotSession[] } = { pivots: [] };
export const relays: { sessions: RelaySession[] } = { sessions: [] };

// ---------------------------------------------------------------------------------------------
// Plans, findings, advisories
// ---------------------------------------------------------------------------------------------

export function step(id: string, title: string, tool: string, status: Step["status"]): Step {
  return {
    id,
    title,
    tool,
    mode: null,
    targets_from: "plan",
    ports_from: null,
    status,
    request: null,
    collect: null,
    recon: null,
    acting: null,
    command: null,
    output_file: null,
    outputs: {},
    result: {},
    error: null,
    started: null,
    finished: null,
  };
}

export const plans: Plan[] = [
  {
    id: ESC1_PLAN,
    playbook: "adcs_exploit",
    title: `ADCS exploit: MeridianWebAuth via ${CA_NAME} (${DOMAIN})`,
    kind: "certipy_esc",
    action_class: "intrusive",
    transport: "execute",
    profile: "careful",
    port_range: "top",
    // The policy target of an ADCS plan is the domain controller it authenticates to.
    requested_targets: [DC],
    targets: [`${DC}/32`],
    scope: [
      {
        target: DC,
        action: "intrusive",
        pieces: [{ network: `${DC}/32`, tier: "in_scope", verdict: "allow", rule: `in_scope:${CIDR}` }],
      },
    ],
    status: "pending_approval",
    steps: [step("adcs_esc", "ADCS exploit: req MeridianWebAuth + auth", "certipy", "pending")],
    note: "",
    requested_by: ASSISTANT,
    decided_by: null,
    autonomy: "Waiting for the operator: autonomy level L2 (Supervised) does not run intrusive actions on its own.",
    created: at("17:35"),
    decided: null,
    finished: null,
  },
  {
    id: SQL_PLAN,
    playbook: "adcs_find",
    title: `ADCS find: ${DOMAIN} via ${DC}`,
    kind: "certipy_find",
    action_class: "auth_traverse",
    transport: "execute",
    profile: "normal",
    port_range: "top",
    requested_targets: [DC],
    targets: [`${DC}/32`],
    scope: [
      {
        target: DC,
        action: "auth_traverse",
        pieces: [{ network: `${DC}/32`, tier: "in_scope", verdict: "allow", rule: `in_scope:${CIDR}` }],
      },
    ],
    status: "done",
    steps: [step("find", "ADCS vulnerability enumeration", "certipy", "done")],
    note: "",
    // A crow's proposal never runs on its own: the operator approved it.
    requested_by: `crow:${ADCS_CROW}`,
    decided_by: "operator",
    autonomy: "",
    created: at("17:33"),
    decided: at("17:33"),
    finished: at("17:34"),
  },
];

export const findings: Finding[] = [
  {
    id: "finding-3c71c731",
    title: "ADCS ESC1: MeridianWebAuth",
    severity: "critical",
    asset: "10.42.10.11",
    description:
      "Template MeridianWebAuth lets Domain Users supply the subject (ENROLLEE_SUPPLIES_SUBJECT) with client authentication.",
    evidence: [
      { plan: SQL_PLAN, step: "find", quote: "[!] Vulnerabilities\n  ESC1 : 'MERIDIAN.LOCAL\\\\Domain Users' can enroll", sha256: "" },
    ],
    references: [],
    status: "confirmed",
    handling: "open",
    retests: [],
    proposed_by: ASSISTANT,
    decided_by: "operator",
    created: at("17:34"),
    decided: at("17:35"),
  },
  {
    id: "finding-9a02a092",
    title: "SMB signing disabled",
    severity: "medium",
    asset: "10.42.10.12:445/tcp",
    description: "SQL01 does not require SMB signing: an NTLM authentication can be relayed to it.",
    evidence: [{ plan: "plan-7be110b1", step: "smb", quote: "signing:False", sha256: "" }],
    references: [],
    status: "proposed",
    handling: "open",
    retests: [],
    proposed_by: ASSISTANT,
    decided_by: null,
    created: at("17:29"),
    decided: null,
  },
];

export const intelStatus: IntelStatus = {
  total_advisories: 1483,
  kev_count: 1483,
  epss_enriched: 1483,
  feeds: {
    kev: { name: "CISA KEV", status: "ok", count: 1483, last_synced: at("16:02"), error: null },
    epss: { name: "FIRST EPSS", status: "ok", count: 1483, last_synced: at("16:02"), error: null },
  },
  matches_summary: { total: 1, visible: 1, kev: 1, exact_version: 1, unreviewed_high_signal: 1, dismissed: 0 },
};

export const intelMatches: IntelMatchesPayload = {
  summary: { total: 1, visible: 1, kev: 1, exact_version: 1, unreviewed_high_signal: 1, dismissed: 0 },
  matches: [
    {
      id: "m-web01-8080",
      cve_id: CVE,
      host: "10.42.10.15",
      asset: "10.42.10.15:8080/tcp",
      port: "8080/tcp",
      service: "http",
      detected: "Apache Tomcat 10.1.34",
      confidence: "exact_version",
      reason: "version 10.1.34 is below the fixed 10.1.35",
      vendor: "Apache",
      product: "Tomcat",
      title: "Apache Tomcat Path Equivalence Vulnerability",
      description: "Path equivalence in the partial PUT handling of Apache Tomcat.",
      required_action: "Apply mitigations per vendor instructions.",
      date_added: "2025-04-01",
      due_date: "2025-04-22",
      known_ransomware: "Unknown",
      kev: true,
      epss: 0.93,
      epss_percentile: 0.998,
      cvss: 9.8,
      fixed_version: "10.1.35",
      references: [],
      triage: "unreviewed",
      triage_note: "",
      triage_updated_at: null,
    },
  ],
};

// ---------------------------------------------------------------------------------------------
// Mission and the graph
// ---------------------------------------------------------------------------------------------

export const mission: Mission = {
  ready: true,
  verdict: "covered",
  setup: {
    ok: true,
    ready: true,
    checks: [
      { label: "Scope loaded", ok: true },
      { label: "Egress locked to wg0", ok: true },
      { label: "Runner reachable", ok: true },
      { label: "Engagement window open", ok: true },
    ],
    summary: "All controls locked and ready",
    fix: null,
  },
  discovery: { swept: 254, total: 254, live: 5, line: `5 live hosts across ${CIDR}` },
  hosts: [
    { address: "10.42.10.10", state: "enumerated", open_ports: 14, services_unknown: 0, attempts: [], attempt_count: 3 },
    { address: "10.42.10.11", state: "enumerated", open_ports: 8, services_unknown: 0, attempts: [], attempt_count: 2 },
    { address: "10.42.10.12", state: "enumerated", open_ports: 9, services_unknown: 0, attempts: [], attempt_count: 2 },
    { address: "10.42.10.15", state: "scanned", open_ports: 6, services_unknown: 0, attempts: [], attempt_count: 1 },
    { address: "10.42.10.20", state: "scanned", open_ports: 5, services_unknown: 0, attempts: [], attempt_count: 1 },
  ],
  suggestions: [
    {
      kind: "view",
      label: `Approve ADCS ESC1 plan (${ESC1_PLAN})`,
      hint: "Intrusive · CA01",
      view: "Plans",
    },
    { kind: "view", label: "Review 1 KEV advisory match", hint: "WEB01 :8080", view: "Advisories" },
  ],
  directory: { loaded: true, matched: 5 },
  objective: {
    goal: "domain_admin",
    reached: false,
    line: "In progress — ESC1 path on CA01 awaits operator approval",
    domains: [{ domain: DOMAIN, domain_admin: false, how: [] }],
  },
  findings: { proposed: 1, confirmed: 1 },
  unidentified_services: 0,
  waiting: [ESC1_PLAN],
  running: [],
  harness_issues: 0,
  chips: [
    { label: "Summarize attack paths", text: "Summarize the attack paths found so far and what each one needs." },
    { label: "Dispatch SMB/Web crows", text: "Dispatch crows to check SMB shares on FILE01 and the web apps on WEB01." },
  ],
};

export interface HostSpec {
  address: string;
  name: string;
  dc?: boolean;
  loot?: number;
  /** port, nmap service name, product */
  ports: [number, string, string][];
}

export const HOSTS: HostSpec[] = [
  {
    address: "10.42.10.10",
    name: "DC01",
    dc: true,
    loot: 2,
    ports: [
      [88, "kerberos-sec", "Microsoft Windows Kerberos"],
      [389, "ldap", "Microsoft Windows Active Directory LDAP"],
      [445, "microsoft-ds", "Windows Server 2019"],
      [5985, "http", "Microsoft HTTPAPI httpd 2.0"],
      [49664, "msrpc", "Microsoft Windows RPC"],
    ],
  },
  {
    address: "10.42.10.11",
    name: "CA01",
    loot: 1,
    ports: [
      [80, "http", "Microsoft IIS httpd 10.0"],
      [445, "microsoft-ds", "Windows Server 2019"],
    ],
  },
  {
    address: "10.42.10.12",
    name: "SQL01",
    loot: 2,
    ports: [
      [445, "microsoft-ds", "Windows Server 2019"],
      [1433, "ms-sql-s", "Microsoft SQL Server 2019"],
      [3389, "ms-wbt-server", "Microsoft Terminal Services"],
    ],
  },
  {
    address: "10.42.10.15",
    name: "WEB01",
    ports: [
      [80, "http", "nginx 1.24.0"],
      [8080, "http", "Apache Tomcat 10.1.34"],
    ],
  },
  {
    address: "10.42.10.20",
    name: "FILE01",
    loot: 1,
    ports: [
      [445, "microsoft-ds", "Windows Server 2019"],
      [3389, "ms-wbt-server", "Microsoft Terminal Services"],
    ],
  },
];

/** The graph as the core builds it: the runner, each host with its open ports, findings, held accounts. */
export function buildGraph(): GraphData {
  const nodes: GraphNode[] = [{ id: "vantage:runner", kind: "vantage", label: "Nest" }];
  const edges: GraphData["edges"] = [];
  for (const host of HOSTS) {
    const hostId = `host:${host.address}`;
    const fqdn = `${host.name}.${DOMAIN}`;
    nodes.push({
      id: hostId,
      kind: "host",
      label: host.address,
      hostnames: [fqdn],
      open_ports: host.ports.length,
      loot: host.loot ?? 0,
      port_scans: ["top"],
      directory: {
        name: fqdn.toUpperCase(),
        os: "Windows Server 2019 Standard",
        domain_controller: !!host.dc,
        unconstrained_delegation: !!host.dc,
        laps: false,
        sessions: 0,
        local_admins: 2,
      },
    });
    edges.push({ source: "vantage:runner", target: hostId });
    for (const [port, service, product] of host.ports) {
      const serviceId = `svc:${host.address}:${port}/tcp`;
      nodes.push({ id: serviceId, kind: "service", label: `${port}/tcp`, service, product });
      edges.push({ source: hostId, target: serviceId });
    }
  }
  for (const finding of findings) {
    const [address, port] = finding.asset.includes("/") ? finding.asset.split(/:(?=\d+\/)/) : [finding.asset, ""];
    nodes.push({
      id: `finding:${finding.id}`,
      kind: "finding",
      label: finding.title,
      severity: finding.severity,
      status: finding.status,
    });
    edges.push({ source: port ? `svc:${address}:${port}` : `host:${address}`, target: `finding:${finding.id}` });
  }
  const sqlService = "principal:S-1-5-21-3072663084-364016917-1341370565-1108";
  nodes.push({
    id: sqlService,
    kind: "principal",
    label: "SVC_SQL@MERIDIAN.LOCAL",
    principal_type: "user",
    tier_zero: false,
    held: 1,
    admin_on_total: 1,
  });
  edges.push({ source: sqlService, target: "host:10.42.10.12", kind: "admin" });
  return {
    nodes,
    edges,
    directory: { computers: 5, matched_hosts: 5, held_accounts: 2, principals_not_shown: 0 },
    activity: [],
  };
}

export const graph = buildGraph();

// ---------------------------------------------------------------------------------------------
// The assistant: its conversation, the crows, the roles
// ---------------------------------------------------------------------------------------------

export const budget: BudgetStatus = {
  budget: { max_turns: null, max_cost_usd: 10, max_tokens: null },
  usage: {
    turns: 6,
    input_tokens: 148200,
    output_tokens: 9400,
    cache_read_tokens: 96100,
    cache_creation_tokens: 21800,
    total_tokens: 157600,
    cost_usd: 0.84,
    last_turn_at: at("17:35"),
  },
  exceeded: false,
  reasons: [],
};

export const THREAD = "t-esc1";

export const dispatch = {
  tasks: [
    { name: ADCS_CROW, addresses: [DC, "10.42.10.11"], tools: ["host_details", "scope_check", "adcs_find"] },
    { name: "audit-web01", addresses: ["10.42.10.15"], tools: ["host_details", "intel_matches"] },
    { name: "check-file01", addresses: ["10.42.10.20"], tools: ["host_details", "scope_check"] },
  ],
};

export const crowBase = { kind: "crow", murder: MURDER, runtime: "claude_cli" } as const;

export const events: AssistantEvent[] = [
  {
    seq: 1,
    at: at("17:32"),
    kind: "user",
    origin: "operator",
    text: "Audit CA01 (10.42.10.11) for ADCS templates and fan out scoped workers across WEB01 and FILE01.",
  },
  { seq: 2, at: at("17:32"), kind: "tool", id: "tu_1", name: "exploration_summary", harness: true, input: "{}" },
  { seq: 3, at: at("17:32"), kind: "tool_result", id: "tu_1", ok: true, text: '{"attempts": 9, "dead_ends": 1}' },
  {
    seq: 4,
    at: at("17:33"),
    kind: "tool",
    id: "tu_2",
    name: "murder_dispatch",
    harness: true,
    input: JSON.stringify(dispatch),
  },
  {
    seq: 5,
    at: at("17:33"),
    kind: "tool_result",
    id: "tu_2",
    ok: true,
    text: JSON.stringify({ murder_id: MURDER, started: 2, queued: 1 }),
  },
  {
    ...crowBase,
    seq: 6,
    at: at("17:33"),
    event: "started",
    name: ADCS_CROW,
    addresses: [`${DC}/32`, "10.42.10.11/32"],
    tools: dispatch.tasks[0].tools,
  },
  {
    ...crowBase,
    seq: 8,
    at: at("17:34"),
    event: "finished",
    name: ADCS_CROW,
    status: "done",
    calls: 4,
    plans: [SQL_PLAN],
    report: "CA01 publishes 34 templates. MeridianWebAuth is open to ESC1: Domain Users enroll and supply the subject.",
  },
  {
    ...crowBase,
    seq: 9,
    at: at("17:34"),
    event: "started",
    name: "audit-web01",
    addresses: ["10.42.10.15/32"],
    tools: dispatch.tasks[1].tools,
  },
  { ...crowBase, seq: 10, at: at("17:34"), event: "tool", name: "audit-web01", tool: "intel_matches", call: 2 },
  {
    seq: 11,
    at: at("17:35"),
    kind: "text",
    text: [
      "### Assessment Update",
      "",
      "- **ADCS ESC1 confirmed on `CA01` (`10.42.10.11`)** — template `MeridianWebAuth` allows " +
        "`ENROLLEE_SUPPLIES_SUBJECT` for Domain Users (`" + SQL_PLAN + "`).",
      "- Proposed intrusive enrollment plan `" + ESC1_PLAN + "` to mint an `Administrator` certificate. Because your " +
        "active mandate ceiling is **L2 (`active_safe`)**, `" + ESC1_PLAN + "` is paused in the approval bar below.",
      "- **Murder `" + MURDER + "`**: `crow · " + ADCS_CROW + "` finished cleanly (4 calls); `crow · audit-web01` is " +
        "verifying the CISA KEV match (`" + CVE + "`) on `10.42.10.15:8080`.",
    ].join("\n"),
  },
];

export const assistantState: AssistantState = {
  configured: true,
  reachable: true,
  busy: false,
  signed_in: true,
  claude: "2.1.0",
  conversation: true,
  provider: "anthropic",
  model: "sonnet",
  runtime: "claude_cli",
  cost_known: true,
  last_seq: events[events.length - 1].seq,
  auto_propose: true,
  budget,
  crows: { active: 1, queued: 1 },
  active_thread: THREAD,
  threads: [
    {
      id: THREAD,
      title: "ADCS ESC1 & Murder fan-out",
      pinned: true,
      has_session: true,
      message_count: 10,
      created_at: at("17:32"),
      updated_at: at("17:35"),
      active: true,
    },
    {
      id: "t-smb",
      title: "SMB signing & share audit",
      pinned: false,
      has_session: true,
      message_count: 4,
      created_at: at("17:26"),
      updated_at: at("17:29"),
      active: false,
    },
    {
      id: "t-recon",
      title: `Subnet recon · ${CIDR}`,
      pinned: false,
      has_session: true,
      message_count: 6,
      created_at: at("17:18"),
      updated_at: at("17:24"),
      active: false,
    },
  ],
  events,
};

/** GET /assistant?after=N: the events after N, as the core answers the console's polling. */
export function assistant(url: URL): AssistantState {
  const after = Number(url.searchParams.get("after") ?? "0");
  return { ...assistantState, events: events.filter((event) => event.seq > after) };
}

export const murder: MurderStatus = {
  configured: true,
  murders: 1,
  active: 1,
  queued: 1,
  ended: 1,
  crows: [
    {
      id: "c-1",
      murder_id: MURDER,
      name: ADCS_CROW,
      status: "done",
      reason: "",
      calls: 4,
      tool_names: ["host_details", "scope_check", "adcs_find"],
      addresses: ["10.42.10.12/32"],
      tools: dispatch.tasks[0].tools,
      plans: [SQL_PLAN],
      cost_usd: 0.04,
      started: at("17:33"),
      finished: at("17:34"),
      report: "",
    },
    {
      id: "c-2",
      murder_id: MURDER,
      name: "audit-web01",
      status: "running",
      reason: "",
      calls: 2,
      tool_names: ["host_details", "intel_matches"],
      addresses: ["10.42.10.15/32"],
      tools: dispatch.tasks[1].tools,
      plans: [],
      cost_usd: 0.02,
      started: at("17:34"),
      finished: null,
      report: "",
    },
    {
      id: "c-3",
      murder_id: MURDER,
      name: "check-file01",
      status: "queued",
      reason: "",
      calls: 0,
      tool_names: [],
      addresses: ["10.42.10.20/32"],
      tools: dispatch.tasks[2].tools,
      plans: [],
      cost_usd: 0,
      started: null,
      finished: null,
      report: "",
    },
  ],
};

export function provider(
  name: string,
  label: string,
  category: ProviderInfo["category"],
  extra: Partial<ProviderInfo> = {},
): ProviderInfo {
  return {
    name,
    label,
    category,
    local: false,
    third_party: true,
    ready: false,
    reason: "no API key saved",
    suggested: [],
    base_url: "",
    base_url_source: "none",
    default_base_url: "",
    has_token: false,
    token_source: "none",
    aws_region: "",
    needs_base_url: false,
    needs_token: true,
    needs_model: true,
    use_bedrock: false,
    runtime: "claude_cli",
    cost_known: true,
    note: "",
    ...extra,
  };
}

export const catalog: ProviderInfo[] = [
  provider("anthropic", "Claude (Subscription)", "subscription", {
    third_party: false,
    ready: true,
    reason: "",
    suggested: ["opus", "sonnet", "haiku", "fable"],
    needs_token: false,
    needs_model: false,
    note: "Uses your Claude Code subscription OAuth login. Engagement data stays within Anthropic.",
  }),
  provider("codex", "OpenAI Codex (ChatGPT Subscription)", "subscription", {
    reason: "not signed in",
    needs_token: false,
    needs_model: false,
    runtime: "codex_cli",
    cost_known: false,
  }),
  provider("glm", "Z.ai GLM (Coding Plan)", "subscription", {
    ready: true,
    reason: "",
    suggested: ["glm-5.4"],
    base_url: "https://api.z.ai/api/anthropic",
    base_url_source: "saved",
    default_base_url: "https://api.z.ai/api/anthropic",
    has_token: true,
    token_source: "saved",
    needs_base_url: true,
    note: "Works with your Z.ai GLM subscription API key via Z.ai's Anthropic-compatible endpoint.",
  }),
  provider("anthropic_api", "Claude (Anthropic API)", "api", {
    third_party: false,
    default_base_url: "https://api.anthropic.com",
    needs_model: false,
  }),
  provider("bedrock", "AWS Bedrock", "api", { reason: "no AWS credentials saved", use_bedrock: true }),
  provider("openrouter", "OpenRouter", "api", { default_base_url: "https://openrouter.ai/api", needs_base_url: true }),
  provider("ollama", "Ollama (Local)", "local", {
    local: true,
    third_party: false,
    reason: "endpoint not reachable",
    default_base_url: "http://host.docker.internal:11434",
    needs_base_url: true,
    needs_token: false,
  }),
];

export const modelChoice: ModelChoice = {
  provider: "anthropic",
  model: "sonnet",
  effort: "",
  model_state: "verified",
  model_verified: true,
  model_reason: "",
  ready: true,
  reason: "",
  third_party_allowed: true,
  oauth_signed_in: true,
  codex_signed_in: false,
  agy_signed_in: false,
  signed_in: true,
  providers: catalog.filter((entry) => entry.ready),
  catalog,
};

export const crowRole: CrowRole = {
  configured: true,
  provider: "glm",
  label: "Z.ai GLM (Coding Plan)",
  model: "glm-5.4",
  model_state: "verified",
  model_verified: true,
  model_reason: "",
  limits: { parallel: 4, calls: 12, tokens: 200000, seconds: 900 },
  ready: true,
  runtime: "claude_cli",
  cost_known: true,
  local: false,
  thinking: true,
  effort: "",
  active: 1,
  queued: 1,
};

export const MODELS: Record<string, ModelList> = {
  anthropic: {
    provider: "anthropic",
    models: ["opus", "sonnet", "haiku", "fable", "claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"].map(
      (id) => ({ id, label: null }),
    ),
    source: "curated",
    checked_at: null,
    error: "",
  },
  glm: {
    provider: "glm",
    models: [{ id: "glm-5.4", label: null }],
    source: "live",
    checked_at: at("17:30"),
    error: "",
  },
};

/** GET /assistant/models?provider=X: the list that provider offers; none for one not set up. */
export function models(url: URL): ModelList {
  const name = url.searchParams.get("provider") ?? "";
  return (
    MODELS[name] ?? { provider: name, models: [], source: "unknown", checked_at: null, error: "the provider is not set up" }
  );
}

export const autonomy: AutonomyStatus = {
  level: 2,
  name: "Supervised",
  runs_without_operator_up_to: "active_safe",
  description: "Scanning and enumeration run on their own inside a mandate. Intrusive actions wait for your approval.",
  engagement_kind: "lab",
  max_mandate_hours: 168,
  budget,
  levels: [
    { level: 0, name: "Advisor", ceiling: null, description: "Nothing runs without your approval.", locked: null },
    {
      level: 1,
      name: "Assisted",
      ceiling: "passive",
      description: "Passive lookups run on their own. Everything else waits for your approval.",
      locked: null,
    },
    {
      level: 2,
      name: "Supervised",
      ceiling: "active_safe",
      description: "Scanning and enumeration run on their own inside a mandate. Intrusive actions wait for your approval.",
      locked: null,
    },
    {
      level: 3,
      name: "Unattended",
      ceiling: "intrusive",
      description: "Everything up to exploitation runs on its own inside a mandate. Destructive actions never do.",
      locked: null,
    },
  ],
  mandates: [],
};

export const localLLM: LocalLLMStatus = {
  configured: true,
  selected_endpoint: "bundled",
  reachable: false,
  endpoints: [
    {
      id: "bundled",
      label: "Bundled engine",
      base_url: "http://local-llm:11434",
      openai_url: "http://local-llm:11434/v1",
      reachable: false,
      version: "",
      installed: [],
      running: [],
      error: "not started",
    },
  ],
  catalog: [],
  custom_installed: [],
  pull: null,
  brain_is_local: false,
  crow_is_local: false,
};

export const hostLLM: HostLLMState = {
  available: true,
  reason: "",
  allowed: false,
  ports: [11434],
  addresses: [],
  source: "environment",
  locked: true,
  problem: "",
};

export const mcpToken: McpTokenState = { set: false, created_at: null, ends_with: null, required: true };

// ---------------------------------------------------------------------------------------------

/** GET /api<path> -> what the core answers, in every picture. A view's own answers (views/) go over
 *  these; a request that neither answers fails the run. */
export const ANSWERS: Answers = {
  "/auth": auth,
  "/engagement": engagement,
  "/engagements": engagements,
  "/network": network,
  "/pivots": pivots,
  "/relays": relays,
  "/plans": plans,
  "/findings": findings,
  "/intel/status": intelStatus,
  "/intel/matches": intelMatches,
  "/mission": mission,
  "/graph": graph,
  "/assistant": assistant,
  "/assistant/model": modelChoice,
  "/assistant/models": models,
  "/assistant/host-llm": hostLLM,
  "/murder": murder,
  "/murder/role": crowRole,
  "/autonomy": autonomy,
  "/local-llm/status": localLLM,
  "/mcp-token": mcpToken,
};
