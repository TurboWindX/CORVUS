import { useCallback, useEffect, useRef, useState } from "react";
import type {
  ActionClass,
  ChangeRecord,
  CoerceRecord,
  CoerceStatus,
  CoercionMethod,
  CollectionMethod,
  CollectionSpec,
  CoverageEntry,
  EvidenceRef,
  Finding,
  FindingStatus,
  Handling,
  LootImport,
  LootItem as CoreLootItem,
  LootKind,
  LootRef,
  LootSource,
  LootStatus,
  Mandate as CoreMandate,
  NmapMode,
  NmapRequest,
  Partition,
  Piece,
  Plan as CorePlan,
  PlanStatus,
  Profile,
  ReconSpec,
  RelaySession as CoreRelaySession,
  RelayStartSpec,
  RelayStatus,
  Retest,
  RetestAxes,
  RetestVerdict,
  Scenario,
  Severity,
  StepState,
  StepStatus,
  Tier,
  Transport,
  Verdict,
  WorksOn,
} from "./api.generated";

export type {
  ActionClass,
  ChangeRecord,
  CoerceRecord,
  CoerceStatus,
  CoercionMethod,
  CollectionMethod,
  CollectionSpec,
  CoverageEntry,
  EvidenceRef,
  Finding,
  FindingStatus,
  Handling,
  LootImport,
  LootKind,
  LootRef,
  LootSource,
  LootStatus,
  NmapMode,
  NmapRequest,
  Partition,
  Piece,
  PlanStatus,
  Profile,
  ReconSpec,
  RelayStartSpec,
  RelayStatus,
  Retest,
  RetestAxes,
  RetestVerdict,
  Scenario,
  Severity,
  StepState,
  StepStatus,
  Tier,
  Transport,
  Verdict,
  WorksOn,
};

export type PortRange = "top" | "internal" | "all";
export type Plan = CorePlan;
export type Step = StepState;

export interface GraphNode {
  id: string;
  kind: "vantage" | "pivot" | "host" | "service" | "finding" | "principal";
  label: string;
  interface?: string;
  agent_addr?: string;
  cidrs?: string[];
  directory?: {
    name: string;
    os: string;
    domain_controller: boolean;
    unconstrained_delegation: boolean;
    laps: boolean | null;
    sessions: number;
    local_admins: number;
  };
  principal_type?: string;
  tier_zero?: boolean;
  held?: number;
  admin_on_total?: number;
  severity?: string;
  status?: string;
  hostnames?: string[];
  service?: string;
  product?: string;
  open_ports?: number;
  port_scans?: string[];
  loot?: number;
  /** Being scanned right now. Provisional: shown, not stored. */
  activity?: { mode: string; plan: string; done?: boolean };
  live_ports?: number;
}

/** One step that is sending packets at this moment. */
export interface Activity {
  plan: string;
  title: string;
  step: string;
  step_title: string;
  mode: string;
  /** a sweep runs in parts: which one is going */
  part?: { n: number; of: number; targets: string[] } | null;
  started: string;
  percent: number | null;
  task: string;
  targets: string[];
  target_count: number;
  addresses: number;
  hosts_finished: number;
  open_ports_seen: number;
}

export interface NextStep {
  kind: "plan" | "ask" | "view";
  label: string;
  hint?: string;
  targets?: string[];
  ports?: "top" | "all";
  text?: string;
  view?: string;
  disabled?: string;
}

export type Outcome = "ok" | "failed" | "blocked" | "cancelled" | "running";

export interface Attempt {
  plan: string;
  technique: string;
  kind: string;
  outcome: Outcome;
  at: string;
  detail: string;
}

export interface LedgerHost {
  address: string;
  state: "new" | "scanned" | "enumerated";
  open_ports: number;
  services_unknown: number;
  attempts: Attempt[];
  attempt_count: number;
}

export interface SetupState {
  ok: boolean;
  ready: boolean;
  checks: { label: string; ok: boolean }[];
  summary: string;
  fix: NextStep | null;
}

export interface Mission {
  ready: boolean;
  verdict: string;
  setup: SetupState;
  discovery: { swept: number; total: number; live: number; line: string };
  hosts: LedgerHost[];
  suggestions: NextStep[];
  directory: { loaded: boolean; matched: number };
  objective: {
    goal: string;
    reached: boolean;
    line: string;
    domains: {
      domain: string;
      domain_admin: boolean;
      how: (
        { by: "dcsync"; plan: string; when: string }
        | { by: "local administrator on a domain controller"; account: string; computers: string[] }
      )[];
    }[];
  } | null;
  findings: { proposed: number; confirmed: number };
  unidentified_services: number;
  waiting: string[];
  running: string[];
  harness_issues?: number;
  chips: { label: string; text: string }[];
}

export interface PortRecord {
  port: number;
  protocol: string;
  state: string;
  reason?: string;
  service?: string;
  product?: string;
  version?: string;
  extrainfo?: string;
  ostype?: string;
  devicetype?: string;
  tunnel?: string;
  method?: string;
  confidence?: number;
  cpe?: string[];
  scripts?: Record<string, string>;
  first_seen?: string;
  last_seen?: string;
  sources?: string[];
}

export interface HostDetail {
  host: {
    address: string;
    state: string;
    reason?: string;
    mac?: string;
    mac_vendor?: string;
    hostnames?: string[];
    os_guesses?: string[];
    rtt_ms?: number;
    distance?: number;
    uptime_seconds?: number;
    first_seen?: string;
    last_seen?: string;
    sources?: string[];
    ports: Record<string, PortRecord>;
    observations?: { at: string; plan: string; step: string; check: string; state: string; open: string[] }[];
  };
  plans: { id: string; title: string; status: string; created: string }[];
  checks: CoverageEntry[];
  gaps: { kind: string; target: string; detail: string }[];
  findings: Finding[];
  loot: { found_here: LootItem[]; found_here_total: number; works_here: LootItem[]; works_here_total: number };
  directory?: DirectoryComputer | null;
  raw: { plan: string; step: string; file: string; excerpt: string }[];
}

export interface GraphData {
  nodes: GraphNode[];
  edges: { source: string; target: string; kind?: "admin" | "session" }[];
  directory?: { computers: number; matched_hosts: number; held_accounts: number; principals_not_shown: number };
  activity?: Activity[];
}

export interface DirectoryBrief {
  sid: string;
  name: string;
  type: string;
  tier_zero: boolean;
  enabled: boolean;
}

type LocalRole = "admin" | "rdp" | "dcom" | "psremote";

export interface DirectoryComputer extends DirectoryBrief {
  os: string;
  dn: string;
  description: string;
  domain_controller: boolean;
  laps: boolean | null;
  unconstrained_delegation: boolean;
  delegates_to: string[];
  local_groups: Record<LocalRole, DirectoryBrief[]>;
  local_groups_collected: Record<LocalRole, boolean>;
  sessions: DirectoryBrief[];
  sessions_collected: boolean;
  groups: string[];
  held_admins?: { sid: string; name: string; loot: string[] }[];
}

export interface DirectorySummary {
  loaded?: boolean;
  certificates?: {
    total: number;
    accounts: { name: string; loot: string[] }[];
  };
}

export interface DirectoryObject extends DirectoryBrief {
  description?: string;
  groups: string[];
  admin_on?: { total: number; computers: string[] };
  sessions_on?: { total: number; computers: string[] };
  kerberoastable?: boolean;
  asrep_roastable?: boolean;
  password_never_expires?: boolean;
}

export interface RelayLive {
  status?: string;
  note?: string;
  sam_done?: boolean;
  lsa_done?: boolean;
  exec_done?: boolean;
  cert_minted?: boolean;
  computer_added?: boolean;
  landed?: boolean;
  adcs_services?: string[];
  started?: string;
}

export interface RelaySession extends Omit<CoreRelaySession, "live" | "start_spec" | "resolver"> {
  start_spec: Partial<RelayStartSpec> & Record<string, unknown>;
  live?: RelayLive;
  // what a Responder session heard (counts and names); absent on an NTLM relay and until it starts
  resolver?: Record<string, unknown>;
}

export type PivotStatus =
  | "pending_approval"
  | "waiting_agent"
  | "active"
  | "stopped"
  | "lost"
  | "blocked"
  | "failed";

export interface PivotSession {
  id: string;
  kind: "ligolo" | "ssh";
  playbook: string;
  action_class: string;
  status: PivotStatus;
  interface: string;
  carrier: string;
  agent_addr: string;
  listen_addr: string;
  listen_port: number;
  fingerprint: string;
  reconnect: boolean;
  requested_cidrs: string[];
  targets: string[];
  excluded_cidrs: string[];
  decided_by: string | null;
  approved_by: string | null;
  requested_by: string;
  created: string;
  started_at: string | null;
  stopped_at: string | null;
  agent_info: Record<string, unknown>;
  route_context: string;
  agent_path: string;
  agent_removed: boolean;
  note: string;
  agent_commands?: { linux?: string; windows?: string; note?: string };
  cleanup_hint?: string;
  ssh_user?: string;
  ssh_port?: number;
  credential_id?: string;
  host_keys?: { type: string; key: string; fingerprint: string }[];
  host_key?: { type?: string; key?: string; fingerprint?: string };
  via_pivot?: string;
  agent_fingerprint?: string;
}

export interface Mandate extends CoreMandate {
  plans_left: number | null;
  state: "active" | "revoked" | "expired" | "used_up";
}

export interface BudgetStatus {
  budget: {
    max_turns: number | null;
    max_cost_usd: number | null;
    max_tokens: number | null;
  };
  usage: {
    turns: number;
    input_tokens: number;
    output_tokens: number;
    cache_read_tokens: number;
    cache_creation_tokens: number;
    total_tokens: number;
    cost_usd: number;
    last_turn_at: string | null;
  };
  exceeded: boolean;
  reasons: string[];
}

export interface AutonomyStatus {
  level: number;
  name: string;
  runs_without_operator_up_to: string | null;
  description: string;
  engagement_kind: "client" | "lab" | "ctf";
  max_mandate_hours: number;
  budget?: BudgetStatus;
  levels: { level: number; name: string; ceiling: string | null; description: string; locked: string | null }[];
  mandates: Mandate[];
}

export interface Engagement {
  name: string;
  kind: string;
  autonomy_level: number;
  playbooks: { id: string; title: string; description: string; action_class: string }[];
  window: { not_before: string | null; not_after: string | null };
  kill_switch: boolean;
  shutdown_errors?: string[];
  stopping?: boolean;
  scope: Record<string, { cidrs: string[]; domains: string[] }>;
}

export interface LabConfig {
  base_url: string;
  user_id: string;
  cert_sha256: string;
  range_id: string;
  has_api_key: boolean;
}

export interface LabRange {
  range_id: string;
  name: string;
  state: string;
  number: number | null;
  testing: boolean;
  allowed_ips: string[];
  allowed_domains: string[];
  vms: { name: string; ip: string | null; os: string | null; poweredOn: boolean | null; proxmoxID: number; router: boolean }[];
}

/** The answer to an action Ludus does VM by VM: how many it did, and its own word on the rest. */
export interface LabPartial {
  ok: boolean;
  done: number;
  errors: { what: string; why: string }[];
}

export interface LabTemplates {
  templates: { name: string; built: boolean; status: string }[];
  building: string[];
  log: string;
  cursor: number;
}

export interface LabAnsibleItem { name: string; version: string; type: "role" | "collection"; global: boolean }

export interface LabLogEntry { id: string; status: string; start: string; end: string }

export interface LabRangeRow {
  range_id: string;
  name: string;
  state: string;
  number: number | null;
  vm_count: number | null;
  testing: boolean;
  engagement: string;
}

export interface LabRanges {
  ranges: LabRangeRow[];
  selected: string;
  unusable: number;
}

export interface LabSwitch {
  engagement: string;
  created: boolean;
  was_active: string;
  range_id: string;
  powered_on: boolean;
  cidrs: string[];
  excluded: string[];
  skipped: string[];
  vpn_file: string;
}

export interface LabMachine {
  name: string;
  hostname: string;
  template: string;
  built: boolean | null;
  os: string;
  vlan: number | null;
  ip: string | null;
  cpus: number | null;
  ram_gb: number | null;
  ram_min_gb: number | null;
  domain: { fqdn: string; role: string } | null;
  roles: string[];
}

/** A range config as the range it would build: read from the config alone, before any deploy. */
export interface LabLayout {
  router: Omit<LabMachine, "os" | "vlan" | "ip" | "domain"> | null;
  vlans: { vlan: number | null; vms: LabMachine[] }[];
  inter_vlan: string;
  external: string;
  rules: { name: string; src: string; dst: string; protocol: string; ports: string; action: string }[];
}

export interface LabCheck {
  vms: number;
  ram_gb: number;
  cpus: number;
  templates: { name: string; built: boolean | null; known: boolean | null }[];
  layout: LabLayout;
}

export interface LabDeploy {
  range_id: string;
  started: number;
  ended: number | null;
  state: string;
  snapshot: string;
  snapshot_state: string;
  error: string;
  partial?: boolean;
}

export interface LabBuild {
  range_id: string;
  config: string;
  check: LabCheck | null;
  templates: { name: string; built: boolean; status: string }[];
  blueprints: { id: string; name: string; description: string }[];
  deploy: LabDeploy | null;
  tags: string[];
}

export interface LabSource {
  source: string;
  config: string;
  check: LabCheck;
  roles: { name: string; installed: boolean }[];
}

export interface LabDeployStatus {
  range_id: string;
  state: string;
  vms: number;
  deploy: LabDeploy | null;
  log: string;
  cursor: number;
}

export interface LabSnapshots {
  snapshots: { name: string; vmid: number; vmname: string; description: string; time: number | null; ram: boolean }[];
}

export interface NetworkInfo {
  vantage: {
    id: string;
    kind: string;
    reachable: boolean;
    error?: string;
    tools?: Record<string, string>;
    interfaces?: { name: string; state: string; addresses: string[] }[];
    routes?: { dst: string; dev: string; gateway: string | null }[];
    running_jobs?: number;
    egress?: {
      locked: boolean;
      selected: string | null;
      interface: string | null;
      addresses?: string[];
      problem?: string;
      blocked_packets?: number;
      checked?: string;
      chain?: {
        name: string;
        type: string;
        adapter: string;
        state: string;
        problem: string;
        remotes: string[];
        addresses: string[];
        removed_from_profile: string[];
        restarts: number;
        rx_bytes: number | null;
        tx_bytes: number | null;
        log: string[];
      }[];
    };
  };
  egress: { adapter: string | null; problem: string | null };
  default_route: boolean;
  overlay: {
    in_scope_reachable: string[];
    in_scope_no_route: string[];
    reachable_not_in_scope: string[];
  };
  kill_switch: boolean;
  // Only from a core inside the vendor-VPN VM (vantage/hyperv/): what the host reported of the
  // fence on the VM's uplink. Absent everywhere else.
  uplink_fence?: UplinkFence;
}

// A report the host wrote into the VM, not a measurement made from inside it.
export type UplinkFence =
  | { reported: false; reason: "none" | "unreadable" }
  | {
      reported: true;
      // other: rules that are not the fence's are on the uplink; it is to be taken as open
      state: "fenced" | "open" | "other";
      gateways: string[];
      dhcp: boolean;
      written_at: string;
      age_s: number;
    };

export interface Coverage {
  ranges: { range: string; testable_addresses: number; swept_addresses: number; percent: number }[];
  hosts: {
    address: string;
    port_scans: string[];
    all_ports_scanned: boolean;
    open_ports: number;
    services_identified: string[];
    services_not_identified: string[];
  }[];
  verdict: "nothing checked yet" | "not covered" | "covered";
  statement: string;
  gap_counts: Record<string, number>;
  gaps: { kind: string; target: string; detail: string }[];
  checks_completed: number;
}

/** API view of LootItem: omits sealed/fingerprint and adds display/cracking counters. */
export interface LootItem extends Omit<CoreLootItem, "sealed" | "fingerprint"> {
  hash_name: string;
  cracked: boolean;
  shared_by: number;
}

export interface LootListing {
  summary: {
    locked: boolean;
    lock_reason: string;
    total: number;
    kinds: Record<string, number>;
    valid: number;
    hashes: {
      type: string;
      name: string;
      hashcat_mode: number | null;
      total: number;
      cracked: number;
      blank: number;
      machine: number;
      to_crack: number;
    }[];
    imports: number;
  };
  matching: number;
  items: LootItem[];
  imports: Pick<LootImport, "id" | "parser" | "file" | "sha256" | "records" | "added" | "at">[];
}

export interface EvidenceRecord {
  seq: number;
  ts: string;
  operator: string;
  kind: string;
  payload: Record<string, unknown>;
  hash: string;
}

export interface Evidence {
  intact: boolean;
  first_bad_seq: number | null;
  records: EvidenceRecord[];
  open_harness_issues?: EvidenceRecord[];
}

// The operator session lives in this tab only and ends when the tab closes.
const TOKEN_KEY = "turboharness.session";
export const getToken = () => sessionStorage.getItem(TOKEN_KEY) ?? "";
let sessionRequests = new AbortController();
export function setToken(value: string): void {
  if (value === getToken()) return;
  if (value) sessionStorage.setItem(TOKEN_KEY, value);
  else sessionStorage.removeItem(TOKEN_KEY);
  // Abort outstanding reads, including bodies whose headers have already arrived.
  const previous = sessionRequests;
  sessionRequests = new AbortController();
  previous.abort();
}

const sessionEndListeners = new Set<() => void>();
export function onSessionEnd(listener: () => void): () => void {
  sessionEndListeners.add(listener);
  return () => {
    sessionEndListeners.delete(listener);
  };
}

function clearSession(): void {
  setToken("");
  for (const listener of sessionEndListeners) listener();
}

export async function logout(): Promise<void> {
  const token = getToken();
  clearSession();
  // Revocation must survive cancellation of the old session's other requests.
  const response = await fetch("/api/logout", {
    method: "POST",
    headers: { "X-Operator-Token": token },
    keepalive: true,
  });
  if (!response.ok) throw new Error("Logout was not confirmed");
}

async function operatorFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const token = getToken();
  const headers = new Headers(init.headers);
  headers.set("X-Operator-Token", token);
  const signal = init.signal
    ? AbortSignal.any([init.signal, sessionRequests.signal])
    : sessionRequests.signal;
  const response = await fetch(`/api${path}`, { ...init, headers, signal });
  // A late reply belongs to the session that sent the request. In particular
  // its 401 must never sign out a newly authenticated operator.
  if (token !== getToken()) throw new DOMException("Operator session changed", "AbortError");
  if (response.status === 401 && path !== "/login" && path !== "/setup" && token) {
    clearSession();
  }
  return response;
}

export interface AssistantEvent {
  seq: number;
  at: string;
  kind: "user" | "text" | "tool" | "tool_result" | "notice" | "done" | "queued" | "crow";
  /** who started the turn: the operator, or the harness speaking on its own */
  origin?: "operator" | "harness";
  text?: string;
  id?: string;
  name?: string;
  harness?: boolean;
  input?: string;
  ok?: boolean;
  error?: string;
  /** Murder of Crows event fields (kind === "crow") */
  crow?: string;
  murder?: string;
  runtime?: "claude_cli" | "codex_cli" | "agy_cli" | "augur_openai";
  event?: "started" | "tool" | "local_reject" | "finished";
  tool?: string;
  call?: number;
  status?: string;
  report?: string;
  plans?: string[];
  calls?: number;
  reason?: string;
  cost_known?: boolean;
  usage_estimated?: boolean;
  addresses?: string[];
  tools?: string[];
}

export interface CrowLimits {
  parallel: number;
  calls: number;
  tokens: number;
  seconds: number;
}

export interface CrowRole {
  configured?: boolean;
  provider: string;
  label?: string;
  model: string;
  model_state?: "verified" | "unverified" | "not_offered";
  model_verified?: boolean;
  model_reason?: string;
  limits: CrowLimits;
  ready: boolean;
  why?: string;
  runtime?: "claude_cli" | "codex_cli" | "agy_cli" | "augur_openai";
  cost_known?: boolean;
  local?: boolean;
  local_verified?: boolean;
  thinking?: boolean;
  effort?: "" | "low" | "medium" | "high" | "max";
  active: number;
  queued: number;
}

export interface LocalInstalledModel {
  name: string;
  size_bytes: number;
  modified_at: string;
  parameter_size: string;
  quantization: string;
  family: string;
}

export interface LocalEndpointInfo {
  id: "bundled" | "host";
  label: string;
  base_url: string;
  openai_url: string;
  reachable: boolean;
  version: string;
  installed: LocalInstalledModel[];
  running: { name: string; size_vram: number; size: number }[];
  error: string;
}

export interface LocalCatalogModel {
  id: string;
  label: string;
  tier: "cpu" | "gpu_mid" | "gpu_high";
  hardware: string;
  size_gb: number;
  params: string;
  recommended_role: "crow" | "both";
  summary: string;
  brain_note: string;
  recommended: boolean;
  installed: boolean;
  installed_name: string;
  installed_size_bytes: number | null;
  running: boolean;
  active_brain: boolean;
  active_crow: boolean;
}

export interface LocalCustomInstalledModel {
  id: string;
  label: string;
  size_bytes: number;
  parameter_size: string;
  quantization: string;
  running: boolean;
  active_brain: boolean;
  active_crow: boolean;
}

export interface LocalPullState {
  model: string;
  endpoint: string;
  status: "pulling" | "done" | "error" | "cancelled";
  phase: string;
  percent: number;
  completed_bytes: number;
  total_bytes: number;
  error: string;
  started: string;
  finished: string | null;
}

export interface LocalLLMStatus {
  configured: boolean;
  selected_endpoint: string;
  reachable: boolean;
  endpoints: LocalEndpointInfo[];
  catalog: LocalCatalogModel[];
  custom_installed: LocalCustomInstalledModel[];
  pull: LocalPullState | null;
  /** How long a model of the bundled engine stays loaded (localModels.ts). */
  keep_alive?: { seconds: number | null; min_seconds: number; max_seconds: number; applies_to: string };
  brain_local_advisory?: string;
  brain_is_local?: boolean;
  crow_is_local?: boolean;
  crow_local_verified?: boolean;
}

export interface CrowView {
  id: string;
  murder_id: string;
  name: string;
  status: "queued" | "running" | "done" | "failed" | "stopped" | "capped";
  reason: string;
  calls: number;
  tool_names: string[];
  addresses: string[];
  tools: string[];
  plans: string[];
  cost_usd: number;
  started: string | null;
  finished: string | null;
  report: string;
  text?: string;
}

export interface MurderStatus {
  configured?: boolean;
  murders: number;
  active: number;
  queued: number;
  ended: number;
  crows: CrowView[];
}

export interface AssistantThread {
  id: string;
  title: string;
  pinned: boolean;
  has_session: boolean;
  message_count: number;
  created_at: string | null;
  updated_at: string | null;
  active: boolean;
}

export interface SideQuestionResult {
  ok: boolean;
  text: string;
  tools: string[];
  error: string;
  cost_usd?: number | null;
  duration_ms?: number | null;
}

export interface AssistantState {
  configured: boolean;
  reachable?: boolean;
  busy: boolean;
  queued?: boolean;
  signed_in?: boolean;
  claude?: string | null;
  problem?: string;
  conversation?: boolean;
  provider?: string;
  model?: string;
  runtime?: "claude_cli" | "codex_cli" | "agy_cli" | "augur_openai";
  cost_known?: boolean;
  last_seq?: number;
  auto_propose?: boolean;
  auto_note?: string;
  /** the answer being written right now; replaced by an event when the message is whole */
  partial?: string;
  budget?: BudgetStatus;
  crows?: { active: number; queued: number };
  active_thread?: string;
  threads?: AssistantThread[];
  events: AssistantEvent[];
}

export interface ProviderInfo {
  name: string;
  label: string;
  category?: "subscription" | "api" | "local";
  local?: boolean;
  third_party: boolean;
  ready: boolean;
  reason: string;
  suggested: string[];
  base_url?: string;
  base_url_source?: "saved" | "env" | "none";
  default_base_url?: string;
  has_token?: boolean;
  token_source?: "saved" | "env" | "default" | "none";
  aws_region?: string;
  needs_base_url?: boolean;
  needs_token?: boolean;
  needs_model?: boolean;
  use_bedrock?: boolean;
  runtime?: "claude_cli" | "codex_cli" | "agy_cli" | "augur_openai";
  cost_known?: boolean;
  note?: string;
}

export interface ModelChoice {
  provider: string;
  model: string;
  effort?: "" | "low" | "medium" | "high" | "max";
  // Whether the saved model is one the provider offers ("not_offered": its list does not hold
  // it; "unverified": no list can confirm it), and whether Raven can run as configured.
  model_state?: "verified" | "unverified" | "not_offered";
  model_verified?: boolean;
  model_reason?: string;
  ready?: boolean;
  reason?: string;
  third_party_allowed: boolean;
  oauth_signed_in?: boolean;
  codex_signed_in?: boolean;
  agy_signed_in?: boolean;
  signed_in?: boolean;
  providers: ProviderInfo[];
  catalog?: ProviderInfo[];
}

export interface AuthState {
  setup_required: boolean;
  authenticated: boolean;
}

export interface VpnFileInfo {
  name: string;
  path: string;
  size: number;
  modified: string;
}

export interface EngagementSummary {
  name: string;
  kind: "client" | "lab" | "ctf";
  active: boolean;
  in_scope_cidrs: string[];
  in_scope_domains: string[];
  excluded_cidrs: string[];
  egress_mode: "adapter" | "chain" | "none";
  egress_summary: string;
  vpn_files: VpnFileInfo[];
  has_data: boolean;
}

export interface ScopeHop {
  name: string;
  type: "wireguard" | "openvpn";
  config: string;
  adapter: string;
  auth?: string | null;
}

export interface ScopeConfigData {
  engagement: string;
  kind: "client" | "lab" | "ctf";
  authorization: {
    purpose: string;
    authorized_by: string;
    reference: string;
    contact: string;
  };
  window: {
    not_before: string | null;
    not_after: string | null;
  };
  egress: {
    adapter: string | null;
    chain: ScopeHop[];
  };
  in_scope: { cidrs: string[]; domains: string[] };
  excluded: { cidrs: string[]; domains: string[] };
  auth_dependency: { cidrs: string[]; domains: string[] };
  third_party_infra: { cidrs: string[]; domains: string[] };
}

export interface EngagementsPayload {
  active: string;
  multi: boolean;
  writable: boolean;
  locked_reason: string;
  engagements: EngagementSummary[];
  detail: {
    config: ScopeConfigData;
    yaml: string;
    vpn_files: VpnFileInfo[];
    active: boolean;
  };
}

export interface IntelFeedStatus {
  name: string;
  status: "never_synced" | "idle" | "ok" | "error";
  count: number;
  last_synced: string | null;
  error: string | null;
}

export interface IntelMatchesSummary {
  total: number;
  visible: number;
  kev: number;
  exact_version: number;
  unreviewed_high_signal: number;
  dismissed: number;
}

export interface IntelStatus {
  total_advisories: number;
  kev_count: number;
  epss_enriched: number;
  feeds: Record<string, IntelFeedStatus>;
  matches_summary?: IntelMatchesSummary;
  imported?: number;
}

export type IntelTriageStatus = "unreviewed" | "needs_verification" | "patched" | "not_applicable" | "verified";

export interface IntelMatch {
  id: string;
  cve_id: string;
  host: string;
  asset: string;
  port: string;
  service: string;
  detected: string;
  confidence: "exact_version" | "product_only";
  reason: string;
  vendor: string;
  product: string;
  title: string;
  description: string;
  required_action: string;
  date_added: string;
  due_date: string;
  known_ransomware: string;
  kev: boolean;
  epss: number | null;
  epss_percentile: number | null;
  cvss: number | null;
  fixed_version: string;
  references: string[];
  triage: IntelTriageStatus;
  triage_note: string;
  triage_updated_at: string | null;
}

export interface IntelMatchesPayload {
  summary: IntelMatchesSummary;
  matches: IntelMatch[];
}

export interface IntelCatalogItem {
  cve_id: string;
  vendor: string;
  product: string;
  title: string;
  description: string;
  required_action: string;
  date_added: string;
  due_date: string;
  known_ransomware: string;
  cwes: string[];
  kev: boolean;
  epss: number | null;
  epss_percentile: number | null;
  cvss: number | null;
  fixed_version: string;
  source: string;
  references: string[];
}

export interface ExplorationAttempt {
  id: string;
  plan_id: string;
  kind: string;
  mode: string;
  title: string;
  targets: string[];
  status: string;
  outcome: "progress" | "confirmed" | "ruled_out" | "empty" | "failed" | "blocked" | "in_progress";
  summary: string;
  requested_by: string;
  at: string;
  is_dead_end: boolean;
}

export interface ExplorationDeadEnd {
  id: string;
  asset: string;
  kind: string;
  mode: string;
  outcome: string;
  reason: string;
  plan_id: string;
  at: string;
  source: "auto" | "note";
}

export interface ExplorationNote {
  id: string;
  asset: string;
  kind: string;
  status: "open" | "confirmed" | "ruled_out" | "blocked";
  title: string;
  reason: string;
  plan_id: string;
  author: string;
  updated_at: string;
}

export interface ExplorationHostBucket {
  host: string;
  attempts: ExplorationAttempt[];
  dead_ends: ExplorationDeadEnd[];
  notes: ExplorationNote[];
  findings: number;
}

export interface ExplorationPayload {
  counts: {
    attempts: number;
    progress: number;
    confirmed: number;
    empty: number;
    ruled_out: number;
    failed: number;
    dead_ends: number;
    notes: number;
  };
  dead_ends: ExplorationDeadEnd[];
  attempts: ExplorationAttempt[];
  notes: ExplorationNote[];
  by_host: ExplorationHostBucket[];
  storage?: {
    backend: string;
    journal_mode: string;
    counts: Record<string, number>;
  };
}

/** The HTTP status a failed api() call was answered with, when the error came from one. */
export function errorStatus(err: unknown): number | undefined {
  const status = (err as { status?: unknown } | null)?.status;
  return typeof status === "number" ? status : undefined;
}

export async function api<T>(path: string, body?: unknown): Promise<T> {
  const response = await operatorFetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const data = await response.json();
      detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
    } catch {
      /* keep status text */
    }
    throw Object.assign(new Error(detail), { status: response.status });
  }
  return (await response.json()) as T;
}

/** POST a file as it is (binary), as the operator. */
export async function upload<T>(path: string, file: File): Promise<T> {
  const response = await operatorFetch(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/octet-stream",
      "X-Filename": file.name.replace(/[^\x20-\x7e]/g, "_"),
    },
    body: file,
  });
  if (!response.ok) {
    const data = await response.json().catch(() => ({ detail: response.statusText }));
    throw new Error(typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail));
  }
  return (await response.json()) as T;
}

/** POST, then save the binary answer as a file (the operator token cannot ride on a plain link). */
export async function download(path: string, body: unknown, fallbackName: string): Promise<void> {
  const response = await operatorFetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    const data = await response.json().catch(() => ({ detail: response.statusText }));
    throw new Error(typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail));
  }
  const name = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") ?? "")?.[1] ?? fallbackName;
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** What the depot holds as sealed files, against the engagement's quota (an operator sets it). */
export interface FileQuota {
  quota_gb: number;
  quota_bytes: number;
  stored_bytes: number;
  files: number;
}

/**
 * GET a file as the operator and save it. The operator token cannot ride on a plain link. Where
 * the browser lets a file be written as it arrives (the File System Access API), it is streamed
 * to the one the operator picks: a file of gigabytes never sits whole in the page's memory.
 * Elsewhere it is held as a blob first. Nothing is saved when the server refused.
 */
export async function downloadGet(path: string, fallbackName: string): Promise<void> {
  const response = await operatorFetch(path);
  if (!response.ok) {
    const data = await response.json().catch(() => ({ detail: response.statusText }));
    throw new Error(typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail));
  }
  const name = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") ?? "")?.[1] ?? fallbackName;
  const picker = (window as unknown as { showSaveFilePicker?: (o: object) => Promise<{ createWritable: () => Promise<WritableStream<Uint8Array>> }> }).showSaveFilePicker;
  if (picker && response.body) {
    const handle = await picker({ suggestedName: name });
    await response.body.pipeTo(await handle.createWritable());
    return;
  }
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Poll an endpoint. Returns the latest data, the last error and a manual refresh. */
export function usePoll<T>(path: string, everyMs = 2000, enabled = true) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const seq = useRef(0);
  const inFlight = useRef(false);
  const abortRef = useRef<AbortController | null>(null);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      abortRef.current?.abort();
    };
  }, []);

  // A tick of the timer waits for the request already on its way. A refresh the caller asks for
  // (after an action of the operator's) replaces it: that answer may predate the action.
  const load = useCallback(async (replace: boolean) => {
    if (inFlight.current) {
      if (!replace) return;
      abortRef.current?.abort();
    }
    const callSeq = ++seq.current;
    inFlight.current = true;
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      const response = await operatorFetch(path, { signal: controller.signal });
      if (!response.ok) {
        const body = await response.json().catch(() => ({ detail: response.statusText }));
        throw new Error(typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail));
      }
      const next = (await response.json()) as T;
      if (mounted.current && callSeq === seq.current) {
        setData(next);
        setError(null);
      }
    } catch (err) {
      if ((err as Error).name === "AbortError") return;
      if (mounted.current && callSeq === seq.current) setError((err as Error).message);
    } finally {
      if (abortRef.current === controller) {
        inFlight.current = false;
      }
    }
  }, [path]);
  const refresh = useCallback(() => load(true), [load]);
  const invalidate = useCallback(() => {
    setData(null);
    return load(true);
  }, [load]);

  useEffect(() => {
    // Cancel any previous path's in-flight request so stale responses never overwrite newer paths.
    seq.current += 1;
    abortRef.current?.abort();
    inFlight.current = false;
    if (!enabled) return;
    void load(false);
    const timer = setInterval(() => void load(false), everyMs);
    return () => {
      abortRef.current?.abort();
      inFlight.current = false;
      clearInterval(timer);
    };
  }, [load, everyMs, enabled]);

  return { data, error, refresh, invalidate };
}

/** Return a canonical http(s) URL string, or null for any other scheme (e.g. javascript:, data:). */
export function safeHttpUrl(raw?: string | null): string | null {
  if (!raw) return null;
  try {
    const url = new URL(raw);
    return url.protocol === "http:" || url.protocol === "https:" ? url.href : null;
  } catch {
    return null;
  }
}
