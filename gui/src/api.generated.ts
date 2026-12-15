/*
 * AUTO-GENERATED from core Pydantic response models.
 * Do not edit by hand; regenerate with:
 *   core/.venv/Scripts/python.exe core/scripts/export_api_types.py
 */
export type ActionClass = "passive" | "auth_traverse" | "active_safe" | "intrusive" | "destructive";

export type AuthMethod = "auto" | "ntlm" | "kerberos";

export type CoerceStatus = "pending_approval" | "fired" | "caught" | "blocked" | "failed";

export type CoercionMethod = "Petitpotam" | "Printerbug" | "DFSCoerce" | "ShadowCoerce" | "MSEven" | "All";

export type CollectionMethod = "Group" | "LocalAdmin" | "Session" | "LoggedOn" | "Trusts" | "ACL" | "Container" | "ObjectProps" | "RDP" | "DCOM" | "PSRemote" | "DCOnly" | "Default" | "All";

export interface CollectionSpec {
  domain: string;
  username: string;
  credential_id: string;
  nameserver: string;
  methods: CollectionMethod[];
  auth_method: AuthMethod;
  domain_controller: string | null;
  global_catalog: string | null;
  dns_tcp: boolean;
  use_ldaps: boolean;
  ldap_channel_binding: boolean;
  output_prefix: string | null;
}

export type EngagementKind = "client" | "lab" | "ctf";

export interface FileRef {
  name: string;
  size: number;
  sha256: string;
  kind: string;
  path: string;
  mime: string;
}

export type FindingStatus = "proposed" | "confirmed" | "dismissed";

export type Handling = "open" | "fixed";

export type LootKind = "password" | "hash" | "key" | "ticket" | "certificate" | "token" | "file" | "share" | "other";

export type LootStatus = "untested" | "valid" | "invalid" | "expired" | "locked_out";

export interface ModelEntry {
  id: string;
  label: string | null;
}

export type NmapMode = "host_discovery" | "port_scan" | "service_detection";

export interface NmapRequest {
  mode: NmapMode;
  targets: string[];
  ports: number[];
  profile: Profile;
  port_range: PortRange;
}

export type PlanStatus = "blocked" | "pending_approval" | "approved" | "running" | "waiting_output" | "done" | "rejected" | "failed" | "cancelled";

export type PortRange = "top" | "internal" | "all";

export type Profile = "careful" | "normal" | "fast";

export interface ReconSpec {
  domain_controller: string;
  domain: string;
  user_source: string;
  candidates: string[];
}

export interface RelayStartSpec {
  relay_target: string;
  scenario: Scenario;
  listener_ip: string;
  targets: string[];
  names: string[];
  wpad: boolean;
  template: string | null;
  escalate_user: string | null;
  add_computer: string | null;
  shadow_target: string | null;
  command: string | null;
  query: string | null;
  pivot_id: string;
  pivot_listen_addr: string;
  pivot_listen_port: number;
  mitm6_domains: string[];
  account: string | null;
  salt: string | null;
  timeout_s: number;
  remove_mic: boolean;
}

export type RelayStatus = "pending_approval" | "listening" | "stopped" | "blocked" | "failed";

export type RetestVerdict = "reproduced" | "fixed" | "inconclusive";

export type Scenario = "smb_dump" | "smb_exec" | "ldap_rbcd" | "ldap_shadowcred" | "ldap_dump" | "adcs_esc8" | "mssql_query" | "sccm_policies" | "sccm_dp" | "krbrelayx" | "mitm6" | "responder_listen" | "responder_capture" | "responder_poison";

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type StepStatus = "pending" | "running" | "waiting_output" | "done" | "skipped" | "failed" | "cancelled";

export type Tier = "excluded" | "in_scope" | "auth_dependency" | "third_party_infra" | "unknown";

export type Transport = "execute" | "render";

export type Verdict = "allow" | "ask" | "deny";

export interface Piece {
  network: string;
  tier: Tier;
  verdict: Verdict;
  rule: string;
}

export interface Partition {
  target: string;
  action: ActionClass;
  pieces: Piece[];
}

export interface StepState {
  id: string;
  title: string;
  tool: string;
  mode: NmapMode | null;
  targets_from: string;
  ports_from: string | null;
  status: StepStatus;
  request: NmapRequest | null;
  collect: CollectionSpec | null;
  recon: ReconSpec | null;
  acting: Record<string, unknown> | null;
  command: string | null;
  output_file: string | null;
  outputs: Record<string, unknown[]>;
  result: Record<string, unknown>;
  error: string | null;
  started: string | null;
  finished: string | null;
}

export interface Plan {
  id: string;
  playbook: string;
  title: string;
  kind: string;
  action_class: ActionClass;
  transport: Transport;
  profile: Profile;
  port_range: PortRange;
  requested_targets: string[];
  targets: string[];
  scope: Partition[];
  status: PlanStatus;
  steps: StepState[];
  note: string;
  requested_by: string;
  decided_by: string | null;
  autonomy: string;
  created: string;
  decided: string | null;
  finished: string | null;
}

export interface Mandate {
  id: string;
  engagement_kind: EngagementKind | null;
  name: string;
  targets: string[];
  playbooks: string[];
  ceiling: ActionClass;
  max_profile: Profile;
  max_plans: number;
  unlimited: boolean;
  plans_used: number;
  plans: string[];
  expires: string | null;
  roe_reference: string;
  created_by: string;
  created: string;
  revoked: string | null;
  revoked_by: string | null;
  revoked_reason: string;
}

export interface CoverageEntry {
  check: string;
  targets: string[];
  ports: string;
  profile: string;
  plan: string;
  step: string;
  at: string;
}

export interface EvidenceRef {
  plan: string;
  step: string;
  quote: string;
  sha256: string;
}

export interface RetestAxes {
  reachability: string;
  preconditions: string;
  reproducibility: string;
  scope: string;
  impact: string;
}

export interface Retest {
  id: string;
  verdict: RetestVerdict;
  axes: RetestAxes;
  summary: string;
  evidence: EvidenceRef[];
  proposed_by: string;
  created: string;
}

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  asset: string;
  description: string;
  evidence: EvidenceRef[];
  references: string[];
  status: FindingStatus;
  handling: Handling;
  retests: Retest[];
  proposed_by: string;
  decided_by: string | null;
  created: string;
  decided: string | null;
}

export interface ChangeRecord {
  kind: string;
  object: string;
  value: string;
  when: string;
  revert_hint: string;
  reverted: boolean;
}

export interface LootRef {
  kind: string;
  loot_id: string | null;
  account: string;
  note: string;
}

export interface CoerceRecord {
  id: string;
  victim: string;
  method: CoercionMethod;
  status: CoerceStatus;
  action_class: ActionClass;
  playbook: string;
  targets: string[];
  scope: Partition[];
  decided_by: string | null;
  credential_id: string;
  fired_at: string | null;
  note: string;
}

export interface RelaySession {
  id: string;
  scenario: Scenario;
  playbook: string;
  start_spec: RelayStartSpec;
  action_class: ActionClass;
  status: RelayStatus;
  listener_ip: string;
  runner_sid: string;
  requested_target: string;
  targets: string[];
  scope: Partition[];
  pivot_id: string;
  pivot_listen_addr: string;
  pivot_listen_port: number;
  pivot_listener_id: number | null;
  pivot_listener_removed: boolean;
  decided_by: string | null;
  credential_id: string;
  created: string;
  approved_by: string | null;
  live: Record<string, unknown>;
  exec_output: string;
  query_output: string;
  requested_by: string;
  coercions: CoerceRecord[];
  loot: LootRef[];
  changes: ChangeRecord[];
  resolver: Record<string, unknown>;
  note: string;
}

export interface WorksOn {
  asset: string;
  service: string;
  privilege: string;
  at: string;
  source: string;
}

export interface LootSource {
  origin: string;
  tool: string;
  file: string;
  line: number | null;
  at: string;
  by: string;
}

export interface LootItem {
  id: string;
  kind: LootKind;
  account: string;
  realm: string;
  hash_type: string;
  hashcat_mode: number | null;
  label: string;
  sealed: string;
  fingerprint: string;
  found_on: string[];
  works_on: WorksOn[];
  status: LootStatus;
  tags: string[];
  meta: Record<string, string>;
  note: string;
  file: FileRef | null;
  cracked_as: string | null;
  cracked_from: string[];
  sources: LootSource[];
  sightings: number;
  first_seen: string;
  last_seen: string;
}

export interface LootImport {
  id: string;
  parser: string;
  file: string;
  sha256: string;
  size: number;
  records: number;
  added: number;
  merged: number;
  at: string;
  by: string;
}

export interface ModelList {
  provider: string;
  models: ModelEntry[];
  source: "live" | "curated" | "unknown";
  checked_at: string | null;
  error: string;
}
