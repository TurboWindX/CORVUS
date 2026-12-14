import { describe, expect, it } from "vitest";
import type { Engagement, Mission, NetworkInfo, PivotSession, Plan, RelaySession } from "./api";
import { deriveNavIndicators } from "./navstatus";

function makePlan(overrides: Partial<Plan> & { id: string; kind: string }): Plan {
  return {
    playbook: overrides.kind,
    title: overrides.kind,
    action_class: "intrusive",
    status: "done",
    transport: "execute",
    profile: "careful",
    port_range: "top",
    requested_targets: ["10.0.0.10"],
    targets: ["10.0.0.10/32"],
    scope: [],
    steps: [],
    note: "",
    requested_by: "brain",
    decided_by: "operator",
    autonomy: "",
    created: "2026-12-10T10:00:00Z",
    decided: "2026-12-10T10:00:00Z",
    finished: "2026-12-10T10:00:00Z",
    ...overrides,
  };
}

function makeRelay(overrides: Partial<RelaySession> = {}): RelaySession {
  return {
    id: "relay-1",
    scenario: "smb_exec",
    playbook: "relay:smb_exec",
    status: "listening",
    action_class: "intrusive",
    listener_ip: "10.0.0.5",
    runner_sid: "sid-1",
    requested_target: "10.0.0.20",
    targets: ["10.0.0.20/32"],
    scope: [],
    decided_by: "operator",
    credential_id: "",
    pivot_id: "",
    pivot_listen_addr: "",
    pivot_listen_port: 0,
    pivot_listener_id: null,
    pivot_listener_removed: false,
    approved_by: "operator",
    requested_by: "brain",
    created: "2026-12-10T10:00:00Z",
    start_spec: {},
    exec_output: "",
    query_output: "",
    coercions: [],
    loot: [],
    changes: [],
    note: "",
    ...overrides,
  };
}

describe("deriveNavIndicators", () => {
  it("surfaces waiting plans, active relay states, left-open counts, findings, network, and autonomy", () => {
    const mission = {
      waiting: ["p1", "p2"],
      running: [],
      findings: { proposed: 3, confirmed: 1 },
      harness_issues: 2,
    } as unknown as Mission;

    const keptPlan = makePlan({
      id: "p-dacl",
      kind: "dacl",
      steps: [
        {
          id: "dacl",
          title: "dacl",
          tool: "dacl",
          mode: null,
          targets_from: "plan",
          ports_from: null,
          status: "done",
          request: null,
          collect: null,
          recon: null,
          acting: null,
          command: null,
          output_file: null,
          outputs: {},
          result: { operation: "grant_rights", left_open: true, change_kind: "dacl_ace", change_object: "DC01$" },
          error: null,
          started: "2026-12-10T10:00:00Z",
          finished: "2026-12-10T10:00:00Z",
        },
      ],
    });

    const relayUp = makeRelay({ live: { status: "listening", landed: false } });
    const engagement = { autonomy_level: 2 } as Engagement;
    const network = {
      egress: { adapter: "wg0", problem: null },
      vantage: { egress: { locked: true, interface: "wg0" } },
    } as unknown as NetworkInfo;

    const intel = {
      total_advisories: 10,
      kev_count: 10,
      epss_enriched: 10,
      feeds: {},
      matches_summary: {
        total: 4,
        visible: 4,
        kev: 2,
        exact_version: 2,
        unreviewed_high_signal: 2,
        dismissed: 0,
      },
    };

    const ind = deriveNavIndicators({ mission, plans: [keptPlan], relays: [relayUp], engagement, network, intel });

    expect(ind.Plans).toMatchObject({ label: "2", tone: "ask" });
    expect(ind.Relay).toMatchObject({ dot: true, pulse: true, tone: "allow" });
    expect(ind["Left open"]).toMatchObject({ label: "1", tone: "ask" });
    expect(ind.Advisories).toMatchObject({ label: "2", tone: "ask" });
    expect(ind.Findings).toMatchObject({ label: "3", tone: "muted" });
    expect(ind.Evidence).toMatchObject({ label: "2", tone: "ask" });
    expect(ind.Network).toMatchObject({ dot: true, tone: "allow" });
    expect(ind.Autonomy).toMatchObject({ label: "L2", tone: "ask" });
  });

  it("escalates died relay, urgent failed auto-revert, egress problem, and running crack job", () => {
    const failedRevertPlan = makePlan({
      id: "p-urg",
      kind: "dacl",
      steps: [
        {
          id: "dacl",
          title: "dacl",
          tool: "dacl",
          mode: null,
          targets_from: "plan",
          ports_from: null,
          status: "done",
          request: null,
          collect: null,
          recon: null,
          acting: null,
          command: null,
          output_file: null,
          outputs: {},
          result: { operation: "grant_rights", revert_failed: true, change_kind: "dacl_ace", change_object: "DC01$" },
          error: null,
          started: "2026-12-10T10:00:00Z",
          finished: "2026-12-10T10:00:00Z",
        },
      ],
    });
    const crackPlan = makePlan({ id: "p-crack", kind: "crack", status: "running" });
    const diedRelay = makeRelay({ live: { status: "failed", landed: false } });
    const engagement = { autonomy_level: 3 } as Engagement;
    const network = {
      egress: { adapter: null, problem: "VPN down" },
      vantage: { egress: { locked: false, interface: null } },
    } as unknown as NetworkInfo;

    const ind = deriveNavIndicators({
      mission: null,
      plans: [failedRevertPlan, crackPlan],
      relays: [diedRelay],
      engagement,
      network,
    });

    expect(ind.Plans).toMatchObject({ dot: true, pulse: true, tone: "accent" });
    expect(ind.Cracking).toMatchObject({ dot: true, pulse: true, tone: "accent" });
    expect(ind.Relay).toMatchObject({ dot: true, tone: "deny" });
    expect(ind["Left open"]).toMatchObject({ label: "1", tone: "deny" });
    expect(ind.Network).toMatchObject({ dot: true, tone: "deny" });
    expect(ind.Autonomy).toMatchObject({ label: "L3", tone: "deny" });
  });

  it("counts active pivots in the Left open navigation badge", () => {
    const activePivot = {
      id: "piv-1",
      status: "stopped",
      kind: "ligolo",
      agent_addr: "10.0.0.20",
      cidrs: ["10.10.0.0/24"],
      started_at: "2026-12-11T10:00:00Z",
      agent_path: "/tmp/agent",
      agent_removed: false,
    } as unknown as PivotSession;

    const ind = deriveNavIndicators({
      mission: null,
      plans: [],
      relays: [],
      pivots: [activePivot],
      engagement: null,
      network: null,
    });

    expect(ind["Left open"]).toMatchObject({ label: "1", tone: "ask" });
  });
});
