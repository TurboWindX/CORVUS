import { describe, expect, it } from "vitest";
import type { RelaySession } from "./api";
import { describeRelayLive } from "./relaylive";

function makeSession(overrides: Partial<RelaySession> = {}): RelaySession {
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

describe("describeRelayLive", () => {
  it("reports a listener that failed on the runner with landed false", () => {
    const s = makeSession({
      status: "listening",
      live: { status: "failed", landed: false, note: "bind failed on port 445" },
    });
    const view = describeRelayLive(s, { polled: true });
    expect(view.show).toBe(true);
    expect(view.listenerState).toBe("died");
    expect(view.listenerLabel).toBe("listener died");
    expect(view.landed).toBe(false);
    expect(view.landedLabel).toBe("");
    expect(view.warn).toBe(true);
    expect(view.canStop).toBe(true);
    expect(view.note).toBe("bind failed on port 445");
  });

  it("reports a listening relay where something has landed and includes exec_output", () => {
    const s = makeSession({
      status: "listening",
      live: { status: "listening", landed: true, exec_done: true, sam_done: true },
      exec_output: "nt authority\\system\n",
    });
    const view = describeRelayLive(s, { polled: true });
    expect(view.listenerState).toBe("up");
    expect(view.listenerLabel).toBe("listener up");
    expect(view.landed).toBe(true);
    expect(view.landedLabel).toBe("something has landed");
    expect(view.landedItems).toEqual(["SAM dumped", "command ran"]);
    expect(view.execOutput).toBe("nt authority\\system\n");
    expect(view.warn).toBe(false);
  });

  it("handles a session whose live field is absent entirely (older deployed core)", () => {
    const s = makeSession({ status: "listening" });
    delete s.live;
    const view = describeRelayLive(s, { polled: true });
    expect(view.show).toBe(true);
    expect(view.listenerState).toBe("not_reported");
    expect(view.listenerLabel).toBe("live status not reported by this core");
    expect(view.landed).toBe(false);
  });

  it("surfaces unreachable runner cleanly", () => {
    const s = makeSession({
      status: "listening",
      live: { status: "unreachable", note: "timeout contacting runner" },
    });
    const view = describeRelayLive(s, { polled: true });
    expect(view.listenerState).toBe("unreachable");
    expect(view.listenerLabel).toBe("runner unreachable");
  });
});
