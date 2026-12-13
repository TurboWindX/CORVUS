import { describe, expect, it } from "vitest";
import type { PivotSession, Plan, RelaySession } from "./api";
import { collectLeftOpen } from "./leftopen";

function makePlan(overrides: Partial<Plan> & { id: string; kind: string; result: Record<string, unknown>; acting?: Record<string, unknown> }): Plan {
  const { result, acting, ...rest } = overrides;
  return {
    playbook: overrides.kind,
    title: `${overrides.kind} plan ${overrides.id}`,
    action_class: "intrusive",
    status: "done",
    transport: "execute",
    profile: "careful",
    port_range: "top",
    requested_targets: ["10.0.0.10"],
    targets: ["10.0.0.10/32"],
    scope: [],
    steps: [
      {
        id: overrides.kind,
        title: overrides.kind,
        tool: overrides.kind,
        mode: null,
        targets_from: "plan",
        ports_from: null,
        status: "done",
        request: null,
        collect: null,
        recon: null,
        acting: acting ?? null,
        command: null,
        output_file: null,
        outputs: {},
        result,
        error: null,
        started: overrides.created ?? "2026-12-10T10:00:00Z",
        finished: overrides.finished ?? overrides.created ?? "2026-12-10T10:00:00Z",
      },
    ],
    note: "",
    requested_by: "brain",
    decided_by: "operator",
    autonomy: "",
    created: "2026-12-10T10:00:00Z",
    decided: "2026-12-10T10:00:00Z",
    finished: overrides.finished ?? overrides.created ?? "2026-12-10T10:00:00Z",
    ...rest,
  };
}

function makeRelay(overrides: Partial<RelaySession>): RelaySession {
  return {
    id: "relay-1",
    scenario: "ldap_rbcd",
    playbook: "relay:ldap_rbcd",
    status: "stopped",
    action_class: "intrusive",
    listener_ip: "10.0.0.5",
    runner_sid: "sid-1",
    requested_target: "10.0.0.10",
    targets: ["10.0.0.10/32"],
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

describe("collectLeftOpen", () => {
  it("keeps an open dacl write when no closing plan has run", () => {
    const grant = makePlan({
      id: "plan-1",
      kind: "dacl",
      note: "Close with remove_rights.",
      created: "2026-12-10T10:00:00Z",
      result: {
        operation: "grant_rights",
        left_open: true,
        change_kind: "dacl_ace",
        change_object: "DC01$",
        manual_revert: "dacledit.py -action remove",
      },
    });
    const { open, closed } = collectLeftOpen([grant], []);
    expect(open).toHaveLength(1);
    expect(closed).toHaveLength(0);
    expect(open[0].refId).toBe("plan-1");
    expect(open[0].what).toBe("dacl_ace on DC01$");
    expect(open[0].howToClose).toBe("Close with remove_rights.");
    expect(open[0].manualRevert).toBe("dacledit.py -action remove");
  });

  it("closes a kept dacl write once its inverse plan succeeds", () => {
    const grant = makePlan({
      id: "plan-1",
      kind: "dacl",
      created: "2026-12-10T10:00:00Z",
      result: { operation: "grant_rights", left_open: true, change_kind: "dacl_ace", change_object: "DC01$" },
    });
    const remove = makePlan({
      id: "plan-2",
      kind: "dacl",
      created: "2026-12-10T10:05:00Z",
      result: { operation: "remove_rights", reverted: true, change_kind: "dacl_ace", change_object: "DC01$" },
    });
    const { open, closed } = collectLeftOpen([grant, remove], []);
    expect(open).toHaveLength(0);
    expect(closed).toHaveLength(1);
    expect(closed[0].closedBy?.planId).toBe("plan-2");
  });

  it("keeps the second write open when two kept writes target the same object and only one is closed", () => {
    const grant1 = makePlan({
      id: "plan-1",
      kind: "dacl",
      created: "2026-12-10T10:00:00Z",
      acting: { operation: "grant_rights", target: "DC01$", right: "WriteDacl", principal: "alice" },
      result: { operation: "grant_rights", left_open: true, change_kind: "dacl_ace", change_object: "DC01$" },
    });
    const grant2 = makePlan({
      id: "plan-2",
      kind: "dacl",
      created: "2026-12-10T10:02:00Z",
      acting: { operation: "grant_rights", target: "DC01$", right: "FullControl", principal: "bob" },
      result: { operation: "grant_rights", left_open: true, change_kind: "dacl_ace", change_object: "DC01$" },
    });
    const removeOne = makePlan({
      id: "plan-3",
      kind: "dacl",
      created: "2026-12-10T10:05:00Z",
      acting: { operation: "remove_rights", target: "DC01$", right: "FullControl", principal: "bob" },
      result: { operation: "remove_rights", reverted: true, change_kind: "dacl_ace", change_object: "DC01$" },
    });

    const { open, closed } = collectLeftOpen([grant1, grant2, removeOne], []);
    expect(open).toHaveLength(1);
    expect(open[0].refId).toBe("plan-1");
    expect(closed).toHaveLength(1);
    expect(closed[0].refId).toBe("plan-2");
    expect(closed[0].closedBy?.planId).toBe("plan-3");
  });

  it("also closes only one write when two identical writes lack acting specificity", () => {
    const g1 = makePlan({
      id: "plan-a",
      kind: "dacl",
      created: "2026-12-10T10:00:00Z",
      result: { operation: "grant_rights", left_open: true, change_kind: "dacl_ace", change_object: "WS01$" },
    });
    const g2 = makePlan({
      id: "plan-b",
      kind: "dacl",
      created: "2026-12-10T10:01:00Z",
      result: { operation: "grant_rights", left_open: true, change_kind: "dacl_ace", change_object: "WS01$" },
    });
    const rm = makePlan({
      id: "plan-c",
      kind: "dacl",
      created: "2026-12-10T10:05:00Z",
      result: { operation: "remove_rights", reverted: true, change_kind: "dacl_ace", change_object: "WS01$" },
    });
    const { open, closed } = collectLeftOpen([g1, g2, rm], []);
    expect(open).toHaveLength(1);
    expect(open[0].refId).toBe("plan-b");
    expect(closed).toHaveLength(1);
    expect(closed[0].refId).toBe("plan-a");
  });

  it("matches delegation rbcd_remove by delegate_to and addcomputer delete by computer name", () => {
    const rbcdAdd = makePlan({
      id: "p-rbcd-1",
      kind: "delegation",
      created: "2026-12-10T10:00:00Z",
      result: { operation: "rbcd", left_open: true, delegate_to: "SRV01$", delegate_from: "EVIL$" },
    });
    const rbcdDel = makePlan({
      id: "p-rbcd-2",
      kind: "delegation",
      created: "2026-12-10T10:03:00Z",
      result: { operation: "rbcd_remove", removed: true, reverted: true, delegate_to: "srv01$", delegate_from: "evil$" },
    });
    const addComp = makePlan({
      id: "p-ac-1",
      kind: "addcomputer",
      created: "2026-12-10T10:00:00Z",
      result: { operation: "add", added: true, left_in_domain: true, computer: "DESKTOP-1234$" },
    });
    const delComp = makePlan({
      id: "p-ac-2",
      kind: "addcomputer",
      created: "2026-12-10T10:06:00Z",
      result: { operation: "delete", removed: true, computer: "desktop-1234" },
    });
    const { open, closed } = collectLeftOpen([rbcdAdd, rbcdDel, addComp, delComp], []);
    expect(open).toHaveLength(0);
    expect(closed).toHaveLength(2);
  });

  it("tracks mssql left_so writes and closes them with matching inverse operations", () => {
    const priv = makePlan({
      id: "p-sql-1",
      kind: "mssql",
      created: "2026-12-10T10:00:00Z",
      acting: { operation: "privesc", host: "10.0.0.20" },
      result: { operation: "privesc", left_so: true, changed: true },
    });
    const rollback = makePlan({
      id: "p-sql-2",
      kind: "mssql",
      created: "2026-12-10T10:05:00Z",
      acting: { operation: "rollback", host: "10.0.0.20" },
      result: { operation: "rollback", changed: true, error: null },
    });
    const cmdOn = makePlan({
      id: "p-sql-3",
      kind: "mssql",
      created: "2026-12-10T10:06:00Z",
      acting: { operation: "enable_cmdshell", host: "10.0.0.20" },
      result: { operation: "enable_cmdshell", left_so: true, changed: true },
    });

    const { open, closed } = collectLeftOpen([priv, rollback, cmdOn], []);
    expect(open.map((x) => x.refId)).toEqual(["p-sql-3"]);
    expect(closed.map((x) => x.refId)).toEqual(["p-sql-1"]);
  });

  it("includes unreverted relay changes and excludes reverted ones", () => {
    const relay = makeRelay({
      id: "relay-9",
      changes: [
        { kind: "rbcd", object: "SRV01$", value: "EVIL$", when: "2026-12-10T10:01:00Z", revert_hint: "rbcd.py -action remove", reverted: false },
        { kind: "shadowcred", object: "WS02$", value: "guid-1", when: "2026-12-10T10:02:00Z", revert_hint: "remove key", reverted: true },
      ],
    });
    const { open } = collectLeftOpen([], [relay]);
    expect(open).toHaveLength(1);
    expect(open[0].source).toBe("relay");
    expect(open[0].howToClose).toBe("rbcd.py -action remove");
  });

  it("tracks started pivot agent binaries in Left open until marked removed", () => {
    const base: PivotSession = {
      id: "pivot-1",
      kind: "ligolo",
      playbook: "pivot:ligolo",
      action_class: "intrusive",
      status: "stopped",
      interface: "pivot0",
      carrier: "eth1",
      agent_addr: "10.213.77.20",
      listen_addr: "10.213.77.2",
      listen_port: 11601,
      fingerprint: "a".repeat(64),
      reconnect: false,
      requested_cidrs: ["10.220.2.0/24"],
      targets: ["10.220.2.0/24"],
      excluded_cidrs: [],
      decided_by: "operator",
      approved_by: "operator",
      requested_by: "brain",
      created: "2026-12-11T10:00:00Z",
      started_at: "2026-12-11T10:01:00Z",
      stopped_at: "2026-12-11T10:10:00Z",
      agent_info: {},
      route_context: "",
      agent_path: "/tmp/agent",
      agent_removed: false,
      note: "",
    };
    const removed: PivotSession = { ...base, id: "pivot-2", agent_removed: true };
    const { open } = collectLeftOpen([], [], [base, removed]);
    expect(open).toHaveLength(1);
    expect(open[0].source).toBe("pivot");
    expect(open[0].refId).toBe("pivot-1");
    expect(open[0].what).toContain("/tmp/agent");
  });

  it("keeps a plugin run open until its own cleanup ran cleanly with the same targets and arguments", () => {
    const run = { plugin_id: "probe", targets: ["10.0.0.10", "10.0.0.11"], arguments: { port: 8443, label: "a" } };
    const opened = makePlan({
      id: "plan-run",
      kind: "plugin",
      created: "2026-12-12T10:00:00Z",
      acting: { ...run, cleanup: false },
      result: { left_open: true, ok: true },
      note: "Left open: plugin probe declares a cleanup run.",
    });
    const cleanup = (id: string, acting: Record<string, unknown>, result: Record<string, unknown>) =>
      makePlan({ id, kind: "plugin", created: "2026-12-12T11:00:00Z", acting: { ...run, cleanup: true, ...acting }, result });

    const alone = collectLeftOpen([opened], []);
    expect(alone.open).toHaveLength(1);
    expect(alone.open[0].what).toBe("what plugin probe left on 10.0.0.10, 10.0.0.11");
    expect(alone.open[0].howToClose).toContain("cleanup run");

    // not closed by: a cleanup that failed, one for other arguments, other targets, or another plugin
    for (const other of [
      cleanup("c-failed", {}, { cleanup: true, ok: false }),
      cleanup("c-args", { arguments: { port: 22, label: "a" } }, { cleanup: true, ok: true }),
      cleanup("c-targets", { targets: ["10.0.0.10"] }, { cleanup: true, ok: true }),
      cleanup("c-plugin", { plugin_id: "other" }, { cleanup: true, ok: true }),
    ]) {
      expect(collectLeftOpen([opened, other], []).open).toHaveLength(1);
    }

    // closed by its cleanup, whatever order the targets and arguments were written in
    const closing = cleanup("c-ok", { targets: ["10.0.0.11", "10.0.0.10"], arguments: { label: "a", port: 8443 } }, { cleanup: true, ok: true });
    const { open, closed } = collectLeftOpen([opened, closing], []);
    expect(open).toHaveLength(0);
    expect(closed[0].closedBy?.planId).toBe("c-ok");

    // one cleanup closes one run: a second run of the same stays open
    const again = makePlan({ ...opened, id: "plan-run-2", kind: "plugin", acting: { ...run, cleanup: false }, result: { left_open: true, ok: true } });
    expect(collectLeftOpen([opened, again, closing], []).open).toHaveLength(1);
  });
});
