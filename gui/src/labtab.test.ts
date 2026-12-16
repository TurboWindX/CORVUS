import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { buildSummary, deployLine, destroyConfirmed, firstView, LabTab, snapshotAction, stateBadge, switchNotice, switchPrompt, syncNote } from "./LabTab";
import { powerWord, RangeMap, rangeMap } from "./LabMap";
import type { LabLayout, LabMachine } from "./api";
import { partialNotice, snapshotGroups, splitAccess, typedExactly, words } from "./LabParts";

describe("Lab operator controls", () => {
  it("keeps credentials and actions out of the signed-out view", () => {
    const html = renderToStaticMarkup(createElement(LabTab, { signedIn: false }));
    expect(html).toContain("Sign in as an operator");
    expect(html).not.toContain("<input");
    expect(html).not.toContain("<button");
  });
  it("renders password masking, an explicit probe, and the engagement-specific sync reason", () => {
    const html = renderToStaticMarkup(createElement(LabTab, { signedIn: true, engagementKind: "client" }));
    expect(html).toContain('type="password"');
    expect(html).toContain("Probe certificate");
    expect(html).toContain(syncNote("client"));
    expect(syncNote("lab")).toContain("WireGuard");
  });
  it("names the confirmed snapshot and distinguishes a destructive revert", () => {
    const confirm = vi.fn(() => false);
    expect(snapshotAction(" ", false, confirm)).toBeNull();
    expect(confirm).not.toHaveBeenCalled();
    expect(snapshotAction("clean", true, confirm)).toBeNull();
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining("will be lost"));
    confirm.mockReturnValue(true);
    expect(snapshotAction(" clean ", false, confirm)).toEqual({ path: "/lab/snapshots", name: "clean" });
    expect(confirm).toHaveBeenCalledWith("Create snapshot “clean” for the range VMs?");
    expect(snapshotAction("clean", true, confirm)).toEqual({ path: "/lab/snapshots/revert", name: "clean" });
  });
  it("says before a switch which engagement becomes active, what starts, and what is left behind", () => {
    const row = { range_id: "GOAD", name: "GOAD full", state: "SUCCESS", number: 2, vm_count: 5, testing: false, engagement: "lab-goad" };
    const fromClient = switchPrompt(row, true, "acme");
    expect(fromClient).toContain("Engagement lab-goad becomes active");
    expect(fromClient).toContain("Its VMs are powered on.");
    expect(fromClient).toContain("Engagement acme stays as it is and stops being the active one.");
    const refresh = switchPrompt(row, false, "lab-goad");
    expect(refresh).not.toContain("powered on");
    expect(refresh).not.toContain("stops being the active one");
    expect(switchPrompt(row, false)).not.toContain("stops being");
  });
  it("says what a config asks of the host and names a template that would stop the deploy", () => {
    const check = { vms: 2, ram_gb: 10, cpus: 5, templates: [{ name: "win2022", built: true, known: true }, { name: "win11", built: false, known: true }] };
    expect(buildSummary(check)).toBe("2 VMs · 10 GB RAM · 5 CPUs (plus the range router) · template not built on this server: win11");
    expect(buildSummary({ ...check, vms: 1, templates: [check.templates[0]] })).toBe("1 VM · 10 GB RAM · 5 CPUs (plus the range router)");
    expect(buildSummary({ ...check, templates: [{ name: "odd", built: null, known: false }] })).toContain("not built on this server: odd");
    expect(buildSummary(null)).toContain("not a range config");
  });
  it("tells where a deploy stands and whether its snapshot was taken", () => {
    const deploy = { range_id: "turbo", started: 1, ended: null, state: "DEPLOYING", snapshot: "clean", snapshot_state: "waiting", error: "" };
    const status = { range_id: "turbo", state: "DEPLOYING", vms: 1, deploy, log: "", cursor: 0 };
    expect(deployLine(null)).toBe("");
    expect(deployLine(status)).toBe("Range turbo · DEPLOYING · 1 VM. Snapshot “clean” follows when the deploy ends in SUCCESS.");
    expect(deployLine({ ...status, state: "SUCCESS", vms: 2, deploy: { ...deploy, snapshot_state: "taken" } })).toBe(
      "Range turbo · SUCCESS · 2 VMs. Snapshot “clean” taken.");
    expect(deployLine({ ...status, state: "ERROR", deploy: { ...deploy, snapshot_state: "not taken" } })).toContain("was not taken");
    expect(deployLine({ ...status, deploy: { ...deploy, snapshot_state: "unknown" } })).toContain("unknown outcome");
    expect(deployLine({ ...status, state: "SUCCESS", deploy: { ...deploy, snapshot_state: "failed", error: "The snapshot was not made: full." } }))
      .toBe("Range turbo · SUCCESS · 1 VM. Snapshot “clean” was not taken. The snapshot was not made: full.");
    expect(deployLine({ ...status, state: "", deploy: null })).toBe("Range turbo · state unknown · 1 VM.");
    expect(deployLine({ ...status, deploy: { ...deploy, snapshot: "", snapshot_state: "" } })).toBe("Range turbo · DEPLOYING · 1 VM.");
  });
  it("destroys only when the ID of the shown range was typed exactly", () => {
    expect(destroyConfirmed("turbo", "turbo")).toBe(true);
    for (const typed of ["Turbo", "turbo ", "", "GOAD", null]) expect(destroyConfirmed("turbo", typed)).toBe(false);
    expect(destroyConfirmed("", "")).toBe(false);
  });
  it("reports after a switch what is in scope and what was left out", () => {
    const res = { engagement: "lab-goad", created: true, was_active: "acme", range_id: "GOAD", powered_on: false,
      cidrs: ["10.2.10.0/24"], excluded: ["10.2.10.254/32"], skipped: ["8.8.8.8"], vpn_file: "vpn/ludus-wg0.conf" };
    expect(switchNotice(res)).toBe(
      "Created and switched to lab-goad. In scope: 10.2.10.0/24. Not taken into scope (outside the range's network): 8.8.8.8.");
    const empty = switchNotice({ ...res, created: false, cidrs: [], skipped: [] });
    expect(empty).toContain("Switched to lab-goad.");
    expect(empty).toContain("nothing yet");
    expect(empty).not.toContain("Not taken into scope");
  });
});

describe("Lab actions on part of a range", () => {
  it("reads names typed in one field, each once", () => {
    expect(words(" exch-dc, exch-mail\nexch-dc ,, ")).toEqual(["exch-dc", "exch-mail"]);
    expect(words("  ")).toEqual([]);
  });

  it("tells addresses from names in what testing mode is asked to let through", () => {
    expect(splitAccess("example.org 192.0.2.10, 2001:db8::1 updates.example.org 10.0.0")).toEqual({
      ips: ["192.0.2.10", "2001:db8::1"], domains: ["example.org", "updates.example.org", "10.0.0"],
    });
  });

  it("says what was done and repeats the reason for what was not", () => {
    expect(partialNotice("Snapshot “pre” made on", { ok: true, done: 6, errors: [] })).toBe("Snapshot “pre” made on 6 VMs.");
    expect(partialNotice("Reverted to “pre”:", { ok: false, done: 1, errors: [
      { what: "exch-router", why: "snapshot does not exist" }, { what: "exch-dc", why: "" }] }))
      .toBe("Reverted to “pre”: 1 VM. Not done: exch-router (snapshot does not exist); exch-dc.");
    expect(partialNotice("Now let through:", { ok: true, done: 2, errors: [] }, "entry", "entries")).toBe("Now let through: 2 entries.");
  });

  it("lists snapshots once by name, newest first, with the VMs that have each", () => {
    const row = (name: string, vmid: number, time: number | null, ram = true, description = "") =>
      ({ name, vmid, vmname: `vm${vmid}`, time, ram, description });
    const groups = snapshotGroups([row("clean", 1, 100, true, "first"), row("pre", 2, 300, false), row("clean", 2, 120, false),
      row("old", 3, null)]);
    expect(groups.map(g => g.name)).toEqual(["pre", "clean", "old"]);
    expect(groups[1]).toEqual({ name: "clean", time: 120, ram: false, description: "first",
      vms: [{ vmid: 1, vmname: "vm1" }, { vmid: 2, vmname: "vm2" }] });
    expect(snapshotGroups([])).toEqual([]);
  });

  it("names the ticked VMs in a snapshot prompt and takes only an exactly typed name for a destroy", () => {
    const confirm = vi.fn(() => true);
    expect(snapshotAction("pre", true, confirm, "2 ticked VMs")).toEqual({ path: "/lab/snapshots/revert", name: "pre" });
    expect(confirm).toHaveBeenCalledWith("Revert 2 ticked VMs to “pre”? Changes since that snapshot will be lost.");
    expect(typedExactly("exch-dc", "exch-dc")).toBe(true);
    for (const typed of ["EXCH-DC", "exch-dc ", "", null]) expect(typedExactly("exch-dc", typed)).toBe(false);
    expect(typedExactly("", "")).toBe(false);
  });

  it("says when a running deploy was limited to part of the range", () => {
    const deploy = { range_id: "exch", started: 1, ended: null, state: "DEPLOYING", snapshot: "", snapshot_state: "", error: "", partial: true };
    const status = { range_id: "exch", state: "DEPLOYING", vms: 2, deploy, log: "", cursor: 0 };
    expect(deployLine(status)).toBe("Range exch · DEPLOYING · 2 VMs. Limited deploy: only the steps, roles or VMs chosen.");
    expect(deployLine({ ...status, deploy: { ...deploy, partial: false } })).toBe("Range exch · DEPLOYING · 2 VMs.");
  });
});

describe("A range drawn from its config", () => {
  const vm = (name: string, more: Partial<LabMachine> = {}): LabMachine => ({
    name, hostname: "", template: "win2022", built: true, os: "windows", vlan: 10, ip: "10.3.10.10", cpus: 4, ram_gb: 8,
    ram_min_gb: null, domain: null, roles: [], ...more });
  const layout: LabLayout = {
    router: { name: "exch-router", hostname: "", template: "debian-13", built: true, cpus: 2, ram_gb: 2, ram_min_gb: 1, roles: [] },
    vlans: [{ vlan: 10, vms: [vm("exch-dc", { domain: { fqdn: "corp.example", role: "primary-dc" }, roles: ["a.adcs", "b.exchange"] }),
      vm("exch-mail", { ip: "10.3.10.20", built: false, template: "win2019" })] },
      { vlan: 99, vms: [vm("exch-kali", { os: "kali", template: "kali", cpus: null, ram_gb: null, ip: "10.3.99.1" })] }],
    inter_vlan: "REJECT", external: "ACCEPT",
    rules: [{ name: "kali to dc", src: "VLAN 99", dst: "VLAN 10 .10", protocol: "tcp", ports: "445", action: "ACCEPT" }],
  };
  const live = (name: string, proxmoxID: number, poweredOn: boolean | null, router = false, ip: string | null = null) =>
    ({ name, proxmoxID, poweredOn, router, ip, os: null });

  it("lays a config out by VLAN before anything is built, and says nothing of power", () => {
    const model = rangeMap(layout, null);
    expect(model.groups.map(g => [g.title, g.cards.map(c => c.name)])).toEqual([
      ["VLAN 10", ["exch-dc", "exch-mail"]], ["VLAN 99", ["exch-kali"]]]);
    expect(model.totals).toEqual({ vms: 3, cpus: 8, ram_gb: 16 });
    expect(model.router?.name).toBe("exch-router");
    expect(model.groups.flatMap(g => g.cards).every(c => c.live === null && !c.pending && powerWord(c) === "")).toBe(true);
    expect(model.extras).toEqual([]);
  });

  it("joins the config with the VMs Ludus has: what runs, what is still to build, what the config no longer names", () => {
    const model = rangeMap(layout, [live("exch-router", 200, true, true), live("exch-dc", 201, true, false, "10.3.10.11"),
      live("exch-kali", 203, false), live("exch-old", 209, null)]);
    const [dc, mail] = model.groups[0].cards;
    expect([powerWord(dc), dc.ip, dc.live?.proxmoxID]).toEqual(["On", "10.3.10.11", 201]);  // the address Ludus reports wins
    expect([powerWord(mail), mail.pending, mail.live, mail.ip]).toEqual(["Not built yet", true, null, "10.3.10.20"]);
    expect(powerWord(model.groups[1].cards[0])).toBe("Off");
    expect(model.extras.map(c => [c.name, powerWord(c)])).toEqual([["exch-old", "Power unknown"]]);
    expect([model.router?.live?.proxmoxID, model.router?.pending]).toEqual([200, false]);
    // A config VM is matched to one VM only, and never to the router.
    const twice = rangeMap({ ...layout, vlans: [{ vlan: 10, vms: [vm("same"), vm("same")] }] }, [live("same", 1, true), live("same", 2, true, true)]);
    expect(twice.groups[0].cards.map(c => c.live?.proxmoxID ?? null)).toEqual([1, null]);
  });

  it("shows the built VMs alone when there is no config to draw", () => {
    const model = rangeMap(null, [live("r", 1, true, true), live("a", 2, true), live("b", 3, false)]);
    expect(model.groups).toEqual([expect.objectContaining({ title: "Built VMs" })]);
    expect(model.groups[0].cards.map(c => c.name)).toEqual(["a", "b"]);
    expect(model.router?.name).toBe("r");
    expect(rangeMap(null, []).groups).toEqual([]);
  });

  it("renders machines, a template that is not built, roles and rules, and ticks only built VMs", () => {
    const model = rangeMap(layout, [live("exch-dc", 201, true)]);
    const html = renderToStaticMarkup(createElement(RangeMap, { model, layout, ticked: [201], onTick: () => undefined }));
    expect(html).toContain("3 VMs · 8 CPUs · 16 GB RAM");
    expect(html).toContain("VLAN 10");
    expect(html).toContain("win2019 · not built on this server");
    expect(html).toContain("corp.example (primary-dc)");
    expect(html).toContain("<li>b.exchange</li>");
    expect(html).toContain("kali to dc");
    expect(html.match(/type="checkbox"/g)?.length).toBe(1);
    expect(html).toContain("Not built yet");
    const text = renderToStaticMarkup(createElement(RangeMap, { model: rangeMap(null, null), layout: null, empty: "Nothing here." }));
    expect(text).toContain("Nothing here.");
  });

  it("escapes what a config says", () => {
    const hostile = { ...layout, vlans: [{ vlan: 10, vms: [vm("<img src=x onerror=alert(1)>", { roles: ["<script>x</script>"] })] }] };
    const html = renderToStaticMarkup(createElement(RangeMap, { model: rangeMap(hostile, null), layout: hostile }));
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<script>");
  });

  it("opens at the connection until there is one, then at the labs until a range is shown", () => {
    expect(firstView({ has_api_key: false, range_id: "" })).toBe("connection");
    expect(firstView({ has_api_key: true, range_id: "" })).toBe("labs");
    expect(firstView({ has_api_key: true, range_id: "GOAD" })).toBe("range");
    expect(["SUCCESS", "ERROR", "ABORTED", "DEPLOYING", "DESTROYING", "NEVER DEPLOYED", ""].map(stateBadge))
      .toEqual(["allow", "deny", "deny", "ask", "ask", "", ""]);
  });
});
