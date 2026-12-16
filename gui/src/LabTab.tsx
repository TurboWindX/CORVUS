import { useEffect, useRef, useState } from "react";
import { api, type LabBuild, type LabCheck, type LabConfig, type LabDeployStatus, type LabLayout, type LabPartial,
  type LabRange, type LabRangeRow, type LabRanges, type LabSnapshots, type LabSource, type LabSwitch } from "./api";
import { RangeMap, rangeMap } from "./LabMap";
import { LogHistory, RangeExports, ServerPanel, TestingAccess, partialNotice, snapshotGroups, typedExactly, words } from "./LabParts";

interface Certificate { subject: string; expires: string; cert_sha256: string }
const empty: LabConfig = { base_url: "", user_id: "", cert_sha256: "", range_id: "", has_api_key: false };

/** What the operator confirms before a switch: which engagement becomes active, and what starts. */
export function switchPrompt(row: LabRangeRow, powerOn: boolean, activeEngagement?: string) {
  const leaving = activeEngagement && activeEngagement !== row.engagement
    ? ` Engagement ${activeEngagement} stays as it is and stops being the active one.` : "";
  const power = powerOn ? " Its VMs are powered on." : "";
  return `Switch to lab ${row.range_id}? Engagement ${row.engagement} becomes active, with the range's networks in scope ` +
    `and its WireGuard profile as the way out.${power}${leaving}`;
}

/** What a finished switch says, including what was left out of scope. */
export function switchNotice(res: LabSwitch) {
  const scope = res.cidrs.length ? res.cidrs.join(", ")
    : "nothing yet (its VMs report no address: they are off, still starting, or not deployed. Once they are up, use Refresh this lab)";
  const skipped = res.skipped.length ? ` Not taken into scope (outside the range's network): ${res.skipped.join(", ")}.` : "";
  return `${res.created ? "Created and switched" : "Switched"} to ${res.engagement}. In scope: ${scope}.${skipped}`;
}

export function syncNote(kind?: string) {
  return kind === "lab"
    ? "Imports Ludus WireGuard config and VM /24 subnets into the active lab engagement."
    : "Sync requires an active lab engagement.";
}

export function snapshotAction(input: string, revert: boolean, confirm: (message: string) => boolean, vms = "range VMs") {
  const name = input.trim();
  if (!name) return null;
  const prompt = revert ? `Revert ${vms} to “${name}”? Changes since that snapshot will be lost.`
    : `Create snapshot “${name}” for the ${vms}?`;
  if (!confirm(prompt)) return null;
  return { path: revert ? "/lab/snapshots/revert" : "/lab/snapshots", name };
}

/** What a config asks of the Ludus host, in one line, with what would stop a deploy named. */
export function buildSummary(check: Pick<LabCheck, "vms" | "ram_gb" | "cpus" | "templates"> | null) {
  if (!check) return "This is not a range config CORVUS can read (it needs a `ludus` list). Ludus has the last word when it is saved.";
  const missing = check.templates.filter(t => t.built !== true).map(t => t.name);
  const asks = `${check.vms} VM${check.vms === 1 ? "" : "s"} · ${check.ram_gb} GB RAM · ${check.cpus} CPUs (plus the range router)`;
  return missing.length ? `${asks} · template not built on this server: ${missing.join(", ")}` : asks;
}

/** Where a deploy stands, and what happened to the snapshot that was to follow it. */
export function deployLine(status: LabDeployStatus | null) {
  if (!status) return "";
  const d = status.deploy;
  const snapshot = !d || !d.snapshot ? ""
    : d.snapshot_state === "unknown" ? ` Snapshot “${d.snapshot}” has an unknown outcome.`
    : d.snapshot_state === "taken" ? ` Snapshot “${d.snapshot}” taken.`
    : d.snapshot_state === "waiting" || d.snapshot_state === "taking" ? ` Snapshot “${d.snapshot}” follows when the deploy ends in SUCCESS.`
    : ` Snapshot “${d.snapshot}” was not taken.`;
  const limited = d?.partial && d.ended == null ? " Limited deploy: only the steps, roles or VMs chosen." : "";
  return `Range ${status.range_id} · ${status.state || "state unknown"} · ${status.vms} VM${status.vms === 1 ? "" : "s"}.${limited}${snapshot}${d?.error ? ` ${d.error}` : ""}`;
}

/** A destroy goes ahead only when the operator typed the ID of the range that is shown. */
export function destroyConfirmed(rangeId: string, typed: string | null) {
  return !!rangeId && typed === rangeId;
}

const DEPLOYING = new Set(["DEPLOYING", "DESTROYING"]);

/** Which part of the Lab tab is shown. The parts stay mounted, so nothing typed is lost by looking elsewhere. */
export type LabView = "labs" | "range" | "build" | "snapshots" | "server" | "connection";

/** Where the Lab tab opens: at the connection until there is one, then at the labs until one is shown. */
export function firstView(config: { has_api_key: boolean; range_id: string }): LabView {
  return !config.has_api_key ? "connection" : config.range_id ? "range" : "labs";
}

/** The colour of a range state badge. */
export function stateBadge(state: string) {
  return state === "SUCCESS" ? "allow" : state === "ERROR" || state === "ABORTED" ? "deny"
    : state === "DEPLOYING" || state === "DESTROYING" ? "ask" : "";
}

function BuildPanel({ rangeId, disabled, onLayout }: { rangeId: string; disabled: boolean; onLayout: (layout: LabLayout | null) => void }) {
  const [build, setBuild] = useState<LabBuild | null>(null);
  const [text, setText] = useState("");
  const [check, setCheck] = useState<LabCheck | null>(null);
  const [roles, setRoles] = useState<LabSource["roles"]>([]);
  const [source, setSource] = useState("example");
  const [snapshot, setSnapshot] = useState("clean");
  const [tags, setTags] = useState<string[]>([]);
  const [onlyRoles, setOnlyRoles] = useState("");
  const [limit, setLimit] = useState("");
  const [blueprint, setBlueprint] = useState({ id: "", name: "" });
  const [status, setStatus] = useState<LabDeployStatus | null>(null);
  const [log, setLog] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [unreadable, setUnreadable] = useState("");
  const cursor = useRef(0);
  const state = status?.state ?? "";
  const running = DEPLOYING.has(state) || (status?.deploy != null && status.deploy.ended == null);

  async function poll() {
    try {
      const s = await api<LabDeployStatus>(`/lab/deploy?cursor=${cursor.current}`);
      cursor.current = s.cursor;
      setStatus(s);
      if (s.log) setLog(prev => (prev + s.log).slice(-200_000));
    } catch (e) { setError(String(e)); }
  }

  useEffect(() => {
    let active = true;
    setBuild(null); setText(""); setCheck(null); setRoles([]); setStatus(null); setLog(""); setError(""); setNotice("");
    setTags([]); setOnlyRoles(""); setLimit(""); setBlueprint({ id: "", name: "" }); setUnreadable("");
    cursor.current = 0;
    onLayout(null);
    if (!rangeId) return;
    void (async () => {
      try {
        const b = await api<LabBuild>("/lab/build");
        if (!active) return;
        setBuild(b); setText(b.config); setCheck(b.check); onLayout(b.check?.layout ?? null);
        await poll();
      } catch (e) { if (active) setError(String(e)); }
    })();
    return () => { active = false; };
  }, [rangeId]);

  // Followed closely while something is being built, and now and then otherwise.
  useEffect(() => {
    if (!rangeId || !build) return;
    const timer = window.setInterval(() => void poll(), running ? 4000 : 30000);
    return () => window.clearInterval(timer);
  }, [rangeId, build, running]);

  // The drawing follows the editor: an edit is read again shortly after the typing stops.
  useEffect(() => {
    if (!build) return;
    if (text === build.config) { setCheck(build.check); setUnreadable(""); return; }
    if (!text.trim()) { setCheck(null); setUnreadable("The config is empty."); return; }
    let active = true;
    const timer = window.setTimeout(() => {
      api<LabCheck>("/lab/build/check", { config: text })
        .then(c => { if (active) { setCheck(c); setUnreadable(""); } })
        .catch(e => { if (active) { setCheck(null); setUnreadable(String(e)); } });
    }, 700);
    return () => { active = false; window.clearTimeout(timer); };
  }, [text, build]);

  async function run(action: () => Promise<void>) {
    setBusy(true); setError(""); setNotice("");
    try { await action(); } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }

  if (!rangeId) return <fieldset className="lab-panel" disabled><legend>Build</legend>
    <p>Show a range (Labs) to set its config and deploy it. A build always names its range.</p></fieldset>;
  const edited = !!build && text !== build.config;
  const options = [tags.length ? `steps ${tags.join(", ")}` : "", words(onlyRoles).length ? `roles ${words(onlyRoles).join(", ")}` : "",
    words(limit).length ? `VMs ${words(limit).join(", ")}` : ""].filter(Boolean);
  return <fieldset className="lab-panel" disabled={disabled || busy || !build}>
    <legend>Build · {rangeId}</legend>
    <p>The range&rsquo;s config as Ludus holds it. Edit it, or start from a blueprint on the server, save it, then deploy.
      A deploy builds what is missing and configures every VM; it does not remove VMs that are already there.</p>
    <div className="lab-actions">
      <label>Start from<select value={source} onChange={e => setSource(e.target.value)}>
        <option value="example">Ludus example config</option>
        {build?.blueprints.map(b => <option key={b.id} value={b.id}>Blueprint: {b.name || b.id}</option>)}
      </select></label>
      <button onClick={() => void run(async () => {
        const s = await api<LabSource>(`/lab/build/source?source=${encodeURIComponent(source)}`);
        setText(s.config); setCheck(s.check); setRoles(s.roles);
        setNotice("Loaded into the editor and drawn beside it. Nothing is changed on the range until you save.");
      })}>Load</button>
      {edited && <button onClick={() => { if (build) { setText(build.config); setCheck(build.check); setRoles([]); } }}>Discard edits</button>}
    </div>
    <div className="lab-build-cols">
      <div>
        <h4>Config{edited ? " · edited, not saved" : " · as saved on the range"}</h4>
        <textarea className="lab-config" spellCheck={false} rows={28} value={text} onChange={e => setText(e.target.value)} />
      </div>
      <div>
        <h4>What it builds{edited ? " · preview of the edits" : ""}</h4>
        {check ? <RangeMap model={rangeMap(check.layout, null)} layout={check.layout} />
          : <p className="lab-map-empty">{unreadable || "Reading the config…"}</p>}
      </div>
    </div>
    {check && <p>{buildSummary(check)}</p>}
    {roles.some(r => !r.installed) && <p role="alert">Roles this blueprint needs that are not installed on the server:
      {" "}{roles.filter(r => !r.installed).map(r => r.name).join(", ")}. Install them with Ludus before deploying.</p>}
    <div className="lab-actions">
      <button disabled={!edited || running} onClick={() => void run(async () => {
        const done = await api<{ check: LabCheck }>("/lab/build/config", { config: text, force: false });
        setBuild(b => b && { ...b, config: text, check: done.check }); setCheck(done.check); onLayout(done.check.layout);
        setNotice("Config saved to the range. Deploy to build it.");
      })}>Save config to range</button>
    </div>
    <details className="lab-details">
      <summary>Deploy options{options.length ? ` · ${options.join(" · ")}` : ""}</summary>
      <p>Left empty, a deploy runs every step on every VM. Narrow it to redo part of a range that is already built.</p>
      <div className="lab-fields">
        <label>Only these steps (tags)<select multiple size={6} value={tags}
          onChange={e => setTags([...e.target.selectedOptions].map(o => o.value))}>
          {(build?.tags ?? []).map(t => <option key={t}>{t}</option>)}</select></label>
        <label>Only these roles<input value={onlyRoles} placeholder="namespace.role" onChange={e => setOnlyRoles(e.target.value)} /></label>
        <label>Only these VMs (names)<input value={limit} placeholder={`${rangeId}-vm-name`} onChange={e => setLimit(e.target.value)} /></label>
      </div>
      {options.length > 0 && <button onClick={() => { setTags([]); setOnlyRoles(""); setLimit(""); }}>Clear options</button>}
    </details>
    <div className="lab-actions">
      <label>Snapshot when deployed (empty for none)<input value={snapshot} maxLength={40} onChange={e => setSnapshot(e.target.value)} /></label>
      <button disabled={running || edited} title={edited ? "Save or discard the edits first: a deploy uses the saved config." : undefined}
        onClick={() => {
          const after = snapshot.trim() ? ` A snapshot “${snapshot.trim()}” is taken when it ends in SUCCESS.` : "";
          const narrowed = options.length ? ` Limited to: ${options.join("; ")}.` : "";
          if (!window.confirm(`Deploy range ${rangeId} from its saved config (${buildSummary(build?.check ?? null)})? This can take from minutes to hours.${narrowed}${after}`)) return;
          void run(async () => {
            await api("/lab/deploy", { snapshot: snapshot.trim(), tags, only_roles: words(onlyRoles), limit: words(limit) });
            setNotice("Deploy started."); await poll();
          });
        }}>Deploy</button>
      {running && <button onClick={() => {
        if (window.confirm(`Abort the deploy of ${rangeId}? VMs built so far stay as they are.`)) void run(async () => {
          await api("/lab/deploy/abort", {}); setNotice("Abort accepted."); await poll();
        });
      }}>Abort deploy</button>}
      <button disabled={running} onClick={() => {
        const typed = window.prompt(`Destroy every VM of range ${rangeId}? What is on them, and their snapshots, is lost. The range and its config stay.\n\nType the range ID to go ahead.`);
        if (!destroyConfirmed(rangeId, typed)) { if (typed !== null) setError("Not destroyed: what was typed is not the range ID."); return; }
        void run(async () => { await api("/lab/destroy", { range_id: rangeId }); setNotice("Destroy accepted."); await poll(); });
      }}>Destroy VMs…</button>
    </div>
    {error && <div role="alert" className="banner error">{error}</div>}
    {(notice || status) && <p role="status">{notice ? `${notice} ` : ""}{deployLine(status)}</p>}
    {log && <pre className="lab-log" aria-label="Deploy log">{log}</pre>}
    <LogHistory rangeId={rangeId} />
    <details className="lab-details">
      <summary>Save as blueprint</summary>
      <p>Keeps this range&rsquo;s saved config on the Ludus server under a name, to start another range from later.</p>
      <div className="lab-actions">
        <label>Blueprint ID<input value={blueprint.id} maxLength={64} placeholder="exchange-2019"
          onChange={e => setBlueprint({ ...blueprint, id: e.target.value.trim().toLowerCase() })} /></label>
        <label>Name<input value={blueprint.name} maxLength={120} onChange={e => setBlueprint({ ...blueprint, name: e.target.value })} /></label>
        <button disabled={edited || !/^[a-z0-9][a-z0-9_-]*$/.test(blueprint.id) || !blueprint.name.trim()} onClick={() => void run(async () => {
          await api("/lab/blueprints/save", { blueprint_id: blueprint.id, name: blueprint.name.trim(), description: "" });
          const b = await api<LabBuild>("/lab/build");
          setBuild(b); setBlueprint({ id: "", name: "" }); setNotice(`Saved as blueprint ${blueprint.id}.`);
        })}>Save as blueprint</button>
      </div>
    </details>
  </fieldset>;
}

async function readRange() {
  return Promise.all([api<LabRange>("/lab/range"), api<LabSnapshots>("/lab/snapshots")]);
}

interface LabProps { engagementKind?: string; engagementName?: string; onChanged?: () => void }

function LabControls({ engagementKind, engagementName, onChanged }: LabProps) {
  const [ranges, setRanges] = useState<LabRanges | null>(null);
  const [rangesError, setRangesError] = useState("");
  const [powerOn, setPowerOn] = useState(false);
  const [saved, save] = useState(empty);
  const [form, edit] = useState(empty);
  const [key, setKey] = useState("");
  const [cert, setCert] = useState<Certificate | null>(null);
  const [range, setRange] = useState<LabRange | null>(null);
  const [snapshots, setSnapshots] = useState<LabSnapshots["snapshots"]>([]);
  const [name, setName] = useState("");
  const [about, setAbout] = useState("");
  const [withRam, setWithRam] = useState(true);
  const [ticked, setTicked] = useState<number[]>([]);
  const [fresh, setFresh] = useState({ id: "", name: "" });
  const [view, setView] = useState<LabView>("connection");
  const [layout, setLayout] = useState<LabLayout | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const config = await api<LabConfig>("/lab/config");
        if (!active) return;
        save(config); edit(config); setView(firstView(config));
        if (config.has_api_key) {
          void readRanges();
          const [r, s] = await readRange();
          if (active) { setRange(r); setSnapshots(s.snapshots); }
        }
      } catch (e) {
        if (active) setError(String(e));
      } finally {
        if (active) setBusy(false);
      }
    }
    void load();
    return () => { active = false; };
  }, []);

  async function run(action: () => Promise<void>) {
    setBusy(true); setError(""); setNotice("");
    try { await action(); }
    catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  }

  // The list of labs is read on its own: a range that cannot be read must not hide the list
  // that lets the operator pick another one.
  async function readRanges() {
    try { setRanges(await api<LabRanges>("/lab/ranges")); setRangesError(""); }
    catch (e) { setRangesError(String(e)); }
  }

  async function refresh() {
    setRange(null); setSnapshots([]); setTicked([]);
    void readRanges();
    const [r, s] = await readRange();
    setRange(r); setSnapshots(s.snapshots);
  }

  function switchTo(row: LabRangeRow) {
    if (!window.confirm(switchPrompt(row, powerOn, engagementName))) return;
    void run(async () => {
      const res = await api<LabSwitch>("/lab/switch", { range_id: row.range_id, power_on: powerOn });
      onChanged?.();
      const config = await api<LabConfig>("/lab/config");
      save(config); edit(config);
      await refresh();
      setNotice(switchNotice(res));
    });
  }

  // The VMs ticked in the table are what power and snapshots act on; with none ticked, every VM.
  const chosen = (range?.vms ?? []).filter(vm => ticked.includes(vm.proxmoxID));
  const chosenText = chosen.length ? `${chosen.length} ticked VM${chosen.length === 1 ? "" : "s"} (${chosen.map(vm => vm.name).join(", ")})` : "";

  function power(on: boolean) {
    const which = chosenText || `every VM of ${range?.range_id || "the default range"}`;
    if (!on && !window.confirm(`Power off ${which}? Nothing on disk is lost; anything running on them stops.`)) return;
    void run(async () => {
      await api("/lab/power", { on, ...(chosen.length ? { machines: chosen.map(vm => vm.name) } : {}) });
      setNotice(`Power ${on ? "on" : "off"} accepted for ${which}. Ludus takes a moment; refresh to see it.`);
    });
  }

  function destroyVm(vm: LabRange["vms"][number]) {
    const typed = window.prompt(`Destroy VM ${vm.name}? What is on it, and its snapshots, is lost. The range's config still names it, so the next deploy builds it again.\n\nType the VM's name to go ahead.`);
    if (!typedExactly(vm.name, typed)) { if (typed !== null) setError("Not destroyed: what was typed is not the VM's name."); return; }
    void run(async () => { await api("/lab/vm/destroy", { vmid: vm.proxmoxID, name: vm.name }); await refresh(); setNotice(`VM ${vm.name} destroyed.`); });
  }

  function snapshot(revert: boolean, input: string, has?: number[]) {
    // A revert reaches only VMs that have the snapshot: the ticked ones among them, or all of them.
    const ids = chosen.map(vm => vm.proxmoxID).filter(id => !has || has.includes(id));
    if (revert && chosen.length && !ids.length) { setError(`None of the ticked VMs has a snapshot “${input}”.`); return; }
    const action = snapshotAction(input, revert, message => window.confirm(message), ids.length ? `${ids.length} ticked VM${ids.length === 1 ? "" : "s"}` : undefined);
    if (!action) return;
    void run(async () => {
      const body = { name: action.name, ...(ids.length ? { vmids: ids } : {}) };
      const res = await api<LabPartial>(action.path, revert ? body : { ...body, description: about.trim(), include_ram: withRam });
      if (!revert) { setName(""); setAbout(""); }
      await refresh();
      setNotice(partialNotice(revert ? `Reverted to “${action.name}”:` : `Snapshot “${action.name}” made on`, res));
    });
  }

  function removeSnapshot(snapshotName: string, has: number[]) {
    const ids = chosen.map(vm => vm.proxmoxID).filter(id => has.includes(id));
    if (chosen.length && !ids.length) { setError(`None of the ticked VMs has a snapshot “${snapshotName}”.`); return; }
    const from = ids.length ? `${ids.length} ticked VM${ids.length === 1 ? "" : "s"}` : `all ${has.length} VM${has.length === 1 ? "" : "s"} that have it`;
    if (!window.confirm(`Delete snapshot “${snapshotName}” from ${from}? The VMs stay as they are; that point can no longer be reverted to.`)) return;
    void run(async () => {
      const res = await api<LabPartial>("/lab/snapshots/remove", { name: snapshotName, ...(ids.length ? { vmids: ids } : {}) });
      await refresh();
      setNotice(partialNotice(`Snapshot “${snapshotName}” deleted from`, res));
    });
  }

  function deleteRange(row: LabRangeRow) {
    const typed = window.prompt(`Delete range ${row.range_id} from the Ludus server? It has no VMs; its config is lost. Its lab engagement and evidence in CORVUS stay.\n\nType the range ID to go ahead.`);
    if (!typedExactly(row.range_id, typed)) { if (typed !== null) setError("Not deleted: what was typed is not the range ID."); return; }
    void run(async () => {
      await api("/lab/ranges/delete", { range_id: row.range_id, confirm: row.range_id });
      const config = await api<LabConfig>("/lab/config");
      save(config); edit(config); await refresh();
      setNotice(`Range ${row.range_id} deleted.`);
    });
  }

  const dirty = form.base_url !== saved.base_url || form.user_id !== saved.user_id ||
    form.cert_sha256 !== saved.cert_sha256 || !!key;
  const ready = !busy && !dirty && saved.has_api_key;
  const groups = snapshotGroups(snapshots);
  const connected = saved.has_api_key && !dirty;
  const model = rangeMap(layout, range?.vms ?? null);
  const shown = range?.range_id || saved.range_id;
  const views: [LabView, string][] = [["labs", "Labs"], ["range", shown ? `Range · ${shown}` : "Range"], ["build", "Build"],
    ["snapshots", `Snapshots${groups.length ? ` · ${groups.length}` : ""}`], ["server", "Templates and roles"], ["connection", "Connection"]];
  return <div className="lab-tab">
    <div className="lab-nav">
      <div className="seg-group" role="tablist" aria-label="Lab sections">
        {views.map(([id, label]) => <button key={id} role="tab" aria-selected={view === id} className={view === id ? "active" : ""}
          disabled={id !== "connection" && !saved.has_api_key} onClick={() => setView(id)}>{label}</button>)}
      </div>
      {range && connected && <span className="lab-nav-state">
        <span className={`badge ${stateBadge(range.state)}`}>{range.state || "state unknown"}</span>
        {range.testing && <span className="badge ask">testing mode</span>}
      </span>}
    </div>
    {error && <div role="alert" className="banner error">{error}</div>}
    {(busy || notice) && <p role="status">{busy ? "Contacting lab service…" : notice}</p>}
    <fieldset disabled={busy} className="lab-panel" hidden={view !== "connection"}>
      <legend>Ludus connection</legend>
      <div className="lab-fields">
        <label>Server URL<input type="url" placeholder="https://ludus.example:8080" value={form.base_url}
          onChange={e => { edit({ ...form, base_url: e.target.value, cert_sha256: "" }); setCert(null); }} /></label>
        <label>User ID (optional)<input value={form.user_id} onChange={e => edit({ ...form, user_id: e.target.value })} /></label>
        <label>API key<input type="password" autoComplete="new-password" value={key}
          placeholder={saved.has_api_key ? "Saved key" : "Enter API key"} onChange={e => setKey(e.target.value)} /></label>
      </div>
      <p>Server trust · {form.cert_sha256 ? <code>{form.cert_sha256}</code> : "System certificate authorities"}</p>
      <div className="lab-actions">
        <button disabled={!form.base_url} onClick={() => void run(async () => {
          setCert(null); setCert(await api<Certificate>("/lab/probe-cert", { base_url: form.base_url }));
        })}>Probe certificate</button>
        {form.cert_sha256 && <button onClick={() => { edit({ ...form, cert_sha256: "" }); setCert(null); }}>Use system trust</button>}
      </div>
      {cert && <div className="lab-cert">
        <p>Verify this SHA-256 fingerprint with the Ludus administrator before pinning.</p>
        <code>{cert.cert_sha256}</code><p>{cert.subject} · Expires {cert.expires}</p>
        <button onClick={() => { edit({ ...form, cert_sha256: cert.cert_sha256 }); setCert(null); }}>Pin this certificate</button>
      </div>}
      <button disabled={!form.base_url || !dirty || !!cert} onClick={() => void run(async () => {
        const config = await api<LabConfig>("/lab/config", { base_url: form.base_url, user_id: form.user_id,
          cert_sha256: form.cert_sha256, api_key: key || undefined });
        setKey(""); save(config); edit(config); setNotice("Connection saved.");
        setRanges(null);
        if (config.has_api_key) { await refresh(); setView(firstView(config)); }
      })}>Save connection</button>
    </fieldset>
    <fieldset className="lab-panel" disabled={!ready} hidden={view !== "labs"}>
      <legend>Labs</legend>
      <p>One lab engagement for each Ludus range. Switching makes that engagement the active one, with the
        range&rsquo;s networks in scope and its WireGuard profile as the way out. Each lab keeps its own evidence and graph.
        To go back to a client engagement, select it in Scope.</p>
      {rangesError && <p role="alert">Could not list the ranges: {rangesError}</p>}
      {ranges && <>
        <label className="lab-check"><input type="checkbox" checked={powerOn} onChange={e => setPowerOn(e.target.checked)} />
          Power on the range&rsquo;s VMs when switching</label>
        <table><thead><tr>{["Range", "Name", "State", "VMs", "Testing", "Engagement", ""].map(t => <th key={t}>{t}</th>)}</tr></thead><tbody>
          {ranges.ranges.map(row => <tr key={row.range_id}>
            <td>{row.range_id}{row.range_id === saved.range_id ? " (shown below)" : ""}</td><td>{row.name || "—"}</td>
            <td><span className={`badge ${stateBadge(row.state)}`}>{row.state || "—"}</span></td><td>{row.vm_count ?? "—"}</td><td>{row.testing ? "On" : "Off"}</td>
            <td>{row.engagement}{row.engagement === engagementName ? " (active)" : ""}</td>
            <td><div className="lab-actions">
              {row.range_id !== saved.range_id && <button onClick={() => void run(async () => {
                const config = await api<LabConfig>("/lab/ranges/select", { range_id: row.range_id });
                save(config); edit(config); setView("range"); await refresh();
              })}>Show</button>}
              <button onClick={() => switchTo(row)}>{row.engagement === engagementName ? "Refresh this lab" : "Switch to this lab"}</button>
              {row.vm_count === 0 && <button onClick={() => deleteRange(row)}>Delete range…</button>}
            </div></td>
          </tr>)}
        </tbody></table>
        {!ranges.ranges.length && <p>This Ludus user has no range yet.</p>}
        {ranges.unusable > 0 && <p>{ranges.unusable} range(s) not listed: their ID is not one CORVUS can use as an engagement name.</p>}
        <details className="lab-details">
          <summary>New range</summary>
          <p>An empty range of its own, with its own network. Show it, give it a config in Build, then deploy.
            The Ludus host has to have room for it next to what is already running.</p>
          <div className="lab-actions">
            <label>Range ID<input value={fresh.id} maxLength={59} placeholder="exch2019" onChange={e => setFresh({ ...fresh, id: e.target.value.trim() })} /></label>
            <label>Name<input value={fresh.name} maxLength={120} placeholder="Exchange 2019 replica" onChange={e => setFresh({ ...fresh, name: e.target.value })} /></label>
            <button disabled={!/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(fresh.id) || !fresh.name.trim()} onClick={() => void run(async () => {
              await api("/lab/ranges/create", { range_id: fresh.id, name: fresh.name.trim(), description: "" });
              setFresh({ id: "", name: "" }); await readRanges();
              setNotice(`Range ${fresh.id} created. Show it to give it a config.`);
            })}>Create range</button>
          </div>
        </details>
      </>}
    </fieldset>
    <fieldset className="lab-panel" disabled={!ready} hidden={view !== "range"}>
      <legend>Range{range?.range_id ? ` · ${range.range_id}` : ""}</legend>
      {!saved.range_id && <p>This is the user&rsquo;s default range as Ludus has it. Show a range in Labs to build it or see it drawn from its config.</p>}
      <div className="lab-actions">
        <button onClick={() => void run(refresh)}>Refresh range</button>
        {range && <button onClick={() => power(true)}>Power on {chosen.length ? `ticked (${chosen.length})` : "all"}</button>}
        {range && <button onClick={() => power(false)}>Power off {chosen.length ? `ticked (${chosen.length})` : "all"}</button>}
        {range && <button onClick={() => {
          const message = range.testing ? "Stop testing? Ludus reverts participating VMs and restores network access."
            : "Start testing? Ludus snapshots participating VMs and restricts outbound traffic.";
          if (window.confirm(message)) void run(async () => {
            await api("/lab/testing", { enabled: !range.testing });
            setNotice("Testing mode change accepted."); await refresh();
          });
        }}>{range.testing ? "Stop testing" : "Start testing"}</button>}
      </div>
      {range && <>
        <RangeMap model={model} layout={layout} ticked={ticked}
          onTick={(id, on) => setTicked(on ? [...ticked, id] : ticked.filter(t => t !== id))}
          empty="This range has no VMs and no config that can be drawn. Give it one in Build."
          actions={c => c.live && !c.live.router ? <button onClick={() => destroyVm(c.live!)}>Destroy this VM…</button>
            : c.live?.router ? <p>The router is the way into the range and is kept out of scope.</p> : null} />
        {range.vms.length > 0 && <p>Tick machines to power or snapshot only those; with none ticked, every VM of the range.
          Open a machine to see its roles and domain.</p>}
        {model.groups.some(g => g.cards.some(c => c.pending)) && <p>Machines marked &ldquo;Not built yet&rdquo; are in the saved config and have no VM: deploy in Build to make them.</p>}
        <TestingAccess range={range} onDone={refresh} />
        {saved.range_id && <RangeExports rangeId={saved.range_id} />}</>}
      <button disabled={!ready || engagementKind !== "lab"} aria-describedby="lab-sync-note"
        onClick={() => {
          if (window.confirm("Import Ludus WireGuard config and VM subnets into the active lab engagement?")) {
            void run(async () => {
              const res = await api<{ cidrs?: string[]; vpn_file?: string }>("/lab/sync", {});
              const count = res.cidrs?.length ?? 0;
              setNotice(`Synced WireGuard (${res.vpn_file ?? "ludus-wg0.conf"}) and ${count} subnet(s) to lab engagement.`);
            });
          }
        }}>Sync WireGuard &amp; scope to lab engagement</button>
      <p id="lab-sync-note">{syncNote(engagementKind)}</p>
    </fieldset>
    <div hidden={view !== "build"}>
      <BuildPanel rangeId={connected ? saved.range_id : ""} disabled={!ready} onLayout={setLayout} />
    </div>
    <fieldset disabled={!ready || !range} className="lab-panel" hidden={view !== "snapshots"}>
      <legend>Snapshots{range?.range_id ? ` · ${range.range_id}` : ""}</legend>
      <p>{chosen.length ? `Acting on the ${chosenText}.` : "Acting on every VM of the range. Tick machines in Range to act on only those."}</p>
      <div className="lab-actions">
        <label>New snapshot<input value={name} maxLength={128} onChange={e => setName(e.target.value)} /></label>
        <label>Note (optional)<input value={about} maxLength={300} onChange={e => setAbout(e.target.value)} /></label>
        <label className="lab-check" title="With memory, a revert resumes the VMs as they were running. Without, it is quicker and smaller, and a revert starts them from cold.">
          <input type="checkbox" checked={withRam} onChange={e => setWithRam(e.target.checked)} />Include memory</label>
        <button disabled={!name.trim()} onClick={() => snapshot(false, name)}>Create snapshot</button>
      </div>
      {groups.length > 0 && <table><thead><tr>{["Snapshot", "Taken", "Memory", "VMs", "Note", ""].map((t, i) => <th key={i}>{t}</th>)}</tr></thead><tbody>
        {groups.map(g => <tr key={g.name}><td>{g.name}</td>
          <td>{g.time ? new Date(g.time * 1000).toLocaleString() : "—"}</td><td>{g.ram ? "Yes" : "No"}</td>
          <td title={g.vms.map(vm => vm.vmname).join(", ")}>{g.vms.length === (range?.vms.length ?? -1) ? `All ${g.vms.length}` : `${g.vms.length} of ${range?.vms.length ?? "?"}`}</td>
          <td>{g.description || "—"}</td>
          <td><div className="lab-actions">
            <button onClick={() => snapshot(true, g.name, g.vms.map(vm => vm.vmid))}>Revert</button>
            <button onClick={() => removeSnapshot(g.name, g.vms.map(vm => vm.vmid))}>Delete…</button>
          </div></td></tr>)}
      </tbody></table>}
      {range && !groups.length && <p>This range has no snapshot.</p>}
    </fieldset>
    <div hidden={view !== "server"}><ServerPanel disabled={!ready} /></div>
  </div>;
}

export function LabTab(props: { signedIn: boolean } & LabProps) {
  return props.signedIn
    ? <LabControls engagementKind={props.engagementKind} engagementName={props.engagementName} onChanged={props.onChanged} />
    : <p>Sign in as an operator to manage the lab.</p>;
}
