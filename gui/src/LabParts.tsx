import { useEffect, useRef, useState } from "react";
import { api, type LabAnsibleItem, type LabLogEntry, type LabPartial, type LabRange, type LabSnapshots, type LabTemplates } from "./api";

/** Names typed in one field: separated by commas or spaces, each of them once. */
export function words(text: string) {
  return [...new Set(text.split(/[\s,]+/).filter(Boolean))];
}

/** What testing mode is asked to let through, told apart: addresses, and everything else as names. */
export function splitAccess(text: string) {
  const all = words(text);
  const ip = (w: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(w) || (w.includes(":") && /^[0-9a-fA-F:.]+$/.test(w));
  return { ips: all.filter(ip), domains: all.filter(w => !ip(w)) };
}

/** What an action done item by item came to, with Ludus's own word on what it did not do. */
export function partialNotice(done: string, res: LabPartial, unit = "VM", units = `${unit}s`) {
  const count = `${done} ${res.done} ${res.done === 1 ? unit : units}.`;
  if (!res.errors.length) return count;
  return `${count} Not done: ${res.errors.map(e => e.why ? `${e.what} (${e.why})` : e.what).join("; ")}.`;
}

export interface SnapshotGroup {
  name: string; time: number | null; ram: boolean; description: string; vms: { vmid: number; vmname: string }[];
}

/** The snapshots of a range, one row for each name, newest first, with the VMs that have it. */
export function snapshotGroups(rows: LabSnapshots["snapshots"]): SnapshotGroup[] {
  const groups = new Map<string, SnapshotGroup>();
  for (const row of rows) {
    const group = groups.get(row.name) ?? { name: row.name, time: null, ram: true, description: "", vms: [] };
    group.vms.push({ vmid: row.vmid, vmname: row.vmname });
    if (row.time != null && (group.time == null || row.time > group.time)) group.time = row.time;
    group.ram = group.ram && row.ram;
    group.description ||= row.description;
    groups.set(row.name, group);
  }
  return [...groups.values()].sort((a, b) => (b.time ?? 0) - (a.time ?? 0) || a.name.localeCompare(b.name));
}

/** A destroy or delete goes ahead only when the operator typed the name of the thing shown. */
export function typedExactly(expected: string, typed: string | null) {
  return !!expected && typed === expected;
}

export function useRun() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  async function run(action: () => Promise<string | void>) {
    setBusy(true); setError(""); setNotice("");
    try { const said = await action(); if (said) setNotice(said); }
    catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  }
  return { busy, error, notice, run };
}

function Said({ error, notice }: { error: string; notice: string }) {
  return <>{error && <div role="alert" className="banner error">{error}</div>}{notice && <p role="status">{notice}</p>}</>;
}

/** What testing mode lets through, and the two ways to change it. */
export function TestingAccess({ range, onDone }: { range: LabRange; onDone: () => Promise<void> }) {
  const { busy, error, notice, run } = useRun();
  const [text, setText] = useState("");
  const wanted = splitAccess(text);
  const change = (allow: boolean) => void run(async () => {
    const res = await api<LabPartial>("/lab/testing/access", { allow, ...wanted });
    setText(""); await onDone();
    return partialNotice(allow ? "Now let through:" : "No longer let through:", res, "entry", "entries");
  });
  return <fieldset className="lab-sub" disabled={busy}>
    <legend>Testing mode access</legend>
    <p>While testing mode is on, the range reaches nothing outside itself except what is listed here.
      {" "}Let through now · {[...range.allowed_domains, ...range.allowed_ips].join(", ") || "nothing"}</p>
    <div className="lab-actions">
      <label>Domain names or IP addresses<input value={text} placeholder="example.org 192.0.2.10" onChange={e => setText(e.target.value)} /></label>
      <button disabled={!words(text).length || !range.testing} onClick={() => change(true)}>Allow</button>
      <button disabled={!words(text).length || !range.testing} onClick={() => change(false)}>Deny</button>
    </div>
    {!range.testing && <p>Start testing mode to change what it lets through.</p>}
    <Said error={error} notice={notice} />
  </fieldset>;
}

/** The range as text for other tools. Read when asked for, never kept. */
export function RangeExports({ rangeId }: { rangeId: string }) {
  const { busy, error, notice, run } = useRun();
  const [shown, setShown] = useState<{ kind: string; text: string } | null>(null);
  useEffect(() => setShown(null), [rangeId]);
  const read = (kind: string) => void run(async () => { setShown(await api<{ kind: string; text: string }>(`/lab/export?kind=${kind}`)); });
  return <div>
    <div className="lab-actions">
      <button disabled={busy} onClick={() => read("hosts")}>Show /etc/hosts lines</button>
      <button disabled={busy} onClick={() => {
        if (window.confirm("Show the range's Ansible inventory? It holds the logins of the lab VMs.")) read("inventory");
      }}>Show Ansible inventory</button>
      {shown && <button onClick={() => setShown(null)}>Hide</button>}
    </div>
    <Said error={error} notice={notice} />
    {shown && <pre className="lab-log" aria-label={shown.kind === "hosts" ? "Hosts lines" : "Ansible inventory"}>{shown.text}</pre>}
  </div>;
}

/** The logs Ludus kept of earlier deploys of the selected range. */
export function LogHistory({ rangeId }: { rangeId: string }) {
  const { busy, error, notice, run } = useRun();
  const [history, setHistory] = useState<LabLogEntry[] | null>(null);
  const [log, setLog] = useState<{ id: string; log: string } | null>(null);
  useEffect(() => { setHistory(null); setLog(null); }, [rangeId]);
  return <details className="lab-details" onToggle={e => {
    if ((e.currentTarget as HTMLDetailsElement).open && !history) void run(async () => {
      setHistory((await api<{ history: LabLogEntry[] }>("/lab/logs/history")).history);
    });
  }}>
    <summary>Earlier deploys</summary>
    <Said error={error} notice={notice} />
    {history && !history.length && <p>Ludus has kept no log of an earlier deploy of this range.</p>}
    {history && history.length > 0 && <table><thead><tr>{["Started", "Ended", "Result", ""].map(t => <th key={t}>{t}</th>)}</tr></thead><tbody>
      {history.map(h => <tr key={h.id}><td>{h.start || "—"}</td><td>{h.end || "—"}</td><td>{h.status || "—"}</td>
        <td><button disabled={busy} onClick={() => void run(async () => {
          setLog(await api<{ id: string; log: string }>(`/lab/logs/history/${h.id}`));
        })}>{log?.id === h.id ? "Read again" : "Show log"}</button></td></tr>)}
    </tbody></table>}
    {log && <pre className="lab-log" aria-label="Log of an earlier deploy">{log.log || "(empty)"}</pre>}
  </details>;
}

/** What the Ludus server has to build ranges from: templates, and Ansible roles and collections. */
export function ServerPanel({ disabled }: { disabled: boolean }) {
  const { busy, error, notice, run } = useRun();
  const [open, setOpen] = useState(false);
  const [templates, setTemplates] = useState<LabTemplates | null>(null);
  const [items, setItems] = useState<LabAnsibleItem[] | null>(null);
  const [log, setLog] = useState("");
  const [form, setForm] = useState({ kind: "role", name: "", version: "" });
  const cursor = useRef(0);
  const building = !!templates?.building.length;

  async function readTemplates() {
    const t = await api<LabTemplates>(`/lab/templates?cursor=${cursor.current}`);
    cursor.current = t.cursor; setTemplates(t);
    if (t.log) setLog(prev => (prev + t.log).slice(-200_000));
  }
  async function readAnsible() { setItems((await api<{ items: LabAnsibleItem[] }>("/lab/ansible")).items); }

  useEffect(() => {
    if (!open || disabled) return;
    void run(async () => { await readTemplates(); await readAnsible(); });
  }, [open, disabled]);
  useEffect(() => {
    if (!open || disabled) return;
    const timer = window.setInterval(() => void readTemplates().catch(() => undefined), building ? 5000 : 30000);
    return () => window.clearInterval(timer);
  }, [open, disabled, building]);

  function change(kind: string, name: string, install: boolean, version = "") {
    const message = install
      ? `Install ${kind} ${name} from Ansible Galaxy on the Ludus server? A deploy that names it runs its code on the lab VMs. CORVUS does not read that code.`
      : `Remove ${kind} ${name} from the Ludus server? A range config that names it will no longer deploy.`;
    if (!window.confirm(message)) return;
    void run(async () => {
      await api("/lab/ansible", { kind, name, install, version, force: false });
      if (install) setForm({ ...form, name: "", version: "" });
      await readAnsible();
      return `${install ? "Installed" : "Removed"} ${kind} ${name}.`;
    });
  }

  return <fieldset className="lab-panel" disabled={disabled}>
    <legend>Ludus server · templates and roles</legend>
    <p>What every range on this server is built from. A range config can only name a template that is built, and a role that is installed.</p>
    {!open && <button onClick={() => setOpen(true)}>Show templates and roles</button>}
    <Said error={error} notice={busy ? "Contacting lab service…" : notice} />
    {open && templates && <>
      <table><thead><tr>{["Template", "State", ""].map(t => <th key={t}>{t}</th>)}</tr></thead><tbody>
        {templates.templates.map(t => <tr key={t.name}><td>{t.name}</td>
          <td>{templates.building.includes(t.name) ? "Building" : t.built ? "Built" : "Not built"}</td>
          <td>{!t.built && !building && <button disabled={busy} onClick={() => {
            if (!window.confirm(`Build template ${t.name} on the Ludus server? It downloads an installer and can take an hour or more. The server is busy meanwhile.`)) return;
            void run(async () => { await api("/lab/templates/build", { names: [t.name] }); await readTemplates(); return `Build of ${t.name} started.`; });
          }}>Build</button>}</td></tr>)}
      </tbody></table>
      <div className="lab-actions">
        <button disabled={busy} onClick={() => void run(async () => { await readTemplates(); await readAnsible(); })}>Refresh</button>
        {building && <button disabled={busy} onClick={() => {
          if (window.confirm("Abort the template build? What was built so far of that template is thrown away.")) void run(async () => {
            await api("/lab/templates/abort", {}); await readTemplates(); return "Abort accepted.";
          });
        }}>Abort template build</button>}
      </div>
      {log && <details className="lab-details"><summary>Template build log</summary>
        <pre className="lab-log" aria-label="Template build log">{log}</pre></details>}
    </>}
    {open && items && <>
      <table><thead><tr>{["Role or collection", "Version", "Type", "For", ""].map(t => <th key={t}>{t}</th>)}</tr></thead><tbody>
        {items.map(i => <tr key={`${i.type}:${i.name}`}><td>{i.name}</td><td>{i.version || "—"}</td><td>{i.type}</td>
          <td>{i.global ? "every user" : "this user"}</td>
          <td>{!i.global && <button disabled={busy} onClick={() => change(i.type, i.name, false)}>Remove</button>}</td></tr>)}
      </tbody></table>
      {!items.length && <p>No role or collection is installed for this user.</p>}
      <div className="lab-actions">
        <label>Install<select value={form.kind} onChange={e => setForm({ ...form, kind: e.target.value })}>
          <option value="role">Role</option><option value="collection">Collection</option></select></label>
        <label>Galaxy name<input value={form.name} placeholder="namespace.name" maxLength={200}
          onChange={e => setForm({ ...form, name: e.target.value.trim() })} /></label>
        <label>Version (optional)<input value={form.version} maxLength={32} onChange={e => setForm({ ...form, version: e.target.value.trim() })} /></label>
        <button disabled={busy || !/^[\w-]+(\.[\w-]+)+$/.test(form.name)} onClick={() => change(form.kind, form.name, true, form.version)}>Install</button>
      </div>
    </>}
  </fieldset>;
}
