import { useEffect, useState } from "react";
import { api, type LabConfig, type LabRange, type LabSnapshots } from "./api";

interface Certificate { subject: string; expires: string; cert_sha256: string }
const empty: LabConfig = { base_url: "", user_id: "", cert_sha256: "", has_api_key: false };

export function syncNote(kind?: string) {
  return kind === "lab"
    ? "Imports Ludus WireGuard config and VM /24 subnets into the active lab engagement."
    : "Sync requires an active lab engagement.";
}

export function snapshotAction(input: string, revert: boolean, confirm: (message: string) => boolean) {
  const name = input.trim();
  if (!name) return null;
  const prompt = revert ? `Revert range VMs to “${name}”? Changes since that snapshot will be lost.`
    : `Create snapshot “${name}” for the range VMs?`;
  if (!confirm(prompt)) return null;
  return { path: revert ? "/lab/snapshots/revert" : "/lab/snapshots", name };
}

async function readRange() {
  return Promise.all([api<LabRange>("/lab/range"), api<LabSnapshots>("/lab/snapshots")]);
}

function LabControls({ engagementKind }: { engagementKind?: string }) {
  const [saved, save] = useState(empty);
  const [form, edit] = useState(empty);
  const [key, setKey] = useState("");
  const [cert, setCert] = useState<Certificate | null>(null);
  const [range, setRange] = useState<LabRange | null>(null);
  const [snapshots, setSnapshots] = useState<LabSnapshots["snapshots"]>([]);
  const [name, setName] = useState("");
  const [selected, select] = useState("");
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const config = await api<LabConfig>("/lab/config");
        if (!active) return;
        save(config); edit(config);
        if (config.has_api_key) {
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

  async function refresh() {
    setRange(null); setSnapshots([]); select("");
    const [r, s] = await readRange();
    setRange(r); setSnapshots(s.snapshots);
  }

  function snapshot(revert: boolean) {
    const action = snapshotAction(revert ? selected : name, revert, message => window.confirm(message));
    if (!action) return;
    void run(async () => {
      await api(action.path, { name: action.name });
      setNotice(revert ? "Snapshot revert accepted." : "Snapshot creation accepted.");
      setName(""); await refresh();
    });
  }

  const dirty = form.base_url !== saved.base_url || form.user_id !== saved.user_id ||
    form.cert_sha256 !== saved.cert_sha256 || !!key;
  const ready = !busy && !dirty && saved.has_api_key;
  const names = [...new Set(snapshots.map(s => s.name))].sort();
  return <div className="lab-tab">
    <fieldset disabled={busy} className="lab-panel">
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
        if (config.has_api_key) await refresh();
      })}>Save connection</button>
    </fieldset>
    {error && <div role="alert" className="banner error">{error}</div>}
    {(busy || notice) && <p role="status">{busy ? "Contacting lab service…" : notice}</p>}
    <fieldset className="lab-panel" disabled={!ready}>
      <legend>Range VMs</legend>
      <div className="lab-actions">
        <button onClick={() => void run(refresh)}>Refresh range</button>
        {range && <button onClick={() => {
          const message = range.testing ? "Stop testing? Ludus reverts participating VMs and restores network access."
            : "Start testing? Ludus snapshots participating VMs and restricts outbound traffic.";
          if (window.confirm(message)) void run(async () => {
            await api("/lab/testing", { enabled: !range.testing });
            setNotice("Testing mode change accepted."); await refresh();
          });
        }}>{range.testing ? "Stop testing" : "Start testing"}</button>}
      </div>
      {range && <><p>Testing mode · {range.testing ? "On" : "Off"}</p>
        <table><thead><tr>{["Name", "IP", "OS", "Power"].map(t => <th key={t}>{t}</th>)}</tr></thead><tbody>
          {range.vms.map(vm => <tr key={vm.proxmoxID ?? vm.name}><td>{vm.name}</td><td>{vm.ip || "—"}</td>
            <td>{vm.os || "—"}</td><td>{vm.poweredOn == null ? "Unknown" : vm.poweredOn ? "On" : "Off"}</td></tr>)}
        </tbody></table>{!range.vms.length && <p>No VMs in this range.</p>}</>}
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
    <fieldset disabled={!ready || !range} className="lab-panel">
      <legend>Snapshots</legend>
      <div className="lab-actions"><label>New snapshot<input value={name} maxLength={128} onChange={e => setName(e.target.value)} /></label>
        <button disabled={!name.trim()} onClick={() => snapshot(false)}>Create snapshot</button></div>
      <div className="lab-actions"><label>Saved snapshot<select value={selected} onChange={e => select(e.target.value)}>
        <option value="">Select snapshot</option>{names.map(n => <option key={n}>{n}</option>)}
      </select></label><button disabled={!selected} onClick={() => snapshot(true)}>Revert snapshot</button></div>
    </fieldset>
  </div>;
}

export function LabTab(props: { signedIn: boolean; engagementKind?: string }) {
  return props.signedIn ? <LabControls engagementKind={props.engagementKind} /> : <p>Sign in as an operator to manage the lab.</p>;
}
