import { useState } from "react";
import { api, usePoll } from "./api";

type Pin = { id: string; version: string; digest: string };
type Installed = Pin & { action_class: string; takes_secret: boolean; has_cleanup: boolean; trust: string };
type Review = {
  engagement: string;
  configured: boolean;
  plugins: Installed[];
  approvals: Pin[];
  rejected: Record<string, string>;
  error?: string;
};

export function PluginTrust({ engagement, writable, act }: {
  engagement: string;
  writable: boolean;
  act: (fn: () => Promise<unknown>) => Promise<void>;
}) {
  const { data, error, refresh, invalidate } = usePoll<Review>("/plugins/review", 30000);
  const [pending, setPending] = useState("");
  const [busy, setBusy] = useState(false);
  const problem = error || data?.error || (data && data.engagement !== engagement && "Active engagement changed. Refresh to review.");
  const review = problem ? null : data;

  function controls(pin: Pin, action: "approve" | "revoke") {
    const key = action + pin.digest;
    const label = action === "approve" ? "Approve digest" : "Revoke approval";
    const apply = () => act(async () => {
      setBusy(true);
      setPending("");
      try {
        await api(`/plugins/${encodeURIComponent(pin.id)}/${action}`, { engagement, digest: pin.digest });
      } finally {
        await invalidate();
        setBusy(false);
      }
    });
    if (pending !== key) {
      return <button type="button" className="ghost-btn" disabled={!writable || busy}
        onClick={() => setPending(key)}>{label}</button>;
    }
    return <div className="plugin-confirm">
      <span>{action === "approve"
        ? `I reviewed these files. Replace any previous approval for ${pin.id} in ${engagement}?`
        : `Withdraw this approval from ${engagement}?`}</span>
      <button type="button" className="ghost-btn" onClick={() => setPending("")}>Cancel</button>
      <button type="button" className="send-btn" disabled={!writable || busy} onClick={apply}>
        {action === "approve" ? "Confirm approval" : "Confirm revocation"}
      </button>
    </div>;
  }

  const previous = review?.approvals.filter(pin => !review.plugins.some(p => p.digest === pin.digest));
  return <section className="card plugin-trust" aria-label="Plugin approvals">
    <div className="card-head">
      <h3>Plugin approvals</h3>
      <button type="button" className="ghost-btn" disabled={busy}
        onClick={() => { setPending(""); void refresh(); }}>Refresh</button>
    </div>
    {problem ? <p role="alert">{problem}</p> : !review ? <p>Reading approvals…</p> : <>
      <p className="muted">Review the source and compare the manifest SHA-256 before approving files for <strong>{engagement}</strong>.
        {" "}Approval verifies file identity only. Each plan still needs separate approval.
        {review.plugins.some(p => p.trust === "lab_unpinned") && " Lab policy allows unpinned plugins."}</p>
      {!review.plugins.length && <p>{review.configured ? "No valid plugins installed." : "No plugin directory configured."}</p>}
      {review.plugins.map(p => <div key={p.digest} className="plugin-entry">
        <div><strong>{p.id}</strong> · {p.version} · {p.action_class} · {p.trust === "pinned" ? "Approved" : "Unpinned"}</div>
        <span className="muted">{p.takes_secret ? "Requests a secret" : "No secret requested"} · {p.has_cleanup ? "Cleanup declared" : "No cleanup declared"}</span>
        <code>{p.digest}</code>
        {controls(p, p.trust === "pinned" ? "revoke" : "approve")}
      </div>)}
      {Object.entries(review.rejected).map(([id, why]) => <p key={id} role="alert">Rejected {id} — {why}</p>)}
      {previous?.map(pin => <div key={pin.digest} className="plugin-entry">
        <strong>{pin.id} · {pin.version} · Previously approved files unavailable</strong>
        <code>{pin.digest}</code>
        {controls(pin, "revoke")}
      </div>)}
    </>}
  </section>;
}
