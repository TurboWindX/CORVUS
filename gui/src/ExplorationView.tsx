import { useState } from "react";
import { api, ExplorationPayload, usePoll } from "./api";

function outcomeTone(outcome: string): string {
  if (outcome === "confirmed" || outcome === "progress") return "done";
  if (outcome === "ruled_out" || outcome === "empty") return "ask";
  if (outcome === "failed" || outcome === "blocked" || outcome === "failed_repeatedly") return "failed";
  return "";
}

export function ExplorationView({
  signedIn,
  onSelectHost,
}: {
  signedIn: boolean;
  onSelectHost: (id: string) => void;
}) {
  const { data, error, refresh } = usePoll<ExplorationPayload>("/exploration", 4000);
  const [asset, setAsset] = useState("");
  const [title, setTitle] = useState("");
  const [reason, setReason] = useState("");
  const [status, setStatus] = useState<"open" | "confirmed" | "ruled_out" | "blocked">("ruled_out");
  const [saving, setSaving] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  const addNote = async () => {
    if (!title.trim()) return;
    setSaving(true);
    setFormErr(null);
    try {
      await api("/exploration/note", {
        asset: asset.trim() || "engagement",
        kind: status === "ruled_out" ? "dead_end" : "hypothesis",
        status,
        title: title.trim(),
        reason: reason.trim(),
      });
      setTitle("");
      setReason("");
      await refresh();
    } catch (err) {
      setFormErr((err as Error).message);
    } finally {
      setSaving(false);
    }
  };

  if (error && !data) return <div className="exploration-pane"><p className="error-text">{error}</p></div>;
  if (!data) return <div className="exploration-pane"><div className="empty">Loading exploration graph…</div></div>;

  return (
    <div className="exploration-pane">
      <div className="exploration-kpis">
        <span className="badge">Attempts: {data.counts.attempts}</span>
        <span className="badge done">Progress: {data.counts.progress}</span>
        {data.counts.confirmed > 0 && <span className="badge high">Confirmed: {data.counts.confirmed}</span>}
        <span className={`badge ${data.counts.dead_ends > 0 ? "ask" : ""}`}>
          Dead ends / Ruled out: {data.counts.dead_ends}
        </span>
        {data.counts.failed > 0 && <span className="badge failed">Failed: {data.counts.failed}</span>}
        {data.storage && (
          <span className="badge" title={`Engagement state stored in ${data.storage.backend.toUpperCase()} (${data.storage.journal_mode} mode)`}>
            {data.storage.backend.toUpperCase()} · {data.storage.journal_mode.toUpperCase()}
          </span>
        )}
      </div>

      {data.dead_ends.length > 0 && (
        <section className="card">
          <h4>Dead Ends &amp; Ruled-Out Paths ({data.dead_ends.length})</h4>
          <p className="muted">
            Fed into <code>resume_brief</code> and <code>exploration_summary</code> so fresh sessions never repeat closed paths.
          </p>
          <div className="exp-list">
            {data.dead_ends.map((de) => (
              <div key={de.id} className="exp-row">
                <span className={`badge ${outcomeTone(de.outcome)}`}>{de.outcome.replace("_", " ")}</span>
                <strong className="mono">{de.asset}</strong>
                <span className="badge kind">
                  {de.kind}
                  {de.mode ? ` · ${de.mode}` : ""}
                </span>
                <span className="exp-reason">{de.reason}</span>
                {de.plan_id && <span className="muted mono">{de.plan_id}</span>}
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="card">
        <h4>Per-Host Exploration Timeline ({data.by_host.length})</h4>
        {data.by_host.length === 0 ? (
          <div className="empty">No plans have run yet. Completed plans and dead ends appear here automatically.</div>
        ) : (
          <div className="exp-hosts">
            {data.by_host.map((bucket) => (
              <div key={bucket.host} className="exp-host-card">
                <div className="exp-host-head">
                  <button
                    type="button"
                    className="link-btn mono"
                    onClick={() => {
                      if (bucket.host !== "engagement") onSelectHost(`host:${bucket.host}`);
                    }}
                  >
                    <strong>{bucket.host}</strong>
                  </button>
                  <span className="muted">
                    {bucket.attempts.length} attempt{bucket.attempts.length === 1 ? "" : "s"}
                    {bucket.dead_ends.length > 0 && ` · ${bucket.dead_ends.length} dead end(s)`}
                    {bucket.findings > 0 && ` · ${bucket.findings} finding(s)`}
                  </span>
                </div>
                <div className="exp-list">
                  {bucket.attempts.slice(0, 8).map((att) => (
                    <div key={`${bucket.host}-${att.id}`} className="exp-row">
                      <span className={`badge ${outcomeTone(att.outcome)}`}>{att.outcome.replace("_", " ")}</span>
                      <span className="badge kind">
                        {att.kind}
                        {att.mode ? ` · ${att.mode}` : ""}
                      </span>
                      <span className="exp-reason">{att.summary}</span>
                      <span className="muted mono">{att.plan_id}</span>
                    </div>
                  ))}
                  {bucket.notes.map((note) => (
                    <div key={note.id} className="exp-row">
                      <span className={`badge ${outcomeTone(note.status)}`}>{note.status.replace("_", " ")}</span>
                      <span className="badge">note</span>
                      <strong>{note.title}</strong>
                      {note.reason && <span className="muted">· {note.reason}</span>}
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="card">
        <h4>Record Hypothesis or Ruled-Out Path</h4>
        {formErr && <p className="error-text">{formErr}</p>}
        <form
          className="exp-form"
          onSubmit={(e) => {
            e.preventDefault();
            void addNote();
          }}
        >
          <input
            type="text"
            placeholder="Host IP or 'engagement'"
            value={asset}
            disabled={!signedIn}
            onChange={(e) => setAsset(e.target.value)}
          />
          <select value={status} disabled={!signedIn} onChange={(e) => setStatus(e.target.value as typeof status)}>
            <option value="ruled_out">Ruled out (dead end)</option>
            <option value="open">Open hypothesis</option>
            <option value="confirmed">Confirmed lead</option>
            <option value="blocked">Blocked by precondition</option>
          </select>
          <input
            type="text"
            placeholder="Short title (e.g. SMB signing enforced on DC01)"
            value={title}
            disabled={!signedIn}
            onChange={(e) => setTitle(e.target.value)}
          />
          <input
            type="text"
            placeholder="Reason / evidence note (optional)"
            value={reason}
            disabled={!signedIn}
            onChange={(e) => setReason(e.target.value)}
          />
          <button type="submit" className="approve" disabled={!signedIn || saving || !title.trim()}>
            {saving ? "Saving…" : "Record"}
          </button>
        </form>
      </section>
    </div>
  );
}
