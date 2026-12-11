import { api, Finding, usePoll } from "./api";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

export function FindingsTab({ act, signedIn }: { act: Act; signedIn: boolean }) {
  const { data, refresh } = usePoll<Finding[]>("/findings", 3000);
  if (!data) return <div className="empty">Loading…</div>;
  if (data.length === 0)
    return (
      <div className="empty">
        No findings. The assistant can propose one only with text quoted from real tool output; you confirm or dismiss
        it here.
      </div>
    );

  const decide = (id: string, what: "confirm" | "dismiss") =>
    act(async () => {
      await api(`/findings/${id}/${what}`, {});
      void refresh();
    });

  return (
    <div className="findings">
      {data.map((finding) => (
        <article className="card" key={finding.id}>
          <div className="card-head">
            <span className={`badge ${finding.status}`}>{finding.status}</span>
            <span className={`badge ${finding.severity}`}>{finding.severity}</span>
            {finding.handling === "fixed" && <span className="badge fixed">fixed</span>}
            <h3>{finding.title}</h3>
            <span className="muted">
              {finding.asset} · {finding.id} · proposed by {finding.proposed_by}
              {finding.decided_by && ` · decided by ${finding.decided_by}`}
            </span>
          </div>
          {finding.description && <p>{finding.description}</p>}
          <div className="muted">Evidence, checked verbatim against the raw tool output:</div>
          {finding.evidence.map((ref, index) => (
            <div key={index}>
              <code className="quote">{ref.quote}</code>
              <span className="muted">
                {ref.plan} / {ref.step} · sha256 {ref.sha256.slice(0, 16)}…
              </span>
            </div>
          ))}
          {finding.retests && finding.retests.length > 0 && (
            <details className="retests">
              <summary>
                {finding.retests.length} retest{finding.retests.length > 1 ? "s" : ""} · latest:{" "}
                {finding.retests[finding.retests.length - 1].verdict}
              </summary>
              {finding.retests.map((retest) => (
                <div className="retest" key={retest.id}>
                  <div>
                    <span className={`badge ${retest.verdict}`}>{retest.verdict}</span>
                    <span className="muted"> {retest.id} · by {retest.proposed_by} · {retest.created.slice(0, 16).replace("T", " ")}</span>
                  </div>
                  <p>{retest.summary}</p>
                  <dl className="axes">
                    {Object.entries(retest.axes).map(([axis, text]) => (
                      <div key={axis}>
                        <dt>{axis}</dt>
                        <dd>{text}</dd>
                      </div>
                    ))}
                  </dl>
                  {retest.evidence.map((ref, index) => (
                    <div key={index}>
                      <code className="quote">{ref.quote}</code>
                      <span className="muted"> {ref.plan} / {ref.step}</span>
                    </div>
                  ))}
                </div>
              ))}
            </details>
          )}
          {finding.status === "proposed" && (
            <div className="decide">
              <button className="approve" disabled={!signedIn} onClick={() => decide(finding.id, "confirm")}>
                Confirm
              </button>
              <button disabled={!signedIn} onClick={() => decide(finding.id, "dismiss")}>
                Dismiss
              </button>
              {!signedIn && <span className="muted">Log in to decide.</span>}
            </div>
          )}
        </article>
      ))}
    </div>
  );
}
