import { api, PivotSession, Plan, RelaySession, usePoll } from "./api";
import { collectLeftOpen, LeftOpenItem } from "./leftopen";

export { collectLeftOpen };
export type { LeftOpenItem };

function LeftOpenCard({
  item,
  onMarkPivotRemoved,
}: {
  item: LeftOpenItem;
  onMarkPivotRemoved?: (pivotId: string) => void;
}) {
  return (
    <article className={`card left-open-card${item.urgent ? " urgent" : ""}`}>
      <div className="card-head">
        <span className={`badge ${item.urgent ? "failed" : "ask"}`}>
          {item.source === "pivot" ? (item.urgent ? "pivot live" : "agent on disk") : item.urgent ? "auto-revert failed" : "left open"}
        </span>
        <span className="badge kind">{item.kind.replace(/_/g, " ")}</span>
        <h3>{item.title}</h3>
        <span className="muted">
          {item.refId}
          {item.when && ` · ${new Date(item.when).toLocaleString()}`}
        </span>
        {item.source === "pivot" && onMarkPivotRemoved && (
          <button
            type="button"
            className="primary"
            style={{ marginLeft: "auto" }}
            onClick={() => onMarkPivotRemoved(item.refId)}
          >
            Mark binary removed
          </button>
        )}
      </div>
      <div className="table-wrap">
        <table className="scope">
          <tbody>
            <tr>
              <th>Written</th>
              <td>{item.what}</td>
            </tr>
            {item.howToClose && (
              <tr>
                <th>How to close</th>
                <td className="left-open-how">{item.howToClose}</td>
              </tr>
            )}
            {item.manualRevert && (
              <tr>
                <th>Manual revert</th>
                <td>
                  <div className="command">
                    <code>{item.manualRevert}</code>
                    <button onClick={() => void navigator.clipboard.writeText(item.manualRevert)}>copy</button>
                  </div>
                </td>
              </tr>
            )}
            {item.closedBy && (
              <tr>
                <th>Closed by</th>
                <td>
                  {item.closedBy.title} <span className="muted">({item.closedBy.planId})</span>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </article>
  );
}

export function LeftOpenTab({
  act,
  signedIn,
}: {
  act?: (fn: () => Promise<unknown>) => Promise<void>;
  signedIn?: boolean;
} = {}) {
  const plans = usePoll<Plan[]>("/plans", 3000);
  const relays = usePoll<{ sessions: RelaySession[] }>("/relays", 3000);
  const pivots = usePoll<{ pivots: PivotSession[] }>("/pivots", 3000);
  const { open, closed } = collectLeftOpen(
    plans.data ?? [],
    relays.data?.sessions ?? [],
    pivots.data?.pivots ?? [],
  );

  const markRemoved =
    signedIn && act
      ? (pivotId: string) => {
          void act(async () => {
            await api(`/pivots/${pivotId}/agent-removed`, { method: "POST" });
            await pivots.refresh();
          });
        }
      : undefined;

  return (
    <div className="left-open">
      <div className="card">
        <div className="card-head">
          <h3>Changes left open</h3>
          <span className={`badge ${open.length ? "ask" : "allow"}`}>
            {open.length === 0 ? "none open" : `${open.length} open`}
          </span>
        </div>
        <p className="muted">
          Active Directory and SQL Server writes kept on purpose for a follow-on step, failed auto-reverts,
          unreverted relay writes, and pivot agent binaries still on jump hosts.
        </p>
      </div>

      {open.length === 0 ? (
        <div className="empty">No changes left open in the directory, SQL Server, or pivot jump hosts.</div>
      ) : (
        open.map((item) => <LeftOpenCard key={item.id} item={item} onMarkPivotRemoved={markRemoved} />)
      )}

      {closed.length > 0 && (
        <details className="card closed-fold">
          <summary>Closed by later plans ({closed.length})</summary>
          <div className="closed-list">
            {closed.map((item) => (
              <LeftOpenCard key={item.id} item={item} />
            ))}
          </div>
        </details>
      )}
    </div>
  );
}
