import { useState } from "react";
import { api, usePoll } from "./api";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

interface Attempt {
  mode?: number;
  name?: string;
  hashes?: number;
  status?: string;
  ended?: boolean;
  speed?: string;
}

/** Counts and account names only: a recovered password is never on a plan. */
interface CrackResult {
  hashes?: number;
  cracked?: number;
  wordlist?: string;
  rules?: string | null;
  by_type?: Record<string, { hashes: number; cracked: number }>;
  accounts_cracked?: string[];
  attempts?: Attempt[];
  progress?: { status?: string; speed?: string; recovered?: number[]; wordlist?: number[] };
}

interface CrackPlan {
  id: string;
  title: string;
  status: string;
  note: string;
  requested_by: string;
  decided_by: string | null;
  created: string;
  steps: { id: string; status: string; command: string | null; error: string | null; result: CrackResult }[];
  progress: { percent: number | null; task: string | null };
}

interface Cracking {
  plans: CrackPlan[];
  running: boolean;
  to_crack: Record<string, { hashes: number; cracked: number; left: number }>;
}

// What the runner carries (tools/cracker.py: RULES). A rule set multiplies the candidates by the
// number of its rules, so the run takes that many times as long.
const RULES: [string, string][] = [
  ["", "No rules: the wordlist as it is"],
  ["best64", "best64: 64 rules"],
  ["toggles1", "toggles1: case toggles"],
  ["leetspeak", "leetspeak"],
  ["T0XlC", "T0XlC"],
  ["dive", "dive: about 99,000 rules (very long)"],
  ["rockyou-30000", "rockyou-30000 (very long)"],
];

const ACTIVE = ["approved", "running"];

function Run({ plan, act, refresh, signedIn }: { plan: CrackPlan; act: Act; refresh: () => void; signedIn: boolean }) {
  const step = plan.steps[0];
  const result = (step?.result ?? {}) as CrackResult;
  const live = plan.progress ?? { percent: null, task: null };
  const running = plan.status === "running";

  const decide = (what: "approve" | "reject" | "cancel") =>
    act(async () => {
      await api(`/plans/${plan.id}/${what}`, {});
      refresh();
    });

  return (
    <article className="card">
      <div className="card-head">
        <span className={`badge ${plan.status}`}>{plan.status.replace("_", " ")}</span>
        <h3>{plan.title}</h3>
        <span className="muted">
          {plan.id} · by {plan.requested_by}
          {plan.decided_by && plan.status !== "pending_approval" && ` · decided by ${plan.decided_by}`} ·{" "}
          {new Date(plan.created).toLocaleString()}
        </span>
      </div>

      <p>
        <strong>
          {result.cracked ?? 0} of {result.hashes ?? 0}
        </strong>{" "}
        hashes recovered
        {(result.wordlist || result.rules) && (
          <span className="muted">
            {" "}
            · {result.wordlist}
            {result.rules ? ` + ${result.rules}` : ""}
          </span>
        )}
      </p>

      {running && (
        <p>
          {live.percent !== null && (
            <>
              <span className="bar">
                <span style={{ width: `${Math.max(0, Math.min(100, live.percent ?? 0))}%` }} />
              </span>
              {live.percent}% of the wordlist ·{" "}
            </>
          )}
          {live.task || "starting hashcat"}
          {result.progress?.recovered && result.progress.recovered[1] > 0 && (
            <span className="muted"> · hashcat: {result.progress.recovered[0]} of {result.progress.recovered[1]} in this run</span>
          )}
        </p>
      )}

      {result.by_type && Object.keys(result.by_type).length > 1 && (
        <p className="muted">
          {Object.entries(result.by_type)
            .map(([type, row]) => `${row.cracked}/${row.hashes} ${type}`)
            .join(" · ")}
        </p>
      )}

      {result.attempts && result.attempts.length > 0 && !running && (
        <p className="muted">
          {result.attempts
            .map((attempt) => `mode ${attempt.mode}: ${attempt.status}${attempt.speed ? ` at ${attempt.speed}` : ""}`)
            .join(" | ")}
        </p>
      )}

      {(result.accounts_cracked ?? []).length > 0 && (
        <p>
          {(result.accounts_cracked ?? []).map((account) => (
            <span key={account} className="tag done">
              {account}
            </span>
          ))}
        </p>
      )}

      {plan.note && <p className="muted">{plan.note}</p>}
      {step?.error && <div className="error-text">{step.error}</div>}
      {step?.command && (
        <details className="fold">
          <summary>Command</summary>
          <code>{step.command}</code>
        </details>
      )}

      <div className="row">
        {plan.status === "pending_approval" && (
          <>
            <button disabled={!signedIn} onClick={() => decide("approve")}>
              Approve
            </button>
            <button disabled={!signedIn} onClick={() => decide("reject")}>
              Reject
            </button>
          </>
        )}
        {ACTIVE.includes(plan.status) && (
          <button disabled={!signedIn} onClick={() => decide("cancel")}>
            Stop
          </button>
        )}
      </div>
    </article>
  );
}

/** Cracking: what the depot holds to crack, and the crack plans, with their progress while they run. */
export function CrackingTab({ act, signedIn }: { act: Act; signedIn: boolean }) {
  const { data, error, refresh } = usePoll<Cracking>("/cracking", 1500);
  const [rules, setRules] = useState("");

  if (error) return <div className="empty">{error}</div>;
  if (!data) return <div className="empty">Loading…</div>;

  const types = Object.entries(data.to_crack);
  const left = types.reduce((sum, [, row]) => sum + row.left, 0);
  const cracked = types.reduce((sum, [, row]) => sum + row.cracked, 0);
  const total = types.reduce((sum, [, row]) => sum + row.hashes, 0);

  const start = () =>
    act(async () => {
      await api("/crack", rules ? { rules } : {});
      refresh();
    });

  return (
    <div className="cracking">
      <section className="card">
        <h3>In the depot</h3>
        {types.length === 0 ? (
          <p className="muted">No hashes yet. Roasting, dumps and captures put them here.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Hash type</th>
                <th>Total</th>
                <th>Cracked</th>
                <th>Left to crack</th>
              </tr>
            </thead>
            <tbody>
              {types.map(([type, row]) => (
                <tr key={type}>
                  <td>{type}</td>
                  <td>{row.hashes}</td>
                  <td>{row.cracked}</td>
                  <td>{row.left}</td>
                </tr>
              ))}
              <tr>
                <th>All</th>
                <th>{total}</th>
                <th>{cracked}</th>
                <th>{left}</th>
              </tr>
            </tbody>
          </table>
        )}

        <div className="row">
          <select value={rules} onChange={(event) => setRules(event.target.value)} disabled={!signedIn}>
            {RULES.map(([value, label]) => (
              <option key={label} value={value}>
                {label}
              </option>
            ))}
          </select>
          <button disabled={!signedIn || data.running || left === 0} onClick={start}>
            Crack every uncracked hash
          </button>
        </div>
        <p className="muted">
          hashcat with rockyou, on the runner. No time limit: a run ends when every hash is cracked or the wordlist
          runs out. Each password goes into the depot the moment it is found, so stopping a run loses nothing found by
          then. One run at a time.
        </p>
      </section>

      <section className="card">
        <h3>Runs</h3>
        {data.plans.length === 0 ? (
          <p className="muted">No crack plan yet.</p>
        ) : (
          <div className="stack">
            {data.plans.map((plan) => (
              <Run key={plan.id} plan={plan} act={act} refresh={() => void refresh()} signedIn={signedIn} />
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
