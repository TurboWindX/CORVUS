import { useEffect, useState } from "react";
import { api, AutonomyStatus, BudgetStatus, Engagement, usePoll } from "./api";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

const ORDER = ["passive", "auth_traverse", "active_safe", "intrusive", "destructive"];
const CLASS_LABEL: Record<string, string> = {
  passive: "passive lookups",
  auth_traverse: "normal logins",
  active_safe: "scanning and enumeration",
  intrusive: "intrusive (exploitation)",
};

function remaining(expires: string): string {
  const minutes = Math.round((new Date(expires).getTime() - Date.now()) / 60000);
  if (minutes <= 0) return "expired";
  return minutes >= 120 ? `${Math.round(minutes / 60)} h left` : `${minutes} min left`;
}

function MandateForm({
  status,
  playbooks,
  act,
  signedIn,
  done,
}: {
  status: AutonomyStatus;
  playbooks: Engagement["playbooks"];
  act: Act;
  signedIn: boolean;
  done: () => void;
}) {
  const [name, setName] = useState("");
  const [targets, setTargets] = useState("");
  const [chosen, setChosen] = useState<string[]>(playbooks.map((playbook) => playbook.id));
  const [touchedChosen, setTouchedChosen] = useState(false);
  useEffect(() => {
    if (!touchedChosen && chosen.length === 0 && playbooks.length > 0) {
      setChosen(playbooks.map((playbook) => playbook.id));
    }
  }, [playbooks, chosen.length, touchedChosen]);
  const [ceiling, setCeiling] = useState("active_safe");
  const [profile, setProfile] = useState("fast");
  const [hours, setHours] = useState("4");
  const [maxPlans, setMaxPlans] = useState("10");
  const [roe, setRoe] = useState("");

  const top = status.runs_without_operator_up_to ?? "";
  const ceilings = ORDER.filter((item) => ORDER.indexOf(item) <= ORDER.indexOf(top) && item !== "auth_traverse");
  // The chosen ceiling may have gone above what the level now allows.
  const effective = ceilings.includes(ceiling) ? ceiling : (ceilings[ceilings.length - 1] ?? "passive");
  const client = status.engagement_kind === "client";
  const off = status.level < 2 || !signedIn;
  const ready = !off && name.trim().length >= 3 && targets.trim() && chosen.length > 0 && (!client || roe.trim().length >= 3);

  const submit = () =>
    act(async () => {
      await api("/mandates", {
        name,
        targets: targets.split(/[\s,]+/).filter(Boolean),
        playbooks: chosen,
        ceiling: effective,
        max_profile: profile,
        hours: Number(hours),
        max_plans: Number(maxPlans),
        roe_reference: roe,
      });
      setName("");
      setTargets("");
      done();
    });

  return (
    <form
      className="card mandate-form"
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <h3>Sign a mandate</h3>
      <p className="muted">
        A mandate approves, in advance, plans from the assistant that stay inside these bounds. Anything outside waits
        for you. The scope policy still applies to every plan.
        {status.level < 2 && " Mandates need level L2 or L3."}
        {status.level >= 2 && !signedIn && " Log in to sign one."}
      </p>
      <fieldset disabled={off}>
        <label>
          Name
          <input placeholder="Night sweep of the server VLAN" value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <label>
          Targets (in scope)
          <input placeholder="10.213.77.0/24" value={targets} onChange={(e) => setTargets(e.target.value)} />
        </label>
        <div className="row">
          <label>
            Up to
            <select value={effective} onChange={(e) => setCeiling(e.target.value)}>
              {ceilings.map((item) => (
                <option key={item} value={item}>
                  {CLASS_LABEL[item] ?? item}
                </option>
              ))}
            </select>
          </label>
          <label>
            Fastest profile
            <select value={profile} onChange={(e) => setProfile(e.target.value)}>
              <option>careful</option>
              <option>normal</option>
              <option>fast</option>
            </select>
          </label>
          <label>
            Hours (max {status.max_mandate_hours})
            <input type="number" min="0.25" step="0.25" max={status.max_mandate_hours} value={hours} onChange={(e) => setHours(e.target.value)} />
          </label>
          <label>
            Plans at most
            <input type="number" min="1" max="500" value={maxPlans} onChange={(e) => setMaxPlans(e.target.value)} />
          </label>
        </div>
        <div className="row">
          <span className="muted">Playbooks</span>
          {playbooks.map((playbook) => (
            <label className="check" key={playbook.id} title={playbook.description}>
              <input
                type="checkbox"
                checked={chosen.includes(playbook.id)}
                onChange={(e) => {
                  setTouchedChosen(true);
                  setChosen(e.target.checked ? [...chosen, playbook.id] : chosen.filter((id) => id !== playbook.id));
                }}
              />
              {playbook.title} <span className="muted">({playbook.action_class.replace("_", " ")})</span>
            </label>
          ))}
        </div>
        <label>
          Rules-of-engagement clause that permits automated testing{client ? " (required on a client engagement)" : " (optional)"}
          <input placeholder="SoW section 4.2" value={roe} onChange={(e) => setRoe(e.target.value)} />
        </label>
        <button className="approve" disabled={!ready}>
          Sign mandate
        </button>
      </fieldset>
    </form>
  );
}

function BudgetCard({
  budget,
  act,
  signedIn,
  done,
}: {
  budget: BudgetStatus | undefined;
  act: Act;
  signedIn: boolean;
  done: () => void;
}) {
  const [maxTurns, setMaxTurns] = useState("");
  const [maxCost, setMaxCost] = useState("");
  const [maxTokens, setMaxTokens] = useState("");
  const [synced, setSynced] = useState(false);

  useEffect(() => {
    if (!budget || synced) return;
    setMaxTurns(budget.budget.max_turns !== null ? String(budget.budget.max_turns) : "");
    setMaxCost(budget.budget.max_cost_usd !== null ? String(budget.budget.max_cost_usd) : "");
    setMaxTokens(budget.budget.max_tokens !== null ? String(budget.budget.max_tokens) : "");
    setSynced(true);
  }, [budget, synced]);

  const usage = budget?.usage;
  const save = () =>
    act(async () => {
      await api("/budget", {
        max_turns: maxTurns.trim() ? Number(maxTurns) : null,
        max_cost_usd: maxCost.trim() ? Number(maxCost) : null,
        max_tokens: maxTokens.trim() ? Number(maxTokens) : null,
      });
      setSynced(false);
      done();
    });

  const resetUsage = () =>
    act(async () => {
      await api("/budget/reset", {});
      done();
    });

  return (
    <section className="card">
      <div className="card-head">
        <h3>Assistant Spend &amp; Budget Caps</h3>
        {budget?.exceeded ? (
          <span className="badge high">budget reached: {budget.reasons.join(" · ")}</span>
        ) : (
          <span className="badge done">within budget</span>
        )}
      </div>
      <p className="muted">
        Caps stop unattended harness nudges automatically once reached (leave any field blank for unlimited).
      </p>
      {usage && (
        <div className="intel-kpis" style={{ marginBottom: 12 }}>
          <span className="badge">
            Turns: {usage.turns}
            {budget?.budget.max_turns ? ` / ${budget.budget.max_turns}` : ""}
          </span>
          <span className="badge">
            Spend: ${usage.cost_usd.toFixed(2)}
            {budget?.budget.max_cost_usd ? ` / $${budget.budget.max_cost_usd.toFixed(2)}` : ""}
          </span>
          <span className="badge">
            Tokens: {usage.total_tokens.toLocaleString()}
            {budget?.budget.max_tokens ? ` / ${budget.budget.max_tokens.toLocaleString()}` : ""}
          </span>
        </div>
      )}
      <form
        className="mandate-form"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <fieldset disabled={!signedIn}>
          <div className="row">
            <label>
              Max turns
              <input
                type="number"
                min="1"
                max="10000"
                placeholder="unlimited"
                value={maxTurns}
                onChange={(e) => setMaxTurns(e.target.value)}
              />
            </label>
            <label>
              Max spend (USD)
              <input
                type="number"
                min="0.1"
                step="0.25"
                max="10000"
                placeholder="unlimited"
                value={maxCost}
                onChange={(e) => setMaxCost(e.target.value)}
              />
            </label>
            <label>
              Max total tokens
              <input
                type="number"
                min="1000"
                step="50000"
                max="1000000000"
                placeholder="unlimited"
                value={maxTokens}
                onChange={(e) => setMaxTokens(e.target.value)}
              />
            </label>
          </div>
          <div className="row" style={{ marginTop: 8 }}>
            <button type="submit" className="approve">
              Save budget caps
            </button>
            <button type="button" onClick={() => void resetUsage()}>
              Reset usage counters
            </button>
          </div>
        </fieldset>
      </form>
    </section>
  );
}

export function AutonomyTab({ act, signedIn, engagement }: { act: Act; signedIn: boolean; engagement: Engagement | null }) {
  const { data, refresh } = usePoll<AutonomyStatus>("/autonomy", 3000);
  if (!data) return <div className="empty">Loading…</div>;

  const setLevel = (level: number) =>
    act(async () => {
      await api("/autonomy/level", { level });
      void refresh();
    });
  const revoke = (id: string) =>
    act(async () => {
      await api(`/mandates/${id}/revoke`, {});
      void refresh();
    });
  const authorizeUnattended = () =>
    act(async () => {
      await api("/mandates/unattended", {});
      void refresh();
    });

  return (
    <div className="autonomy">
      <section className="card">
        <h3>
          Autonomy level <span className="muted">· {data.engagement_kind} engagement</span>
        </h3>
        <div className="levels">
          {data.levels.map((level) => {
            const current = level.level === data.level;
            return (
              <div className={current ? "level current" : "level"} key={level.level}>
                <strong>
                  L{level.level} {level.name}
                </strong>
                <p>{level.description}</p>
                {level.locked && <p className="note">{level.locked}</p>}
                {current ? (
                  <span className="badge done">current</span>
                ) : (
                  <button disabled={!signedIn || (!!level.locked && level.level > data.level)} onClick={() => setLevel(level.level)}>
                    Switch to L{level.level}
                  </button>
                )}
              </div>
            );
          })}
        </div>
        <p className="muted">
          Only you change the level, here. The assistant cannot. The kill switch stops everything and withdraws every
          mandate.
        </p>
        {data.level >= 2 && (
          <div className="unattended">
            <button className="approve" disabled={!signedIn} onClick={() => void authorizeUnattended()}>
              Authorize unattended run
            </button>
            <span className="muted">
              One standing mandate from scope: every in-scope target and every playbook up to{" "}
              {CLASS_LABEL[data.runs_without_operator_up_to ?? ""] ?? data.runs_without_operator_up_to}, at the standard pace,
              with no plan cap and no expiry. Approve once; nothing prompts again. It runs until you stop it — the kill
              switch, or revoke the mandate below. Destructive actions are never covered.
            </span>
          </div>
        )}
      </section>

      <BudgetCard budget={data.budget} act={act} signedIn={signedIn} done={() => void refresh()} />

      <MandateForm status={data} playbooks={engagement?.playbooks ?? []} act={act} signedIn={signedIn} done={() => void refresh()} />

      {data.mandates.length === 0 && <div className="empty">No mandates. Every plan from the assistant waits for you.</div>}
      {data.mandates.map((mandate) => (
        <article className="card" key={mandate.id}>
          <div className="card-head">
            <span className={`badge ${mandate.state === "active" ? "done" : "cancelled"}`}>{mandate.state.replace("_", " ")}</span>
            <h3>{mandate.name}</h3>
            <span className="muted">
              {mandate.id} · signed by {mandate.created_by} · {new Date(mandate.created).toLocaleString()}
            </span>
          </div>
          <table className="scope">
            <tbody>
              <tr>
                <th>Targets</th>
                <td>{mandate.targets.join(", ")}</td>
              </tr>
              <tr>
                <th>Playbooks</th>
                <td>
                  {mandate.playbooks.join(", ")} · up to {CLASS_LABEL[mandate.ceiling] ?? mandate.ceiling} · fastest profile{" "}
                  {mandate.max_profile}
                </td>
              </tr>
              <tr>
                <th>Budget</th>
                <td>
                  {mandate.unlimited ? `${mandate.plans_used} plans run · no limit` : `${mandate.plans_used} of ${mandate.max_plans} plans used`}
                  {mandate.plans.length > 0 && <span className="muted"> · {mandate.plans.join(", ")}</span>}
                </td>
              </tr>
              <tr>
                <th>Expires</th>
                <td>
                  {mandate.unlimited || !mandate.expires ? (
                    <span>no expiry · runs until you stop it (kill switch or revoke)</span>
                  ) : (
                    <>
                      {new Date(mandate.expires).toLocaleString()}
                      {mandate.state === "active" && <span className="muted"> · {remaining(mandate.expires)}</span>}
                    </>
                  )}
                </td>
              </tr>
              {mandate.roe_reference && (
                <tr>
                  <th>Permitted by</th>
                  <td>{mandate.roe_reference}</td>
                </tr>
              )}
              {mandate.revoked && (
                <tr>
                  <th>Revoked</th>
                  <td>
                    {new Date(mandate.revoked).toLocaleString()} · {mandate.revoked_reason}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          {mandate.state === "active" && (
            <div className="decide">
              <button disabled={!signedIn} onClick={() => revoke(mandate.id)}>
                Revoke
              </button>
              <span className="muted">A plan it already approved stops before its next step.</span>
            </div>
          )}
        </article>
      ))}
    </div>
  );
}
