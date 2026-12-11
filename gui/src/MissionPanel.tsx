import { Mission, NextStep } from "./api";

// How a single attempt's outcome reads at a glance.
const OUTCOME_MARK: Record<string, string> = {
  ok: "✓",
  failed: "✕",
  blocked: "⊘",
  cancelled: "–",
  running: "…",
};

function Step({ step, primary, signedIn, run }: { step: NextStep; primary?: boolean; signedIn: boolean; run: (s: NextStep) => void }) {
  const needsLogin = step.kind !== "view" && !signedIn;
  const off = step.disabled ?? (needsLogin ? "Log in first (top right)." : "");
  return (
    <div className="suggest">
      <button className={primary && !off ? "primary" : ""} disabled={!!off} title={off || step.hint || ""} onClick={() => run(step)}>
        {step.label}
      </button>
      {off ? <span className="muted">{off}</span> : step.hint && <span className="muted">{step.hint}</span>}
    </div>
  );
}

/**
 * Where the engagement stands, as the harness counts it: a readiness strip, then a
 * ledger of the live hosts with what has been tried on each, then the next steps the
 * current state suggests. A record, not a wizard — nothing is a fixed sequence.
 */
export function MissionPanel({
  mission,
  signedIn,
  run,
  leftOpenCount = 0,
  openLeftOpen,
  openCoverage,
  onSelectHost,
}: {
  mission: Mission | null;
  signedIn: boolean;
  run: (step: NextStep) => void;
  leftOpenCount?: number;
  openLeftOpen?: () => void;
  openCoverage?: () => void;
  onSelectHost?: (address: string) => void;
}) {
  if (!mission) return <aside className="mission"><div className="muted">Loading…</div></aside>;
  const { setup, discovery, hosts, suggestions, directory, findings, verdict, waiting, objective } = mission;
  const verdictTone = verdict === "covered" ? "allow" : verdict === "not covered" ? "ask" : "muted";
  return (
    <aside className="mission">
      <div className="mission-head">
        <h3>Mission</h3>
        {openCoverage ? (
          <button
            type="button"
            className={`coverage-pill tone-${verdictTone}`}
            title="The harness's own coverage verdict — click to inspect Coverage"
            onClick={openCoverage}
          >
            <span className={`chip-dot ${verdictTone === "muted" ? "ask" : verdictTone}`} aria-hidden="true" />
            {verdict || "—"}
          </button>
        ) : (
          <span className="muted" title="The harness's own coverage verdict">coverage: {verdict || "—"}</span>
        )}
      </div>

      {setup.ready ? (
        <details className="setup ready compact">
          <summary>
            <span className="setup-ok-mark" aria-hidden="true">✓</span>
            <span className="setup-line">{setup.summary}</span>
            <span className="muted setup-count">
              {setup.checks.filter((c) => c.ok).length}/{setup.checks.length} checks
            </span>
          </summary>
          <ul className="checks">
            {setup.checks.map((c) => (
              <li key={c.label} className={c.ok ? "ok" : "bad"}>{c.ok ? "✓" : "✕"} {c.label}</li>
            ))}
          </ul>
          {setup.fix && <Step step={setup.fix} primary signedIn={signedIn} run={run} />}
        </details>
      ) : (
        <div className="setup blocked">
          <div className="setup-line">{setup.summary}</div>
          <ul className="checks">
            {setup.checks.map((c) => (
              <li key={c.label} className={c.ok ? "ok" : "bad"}>{c.ok ? "✓" : "✕"} {c.label}</li>
            ))}
          </ul>
          {setup.fix && <Step step={setup.fix} primary signedIn={signedIn} run={run} />}
        </div>
      )}

      <div className="muted discovery-line">{discovery.line}</div>

      {openLeftOpen && leftOpenCount > 0 && (
        <div className="left-open-strip has-open">
          <span className="left-open-label">
            {leftOpenCount} change{leftOpenCount === 1 ? "" : "s"} left open
          </span>
          <button type="button" className="left-open-btn" onClick={openLeftOpen}>
            Inspect
          </button>
        </div>
      )}

      {objective && (
        <div
          className={`objective ${objective.reached ? "reached" : "open"}`}
          title="Counted by the harness, not by the assistant: domain admin is reached for a domain when a dcsync plan for it ended done, or an account the depot holds is local administrator on one of its domain controllers."
        >
          <span className={`dot ${objective.reached ? "allow" : "ask"}`} /> {objective.line}
          {objective.domains.length > 0 && (
            <ul className="objective-domains">
              {objective.domains.map((d) => (
                <li key={d.domain}>
                  <strong>{d.domain}</strong>
                  {d.how.length === 0
                    ? " — not yet"
                    : d.how.map((h) => (h.by === "dcsync" ? ` — dcsync, plan ${h.plan}` : ` — ${h.account} is local administrator on ${h.computers.join(", ")}`)).join("; ")}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {suggestions.length > 0 && (
        <div className="suggests">
          <h4>Suggested next</h4>
          {suggestions.map((s, i) => <Step key={s.label} step={s} primary={i === 0} signedIn={signedIn} run={run} />)}
        </div>
      )}

      <div className="ledger">
        <h4>Hosts <span className="muted">({hosts.length})</span></h4>
        {hosts.length === 0 && <div className="muted">No live host yet. Run discovery.</div>}
        {hosts.map((h) => (
          <div
            key={h.address}
            className={`host ${h.state}${onSelectHost ? " clickable" : ""}`}
            role={onSelectHost ? "button" : undefined}
            tabIndex={onSelectHost ? 0 : undefined}
            title={onSelectHost ? `Click to inspect ${h.address}` : undefined}
            onClick={() => onSelectHost?.(h.address)}
            onKeyDown={(e) => {
              if (onSelectHost && (e.key === "Enter" || e.key === " ")) {
                e.preventDefault();
                onSelectHost(h.address);
              }
            }}
          >
            <div className="host-head">
              <span className="addr">{h.address}</span>
              <span className={`badge ${h.state}`}>{h.state}</span>
              <span className="muted host-ports">
                {h.open_ports} open{h.services_unknown ? ` · ${h.services_unknown} svc?` : ""}
              </span>
            </div>
            {h.attempts.length > 0 && (
              <ul className="attempts">
                {h.attempts.map((a) => (
                  <li key={a.plan} className={a.outcome} title={a.detail || ""}>
                    <span className="mark">{OUTCOME_MARK[a.outcome] ?? "·"}</span>
                    <span className="tech">{a.technique}</span>
                    {a.detail && <span className="muted why">{a.detail}</span>}
                  </li>
                ))}
              </ul>
            )}
            {h.attempt_count > h.attempts.length && (
              <div className="muted more">+{h.attempt_count - h.attempts.length} more — see Plans</div>
            )}
          </div>
        ))}
      </div>

      <div className="mission-foot">
        <span className="muted">Directory: {directory.loaded ? `loaded, ${directory.matched} matched` : "none"}</span>
        <span className="muted">Findings: {findings.confirmed} confirmed, {findings.proposed} proposed</span>
        {waiting.length > 0 && <span className="muted">{waiting.length} plan(s) waiting — decide in the console below the graph.</span>}
      </div>
      <p className="muted mission-hint">
        A button creates a plan; nothing is sent before you approve it. Right-click a host on the graph for more.
      </p>
    </aside>
  );
}
