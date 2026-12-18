import { useEffect, useState } from "react";
import { api, usePoll } from "./api";
import { HostLLMState, HostPortReset, hostLine, KeepAliveState, keepAliveOptions, parsePorts, sourceLine } from "./localModels";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

function RestoreDefaults({
  review,
  onReset,
  disabled = false,
}: {
  review: HostPortReset;
  onReset: (review: HostPortReset) => void;
  disabled?: boolean;
}) {
  const [confirming, setConfirming] = useState(false);
  const { allow, ports } = review.environment;
  if (!confirming) {
    return <button type="button" className="ghost-btn" disabled={disabled} onClick={() => setConfirming(true)}>
      Restore environment defaults
    </button>;
  }
  return <div className="banner warn static" role="group" aria-label="Review environment defaults">
    <strong>{allow ? `Allow host access on ports ${ports.join(", ")}?` : "Close host access?"}</strong>
    <p>Restoring defaults removes your saved choice. Future changes to the stack’s environment will apply.</p>
    <div className="config-actions">
      <button type="button" className="ghost-btn" disabled={disabled} onClick={() => setConfirming(false)}>Cancel</button>
      <button type="button" disabled={disabled} onClick={() => { setConfirming(false); onReset(review); }}>Confirm restore</button>
    </div>
  </div>;
}

/** The card as it is drawn. `draft` is the text of the ports field. */
export function HostModelsView({
  state,
  signedIn,
  draft,
  onDraft,
  onSet,
  onReset,
  busy = false,
}: {
  state: HostLLMState | null;
  signedIn: boolean;
  draft: string;
  onDraft: (text: string) => void;
  onSet: (allow: boolean, ports: number[]) => void;
  onReset: (review: HostPortReset) => void;
  busy?: boolean;
}) {
  const parsed = parsePorts(draft);
  const usable = parsed.error === "" && parsed.ports.length > 0;
  const same = state !== null && parsed.ports.join(",") === state.ports.join(",");
  const review = state?.source === "operator" && state.environment
    ? { previous: { allow: state.allowed, ports: state.ports }, environment: state.environment } : null;
  return (
    <section className="card host-models-card">
      <div className="card-head">
        <h3>Models on this machine</h3>
        {state?.available && (
          <span className={`badge ${!state.locked ? "deny" : state.allowed ? "ask" : "allow"}`}>
            {!state.locked ? "unconfirmed" : state.allowed ? "open" : "closed"}
          </span>
        )}
      </div>
      <div className="muted">
        Raven and the workers run in a container that cannot reach this machine. To use a model server of your own
        here (Ollama on 11434, LM Studio on 1234, vLLM on 8000), open its port. The assistant reads text that comes off
        targets, and it can reach whatever listens on an open port: open the ports of a model server and no others.
      </div>
      {!signedIn ? (
        <div className="muted">Sign in to open or close it.</div>
      ) : state === null ? (
        <div className="muted">Reading the firewall's state...</div>
      ) : !state.available ? (
        <div className="banner warn static">
          {hostLine(state)} Rebuild the stack (<code>docker compose up --build -d</code>) to get the control it needs.{" "}
          <span className="muted">{state.reason}</span>
        </div>
      ) : (
        <>
          <div>
            {hostLine(state)} <span className="muted">{sourceLine(state)}</span>
          </div>
          {state.source === "invalid" && <div className="banner warn static" role="alert">
            Saved port settings could not be read. Save a new choice to replace them.
            <button type="button" disabled={busy} onClick={() => onSet(false, [])}>Save closed</button>
          </div>}
          <div className="config-actions">
            <label className="host-models-ports">
              <span className="muted">Ports</span>
              <input
                type="text"
                inputMode="numeric"
                aria-label="Ports of this machine to open"
                disabled={busy}
                value={draft}
                placeholder="11434, 1234"
                onChange={(e) => onDraft(e.target.value)}
              />
            </label>
            {state.allowed ? (
              <>
                <button type="button" disabled={busy || !usable || same} onClick={() => onSet(true, parsed.ports)}>
                  Change ports
                </button>
                <button type="button" className="ghost-btn" disabled={busy} onClick={() => onSet(false, state.ports)}>
                  Close
                </button>
              </>
            ) : (
              <button type="button" disabled={busy || !usable} onClick={() => onSet(true, parsed.ports)}>
                Open
              </button>
            )}
            {parsed.error && <span className="muted">{parsed.error}</span>}
          </div>
          {state.reset_problem && <p role="alert">{state.reset_problem}</p>}
          {review && <RestoreDefaults key={JSON.stringify(review)} review={review} onReset={onReset} disabled={busy} />}
        </>
      )}
    </section>
  );
}

export function HostModelsCard({ act, signedIn }: { act: Act; signedIn: boolean }) {
  const poll = usePoll<HostLLMState>("/assistant/host-llm", 5000, signedIn);
  const [draft, setDraft] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const state = signedIn ? poll.data : null;

  // the field starts as the ports in force, and is the operator's from the first key on
  useEffect(() => {
    if (!signedIn) setDraft(null);
  }, [signedIn]);
  const text = draft ?? (state?.ports ?? []).join(", ");

  const change = (path: string, body: unknown) =>
    act(async () => {
      setBusy(true);
      try {
        await api<HostLLMState>(path, body);
        setDraft(null);
      } finally {
        await poll.refresh();
        setBusy(false);
      }
    });

  return (
    <HostModelsView
      state={state}
      signedIn={signedIn}
      draft={text}
      onDraft={setDraft}
      busy={busy}
      onSet={(allow, ports) => void change("/assistant/host-llm", { allow, ports })}
      onReset={review => void change("/assistant/host-llm/reset", review)}
    />
  );
}

/** How long a model of the bundled engine stays loaded: one field in the local models card. */
export function KeepAliveField({
  keepAlive,
  signedIn,
  onSet,
}: {
  keepAlive: KeepAliveState | undefined;
  signedIn: boolean;
  onSet: (seconds: number | null) => void;
}) {
  if (!keepAlive || keepAlive.applies_to !== "bundled") return null;
  return (
    <label className="local-keep-alive">
      <span>Keep a model loaded for</span>
      <select
        aria-label="How long a local model stays loaded after its last use"
        value={keepAlive.seconds === null ? "" : String(keepAlive.seconds)}
        disabled={!signedIn}
        onChange={(e) => onSet(e.target.value === "" ? null : Number(e.target.value))}
      >
        {keepAliveOptions(keepAlive.seconds).map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
      <span className="muted">
        after its last use, in the bundled engine. A loaded model takes a new time within half a minute; with the
        engine's own setting (2 h unless changed in Compose), at its next load.
      </span>
    </label>
  );
}
