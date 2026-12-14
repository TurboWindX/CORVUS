import { useEffect, useState } from "react";
import { api, usePoll } from "./api";
import { HostLLMState, hostLine, KeepAliveState, keepAliveOptions, parsePorts, sourceLine } from "./localModels";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

/** The card as it is drawn. `draft` is the text of the ports field. */
export function HostModelsView({
  state,
  signedIn,
  draft,
  onDraft,
  onSet,
}: {
  state: HostLLMState | null;
  signedIn: boolean;
  draft: string;
  onDraft: (text: string) => void;
  onSet: (allow: boolean, ports: number[]) => void;
}) {
  const parsed = parsePorts(draft);
  const usable = parsed.error === "" && parsed.ports.length > 0;
  const same = state !== null && parsed.ports.join(",") === state.ports.join(",");
  return (
    <section className="card host-models-card">
      <div className="card-head">
        <h3>Models on this machine</h3>
        {state?.available && (
          <span className={`badge ${state.allowed && state.locked ? "ask" : "allow"}`}>
            {state.allowed ? "open" : "closed"}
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
          <div className="config-actions">
            <label className="host-models-ports">
              <span className="muted">Ports</span>
              <input
                type="text"
                inputMode="numeric"
                aria-label="Ports of this machine to open"
                value={draft}
                placeholder="11434, 1234"
                onChange={(e) => onDraft(e.target.value)}
              />
            </label>
            {state.allowed ? (
              <>
                <button type="button" disabled={!usable || same} onClick={() => onSet(true, parsed.ports)}>
                  Change ports
                </button>
                <button type="button" className="ghost-btn" onClick={() => onSet(false, state.ports)}>
                  Close
                </button>
              </>
            ) : (
              <button type="button" disabled={!usable} onClick={() => onSet(true, parsed.ports)}>
                Open
              </button>
            )}
            {parsed.error && <span className="muted">{parsed.error}</span>}
          </div>
        </>
      )}
    </section>
  );
}

export function HostModelsCard({ act, signedIn }: { act: Act; signedIn: boolean }) {
  const poll = usePoll<HostLLMState>("/assistant/host-llm", 5000, signedIn);
  const [draft, setDraft] = useState<string | null>(null);
  const state = signedIn ? poll.data : null;

  // the field starts as the ports in force, and is the operator's from the first key on
  useEffect(() => {
    if (!signedIn) setDraft(null);
  }, [signedIn]);
  const text = draft ?? (state?.ports ?? []).join(", ");

  const set = (allow: boolean, ports: number[]) =>
    act(async () => {
      await api<HostLLMState>("/assistant/host-llm", { allow, ports });
      setDraft(null);
      await poll.refresh();
    });

  return (
    <HostModelsView
      state={state}
      signedIn={signedIn}
      draft={text}
      onDraft={setDraft}
      onSet={(allow, ports) => void set(allow, ports)}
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
