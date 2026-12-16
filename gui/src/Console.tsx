import { MouseEvent as ReactMouseEvent, useCallback, useEffect, useRef, useState } from "react";
import { api, AssistantEvent, AssistantState, Plan } from "./api";
import { Markdown } from "./Markdown";

type Act = (fn: () => Promise<unknown>) => Promise<void>;
export type ConsoleSize = "small" | "normal" | "tall";

const PROVIDER_SHORT: Record<string, string> = {
  anthropic: "Claude",
  anthropic_api: "Claude API",
  codex: "Codex",
  antigravity: "Antigravity",
  glm: "GLM",
  gemini: "Gemini",
  deepseek: "DeepSeek",
  deploy: "Deploy.com",
  bedrock: "Bedrock",
  openrouter: "OpenRouter",
  ollama: "Ollama",
  lmstudio: "LM Studio",
  custom: "Custom",
};

/** One Murder-of-Crows worker event (started, tool call, or finished with collapsible report). */
export function CrowEventCard({ event }: { event: AssistantEvent }) {
  const label = event.name || event.crow || "crow";
  if (event.event === "started") {
    const slice = [
      event.addresses?.length ? event.addresses.join(", ") : "",
      event.tools?.length ? `${event.tools.length} tools` : "",
    ]
      .filter(Boolean)
      .join(" · ");
    return (
      <div className="crow-event started">
        <span className="crow-tag">crow · {label}</span>
        <span>dispatched</span>
        {slice && <span className="muted mono">{slice}</span>}
      </div>
    );
  }
  if (event.event === "tool") {
    return (
      <div className="crow-event tool">
        <span className="crow-tag">crow · {label}</span>
        <span className="chat-tool-name">{event.tool || "tool"}</span>
        {event.call ? <span className="muted">#{event.call}</span> : null}
      </div>
    );
  }
  if (event.event === "local_reject") {
    return (
      <div className="crow-event tool">
        <span className="crow-tag">crow · {label}</span>
        <span className="badge ask">local reject</span>
        <span className="chat-tool-name">{event.tool || "tool"}</span>
        {event.reason ? <span className="muted">({event.reason})</span> : null}
      </div>
    );
  }
  const st = event.status || "done";
  const failed = st === "failed" || st === "capped" || st === "stopped";
  const plans = event.plans ?? [];
  return (
    <details className={`crow-event finished${failed ? " failed" : ""}`}>
      <summary>
        <span className="crow-tag">crow · {label}</span>
        <span className={`badge ${st === "done" ? "allow" : failed ? "deny" : "kind"}`}>{st}</span>
        {event.calls !== undefined && <span className="muted">{event.calls} calls</span>}
        {plans.length > 0 && <span className="muted mono">plans: {plans.join(", ")}</span>}
        {event.reason && <span className="muted">{event.reason}</span>}
      </summary>
      {event.report && <pre className="crow-report">{event.report}</pre>}
    </details>
  );
}

/** One tool call with its answer folded under it. Tool answers carry text from targets: shown as text, never as markup. */
function ToolCall({ call, result }: { call: AssistantEvent; result?: AssistantEvent }) {
  let input = call.input ?? "";
  try {
    const parsed = JSON.parse(input);
    input = Object.keys(parsed).length ? JSON.stringify(parsed) : "";
  } catch {
    /* keep as sent */
  }
  return (
    <details className={`chat-tool${result && !result.ok ? " failed" : ""}`}>
      <summary>
        <span className="chat-tool-name">{call.harness ? call.name : `${call.name} (not a harness tool)`}</span>
        <span className="chat-tool-input">{input}</span>
        <span className="muted">{result ? (result.ok ? "answered" : "refused or failed") : "running…"}</span>
      </summary>
      {result && <pre>{result.text}</pre>}
    </details>
  );
}

/** Number of addresses in an IPv4 network written as a.b.c.d/n (0 when it is not one). */
function size(network: string): number {
  const [address, prefix = "32"] = network.split("/");
  return address.includes(":") ? 0 : 2 ** (32 - Number(prefix));
}

/** A plan that needs the operator, or is running, pinned above the prompt: decide here, no page change. */
function PlanMini({
  plan,
  act,
  refresh,
  signedIn,
  details,
}: {
  plan: Plan;
  act: Act;
  refresh: () => void;
  signedIn: boolean;
  details: () => void;
}) {
  const pieces = plan.scope.flatMap((part) => part.pieces);
  const allowed = pieces.filter((piece) => piece.verdict === "allow").reduce((sum, piece) => sum + size(piece.network), 0);
  const trimmed = pieces.filter((piece) => piece.verdict !== "allow");
  const call = (what: "approve" | "reject" | "cancel") =>
    act(async () => {
      await api(`/plans/${plan.id}/${what}`, {});
      refresh();
    });
  const current = plan.steps.find((step) => step.status === "running" || step.status === "waiting_output");
  const pending = plan.status === "pending_approval";

  return (
    <div className={`plan-mini ${plan.status}`}>
      <div className="plan-mini-text">
        <span className={`badge ${plan.status}`}>{pending ? "needs your approval" : plan.status.replace("_", " ")}</span>{" "}
        <strong>{plan.title}</strong>{" "}
        <span className="muted">
          {plan.id} · by {plan.requested_by}
        </span>
        <div className="muted">
          {plan.requested_targets.join(", ")} · {allowed} address(es) ·{" "}
          {plan.port_range === "all"
            ? "all 65535 ports"
            : plan.port_range === "internal"
              ? "curated internal ports"
              : "top ports"}{" "}
          · {plan.profile}
          {trimmed.length > 0 && (
            <span className="trimmed" title={trimmed.map((piece) => `${piece.network}: ${piece.rule}`).join("\n")}>
              {" "}
              · {trimmed.length} part(s) trimmed by scope
            </span>
          )}
        </div>
        <div className="muted">
          {pending
            ? plan.steps.map((step) => step.title).join(" → ")
            : current
              ? `Now: ${current.title}`
              : plan.status === "approved"
                ? "Starting…"
                : ""}
        </div>
      </div>
      <div className="plan-mini-buttons">
        {pending && (
          <>
            <button className="approve" disabled={!signedIn} onClick={() => call("approve")}>
              Approve
            </button>
            <button disabled={!signedIn} onClick={() => call("reject")}>
              Reject
            </button>
          </>
        )}
        {(plan.status === "running" || plan.status === "approved") && (
          <button disabled={!signedIn} onClick={() => call("cancel")}>
            Stop
          </button>
        )}
        <button onClick={details}>{plan.status === "waiting_output" ? "Bring back output" : "Details"}</button>
      </div>
    </div>
  );
}

const ACTIVE = ["pending_approval", "approved", "running", "waiting_output"];

export function Console({
  act,
  signedIn,
  plans,
  refreshPlans,
  chips,
  kick,
  ask,
  openView,
  size: height,
  setSize,
  visible = true,
}: {
  act: Act;
  signedIn: boolean;
  plans: Plan[];
  refreshPlans: () => void;
  chips: { label: string; text: string }[];
  /** changes when something outside the console sent a message: look for the answer now */
  kick: number;
  ask: (text: string) => Promise<void>;
  openView: (view: string) => void;
  size: ConsoleSize;
  setSize: (size: ConsoleSize) => void;
  visible?: boolean;
}) {
  const [state, setState] = useState<AssistantState | null>(null);
  const [events, setEvents] = useState<AssistantEvent[]>([]);
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [customPx, setCustomPx] = useState<number | null>(null);
  const sectionRef = useRef<HTMLElement>(null);
  const resizeCleanup = useRef<(() => void) | null>(null);
  const last = useRef(0);
  const lastThread = useRef("");
  const bottom = useRef<HTMLDivElement>(null);
  const busy = state?.busy ?? false;
  const MAX_CONSOLE_EVENTS = 800;

  useEffect(() => () => {
    resizeCleanup.current?.();
  }, []);

  const startResize = (event: ReactMouseEvent<HTMLDivElement>) => {
    if (event.button !== 0) return;
    event.preventDefault();
    resizeCleanup.current?.();
    const startY = event.clientY;
    const startH = sectionRef.current?.getBoundingClientRect().height ?? 320;
    const parentH = sectionRef.current?.parentElement?.getBoundingClientRect().height ?? window.innerHeight;
    if (height === "small") setSize("normal");
    const onMove = (e: MouseEvent) => {
      const next = Math.round(Math.max(150, Math.min(parentH * 0.82, startH + (startY - e.clientY))));
      setCustomPx(next);
    };
    const cleanup = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", cleanup);
      window.removeEventListener("blur", cleanup);
      if (resizeCleanup.current === cleanup) resizeCleanup.current = null;
    };
    resizeCleanup.current = cleanup;
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", cleanup);
    window.addEventListener("blur", cleanup);
  };

  const refresh = useCallback(async () => {
    try {
      const next = await api<AssistantState>(`/assistant?after=${last.current}`);
      if (next.active_thread && lastThread.current && next.active_thread !== lastThread.current) {
        lastThread.current = next.active_thread;
        last.current = 0;
        const full = await api<AssistantState>("/assistant?after=0");
        setState(full);
        setEvents((full.events ?? []).slice(-MAX_CONSOLE_EVENTS));
        last.current = full.last_seq ?? 0;
        return;
      }
      if (next.active_thread) lastThread.current = next.active_thread;
      setState(next);
      const fresh = next.events ?? [];
      if ((next.last_seq ?? 0) < last.current) {
        // a new conversation was started: what we hold is the old one
        last.current = next.last_seq ?? 0;
        setEvents(fresh.slice(-MAX_CONSOLE_EVENTS));
      } else if (fresh.length) {
        last.current = fresh[fresh.length - 1].seq;
        setEvents((held) =>
          [...held, ...fresh.filter((event) => !held.some((old) => old.seq === event.seq))].slice(-MAX_CONSOLE_EVENTS),
        );
      }
    } catch (err) {
      setState({ configured: true, reachable: false, problem: (err as Error).message, busy: false, events: [] });
    }
  }, []);

  useEffect(() => {
    if (!visible) return;
    void refresh();
    const timer = setInterval(() => void refresh(), busy ? 300 : 2500); // often while an answer is being written
    return () => clearInterval(timer);
  }, [refresh, busy, kick, visible]);

  const active = plans.filter((plan) => ACTIVE.includes(plan.status));
  useEffect(() => {
    bottom.current?.scrollIntoView({ block: "end" });
  }, [events.length, busy, active.length, height, state?.partial?.length]);

  const send = (text: string) =>
    act(async () => {
      if (!text.trim()) return;
      setSending(true);
      try {
        await ask(text.trim());
        setDraft((held) => (held.trim() === text.trim() ? "" : held));
        await refresh();
      } finally {
        setSending(false);
      }
    });

  const configured = state?.configured !== false;
  const results = new Map(events.filter((event) => event.kind === "tool_result").map((event) => [event.id, event]));
  const needsProviderSetup = configured && signedIn && state?.reachable !== false && !state?.problem && state && !state.signed_in;
  const blocked = !configured
    ? "No assistant container in this instance. Use the Mission panel, or Claude Code in the operator workspace."
    : !signedIn
      ? "Log in with the operator passphrase (top right) to talk to the assistant and to approve plans."
      : state && !state.reachable
        ? `Assistant container unreachable: ${state.problem ?? ""}`
        : state?.problem
          ? state.problem
          : needsProviderSetup
            ? "Assistant provider is not signed in or configured yet. Pick Claude, Z.ai GLM, Gemini, OpenRouter, Bedrock, or local Ollama/LM Studio in Assistant settings."
            : "";
  const providerKey = state?.provider ?? "anthropic";
  const providerLabel = PROVIDER_SHORT[providerKey] ?? providerKey;
  const statusSummary = configured
    ? `${state?.claude ? `Claude Code ${state.claude}` : "Claude Code"} · ${
        state?.model ? `${providerKey}:${state.model}` : `${providerKey} default`
      } · harness tools only, no shell, no web · ${state?.signed_in ? "ready" : "setup needed"}`
    : "Assistant container not configured";

  const activeCrows = (state?.crows?.active ?? 0) + (state?.crows?.queued ?? 0);

  return (
    <section
      ref={sectionRef}
      className={`console ${height}`}
      style={height !== "small" && customPx !== null ? { height: `${customPx}px` } : undefined}
    >
      <div
        className="console-resize-handle"
        role="separator"
        aria-orientation="horizontal"
        aria-label="Drag to resize assistant console"
        title="Drag to resize · double-click to reset"
        onMouseDown={startResize}
        onDoubleClick={() => {
          setCustomPx(null);
          setSize("normal");
        }}
      />
      <div className="console-head">
        <strong>Assistant</strong>
        <button
          type="button"
          className={`console-model-chip ${configured && state?.signed_in ? "ok" : "warn"}`}
          title={`${statusSummary}\nClick to configure provider & model`}
          onClick={() => openView("Assistant")}
        >
          <span className={`chip-dot ${configured && state?.signed_in ? "allow" : "ask"}`} aria-hidden="true" />
          <span>{configured ? `${providerLabel} · ${state?.model || "default"}` : "not configured"}</span>
        </button>
        {activeCrows > 0 && (
          <span className="crow-live-pill" title="Parallel scoped workers (Murder of Crows)">
            <span className="chip-dot deny pulse" aria-hidden="true" />
            <span>
              {state?.crows?.active ?? 0} crow{(state?.crows?.active ?? 0) === 1 ? "" : "s"} active
              {(state?.crows?.queued ?? 0) > 0 ? ` · ${state?.crows?.queued} queued` : ""}
            </span>
            <button
              type="button"
              className="crow-stop-inline"
              disabled={!signedIn}
              onClick={() => act(async () => { await api("/murder/stop", {}); await refresh(); })}
            >
              Stop crows
            </button>
          </span>
        )}
        {state?.budget &&
          (state.budget.usage.turns > 0 || state.budget.budget.max_cost_usd !== null || state.budget.budget.max_turns !== null) && (
            <button
              type="button"
              className={`console-model-chip ${state.budget.exceeded ? "warn" : "ok"}`}
              title={
                state.budget.exceeded
                  ? `Budget reached (${state.budget.reasons.join(", ")}) — click to adjust in Autonomy`
                  : `Engagement spend: ${state.budget.usage.turns} turns, ${state.budget.usage.total_tokens.toLocaleString()} tokens, $${state.budget.usage.cost_usd.toFixed(2)} — click to set caps`
              }
              onClick={() => openView("Autonomy")}
            >
              <span className={`chip-dot ${state.budget.exceeded ? "deny" : "allow"}`} aria-hidden="true" />
              <span>
                {state.budget.usage.turns}t · ${state.budget.usage.cost_usd.toFixed(2)}
                {state.budget.budget.max_cost_usd !== null ? ` / $${state.budget.budget.max_cost_usd.toFixed(2)}` : ""}
              </span>
            </button>
          )}
        <span className="spacer" />
        {configured && (
          <label
            className="auto"
            title={
              "When on, the harness asks the assistant to brief you when an engagement opens and each time a plan finishes. " +
              "It can only propose: plans still wait for you." +
              (state?.auto_note ? `\nNow: ${state.auto_note}` : "")
            }
          >
            <input
              type="checkbox"
              checked={state?.auto_propose ?? false}
              disabled={!signedIn}
              onChange={(event) => act(async () => { await api("/assistant/auto", { enabled: event.target.checked }); await refresh(); })}
            />
            Auto-propose
          </label>
        )}
        {state?.queued && <span className="muted" title="Will be sent when the current turn ends">⏳ queued</span>}
        {busy && (
          <button type="button" className="kill" disabled={!signedIn} onClick={() => act(() => api("/assistant/stop", {}))}>
            Stop
          </button>
        )}
        {configured && (
          <button
            type="button"
            className="ghost-btn"
            title="Open full multi-thread Chat view with Side question and @ record references"
            onClick={() => openView("Chat")}
          >
            Full ↗
          </button>
        )}
        {configured && (
          <button
            type="button"
            className="ghost-btn"
            disabled={!signedIn || busy || events.length === 0}
            title="Start a new chat — the harness keeps plans, hosts and findings"
            onClick={() =>
              act(async () => {
                await api("/assistant/reset", {});
                last.current = 0;
                setEvents([]);
                await refresh();
              })
            }
          >
            New
          </button>
        )}
        <button
          type="button"
          className="ghost-btn"
          title={height === "small" ? "Expand assistant console" : "Collapse assistant console"}
          aria-label={height === "small" ? "Expand assistant console" : "Collapse assistant console"}
          onClick={() => setSize(height === "small" ? "normal" : "small")}
        >
          {height === "small" ? "▴" : "▾"}
        </button>
      </div>

      {height !== "small" && (
        <div className="chat-log">
          {events.length === 0 && (
            <div className="chat-notice">
              {configured
                ? "Say what you want in your own words, or pick a suggestion. Plans the assistant proposes appear right here for your decision."
                : "Plans waiting for you appear here."}
            </div>
          )}
          {events.map((event) => {
            if (event.kind === "user" && event.origin === "harness")
              return (
                <details key={event.seq} className="chat-nudge">
                  <summary>The harness asked the assistant to report (not typed by you)</summary>
                  <div>{event.text}</div>
                </details>
              );
            if (event.kind === "queued")
              return <div key={event.seq} className="chat-msg user queued" title="Queued — sent when the current turn ends">⏳ {event.text}</div>;
            if (event.kind === "user") return <div key={event.seq} className="chat-msg user">{event.text}</div>;
            if (event.kind === "text")
              return (
                <div key={event.seq} className="chat-msg assistant rich">
                  <Markdown text={event.text ?? ""} />
                </div>
              );
            if (event.kind === "tool") return <ToolCall key={event.seq} call={event} result={results.get(event.id)} />;
            if (event.kind === "crow") return <CrowEventCard key={event.seq} event={event} />;
            if (event.kind === "notice") return <div key={event.seq} className="chat-notice">{event.text}</div>;
            if (event.kind === "done" && !event.ok) return <div key={event.seq} className="chat-notice error">{event.error}</div>;
            return null;
          })}
          {busy && state?.partial && (
            <div className="chat-msg assistant rich writing">
              <Markdown text={state.partial} />
            </div>
          )}
          {busy && !state?.partial && <div className="chat-notice working">working…</div>}
          <div ref={bottom} />
        </div>
      )}

      {active.map((plan) => (
        <PlanMini key={plan.id} plan={plan} act={act} refresh={refreshPlans} signedIn={signedIn} details={() => openView("Plans")} />
      ))}

      {blocked && (
        <div className="console-blocked">
          <span>{blocked}</span>
          {needsProviderSetup && (
            <button type="button" className="console-setup-btn" onClick={() => openView("Assistant")}>
              Configure Assistant →
            </button>
          )}
        </div>
      )}
      {!blocked && chips.length > 0 && (
        <div className="chips">
          {chips.map((chip) => (
            <button key={chip.label} disabled={busy || sending} title={chip.text} onClick={() => void send(chip.text)}>
              {chip.label}
            </button>
          ))}
        </div>
      )}
      {configured && (
        <form
          className="chat-input"
          onSubmit={(event) => {
            event.preventDefault();
            void send(draft);
          }}
        >
          <textarea
            rows={height === "small" ? 1 : 2}
            value={draft}
            placeholder={busy ? "Working… type to queue a message for when it's done (Enter queues)" : "Message the assistant (Enter sends, Shift+Enter for a new line)"}
            disabled={!!blocked}
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.shiftKey) {
                event.preventDefault();
                if (!sending) void send(draft);
              }
            }}
          />
          <button type="submit" className="send-btn" disabled={!!blocked || sending || !draft.trim()}>
            {busy ? "Queue" : "Send"}
          </button>
        </form>
      )}
    </section>
  );
}
