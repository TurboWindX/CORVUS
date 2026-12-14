import { KeyboardEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  AssistantEvent,
  AssistantState,
  AssistantThread,
  Finding,
  GraphData,
  IntelMatchesPayload,
  MurderStatus,
  Plan,
  SideQuestionResult,
  usePoll,
} from "./api";
import { CrowEventCard } from "./Console";
import { Markdown } from "./Markdown";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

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

interface MentionOption {
  id: string;
  insert: string;
  kind: "host" | "plan" | "advisory" | "finding";
  label: string;
  sub: string;
}

function fmtShortTime(iso?: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function fmtThreadDate(iso?: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleDateString([], { month: "short", day: "numeric" }) + " " + fmtShortTime(iso);
}

function ChatToolPill({ call, result }: { call: AssistantEvent; result?: AssistantEvent }) {
  let input = call.input ?? "";
  try {
    const parsed = JSON.parse(input);
    input = Object.keys(parsed).length ? JSON.stringify(parsed) : "";
  } catch {
    /* keep raw */
  }
  return (
    <details className={`chat-tool-pill${result && !result.ok ? " failed" : ""}`}>
      <summary>
        <span className="tool-origin-tag">corvus</span>
        <span className="chat-tool-name">{call.harness ? call.name : `${call.name} (blocked)`}</span>
        <span className="chat-tool-input">{input}</span>
        <span className={`tool-state-icon ${result ? (result.ok ? "ok" : "err") : "run"}`}>
          {result ? (result.ok ? "✓" : "✕") : "…"}
        </span>
      </summary>
      {result && <pre>{result.text}</pre>}
    </details>
  );
}

export function ChatTab({
  act,
  signedIn,
  plans,
  refreshPlans,
  openView,
}: {
  act: Act;
  signedIn: boolean;
  plans: Plan[];
  refreshPlans: () => void;
  openView: (view: string) => void;
}) {
  const [state, setState] = useState<AssistantState | null>(null);
  const [events, setEvents] = useState<AssistantEvent[]>([]);
  const [previewThreadId, setPreviewThreadId] = useState<string | null>(null);
  const [previewEvents, setPreviewEvents] = useState<AssistantEvent[]>([]);
  const lastSeq = useRef(0);
  const lastThreadRef = useRef<string>("");
  const streamRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  const [draft, setDraft] = useState("");
  const [threadSearch, setThreadSearch] = useState("");
  const [threadFilter, setThreadFilter] = useState<"all" | "pinned">("all");
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState("");
  const [threadError, setThreadError] = useState<string | null>(null);

  // Side question state (stateless quick Q&A without polluting active thread)
  const [sideOpen, setSideOpen] = useState(false);
  const [sideInput, setSideInput] = useState("");
  const [sideBusy, setSideBusy] = useState(false);
  const [sideResult, setSideResult] = useState<SideQuestionResult | null>(null);

  // Per-crow event filter ("all" | "brain" | crow name)
  const [agentFilter, setAgentFilter] = useState<string>("all");
  const murderPoll = usePoll<MurderStatus>("/murder", 4000);

  // Live records for `@` mention autocomplete
  const graph = usePoll<GraphData>("/graph", 15000);
  const intel = usePoll<IntelMatchesPayload>("/intel/matches", 20000);
  const findings = usePoll<Finding[]>("/findings", 15000);
  const [mentionIdx, setMentionIdx] = useState(0);

  const refresh = useCallback(async (forceFull = false) => {
    try {
      const after = forceFull ? 0 : lastSeq.current;
      const next = await api<AssistantState>(`/assistant?after=${after}`);
      const threadChanged = Boolean(next.active_thread && lastThreadRef.current && next.active_thread !== lastThreadRef.current);
      if (threadChanged && !forceFull) {
        lastThreadRef.current = next.active_thread ?? "";
        lastSeq.current = 0;
        const full = await api<AssistantState>("/assistant?after=0");
        setState(full);
        setEvents(full.events ?? []);
        lastSeq.current = full.last_seq ?? 0;
        return;
      }
      if (next.active_thread) lastThreadRef.current = next.active_thread;
      setState(next);
      if (forceFull) {
        setEvents(next.events ?? []);
      } else if (next.events?.length) {
        setEvents((prev) => {
          const seen = new Set(prev.map((e) => e.seq));
          const added = next.events.filter((e) => !seen.has(e.seq));
          return added.length ? [...prev, ...added].slice(-800) : prev;
        });
      }
      if (next.last_seq !== undefined) lastSeq.current = next.last_seq;
    } catch {
      /* keep last visible state */
    }
  }, []);

  useEffect(() => {
    void refresh(true);
  }, [refresh]);

  useEffect(() => {
    const id = setInterval(() => void refresh(false), state?.busy ? 600 : 2500);
    return () => clearInterval(id);
  }, [refresh, state?.busy]);

  useEffect(() => {
    const el = streamRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
  }, [events.length, state?.partial]);

  // Build `@` mention candidates from live engagement records
  const allMentions = useMemo<MentionOption[]>(() => {
    const list: MentionOption[] = [];
    for (const node of graph.data?.nodes ?? []) {
      if (node.kind === "host") {
        list.push({
          id: `host:${node.label}`,
          insert: node.label,
          kind: "host",
          label: node.label,
          sub: [node.hostnames?.[0], node.open_ports !== undefined ? `${node.open_ports} ports` : ""].filter(Boolean).join(" · "),
        });
      }
    }
    for (const p of plans.slice(0, 20)) {
      list.push({
        id: `plan:${p.id}`,
        insert: p.id,
        kind: "plan",
        label: p.id,
        sub: `${p.kind} · ${p.status}`,
      });
    }
    for (const m of (intel.data?.matches ?? []).slice(0, 25)) {
      list.push({
        id: `adv:${m.id}`,
        insert: `${m.cve_id} (${m.asset})`,
        kind: "advisory",
        label: m.cve_id,
        sub: `${m.asset}${m.kev ? " · KEV" : ""}`,
      });
    }
    for (const f of (findings.data ?? []).slice(0, 20)) {
      list.push({
        id: `finding:${f.id}`,
        insert: f.id,
        kind: "finding",
        label: f.id,
        sub: `${f.severity} · ${f.title.slice(0, 40)}`,
      });
    }
    return list;
  }, [graph.data, plans, intel.data, findings.data]);

  const mentionMatch = /(?:^|\s)@([^\s@]*)$/.exec(draft);
  const mentionQuery = mentionMatch ? mentionMatch[1].toLowerCase() : null;
  const mentionSuggestions = useMemo(() => {
    if (mentionQuery === null) return [];
    return allMentions
      .filter((m) => !mentionQuery || m.label.toLowerCase().includes(mentionQuery) || m.sub.toLowerCase().includes(mentionQuery) || m.kind.includes(mentionQuery))
      .slice(0, 8);
  }, [mentionQuery, allMentions]);

  useEffect(() => {
    setMentionIdx(0);
  }, [mentionQuery]);

  const insertMention = (opt: MentionOption) => {
    setDraft((prev) => prev.replace(/(^|\s)@[^\s@]*$/, `$1${opt.insert} `));
    inputRef.current?.focus();
  };

  const sendMessage = async () => {
    const text = draft.trim();
    if (!text || !signedIn) return;
    setDraft("");
    setThreadError(null);
    await act(async () => {
      await api("/assistant/turn", { text });
      await refresh(false);
    });
  };

  const handleComposerKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (mentionSuggestions.length > 0) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setMentionIdx((i) => (i + 1) % mentionSuggestions.length);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setMentionIdx((i) => (i - 1 + mentionSuggestions.length) % mentionSuggestions.length);
        return;
      }
      if (e.key === "Tab" || (e.key === "Enter" && !e.shiftKey)) {
        e.preventDefault();
        insertMention(mentionSuggestions[mentionIdx] ?? mentionSuggestions[0]);
        return;
      }
      if (e.key === "Escape") {
        setDraft((prev) => prev.replace(/@([^\s@]*)$/, "$1"));
        return;
      }
    }
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      void sendMessage();
    }
  };

  const createNewThread = async () => {
    setThreadError(null);
    try {
      await api("/assistant/threads", { title: "" });
      setPreviewThreadId(null);
      setPreviewEvents([]);
      lastSeq.current = 0;
      setEvents([]);
      await refresh(true);
    } catch (err) {
      setThreadError((err as Error).message);
    }
  };

  const selectThread = async (tid: string) => {
    setThreadError(null);
    if (tid === state?.active_thread) {
      setPreviewThreadId(null);
      setPreviewEvents([]);
      return;
    }
    if (state?.busy) {
      try {
        const res = await api<{ events: AssistantEvent[] }>(
          `/assistant/threads/${encodeURIComponent(tid)}/events`,
        );
        setPreviewThreadId(tid);
        setPreviewEvents(res.events ?? []);
      } catch (err) {
        setThreadError((err as Error).message);
      }
      return;
    }
    try {
      await api(`/assistant/threads/${encodeURIComponent(tid)}/select`, {});
      setPreviewThreadId(null);
      setPreviewEvents([]);
      lastThreadRef.current = tid;
      lastSeq.current = 0;
      setEvents([]);
      await refresh(true);
    } catch (err) {
      setThreadError((err as Error).message);
    }
  };

  const togglePin = async (t: AssistantThread) => {
    setThreadError(null);
    try {
      await api(`/assistant/threads/${encodeURIComponent(t.id)}`, { pinned: !t.pinned });
      await refresh(false);
    } catch (err) {
      setThreadError((err as Error).message);
    }
  };

  const commitRename = async (tid: string) => {
    const clean = renameDraft.trim();
    setRenamingId(null);
    if (!clean) return;
    try {
      await api(`/assistant/threads/${encodeURIComponent(tid)}`, { title: clean });
      await refresh(false);
    } catch (err) {
      setThreadError((err as Error).message);
    }
  };

  const removeThread = async (tid: string) => {
    setThreadError(null);
    try {
      await api(`/assistant/threads/${encodeURIComponent(tid)}/delete`, {});
      lastSeq.current = 0;
      await refresh(true);
    } catch (err) {
      setThreadError((err as Error).message);
    }
  };

  const askSide = async () => {
    const text = sideInput.trim();
    if (!text || !signedIn) return;
    setSideBusy(true);
    setSideResult(null);
    try {
      const res = await api<SideQuestionResult>("/assistant/side", { text });
      setSideResult(res);
      await refresh(false);
    } catch (err) {
      setSideResult({ ok: false, text: "", tools: [], error: (err as Error).message });
    } finally {
      setSideBusy(false);
    }
  };

  const configured = state?.configured ?? false;
  const busy = state?.busy ?? false;
  const threads = state?.threads ?? [];
  const filteredThreads = threads.filter((t) => {
    if (threadFilter === "pinned" && !t.pinned) return false;
    if (threadSearch.trim() && !t.title.toLowerCase().includes(threadSearch.trim().toLowerCase())) return false;
    return true;
  });
  const activeThread = threads.find((t) => t.id === state?.active_thread);
  const isPreview = !!previewThreadId && previewThreadId !== state?.active_thread;
  const displayThread = isPreview ? threads.find((t) => t.id === previewThreadId) : activeThread;
  const displayEvents = isPreview ? previewEvents : events;

  const resultsById = new Map<string, AssistantEvent>();
  for (const ev of displayEvents) {
    if (ev.kind === "tool_result" && ev.id) resultsById.set(ev.id, ev);
  }

  const waitingPlans = plans.filter((p) => p.status === "pending_approval" || p.status === "running");
  const providerLabel = PROVIDER_SHORT[state?.provider ?? "anthropic"] ?? state?.provider ?? "Claude";

  return (
    <div className="chat-page">
      <aside className="chat-sidebar">
        <button
          type="button"
          className="chat-new-btn"
          disabled={!signedIn || !configured || busy}
          title={busy ? "Wait for or stop the active turn first" : "Start a fresh conversation thread"}
          onClick={() => void createNewThread()}
        >
          + New conversation
        </button>

        <div className="chat-sidebar-filters">
          <input
            type="search"
            placeholder="Filter threads…"
            value={threadSearch}
            onChange={(e) => setThreadSearch(e.target.value)}
          />
          <div className="seg-group" role="group" aria-label="Thread filter">
            <button type="button" className={threadFilter === "all" ? "active" : ""} onClick={() => setThreadFilter("all")}>
              All ({threads.length})
            </button>
            <button type="button" className={threadFilter === "pinned" ? "active" : ""} onClick={() => setThreadFilter("pinned")}>
              Pinned
            </button>
          </div>
        </div>

        {threadError && <div className="error-text" style={{ fontSize: 12 }}>{threadError}</div>}

        <div className="chat-thread-list">
          {filteredThreads.map((t) => (
            <div
              key={t.id}
              className={`chat-thread-item${(isPreview ? t.id === previewThreadId : t.active) ? " active" : ""}`}
              onClick={() => void selectThread(t.id)}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === "Enter") void selectThread(t.id);
              }}
            >
              {renamingId === t.id ? (
                <input
                  autoFocus
                  value={renameDraft}
                  onClick={(e) => e.stopPropagation()}
                  onChange={(e) => setRenameDraft(e.target.value)}
                  onBlur={() => void commitRename(t.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void commitRename(t.id);
                    if (e.key === "Escape") setRenamingId(null);
                  }}
                />
              ) : (
                <>
                  <div className="chat-thread-top">
                    <span className="chat-thread-title">
                      {t.active && busy && isPreview && (
                        <span className="chip-dot deny pulse" title="Running in background" style={{ marginRight: 5 }} />
                      )}
                      {t.pinned && <span className="pin-dot" title="Pinned">★</span>} {t.title}
                    </span>
                    <div className="chat-thread-actions" onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        disabled={!signedIn}
                        title={t.pinned ? "Unpin" : "Pin"}
                        onClick={() => void togglePin(t)}
                      >
                        {t.pinned ? "★" : "☆"}
                      </button>
                      <button
                        type="button"
                        disabled={!signedIn}
                        title="Rename"
                        onClick={() => {
                          setRenamingId(t.id);
                          setRenameDraft(t.title);
                        }}
                      >
                        ✎
                      </button>
                      <button
                        type="button"
                        disabled={!signedIn || (t.active && busy)}
                        title="Delete conversation"
                        onClick={() => void removeThread(t.id)}
                      >
                        ✕
                      </button>
                    </div>
                  </div>
                  <div className="muted chat-thread-meta">
                    <span>{fmtThreadDate(t.updated_at)}</span>
                    <span>{t.message_count} msg</span>
                  </div>
                </>
              )}
            </div>
          ))}
        </div>
      </aside>

      <section className="chat-stage">
        <div className="chat-stage-head">
          <div className="chat-stage-title">
            <strong>{displayThread?.title ?? "Main conversation"}</strong>
            <span className="muted">
              {isPreview
                ? `Read-only preview${busy ? ` · "${activeThread?.title ?? "active thread"}" is running` : ""}`
                : `CORVUS Raven · MCP-only governed session${busy ? " · running…" : ""}`}
            </span>
          </div>
          <div className="chat-stage-actions">
            {((state?.crows?.active ?? 0) + (state?.crows?.queued ?? 0) > 0 ||
              (murderPoll.data && murderPoll.data.active + murderPoll.data.queued > 0)) && (
              <span className="crow-live-pill" title="Parallel scoped worker crows">
                <span className="chip-dot deny pulse" aria-hidden="true" />
                <span>
                  {state?.crows?.active ?? murderPoll.data?.active ?? 0} crow
                  {(state?.crows?.active ?? murderPoll.data?.active ?? 0) === 1 ? "" : "s"} active
                  {(state?.crows?.queued ?? murderPoll.data?.queued ?? 0) > 0
                    ? ` · ${state?.crows?.queued ?? murderPoll.data?.queued} queued`
                    : ""}
                </span>
                <button
                  type="button"
                  className="crow-stop-inline"
                  disabled={!signedIn}
                  onClick={() =>
                    void act(async () => {
                      await api("/murder/stop", {});
                      await murderPoll.refresh();
                      await refresh(false);
                    })
                  }
                >
                  Stop all
                </button>
              </span>
            )}
            {busy && (
              <button
                type="button"
                className="kill"
                disabled={!signedIn}
                onClick={() => void act(() => api("/assistant/stop", {}))}
              >
                Stop
              </button>
            )}
            <button
              type="button"
              className={sideOpen ? "active-side-btn" : ""}
              disabled={!configured}
              title="Ask a stateless one-shot question without polluting this conversation's context"
              onClick={() => setSideOpen((v) => !v)}
            >
              ? Side question
            </button>
          </div>
        </div>

        {isPreview && (
          <div
            className="banner warn static"
            style={{ margin: "0 0 8px", display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}
          >
            <span>
              Viewing <strong>{displayThread?.title ?? "conversation"}</strong> (read-only
              {busy ? ` while "${activeThread?.title ?? "active chat"}" is running` : ""}).
            </span>
            <span style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
              {!busy && signedIn && previewThreadId && (
                <button type="button" className="primary" onClick={() => void selectThread(previewThreadId)}>
                  Switch here to reply
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setPreviewThreadId(null);
                  setPreviewEvents([]);
                }}
              >
                Back to {busy ? "live chat" : "active chat"}
              </button>
            </span>
          </div>
        )}

        {sideOpen && (
          <div className="side-question-drawer">
            <div className="side-q-head">
              <strong>Side question</strong>
              <span className="muted">Stateless one-shot Q&amp;A — does not modify this thread&apos;s memory</span>
              <button type="button" className="ghost-btn" onClick={() => setSideOpen(false)}>
                Close
              </button>
            </div>
            <form
              className="side-q-form"
              onSubmit={(e) => {
                e.preventDefault();
                void askSide();
              }}
            >
              <input
                type="text"
                placeholder="Ask a quick question (e.g. summarize dead ends on 10.2.10.10 or explain CVE-2023-23397)…"
                value={sideInput}
                disabled={!signedIn || sideBusy}
                onChange={(e) => setSideInput(e.target.value)}
              />
              <button type="submit" className="approve" disabled={!signedIn || sideBusy || !sideInput.trim()}>
                {sideBusy ? "Asking…" : "Ask"}
              </button>
            </form>
            {sideResult && (
              <div className="side-q-result">
                {sideResult.error ? (
                  <p className="error-text">{sideResult.error}</p>
                ) : (
                  <Markdown text={sideResult.text || "(empty response)"} />
                )}
                {sideResult.tools.length > 0 && (
                  <div className="muted" style={{ marginTop: 6 }}>
                    Tools read: {sideResult.tools.join(", ")}
                    {sideResult.cost_usd ? ` · $${sideResult.cost_usd.toFixed(3)}` : ""}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {(() => {
          const crowNames = Array.from(
            new Set([
              ...displayEvents.filter((e) => e.kind === "crow" && (e.name || e.crow)).map((e) => e.name || e.crow || ""),
              ...(isPreview ? [] : (murderPoll.data?.crows ?? []).map((c) => c.name)),
            ].filter(Boolean)),
          );
          if (crowNames.length === 0) return null;
          return (
            <div className="crow-filter-bar" role="group" aria-label="Filter stream by agent">
              <button
                type="button"
                className={`crow-filter-pill${agentFilter === "all" ? " active" : ""}`}
                onClick={() => setAgentFilter("all")}
              >
                All
              </button>
              <button
                type="button"
                className={`crow-filter-pill${agentFilter === "brain" ? " active" : ""}`}
                onClick={() => setAgentFilter("brain")}
              >
                Raven
              </button>
              {crowNames.map((cname) => {
                const live = murderPoll.data?.crows?.find((c) => c.name === cname);
                const isRunning = live?.status === "running" || live?.status === "queued";
                return (
                  <button
                    key={cname}
                    type="button"
                    className={`crow-filter-pill${agentFilter === cname ? " active" : ""}${isRunning ? " running" : ""}`}
                    title={
                      live
                        ? `${live.name} (${live.status}) · ${live.calls} calls${live.addresses.length ? ` · ${live.addresses.join(", ")}` : ""}`
                        : `Filter events for crow ${cname}`
                    }
                    onClick={() => setAgentFilter(cname)}
                  >
                    {isRunning && <span className="chip-dot deny pulse" aria-hidden="true" />}
                    <span>crow · {cname}</span>
                    {live && <span className="muted">{live.status}</span>}
                  </button>
                );
              })}
            </div>
          );
        })()}

        <div className="chat-stream" ref={streamRef}>
          {displayEvents.length === 0 && (isPreview || !state?.partial) && (
            <div className="empty">
              {isPreview
                ? "No messages in this conversation yet."
                : configured
                  ? "Start a conversation with CORVUS. Type @ to reference hosts, plans, advisories, or findings."
                  : "Assistant container is not configured."}
            </div>
          )}

          {displayEvents
            .filter((ev) => {
              if (agentFilter === "all") return true;
              if (agentFilter === "brain") return ev.kind !== "crow";
              return ev.kind === "crow" && (ev.name === agentFilter || ev.crow === agentFilter);
            })
            .map((ev) => {
              if (ev.kind === "tool_result") return null;
              if (ev.kind === "crow") return <CrowEventCard key={ev.seq} event={ev} />;
              if (ev.kind === "user" && ev.origin === "harness") {
              return (
                <details key={ev.seq} className="chat-nudge">
                  <summary>
                    Harness update (auto-nudge) · {fmtShortTime(ev.at)}
                  </summary>
                  <div>{ev.text}</div>
                </details>
              );
            }
            if (ev.kind === "user" || ev.kind === "queued") {
              return (
                <div key={ev.seq} className="chat-bubble-row user">
                  <div className={`chat-bubble user${ev.kind === "queued" ? " queued" : ""}`}>
                    <div>{ev.text}</div>
                    <div className="chat-bubble-time">{ev.kind === "queued" ? "queued · " : ""}{fmtShortTime(ev.at)}</div>
                  </div>
                </div>
              );
            }
            if (ev.kind === "tool") {
              return <ChatToolPill key={ev.seq} call={ev} result={ev.id ? resultsById.get(ev.id) : undefined} />;
            }
            if (ev.kind === "text") {
              return (
                <div key={ev.seq} className="chat-bubble-row assistant">
                  <div className="chat-bubble assistant">
                    <Markdown text={ev.text ?? ""} />
                    <div className="chat-bubble-time">{fmtShortTime(ev.at)}</div>
                  </div>
                </div>
              );
            }
            if (ev.kind === "notice") {
              return (
                <div key={ev.seq} className="chat-notice">
                  {ev.text}
                </div>
              );
            }
            if (ev.kind === "done" && !ev.ok && ev.error) {
              return (
                <div key={ev.seq} className="chat-notice error-text">
                  {ev.error}
                </div>
              );
            }
            return null;
          })}

          {!isPreview && state?.partial && (
            <div className="chat-bubble-row assistant">
              <div className="chat-bubble assistant streaming">
                <Markdown text={state.partial} />
              </div>
            </div>
          )}
        </div>

        {waitingPlans.length > 0 && (
          <div className="chat-approvals">
            {waitingPlans.slice(0, 3).map((plan) => (
              <div key={plan.id} className="chat-approval-bar">
                <span className={`badge ${plan.status}`}>
                  {plan.status === "pending_approval" ? "needs approval" : plan.status}
                </span>
                <strong>{plan.title}</strong>
                <span className="muted mono">{plan.id}</span>
                <div className="spacer" />
                {plan.status === "pending_approval" && (
                  <>
                    <button
                      type="button"
                      className="approve"
                      disabled={!signedIn}
                      onClick={() =>
                        void act(async () => {
                          await api(`/plans/${plan.id}/approve`, {});
                          refreshPlans();
                        })
                      }
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      disabled={!signedIn}
                      onClick={() =>
                        void act(async () => {
                          await api(`/plans/${plan.id}/reject`, {});
                          refreshPlans();
                        })
                      }
                    >
                      Reject
                    </button>
                  </>
                )}
                <button type="button" onClick={() => openView("Plans")}>
                  Details
                </button>
              </div>
            ))}
          </div>
        )}

        <div className="chat-composer-wrap">
          {mentionSuggestions.length > 0 && (
            <div className="mention-pop" role="listbox" aria-label="Reference records">
              {mentionSuggestions.map((opt, idx) => (
                <button
                  key={opt.id}
                  type="button"
                  className={`mention-item${idx === mentionIdx ? " active" : ""}`}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    insertMention(opt);
                  }}
                >
                  <span className="badge kind">{opt.kind}</span>
                  <strong className="mono">{opt.label}</strong>
                  <span className="muted">{opt.sub}</span>
                </button>
              ))}
            </div>
          )}

          <div className="chat-composer">
            <textarea
              ref={inputRef}
              rows={2}
              placeholder={
                isPreview
                  ? 'Read-only preview — click "Back to live chat" or switch here once idle to reply'
                  : signedIn
                    ? "Type a message, @ to reference hosts / plans / CVEs / findings, Enter to send…"
                    : "Log in above to talk to CORVUS"
              }
              value={draft}
              disabled={!signedIn || !configured || isPreview}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={handleComposerKey}
            />
            <button
              type="button"
              className="chat-send-btn"
              disabled={!signedIn || !configured || isPreview || !draft.trim()}
              onClick={() => void sendMessage()}
            >
              ↑
            </button>
          </div>

          <div className="chat-composer-foot">
            <button
              type="button"
              className={`console-model-chip ${configured && state?.signed_in ? "ok" : "warn"}`}
              onClick={() => openView("Assistant")}
            >
              <span className={`chip-dot ${configured && state?.signed_in ? "allow" : "ask"}`} aria-hidden="true" />
              <span>{configured ? `${providerLabel} · ${state?.model || "default"}` : "not configured"}</span>
            </button>
            {state?.budget && (
              <button
                type="button"
                className={`console-model-chip ${state.budget.exceeded ? "warn" : "ok"}`}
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
              <label className="auto">
                <input
                  type="checkbox"
                  checked={state?.auto_propose ?? false}
                  disabled={!signedIn}
                  onChange={(e) =>
                    void act(async () => {
                      await api("/assistant/auto", { enabled: e.target.checked });
                      await refresh(false);
                    })
                  }
                />
                proposes on its own
              </label>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
