import { useEffect, useState } from "react";
import { api, ModelChoice, ProviderInfo, usePoll } from "./api";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

const CATEGORY_ORDER: { id: "subscription" | "api" | "local"; title: string; subtitle: string }[] = [
  { id: "subscription", title: "Subscriptions", subtitle: "Use your existing plan (Claude OAuth, Z.ai GLM, or a Gemini bridge)" },
  { id: "api", title: "API Mode", subtitle: "Pay-as-you-go API keys and cloud gateways" },
  { id: "local", title: "Local & Custom", subtitle: "Self-hosted models on your machine or custom Anthropic-compatible endpoints" },
];

function boundaryBadge(p: ProviderInfo): { label: string; cls: string } {
  if (p.local) return { label: "Local", cls: "allow" };
  if (!p.third_party) return { label: "Anthropic", cls: "done" };
  return { label: "Third-party", cls: "ask" };
}

interface OAuthStatus {
  state: "idle" | "starting" | "awaiting_code" | "completing" | "done" | "error";
  url: string | null;
  error: string;
  signed_in: boolean;
}

export function AssistantTab({ act, signedIn }: { act: Act; signedIn: boolean }) {
  const modelPoll = usePoll<ModelChoice>("/assistant/model", 5000);
  const info = modelPoll.data;
  const catalog: ProviderInfo[] = info?.catalog ?? info?.providers ?? [];

  const [selectedName, setSelectedName] = useState<string>("");
  const [baseUrl, setBaseUrl] = useState("");
  const [token, setToken] = useState("");
  const [modelDraft, setModelDraft] = useState("");
  const [awsRegion, setAwsRegion] = useState("");
  const [awsKeyId, setAwsKeyId] = useState("");
  const [awsSecret, setAwsSecret] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [oauth, setOauth] = useState<OAuthStatus | null>(null);
  const [oauthBusy, setOauthBusy] = useState(false);
  const [oauthCode, setOauthCode] = useState("");

  const activeName = info?.provider ?? "anthropic";
  const selected = catalog.find((p) => p.name === (selectedName || activeName)) ?? catalog[0];

  // Sync form fields whenever the selected provider changes or initial data loads.
  useEffect(() => {
    if (!selected) return;
    setBaseUrl(selected.base_url || selected.default_base_url || "");
    setToken("");
    setAwsRegion(selected.aws_region || "");
    setAwsKeyId("");
    setAwsSecret("");
    setModelDraft(selected.name === info?.provider ? info.model : selected.suggested[0] ?? "");
    setTestResult(null);
    setSavedNotice(null);
  }, [selected?.name]); // eslint-disable-line react-hooks/exhaustive-deps

  // Poll OAuth status while a Claude sign-in flow is starting or awaiting confirmation.
  useEffect(() => {
    if (!signedIn || !oauth || (oauth.state !== "starting" && oauth.state !== "completing")) return;
    const timer = setInterval(() => {
      void api<OAuthStatus>("/assistant/oauth/status")
        .then((next) => {
          setOauth(next);
          if (next.signed_in || next.state === "done") void modelPoll.refresh();
        })
        .catch(() => {});
    }, 1000);
    return () => clearInterval(timer);
  }, [signedIn, oauth?.state]); // eslint-disable-line react-hooks/exhaustive-deps

  const startClaudeSignIn = () =>
    act(async () => {
      setOauthBusy(true);
      setSavedNotice(null);
      setTestResult(null);
      try {
        const res = await api<OAuthStatus>("/assistant/oauth/start", {});
        setOauth(res);
        setOauthCode("");
        if (res.signed_in) await modelPoll.refresh();
      } finally {
        setOauthBusy(false);
      }
    });

  const submitClaudeCode = () =>
    act(async () => {
      if (!oauthCode.trim()) return;
      setOauthBusy(true);
      setSavedNotice(null);
      try {
        const res = await api<OAuthStatus>("/assistant/oauth/code", { code: oauthCode.trim() });
        setOauth(res);
        if (res.signed_in || res.state === "done") {
          setOauthCode("");
          await modelPoll.refresh();
          setSavedNotice("Signed in to Claude subscription.");
        }
      } finally {
        setOauthBusy(false);
      }
    });

  const cancelClaudeSignIn = () =>
    act(async () => {
      setOauthBusy(true);
      try {
        const res = await api<OAuthStatus>("/assistant/oauth/cancel", {});
        setOauth(res);
        setOauthCode("");
      } finally {
        setOauthBusy(false);
      }
    });

  const logoutClaude = () =>
    act(async () => {
      setOauthBusy(true);
      setSavedNotice(null);
      try {
        const res = await api<OAuthStatus>("/assistant/oauth/logout", {});
        setOauth(res);
        await modelPoll.refresh();
        setSavedNotice("Signed out of Claude subscription.");
      } finally {
        setOauthBusy(false);
      }
    });

  if (modelPoll.error && !info) {
    return (
      <div className="card">
        <h3>Assistant unavailable</h3>
        <p className="muted">
          Could not load assistant configuration ({modelPoll.error}). Make sure the <code>assistant</code> container is running.
        </p>
      </div>
    );
  }
  if (!info || !selected) return <div className="empty">Loading assistant settings…</div>;

  const activeEntry = catalog.find((p) => p.name === activeName);
  const activeBoundary = activeEntry ? boundaryBadge(activeEntry) : { label: "Anthropic", cls: "done" };
  const thirdPartyBlocked = selected.third_party && !info.third_party_allowed;

  const toggleThirdParty = (enabled: boolean) =>
    act(async () => {
      await api<ModelChoice>("/assistant/config", { allow_third_party: enabled });
      await modelPoll.refresh();
      setSavedNotice(enabled ? "Third-party providers enabled." : "Third-party providers disabled.");
    });

  const saveProvider = (activate: boolean, clearToken = false) =>
    act(async () => {
      setSaving(true);
      setSavedNotice(null);
      setTestResult(null);
      try {
        const body: Record<string, unknown> = {
          provider: selected.name,
          activate,
        };
        if (selected.needs_base_url) body.base_url = baseUrl.trim();
        if (clearToken) {
          body.clear_token = true;
        } else if (token.trim()) {
          body.token = token.trim();
        }
        if (selected.use_bedrock) {
          body.aws_region = awsRegion.trim();
          if (awsKeyId.trim()) body.aws_access_key_id = awsKeyId.trim();
          if (awsSecret.trim()) body.aws_secret_access_key = awsSecret.trim();
        }
        if (activate) {
          body.model = modelDraft.trim();
        }
        await api<ModelChoice>("/assistant/config", body);
        setToken("");
        setAwsKeyId("");
        setAwsSecret("");
        await modelPoll.refresh();
        setSavedNotice(
          clearToken
            ? `Cleared saved credentials for ${selected.label}.`
            : activate
              ? `Activated ${selected.label}${modelDraft.trim() ? ` (${modelDraft.trim()})` : ""}.`
              : `Saved settings for ${selected.label}.`,
        );
      } finally {
        setSaving(false);
      }
    });

  const runTest = (providerName: string) =>
    act(async () => {
      setTesting(true);
      setTestResult(null);
      try {
        const res = await api<{ ok: boolean; detail: string }>("/assistant/test", { provider: providerName });
        setTestResult(res);
      } finally {
        setTesting(false);
      }
    });

  return (
    <div className="assistant-page">
      {/* Active provider summary */}
      <section className="card assistant-summary">
        <div className="assistant-summary-main">
          <div>
            <div className="assistant-summary-eyebrow">Active assistant</div>
            <div className="assistant-summary-title">
              <strong>{activeEntry?.label ?? activeName}</strong>
              <span className="badge kind">{info.model || "default model"}</span>
              <span className={`badge ${activeBoundary.cls}`}>{activeBoundary.label}</span>
              <span className={`badge ${info.signed_in ? "allow" : "ask"}`}>
                {info.signed_in ? "ready" : "setup needed"}
              </span>
            </div>
          </div>
          <div className="assistant-summary-actions">
            <button
              type="button"
              disabled={!signedIn || testing}
              title={signedIn ? "Check whether the active provider is reachable and authenticated" : "Log in first (top right)"}
              onClick={() => void runTest(activeName)}
            >
              {testing ? "Testing…" : "Test active"}
            </button>
          </div>
        </div>
        {!signedIn && (
          <p className="muted" style={{ marginTop: 8, marginBottom: 0 }}>
            Log in with the operator passphrase (top right) to change providers or save API keys.
          </p>
        )}
      </section>

      {/* Third-party data boundary opt-in */}
      <section className="card assistant-policy">
        <label className="policy-toggle">
          <input
            type="checkbox"
            checked={info.third_party_allowed}
            disabled={!signedIn}
            onChange={(e) => void toggleThirdParty(e.target.checked)}
          />
          <div>
            <strong>Allow third-party LLM providers</strong>
            <div className="muted">
              Permits sending engagement conversation data outside Anthropic (Z.ai GLM, Google Gemini, AWS Bedrock, OpenRouter, Custom).
              Local models (Ollama, LM Studio) and Anthropic work without enabling this. Every change is recorded in the evidence log.
            </div>
          </div>
        </label>
      </section>

      {savedNotice && <div className="banner ok">{savedNotice}</div>}
      {testResult && (
        <div className={`banner ${testResult.ok ? "ok" : "error"} static`}>
          {testResult.ok ? "✓ " : "✕ "}
          {testResult.detail}
        </div>
      )}

      <div className="assistant-layout">
        {/* Left: provider catalog by category */}
        <div className="assistant-catalog">
          {CATEGORY_ORDER.map((cat) => {
            const items = catalog.filter((p) => (p.category ?? "api") === cat.id);
            if (items.length === 0) return null;
            return (
              <div key={cat.id} className="provider-section">
                <div className="provider-section-head">
                  <h4>{cat.title}</h4>
                  <span className="muted">{cat.subtitle}</span>
                </div>
                <div className="provider-grid">
                  {items.map((p) => {
                    const isActive = p.name === activeName;
                    const isSelected = p.name === selected.name;
                    const boundary = boundaryBadge(p);
                    const isReady = p.name === "anthropic" ? Boolean(info.oauth_signed_in) : p.ready;
                    return (
                      <button
                        key={p.name}
                        type="button"
                        className={`provider-card${isSelected ? " selected" : ""}${isActive ? " is-active" : ""}`}
                        onClick={() => setSelectedName(p.name)}
                      >
                        <div className="provider-card-top">
                          <span className="provider-card-name">{p.label}</span>
                          {isActive ? (
                            <span className="badge allow">Active</span>
                          ) : isReady ? (
                            <span className="badge done">Ready</span>
                          ) : p.third_party && !info.third_party_allowed ? (
                            <span className="badge">Locked</span>
                          ) : (
                            <span className="badge ask">Configure</span>
                          )}
                        </div>
                        <div className="provider-card-meta">
                          <span className={`badge ${boundary.cls}`}>{boundary.label}</span>
                          {p.has_token && <span className="muted">key {p.token_source === "env" ? "from env" : "saved"}</span>}
                          {p.name === "anthropic" && (
                            <span className="muted">{info.oauth_signed_in ? "OAuth signed in" : "OAuth sign-in needed"}</span>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>

        {/* Right: selected provider configuration panel */}
        <aside className="card assistant-config">
          <div className="card-head">
            <h3>{selected.label}</h3>
            <span className={`badge ${boundaryBadge(selected).cls}`}>{boundaryBadge(selected).label}</span>
            {selected.name === activeName && <span className="badge allow">Active</span>}
          </div>
          {selected.note && <p className="muted config-note">{selected.note}</p>}

          {thirdPartyBlocked && (
            <div className="banner warn static" style={{ marginBottom: 12 }}>
              Enable <strong>Allow third-party LLM providers</strong> above before activating {selected.label}. You can still pre-fill settings below.
            </div>
          )}

          {selected.name === "anthropic" ? (
            <div className="config-fields">
              <div className="oauth-box">
                <div className="oauth-head">
                  <div>
                    <strong>Claude subscription:</strong>{" "}
                    <span className={info.oauth_signed_in ? "ok-text" : "warn-text"}>
                      {info.oauth_signed_in ? "Signed in" : "Not signed in"}
                    </span>
                  </div>
                  {info.oauth_signed_in ? (
                    <button
                      type="button"
                      className="ghost-btn"
                      disabled={!signedIn || oauthBusy}
                      onClick={() => void logoutClaude()}
                    >
                      {oauthBusy ? "Signing out…" : "Sign out"}
                    </button>
                  ) : (
                    (!oauth || oauth.state === "idle" || oauth.state === "error" || oauth.state === "done") && (
                      <button
                        type="button"
                        className="send-btn"
                        disabled={!signedIn || oauthBusy}
                        title={signedIn ? "Start browser-based Claude subscription sign-in" : "Log in first (top right)"}
                        onClick={() => void startClaudeSignIn()}
                      >
                        {oauthBusy ? "Starting sign-in…" : "Sign in with Claude"}
                      </button>
                    )
                  )}
                </div>

                {!info.oauth_signed_in && oauth && (oauth.state === "starting" || oauth.state === "awaiting_code" || oauth.state === "completing") && (
                  <div className="oauth-steps">
                    {oauth.url ? (
                      <>
                        <div className="oauth-step">
                          <span className="oauth-step-num">1</span>
                          <div className="oauth-step-body">
                            <div>Open Anthropic&apos;s sign-in page in a new tab and approve access:</div>
                            <div className="oauth-link-row">
                              <a className="oauth-open-btn" href={oauth.url} target="_blank" rel="noreferrer">
                                Open Claude sign-in page ↗
                              </a>
                              <button
                                type="button"
                                className="ghost-btn"
                                onClick={() => void navigator.clipboard.writeText(oauth.url ?? "")}
                              >
                                Copy link
                              </button>
                            </div>
                          </div>
                        </div>

                        <div className="oauth-step">
                          <span className="oauth-step-num">2</span>
                          <div className="oauth-step-body">
                            <div>Paste the authorization code Claude gives you:</div>
                            <form
                              className="oauth-code-row"
                              onSubmit={(e) => {
                                e.preventDefault();
                                void submitClaudeCode();
                              }}
                            >
                              <input
                                value={oauthCode}
                                disabled={!signedIn || oauthBusy}
                                placeholder="Paste authorization code here"
                                onChange={(e) => setOauthCode(e.target.value)}
                              />
                              <button
                                type="submit"
                                className="send-btn"
                                disabled={!signedIn || oauthBusy || !oauthCode.trim()}
                              >
                                {oauthBusy || oauth.state === "completing" ? "Signing in…" : "Complete sign-in"}
                              </button>
                              <button
                                type="button"
                                className="ghost-btn"
                                disabled={oauthBusy}
                                onClick={() => void cancelClaudeSignIn()}
                              >
                                Cancel
                              </button>
                            </form>
                          </div>
                        </div>
                      </>
                    ) : (
                      <div className="muted">Starting Claude Code sign-in session…</div>
                    )}
                  </div>
                )}

                {oauth?.error && !info.oauth_signed_in && (
                  <div className="error-text" style={{ marginTop: 8 }}>{oauth.error}</div>
                )}

                {!info.oauth_signed_in && (
                  <details className="fold" style={{ marginTop: 10 }}>
                    <summary>Or sign in from a terminal</summary>
                    <div className="command" style={{ marginTop: 6 }}>
                      <code>docker compose exec assistant claude</code>
                      <button
                        type="button"
                        onClick={() => void navigator.clipboard.writeText("docker compose exec assistant claude")}
                      >
                        copy
                      </button>
                    </div>
                  </details>
                )}
              </div>
            </div>
          ) : (
            <div className="config-fields">
              {selected.needs_base_url && (
                <label className="field">
                  <span>API Base URL</span>
                  <input
                    type="url"
                    value={baseUrl}
                    disabled={!signedIn}
                    placeholder={selected.default_base_url || "https://example.com/anthropic"}
                    onChange={(e) => setBaseUrl(e.target.value)}
                  />
                  {selected.default_base_url && baseUrl !== selected.default_base_url && (
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => setBaseUrl(selected.default_base_url ?? "")}
                    >
                      Use default ({selected.default_base_url})
                    </button>
                  )}
                </label>
              )}

              {selected.use_bedrock ? (
                <>
                  <label className="field">
                    <span>AWS Region</span>
                    <input
                      value={awsRegion}
                      disabled={!signedIn}
                      placeholder="us-east-1"
                      onChange={(e) => setAwsRegion(e.target.value)}
                    />
                  </label>
                  <label className="field">
                    <span>Bedrock Bearer Token (recommended)</span>
                    <input
                      type="password"
                      value={token}
                      disabled={!signedIn}
                      placeholder={selected.has_token ? `Credentials ${selected.token_source} — enter new token to replace` : "AWS_BEARER_TOKEN_BEDROCK"}
                      onChange={(e) => setToken(e.target.value)}
                    />
                  </label>
                  <details className="fold">
                    <summary>Or use AWS Access Key / Secret Key</summary>
                    <div className="config-fields" style={{ marginTop: 8 }}>
                      <label className="field">
                        <span>AWS Access Key ID</span>
                        <input value={awsKeyId} disabled={!signedIn} placeholder="AKIA…" onChange={(e) => setAwsKeyId(e.target.value)} />
                      </label>
                      <label className="field">
                        <span>AWS Secret Access Key</span>
                        <input type="password" value={awsSecret} disabled={!signedIn} placeholder="Secret key" onChange={(e) => setAwsSecret(e.target.value)} />
                      </label>
                    </div>
                  </details>
                </>
              ) : (
                <label className="field">
                  <span>
                    {selected.name === "anthropic_api"
                      ? "Anthropic API Key"
                      : selected.local
                        ? "Auth Token (optional for local servers)"
                        : "API Key / Token"}
                  </span>
                  <input
                    type="password"
                    value={token}
                    disabled={!signedIn}
                    placeholder={
                      selected.has_token
                        ? `Key ${selected.token_source === "env" ? "provided by container env" : "saved"} — enter new key to replace`
                        : selected.local
                          ? "Leave blank unless your local server requires a token"
                          : "Paste API key (stored write-only in th-assistant volume)"
                    }
                    onChange={(e) => setToken(e.target.value)}
                  />
                </label>
              )}
            </div>
          )}

          <div className="config-fields" style={{ marginTop: 12 }}>
            <label className="field">
              <span>Model ID {selected.needs_model ? "(required)" : "(optional — blank uses default)"}</span>
              <input
                value={modelDraft}
                disabled={!signedIn}
                placeholder={selected.needs_model ? (selected.suggested[0] ?? "Enter model id") : "default"}
                onChange={(e) => setModelDraft(e.target.value)}
              />
            </label>
            {selected.suggested.length > 0 && (
              <div className="chips">
                {!selected.needs_model && (
                  <button type="button" disabled={!signedIn} onClick={() => setModelDraft("")}>
                    default
                  </button>
                )}
                {selected.suggested.map((s) => (
                  <button key={s} type="button" disabled={!signedIn} onClick={() => setModelDraft(s)}>
                    {s}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="config-actions">
            <button
              type="button"
              className="send-btn"
              disabled={!signedIn || saving || thirdPartyBlocked || (selected.needs_model && !modelDraft.trim())}
              title={
                !signedIn
                  ? "Log in first (top right)"
                  : thirdPartyBlocked
                    ? "Enable third-party providers above first"
                    : selected.needs_model && !modelDraft.trim()
                      ? "Enter a model id first"
                      : ""
              }
              onClick={() => void saveProvider(true)}
            >
              {saving ? "Saving…" : selected.name === activeName ? "Save & Update" : "Save & Activate"}
            </button>
            {selected.name !== "anthropic" && (
              <button type="button" className="ghost-btn" disabled={!signedIn || saving} onClick={() => void saveProvider(false)}>
                Save only
              </button>
            )}
            <button type="button" className="ghost-btn" disabled={!signedIn || testing} onClick={() => void runTest(selected.name)}>
              {testing ? "Testing…" : "Test"}
            </button>
            {selected.token_source === "saved" && (
              <button
                type="button"
                className="ghost-btn"
                disabled={!signedIn || saving}
                onClick={() => void saveProvider(false, true)}
              >
                Clear key
              </button>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
