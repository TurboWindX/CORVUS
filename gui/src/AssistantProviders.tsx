import { useEffect, useState } from "react";
import { api, CrowRole, ModelChoice, ProviderInfo, safeHttpUrl } from "./api";
import { boundaryInfo, hasProviderAuth, isProviderReady, providerAuthHint, runtimeLabel } from "./assistantView";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

const CATEGORY_ORDER: { id: "subscription" | "api" | "local"; title: string; subtitle: string }[] = [
  {
    id: "subscription",
    title: "Subscriptions",
    subtitle: "Use your existing plan (Claude OAuth, ChatGPT / Codex, Google Antigravity, Z.ai GLM, or Gemini bridge)",
  },
  { id: "api", title: "API Mode", subtitle: "Pay-as-you-go API keys and cloud gateways" },
  {
    id: "local",
    title: "Local & Custom",
    subtitle: "Self-hosted engines or custom OpenAI/Anthropic-compatible endpoints",
  },
];

interface OAuthCodeStatus {
  state: "idle" | "starting" | "awaiting_code" | "completing" | "verifying" | "done" | "error";
  url: string | null;
  error: string;
  signed_in: boolean;
}

interface CodexOAuthStatus {
  state: "idle" | "starting" | "awaiting_user" | "done" | "error";
  url: string | null;
  user_code: string | null;
  error: string;
  signed_in: boolean;
}

function OAuthCodePanel({
  title,
  providerLabel,
  signInLabel,
  openLabel,
  pastePrompt,
  startingText,
  terminalCmd,
  footnote,
  signedIn,
  isConnected,
  oauth,
  busy,
  code,
  onCodeChange,
  onStart,
  onSubmit,
  onCancel,
  onLogout,
}: {
  title: string;
  providerLabel: string;
  signInLabel: string;
  openLabel: string;
  pastePrompt: string;
  startingText: string;
  terminalCmd: string;
  footnote?: string;
  signedIn: boolean;
  isConnected: boolean;
  oauth: OAuthCodeStatus | null;
  busy: boolean;
  code: string;
  onCodeChange: (v: string) => void;
  onStart: () => void;
  onSubmit: () => void;
  onCancel: () => void;
  onLogout: () => void;
}) {
  const inProgress =
    !isConnected &&
    oauth &&
    (oauth.state === "starting" ||
      oauth.state === "awaiting_code" ||
      oauth.state === "completing" ||
      oauth.state === "verifying");

  return (
    <div className="oauth-box">
      <div className="oauth-head">
        <div>
          <strong>{title}:</strong>{" "}
          <span className={isConnected ? "ok-text" : "warn-text"}>
            {isConnected ? "Signed in" : "Not signed in"}
          </span>
        </div>
        {isConnected ? (
          <button type="button" className="ghost-btn" disabled={!signedIn || busy} onClick={onLogout}>
            {busy ? "Signing out…" : "Sign out"}
          </button>
        ) : (
          (!oauth || oauth.state === "idle" || oauth.state === "error" || oauth.state === "done") && (
            <button
              type="button"
              className="send-btn"
              disabled={!signedIn || busy}
              title={signedIn ? `Start browser-based ${providerLabel} sign-in` : "Log in first (top right)"}
              onClick={onStart}
            >
              {busy ? "Starting sign-in…" : signInLabel}
            </button>
          )
        )}
      </div>

      {inProgress && (
        <div className="oauth-steps">
          {oauth.url ? (
            <>
              <div className="oauth-step">
                <span className="oauth-step-num">1</span>
                <div className="oauth-step-body">
                  <div>Open {providerLabel}&apos;s sign-in page in a new tab and approve access:</div>
                  <div className="oauth-link-row">
                    {(() => {
                      const href = safeHttpUrl(oauth.url);
                      return href ? (
                        <a className="oauth-open-btn" href={href} target="_blank" rel="noopener noreferrer">
                          {openLabel} ↗
                        </a>
                      ) : (
                        <span className="muted">Invalid sign-in URL</span>
                      );
                    })()}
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
                  <div>{pastePrompt}</div>
                  <form
                    className="oauth-code-row"
                    onSubmit={(e) => {
                      e.preventDefault();
                      onSubmit();
                    }}
                  >
                    <input
                      value={code}
                      disabled={!signedIn || busy}
                      placeholder="Paste authorization code here"
                      autoComplete="off"
                      onChange={(e) => onCodeChange(e.target.value)}
                    />
                    <button
                      type="submit"
                      className="send-btn"
                      disabled={!signedIn || busy || !code.trim()}
                    >
                      {busy || oauth.state === "completing" || oauth.state === "verifying"
                        ? "Signing in…"
                        : "Complete sign-in"}
                    </button>
                    <button type="button" className="ghost-btn" disabled={busy} onClick={onCancel}>
                      Cancel
                    </button>
                  </form>
                </div>
              </div>
            </>
          ) : (
            <div className="muted">{startingText}</div>
          )}
        </div>
      )}

      {oauth?.error && !isConnected && (
        <div className="error-text" style={{ marginTop: 8 }}>
          {oauth.error}
        </div>
      )}

      {footnote && (
        <div className="muted" style={{ marginTop: 10, fontSize: 12 }}>
          {footnote}
        </div>
      )}

      {!isConnected && (
        <details className="fold" style={{ marginTop: 10 }}>
          <summary>Or sign in from a terminal</summary>
          <div className="command" style={{ marginTop: 6 }}>
            <code>{terminalCmd}</code>
            <button type="button" onClick={() => void navigator.clipboard.writeText(terminalCmd)}>
              copy
            </button>
          </div>
        </details>
      )}
    </div>
  );
}

export function AssistantProviders({
  act,
  signedIn,
  info,
  crowRole,
  catalog,
  selectedName,
  onSelectProvider,
  onRefreshModel,
  onNotify,
  onTestResult,
  onAssignRole,
  onOpenLocalEngine,
}: {
  act: Act;
  signedIn: boolean;
  info: ModelChoice;
  crowRole: CrowRole | null | undefined;
  catalog: ProviderInfo[];
  selectedName: string;
  onSelectProvider: (name: string) => void;
  onRefreshModel: () => Promise<void>;
  onNotify: (msg: string | null) => void;
  onTestResult: (res: { ok: boolean; detail: string } | null) => void;
  onAssignRole: (role: "raven" | "crow", providerName: string) => void;
  onOpenLocalEngine: () => void;
}) {
  const activeName = info.provider ?? "anthropic";
  const crowProviderName = crowRole?.configured !== false ? crowRole?.provider : undefined;
  const selected = catalog.find((p) => p.name === (selectedName || activeName)) ?? catalog[0];

  const [baseUrl, setBaseUrl] = useState("");
  const [token, setToken] = useState("");
  const [awsRegion, setAwsRegion] = useState("");
  const [awsKeyId, setAwsKeyId] = useState("");
  const [awsSecret, setAwsSecret] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);

  const [oauth, setOauth] = useState<OAuthCodeStatus | null>(null);
  const [oauthBusy, setOauthBusy] = useState(false);
  const [oauthCode, setOauthCode] = useState("");

  const [codexOauth, setCodexOauth] = useState<CodexOAuthStatus | null>(null);
  const [codexBusy, setCodexBusy] = useState(false);

  const [agyOauth, setAgyOauth] = useState<OAuthCodeStatus | null>(null);
  const [agyBusy, setAgyBusy] = useState(false);
  const [agyCode, setAgyCode] = useState("");

  // Reset per-provider credential inputs when switching the selected provider.
  useEffect(() => {
    if (!selected) return;
    setBaseUrl(selected.base_url || selected.default_base_url || "");
    setToken("");
    setAwsRegion(selected.aws_region || "");
    setAwsKeyId("");
    setAwsSecret("");
  }, [selected?.name]); // eslint-disable-line react-hooks/exhaustive-deps

  // Poll Claude OAuth status while in flight.
  useEffect(() => {
    if (!signedIn || !oauth || (oauth.state !== "starting" && oauth.state !== "completing")) return;
    let alive = true;
    const timer = setInterval(() => {
      void api<OAuthCodeStatus>("/assistant/oauth/status")
        .then((next) => {
          if (!alive) return;
          setOauth(next);
          if (next.signed_in || next.state === "done") void onRefreshModel();
        })
        .catch(() => {});
    }, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [signedIn, oauth?.state, onRefreshModel]);

  // Poll Codex device-auth status while waiting for browser approval.
  useEffect(() => {
    if (!signedIn || !codexOauth || (codexOauth.state !== "starting" && codexOauth.state !== "awaiting_user")) return;
    let alive = true;
    const timer = setInterval(() => {
      void api<CodexOAuthStatus>("/assistant/codex/oauth/status")
        .then((next) => {
          if (!alive) return;
          setCodexOauth(next);
          if (next.signed_in || next.state === "done") {
            void onRefreshModel();
            onNotify("Signed in to OpenAI Codex (ChatGPT subscription).");
          }
        })
        .catch(() => {});
    }, 1500);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [signedIn, codexOauth?.state, onRefreshModel, onNotify]);

  // Poll Antigravity OAuth status while starting or verifying.
  useEffect(() => {
    if (!signedIn || !agyOauth || (agyOauth.state !== "starting" && agyOauth.state !== "verifying")) return;
    let alive = true;
    const timer = setInterval(() => {
      void api<OAuthCodeStatus>("/assistant/agy/oauth/status")
        .then((next) => {
          if (!alive) return;
          setAgyOauth(next);
          if (next.signed_in || next.state === "done") void onRefreshModel();
        })
        .catch(() => {});
    }, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [signedIn, agyOauth?.state, onRefreshModel]);

  if (!selected) return null;

  const thirdPartyBlocked = selected.third_party && !info.third_party_allowed;
  const selectedReady = isProviderReady(selected, info);
  const selectedBoundary = boundaryInfo(selected);
  const isOAuthProvider =
    selected.name === "anthropic" || selected.name === "antigravity" || selected.name === "codex";

  const toggleThirdParty = (enabled: boolean) =>
    act(async () => {
      await api<ModelChoice>("/assistant/config", { allow_third_party: enabled });
      await onRefreshModel();
      onNotify(enabled ? "Third-party LLM providers enabled." : "Third-party LLM providers disabled.");
    });

  const saveCredentials = (clearToken = false) =>
    act(async () => {
      setSaving(true);
      onNotify(null);
      onTestResult(null);
      try {
        const body: Record<string, unknown> = {
          provider: selected.name,
          activate: false,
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
        await api<ModelChoice>("/assistant/config", body);
        setToken("");
        setAwsKeyId("");
        setAwsSecret("");
        await onRefreshModel();
        onNotify(
          clearToken
            ? `Cleared saved credentials for ${selected.label}.`
            : `Saved connection settings for ${selected.label}.`,
        );
      } finally {
        setSaving(false);
      }
    });

  const runTest = (providerName: string) =>
    act(async () => {
      setTesting(true);
      onTestResult(null);
      try {
        const res = await api<{ ok: boolean; detail: string }>("/assistant/test", { provider: providerName });
        onTestResult(res);
      } finally {
        setTesting(false);
      }
    });

  const startClaudeSignIn = () =>
    act(async () => {
      setOauthBusy(true);
      onNotify(null);
      onTestResult(null);
      try {
        const res = await api<OAuthCodeStatus>("/assistant/oauth/start", {});
        setOauth(res);
        setOauthCode("");
        if (res.signed_in) await onRefreshModel();
      } finally {
        setOauthBusy(false);
      }
    });

  const submitClaudeCode = () =>
    act(async () => {
      if (!oauthCode.trim()) return;
      setOauthBusy(true);
      onNotify(null);
      try {
        const res = await api<OAuthCodeStatus>("/assistant/oauth/code", { code: oauthCode.trim() });
        setOauth(res);
        if (res.signed_in || res.state === "done") {
          setOauthCode("");
          await onRefreshModel();
          onNotify("Signed in to Claude subscription.");
        }
      } finally {
        setOauthBusy(false);
      }
    });

  const cancelClaudeSignIn = () =>
    act(async () => {
      setOauthBusy(true);
      try {
        const res = await api<OAuthCodeStatus>("/assistant/oauth/cancel", {});
        setOauth(res);
        setOauthCode("");
      } finally {
        setOauthBusy(false);
      }
    });

  const logoutClaude = () =>
    act(async () => {
      setOauthBusy(true);
      onNotify(null);
      try {
        const res = await api<OAuthCodeStatus>("/assistant/oauth/logout", {});
        setOauth(res);
        await onRefreshModel();
        onNotify("Signed out of Claude subscription.");
      } finally {
        setOauthBusy(false);
      }
    });

  const startAgySignIn = () =>
    act(async () => {
      setAgyBusy(true);
      onNotify(null);
      onTestResult(null);
      try {
        const res = await api<OAuthCodeStatus>("/assistant/agy/oauth/start", {});
        setAgyOauth(res);
        setAgyCode("");
        if (res.signed_in) await onRefreshModel();
      } finally {
        setAgyBusy(false);
      }
    });

  const submitAgyCode = () =>
    act(async () => {
      if (!agyCode.trim()) return;
      setAgyBusy(true);
      onNotify(null);
      try {
        const res = await api<OAuthCodeStatus>("/assistant/agy/oauth/code", { code: agyCode.trim() });
        setAgyOauth(res);
        if (res.signed_in || res.state === "done") {
          setAgyCode("");
          await onRefreshModel();
          onNotify("Signed in to Google Antigravity.");
        }
      } finally {
        setAgyBusy(false);
      }
    });

  const cancelAgySignIn = () =>
    act(async () => {
      setAgyBusy(true);
      try {
        const res = await api<OAuthCodeStatus>("/assistant/agy/oauth/cancel", {});
        setAgyOauth(res);
        setAgyCode("");
      } finally {
        setAgyBusy(false);
      }
    });

  const logoutAgy = () =>
    act(async () => {
      setAgyBusy(true);
      onNotify(null);
      try {
        const res = await api<OAuthCodeStatus>("/assistant/agy/oauth/logout", {});
        setAgyOauth(res);
        await onRefreshModel();
        onNotify("Signed out of Google Antigravity.");
      } finally {
        setAgyBusy(false);
      }
    });

  const startCodexSignIn = () =>
    act(async () => {
      setCodexBusy(true);
      onNotify(null);
      onTestResult(null);
      try {
        const res = await api<CodexOAuthStatus>("/assistant/codex/oauth/start", {});
        setCodexOauth(res);
        if (res.signed_in) await onRefreshModel();
      } finally {
        setCodexBusy(false);
      }
    });

  const cancelCodexSignIn = () =>
    act(async () => {
      setCodexBusy(true);
      try {
        const res = await api<CodexOAuthStatus>("/assistant/codex/oauth/cancel", {});
        setCodexOauth(res);
      } finally {
        setCodexBusy(false);
      }
    });

  const logoutCodex = () =>
    act(async () => {
      setCodexBusy(true);
      onNotify(null);
      try {
        const res = await api<CodexOAuthStatus>("/assistant/codex/oauth/logout", {});
        setCodexOauth(res);
        await onRefreshModel();
        onNotify("Signed out of OpenAI Codex subscription.");
      } finally {
        setCodexBusy(false);
      }
    });

  return (
    <div className="assistant-section-stack">
      {/* Data boundary policy sits directly above the catalog it governs */}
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
              Permits sending engagement conversation data outside Anthropic (OpenAI, Google, Z.ai GLM, AWS Bedrock,
              OpenRouter, Custom). Local models and Anthropic work without enabling this. Every change is logged to the
              evidence chain.
            </div>
          </div>
        </label>
      </section>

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
                    const isRaven = p.name === activeName;
                    const isCrow = p.name === crowProviderName;
                    const isSelected = p.name === selected.name;
                    const boundary = boundaryInfo(p);
                    const ready = isProviderReady(p, info);
                    const locked = p.third_party && !info.third_party_allowed;
                    const hasAuth = hasProviderAuth(p, info);
                    return (
                      <button
                        key={p.name}
                        type="button"
                        className={`provider-card${isSelected ? " selected" : ""}${isRaven || isCrow ? " is-active" : ""}`}
                        onClick={() => onSelectProvider(p.name)}
                      >
                        <div className="provider-card-top">
                          <span className="provider-card-name">{p.label}</span>
                          {locked ? (
                            <span className="badge">Locked</span>
                          ) : ready ? (
                            <span className="badge allow">Ready</span>
                          ) : (
                            <span className="badge ask">Setup</span>
                          )}
                        </div>
                        <div className="provider-card-meta">
                          {isRaven && <span className="badge done">Raven</span>}
                          {isCrow && <span className="badge crow-live-badge">Crows</span>}
                          <span className="muted">
                            {boundary.label} · {hasAuth || !locked ? providerAuthHint(p, info) : "Enable 3rd-party"}
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>

        {/* Right: selected provider connection inspector */}
        <aside className="card assistant-config">
          <div className="assistant-config-head">
            <div>
              <h3>{selected.label}</h3>
              <div className="assistant-meta-line muted">
                <span>{runtimeLabel(selected.runtime)}</span>
                <span>·</span>
                <span className={`assistant-boundary-dot tone-${selectedBoundary.cls}`}>{selectedBoundary.label}</span>
                {selected.name === activeName && (
                  <>
                    <span>·</span>
                    <span>Assigned to Raven</span>
                  </>
                )}
                {selected.name === crowProviderName && (
                  <>
                    <span>·</span>
                    <span>Assigned to Crows</span>
                  </>
                )}
              </div>
            </div>
            <span className={`badge ${thirdPartyBlocked ? "" : selectedReady ? "allow" : "ask"}`}>
              {thirdPartyBlocked ? "Locked" : selectedReady ? "Ready" : "Setup needed"}
            </span>
          </div>

          {selected.note && <p className="muted config-note">{selected.note}</p>}

          {thirdPartyBlocked && (
            <div className="banner warn static assistant-inline-cta">
              <div>
                <strong>Third-party providers are disabled.</strong> You can still pre-fill credentials below, or enable
                third-party access to assign {selected.label} to a role.
              </div>
              <button
                type="button"
                className="ghost-btn"
                disabled={!signedIn}
                onClick={() => void toggleThirdParty(true)}
              >
                Enable third-party
              </button>
            </div>
          )}

          {selected.local && (
            <div className="assistant-inline-tip muted">
              <span>Managing bundled Ollama models or host firewall ports?</span>
              <button type="button" className="link-btn" onClick={onOpenLocalEngine}>
                Open Local Engine →
              </button>
            </div>
          )}

          {selected.name === "anthropic" ? (
            <div className="config-fields">
              <OAuthCodePanel
                title="Claude subscription"
                providerLabel="Anthropic"
                signInLabel="Sign in with Claude"
                openLabel="Open Claude sign-in page"
                pastePrompt="Paste the authorization code Claude gives you:"
                startingText="Starting Claude Code sign-in session…"
                terminalCmd="docker compose exec assistant claude"
                signedIn={signedIn}
                isConnected={Boolean(info.oauth_signed_in)}
                oauth={oauth}
                busy={oauthBusy}
                code={oauthCode}
                onCodeChange={setOauthCode}
                onStart={() => void startClaudeSignIn()}
                onSubmit={() => void submitClaudeCode()}
                onCancel={() => void cancelClaudeSignIn()}
                onLogout={() => void logoutClaude()}
              />
            </div>
          ) : selected.name === "antigravity" ? (
            <div className="config-fields">
              <OAuthCodePanel
                title="Google Antigravity"
                providerLabel="Google"
                signInLabel="Sign in with Google"
                openLabel="Open Google sign-in page"
                pastePrompt="Paste the authorization code Google gives you (or the whole address the browser ends on):"
                startingText="Starting the Antigravity CLI sign-in…"
                terminalCmd="docker compose exec assistant agy login --no-browser"
                footnote="The assistant gets CORVUS tools only; any call outside CORVUS is ended and reported as denied. Sign-in stays inside the CLI; no price per run is reported."
                signedIn={signedIn}
                isConnected={Boolean(info.agy_signed_in)}
                oauth={agyOauth}
                busy={agyBusy}
                code={agyCode}
                onCodeChange={setAgyCode}
                onStart={() => void startAgySignIn()}
                onSubmit={() => void submitAgyCode()}
                onCancel={() => void cancelAgySignIn()}
                onLogout={() => void logoutAgy()}
              />
            </div>
          ) : selected.name === "codex" ? (
            <div className="config-fields">
              <div className="oauth-box">
                <div className="oauth-head">
                  <div>
                    <strong>OpenAI Codex (ChatGPT):</strong>{" "}
                    <span className={info.codex_signed_in ? "ok-text" : "warn-text"}>
                      {info.codex_signed_in ? "Signed in" : "Not signed in"}
                    </span>
                  </div>
                  {info.codex_signed_in ? (
                    <button
                      type="button"
                      className="ghost-btn"
                      disabled={!signedIn || codexBusy}
                      onClick={() => void logoutCodex()}
                    >
                      {codexBusy ? "Signing out…" : "Sign out"}
                    </button>
                  ) : (
                    (!codexOauth ||
                      codexOauth.state === "idle" ||
                      codexOauth.state === "error" ||
                      codexOauth.state === "done") && (
                      <button
                        type="button"
                        className="send-btn"
                        disabled={!signedIn || codexBusy}
                        title={
                          signedIn ? "Start device-code ChatGPT subscription sign-in" : "Log in first (top right)"
                        }
                        onClick={() => void startCodexSignIn()}
                      >
                        {codexBusy ? "Starting sign-in…" : "Sign in with ChatGPT"}
                      </button>
                    )
                  )}
                </div>

                {!info.codex_signed_in &&
                  codexOauth &&
                  (codexOauth.state === "starting" || codexOauth.state === "awaiting_user") && (
                    <div className="oauth-steps">
                      {codexOauth.url && codexOauth.user_code ? (
                        <>
                          <div className="oauth-step">
                            <span className="oauth-step-num">1</span>
                            <div className="oauth-step-body">
                              <div>Open OpenAI&apos;s device sign-in page in a new tab:</div>
                              <div className="oauth-link-row">
                                {(() => {
                                  const href = safeHttpUrl(codexOauth.url);
                                  return href ? (
                                    <a className="oauth-open-btn" href={href} target="_blank" rel="noopener noreferrer">
                                      Open OpenAI device sign-in ↗
                                    </a>
                                  ) : (
                                    <span className="muted">Invalid sign-in URL</span>
                                  );
                                })()}
                                <button
                                  type="button"
                                  className="ghost-btn"
                                  onClick={() => void navigator.clipboard.writeText(codexOauth.url ?? "")}
                                >
                                  Copy link
                                </button>
                              </div>
                            </div>
                          </div>

                          <div className="oauth-step">
                            <span className="oauth-step-num">2</span>
                            <div className="oauth-step-body">
                              <div>Enter this one-time code (sign-in completes automatically):</div>
                              <div className="oauth-link-row" style={{ alignItems: "center" }}>
                                <code
                                  style={{
                                    fontSize: "1.1rem",
                                    fontWeight: 700,
                                    letterSpacing: "0.08em",
                                    padding: "4px 10px",
                                  }}
                                >
                                  {codexOauth.user_code}
                                </code>
                                <button
                                  type="button"
                                  className="ghost-btn"
                                  onClick={() => void navigator.clipboard.writeText(codexOauth.user_code ?? "")}
                                >
                                  Copy code
                                </button>
                                <button
                                  type="button"
                                  className="ghost-btn"
                                  disabled={codexBusy}
                                  onClick={() => void cancelCodexSignIn()}
                                >
                                  Cancel
                                </button>
                              </div>
                            </div>
                          </div>
                        </>
                      ) : (
                        <div className="muted">Starting Codex device-code sign-in session…</div>
                      )}
                    </div>
                  )}

                {codexOauth?.error && !info.codex_signed_in && (
                  <div className="error-text" style={{ marginTop: 8 }}>
                    {codexOauth.error}
                  </div>
                )}

                {!info.codex_signed_in && (
                  <details className="fold" style={{ marginTop: 10 }}>
                    <summary>Or sign in from a terminal</summary>
                    <div className="command" style={{ marginTop: 6 }}>
                      <code>docker compose exec assistant codex login --device-auth</code>
                      <button
                        type="button"
                        onClick={() =>
                          void navigator.clipboard.writeText("docker compose exec assistant codex login --device-auth")
                        }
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
                    placeholder={selected.default_base_url || "https://example.com/v1"}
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
                      placeholder={
                        selected.has_token
                          ? `Credentials ${selected.token_source} — enter new token to replace`
                          : "AWS_BEARER_TOKEN_BEDROCK"
                      }
                      onChange={(e) => setToken(e.target.value)}
                    />
                  </label>
                  <details className="fold">
                    <summary>Or use AWS Access Key / Secret Key</summary>
                    <div className="config-fields" style={{ marginTop: 8 }}>
                      <label className="field">
                        <span>AWS Access Key ID</span>
                        <input
                          value={awsKeyId}
                          disabled={!signedIn}
                          placeholder="AKIA…"
                          onChange={(e) => setAwsKeyId(e.target.value)}
                        />
                      </label>
                      <label className="field">
                        <span>AWS Secret Access Key</span>
                        <input
                          type="password"
                          value={awsSecret}
                          disabled={!signedIn}
                          placeholder="Secret key"
                          onChange={(e) => setAwsSecret(e.target.value)}
                        />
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

          {/* Connection actions */}
          <div className="config-actions">
            {!isOAuthProvider && (
              <button
                type="button"
                className="send-btn"
                disabled={!signedIn || saving}
                title={signedIn ? "Save connection settings for this provider" : "Log in first (top right)"}
                onClick={() => void saveCredentials(false)}
              >
                {saving ? "Saving…" : "Save credentials"}
              </button>
            )}
            <button
              type="button"
              className="ghost-btn"
              disabled={!signedIn || testing}
              onClick={() => void runTest(selected.name)}
            >
              {testing ? "Testing…" : "Test connection"}
            </button>
            {!isOAuthProvider && selected.token_source === "saved" && (
              <button
                type="button"
                className="ghost-btn"
                disabled={!signedIn || saving}
                onClick={() => void saveCredentials(true)}
              >
                Clear key
              </button>
            )}
          </div>

          {/* Role handoff strip: cleanly separates credentials from role assignment */}
          {selectedReady && (
            <div className="assistant-assign-bar">
              <span className="muted">Assign to role</span>
              <div className="assistant-assign-btns">
                <button
                  type="button"
                  className="ghost-btn"
                  onClick={() => onAssignRole("raven", selected.name)}
                >
                  {selected.name === activeName ? "Edit Raven model →" : "Use for Raven →"}
                </button>
                {crowRole && crowRole.configured !== false && (
                  <button
                    type="button"
                    className="ghost-btn"
                    onClick={() => onAssignRole("crow", selected.name)}
                  >
                    {selected.name === crowProviderName ? "Edit Crows model →" : "Use for Crows →"}
                  </button>
                )}
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
