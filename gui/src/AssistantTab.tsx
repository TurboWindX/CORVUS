import { useEffect, useState } from "react";
import { api, CrowRole, errorStatus, LocalLLMStatus, ModelChoice, ProviderInfo, usePoll } from "./api";
import { HostModelsCard, KeepAliveField } from "./HostModels";
import { keepAliveLabel } from "./localModels";
import { McpClientCard } from "./McpClientCard";
import { ModelField } from "./ModelField";
import { modelBadge } from "./modelChoice";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

const CATEGORY_ORDER: { id: "subscription" | "api" | "local"; title: string; subtitle: string }[] = [
  { id: "subscription", title: "Subscriptions", subtitle: "Use your existing plan (Claude OAuth, ChatGPT / Codex device sign-in, Google Antigravity, Z.ai GLM, or Gemini bridge)" },
  { id: "api", title: "API Mode", subtitle: "Pay-as-you-go API keys and cloud gateways" },
  { id: "local", title: "Local & Custom", subtitle: "Self-hosted models on your machine or custom OpenAI/Anthropic-compatible endpoints" },
];

function runtimeBadgeLabel(runtime?: ProviderInfo["runtime"]): string {
  if (runtime === "augur_openai") return "AUGUR · OpenAI wire";
  if (runtime === "codex_cli") return "Codex CLI · ChatGPT";
  if (runtime === "agy_cli") return "Antigravity CLI · Google";
  return "Claude CLI";
}

function boundaryBadge(p: ProviderInfo): { label: string; cls: string } {
  if (p.local) return { label: "Local", cls: "allow" };
  if (!p.third_party) return { label: "Anthropic", cls: "done" };
  return { label: "Third-party", cls: "ask" };
}

type LocalTierFilter = "all" | "cpu" | "gpu_mid" | "gpu_high" | "installed";

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const gb = bytes / (1024 * 1024 * 1024);
  if (gb >= 1) return `${gb.toFixed(1)} GB`;
  const mb = bytes / (1024 * 1024);
  if (mb >= 1) return `${mb.toFixed(0)} MB`;
  return `${Math.round(bytes / 1024)} KB`;
}

function tierBadgeLabel(tier: "cpu" | "gpu_mid" | "gpu_high"): string {
  if (tier === "cpu") return "CPU friendly";
  if (tier === "gpu_mid") return "8–12 GB GPU";
  return "16–24+ GB GPU";
}

interface OAuthStatus {
  state: "idle" | "starting" | "awaiting_code" | "completing" | "done" | "error";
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

interface AgyOAuthStatus {
  state: "idle" | "starting" | "awaiting_code" | "verifying" | "done" | "error";
  url: string | null;
  error: string;
  signed_in: boolean;
}

export function AssistantTab({ act, signedIn }: { act: Act; signedIn: boolean }) {
  const [localEndpoint, setLocalEndpoint] = useState<string>("");
  const [localTier, setLocalTier] = useState<LocalTierFilter>("all");
  const [customPullTag, setCustomPullTag] = useState("");
  const [localBusy, setLocalBusy] = useState<string | null>(null);
  const [brainAdvisory, setBrainAdvisory] = useState<string | null>(null);

  const modelPoll = usePoll<ModelChoice>("/assistant/model", 5000);
  const crowRolePoll = usePoll<CrowRole>("/murder/role", 5000);
  const localPath = localEndpoint ? `/local-llm/status?endpoint=${encodeURIComponent(localEndpoint)}` : "/local-llm/status";
  const localPoll = usePoll<LocalLLMStatus>(localPath, 4000);
  const info = modelPoll.data;
  const crowRole = crowRolePoll.data;
  const localInfo = localPoll.data;
  const catalog: ProviderInfo[] = info?.catalog ?? info?.providers ?? [];

  const [selectedName, setSelectedName] = useState<string>("");
  const [baseUrl, setBaseUrl] = useState("");
  const [token, setToken] = useState("");
  const [modelDraft, setModelDraft] = useState("");
  // A model no list can confirm is saved only on the operator's say-so; `Ask` is the backend asking.
  const [modelConfirmed, setModelConfirmed] = useState(false);
  const [modelAsk, setModelAsk] = useState(false);
  const [crowConfirmed, setCrowConfirmed] = useState(false);
  const [crowAsk, setCrowAsk] = useState(false);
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
  const [codexOauth, setCodexOauth] = useState<CodexOAuthStatus | null>(null);
  const [codexBusy, setCodexBusy] = useState(false);
  const [agyOauth, setAgyOauth] = useState<AgyOAuthStatus | null>(null);
  const [agyBusy, setAgyBusy] = useState(false);
  const [agyCode, setAgyCode] = useState("");

  // Murder of Crows (worker role) draft state
  const [crowProvider, setCrowProvider] = useState("");
  const [crowModel, setCrowModel] = useState("");
  const [crowParallel, setCrowParallel] = useState(4);
  const [crowCalls, setCrowCalls] = useState(12);
  const [crowTokens, setCrowTokens] = useState(200000);
  const [crowSeconds, setCrowSeconds] = useState(900);
  const [crowThinking, setCrowThinking] = useState(true);
  const [crowEffort, setCrowEffort] = useState<"" | "low" | "medium" | "high" | "max">("");
  const [crowSaving, setCrowSaving] = useState(false);
  const [crowLoaded, setCrowLoaded] = useState(false);

  const activeName = info?.provider ?? "anthropic";
  const selected = catalog.find((p) => p.name === (selectedName || activeName)) ?? catalog[0];

  // Sync crow role fields once on initial load.
  useEffect(() => {
    if (!crowRole || crowRole.configured === false || crowLoaded) return;
    setCrowProvider(crowRole.provider || "anthropic");
    setCrowModel(crowRole.model || "");
    if (crowRole.limits) {
      setCrowParallel(crowRole.limits.parallel ?? 4);
      setCrowCalls(crowRole.limits.calls ?? 12);
      setCrowTokens(crowRole.limits.tokens ?? 200000);
      setCrowSeconds(crowRole.limits.seconds ?? 900);
    }
    setCrowThinking(crowRole.thinking ?? true);
    setCrowEffort(crowRole.effort ?? "");
    setCrowLoaded(true);
  }, [crowRole, crowLoaded]);

  // Sync form fields whenever the selected provider changes or initial data loads.
  useEffect(() => {
    if (!selected) return;
    setBaseUrl(selected.base_url || selected.default_base_url || "");
    setToken("");
    setAwsRegion(selected.aws_region || "");
    setAwsKeyId("");
    setAwsSecret("");
    setModelDraft(selected.name === info?.provider ? info.model : "");
    setModelConfirmed(false);
    setModelAsk(false);
    setTestResult(null);
    setSavedNotice(null);
  }, [selected?.name]); // eslint-disable-line react-hooks/exhaustive-deps

  // Poll OAuth status while a Claude sign-in flow is starting or awaiting confirmation.
  useEffect(() => {
    if (!signedIn || !oauth || (oauth.state !== "starting" && oauth.state !== "completing")) return;
    let alive = true;
    const timer = setInterval(() => {
      void api<OAuthStatus>("/assistant/oauth/status")
        .then((next) => {
          if (!alive) return;
          setOauth(next);
          if (next.signed_in || next.state === "done") void modelPoll.refresh();
        })
        .catch(() => {});
    }, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [signedIn, oauth?.state, modelPoll.refresh]);

  // Poll Codex device-auth status while waiting for the user to approve in their browser.
  useEffect(() => {
    if (!signedIn || !codexOauth || (codexOauth.state !== "starting" && codexOauth.state !== "awaiting_user")) return;
    let alive = true;
    const timer = setInterval(() => {
      void api<CodexOAuthStatus>("/assistant/codex/oauth/status")
        .then((next) => {
          if (!alive) return;
          setCodexOauth(next);
          if (next.signed_in || next.state === "done") {
            void modelPoll.refresh();
            setSavedNotice("Signed in to OpenAI Codex (ChatGPT subscription).");
          }
        })
        .catch(() => {});
    }, 1500);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [signedIn, codexOauth?.state, modelPoll.refresh]);

  // Fast-poll local model status while a model pull is in progress.
  useEffect(() => {
    if (localInfo?.pull?.status !== "pulling") return;
    const timer = setInterval(() => {
      void localPoll.refresh();
    }, 1200);
    return () => clearInterval(timer);
  }, [localInfo?.pull?.status, localPoll.refresh]);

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

  // Poll the Antigravity sign-in while the CLI is starting or checking the pasted code.
  useEffect(() => {
    if (!signedIn || !agyOauth || (agyOauth.state !== "starting" && agyOauth.state !== "verifying")) return;
    let alive = true;
    const timer = setInterval(() => {
      void api<AgyOAuthStatus>("/assistant/agy/oauth/status")
        .then((next) => {
          if (!alive) return;
          setAgyOauth(next);
          if (next.signed_in || next.state === "done") void modelPoll.refresh();
        })
        .catch(() => {});
    }, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [signedIn, agyOauth?.state, modelPoll.refresh]);

  const startAgySignIn = () =>
    act(async () => {
      setAgyBusy(true);
      setSavedNotice(null);
      setTestResult(null);
      try {
        const res = await api<AgyOAuthStatus>("/assistant/agy/oauth/start", {});
        setAgyOauth(res);
        setAgyCode("");
        if (res.signed_in) await modelPoll.refresh();
      } finally {
        setAgyBusy(false);
      }
    });

  const submitAgyCode = () =>
    act(async () => {
      if (!agyCode.trim()) return;
      setAgyBusy(true);
      setSavedNotice(null);
      try {
        const res = await api<AgyOAuthStatus>("/assistant/agy/oauth/code", { code: agyCode.trim() });
        setAgyOauth(res);
        if (res.signed_in || res.state === "done") {
          setAgyCode("");
          await modelPoll.refresh();
          setSavedNotice("Signed in to Google Antigravity.");
        }
      } finally {
        setAgyBusy(false);
      }
    });

  const cancelAgySignIn = () =>
    act(async () => {
      setAgyBusy(true);
      try {
        const res = await api<AgyOAuthStatus>("/assistant/agy/oauth/cancel", {});
        setAgyOauth(res);
        setAgyCode("");
      } finally {
        setAgyBusy(false);
      }
    });

  const logoutAgy = () =>
    act(async () => {
      setAgyBusy(true);
      setSavedNotice(null);
      try {
        const res = await api<AgyOAuthStatus>("/assistant/agy/oauth/logout", {});
        setAgyOauth(res);
        await modelPoll.refresh();
        setSavedNotice("Signed out of Google Antigravity.");
      } finally {
        setAgyBusy(false);
      }
    });

  const startCodexSignIn = () =>
    act(async () => {
      setCodexBusy(true);
      setSavedNotice(null);
      setTestResult(null);
      try {
        const res = await api<CodexOAuthStatus>("/assistant/codex/oauth/start", {});
        setCodexOauth(res);
        if (res.signed_in) await modelPoll.refresh();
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
      setSavedNotice(null);
      try {
        const res = await api<CodexOAuthStatus>("/assistant/codex/oauth/logout", {});
        setCodexOauth(res);
        await modelPoll.refresh();
        setSavedNotice("Signed out of OpenAI Codex subscription.");
      } finally {
        setCodexBusy(false);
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
          body.override = modelConfirmed;
        }
        try {
          await api<ModelChoice>("/assistant/config", body);
        } catch (err) {
          if (errorStatus(err) === 409) setModelAsk(true); // the model cannot be checked: ask for the confirmation
          throw err;
        }
        setModelConfirmed(false);
        setModelAsk(false);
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

  const crowActiveCount = (crowRole?.active ?? 0) + (crowRole?.queued ?? 0);
  const ravenBadge = modelBadge(info?.model_state);
  const crowBadge = modelBadge(crowRole?.model_state);
  const crowProviderEntry = catalog.find((p) => p.name === (crowProvider || crowRole?.provider || "anthropic"));

  const saveRavenEffort = (nextEffort: "" | "low" | "medium" | "high" | "max") =>
    act(async () => {
      setSavedNotice(null);
      await api<ModelChoice>("/assistant/model", {
        provider: activeName,
        model: info?.model ?? "",
        effort: nextEffort,
      });
      await modelPoll.refresh();
      setSavedNotice(`Saved Raven effort: ${nextEffort || "default"}.`);
    });

  const saveCrowRole = () =>
    act(async () => {
      setCrowSaving(true);
      setSavedNotice(null);
      try {
        let res: CrowRole;
        try {
          res = await api<CrowRole>("/murder/role", {
            provider: crowProvider || crowRole?.provider || "anthropic",
            model: crowModel.trim(),
            limits: {
              parallel: Math.max(1, Math.min(16, Math.round(crowParallel) || 4)),
              calls: Math.max(1, Math.min(200, Math.round(crowCalls) || 12)),
              tokens: Math.max(1000, Math.round(crowTokens) || 200000),
              seconds: Math.max(10, Math.min(7200, Math.round(crowSeconds) || 900)),
            },
            thinking: crowThinking,
            effort: crowEffort,
            override: crowConfirmed,
          });
        } catch (err) {
          if (errorStatus(err) === 409) setCrowAsk(true);
          throw err;
        }
        setCrowConfirmed(false);
        setCrowAsk(false);
        setCrowProvider(res.provider);
        setCrowModel(res.model);
        setCrowThinking(res.thinking ?? crowThinking);
        setCrowEffort(res.effort ?? crowEffort);
        await crowRolePoll.refresh();
        setSavedNotice(
          `Saved Murder worker role: ${res.label ?? res.provider}${res.model ? ` (${res.model})` : ""}.`,
        );
      } finally {
        setCrowSaving(false);
      }
    });

  const stopAllCrows = () =>
    act(async () => {
      await api("/murder/stop", {});
      await crowRolePoll.refresh();
      setSavedNotice("Stopped all active and queued crows.");
    });

  const activeLocalEndpoint = localEndpoint || localInfo?.selected_endpoint || "";
  const isPulling = localInfo?.pull?.status === "pulling";

  const pullLocalModel = (modelTag: string) =>
    act(async () => {
      const clean = modelTag.trim();
      if (!clean) return;
      setLocalBusy(`pull:${clean}`);
      setSavedNotice(null);
      try {
        await api("/local-llm/pull", {
          model: clean,
          ...(activeLocalEndpoint ? { endpoint: activeLocalEndpoint } : {}),
        });
        setCustomPullTag("");
        await localPoll.refresh();
        setSavedNotice(`Started downloading ${clean}.`);
      } finally {
        setLocalBusy(null);
      }
    });

  const setKeepAlive = (seconds: number | null) =>
    act(async () => {
      await api("/local-llm/keep-alive", { seconds });
      await localPoll.refresh();
      setSavedNotice(
        seconds === null
          ? "Local models stay loaded for the engine's own time again."
          : `Local models now stay loaded for ${keepAliveLabel(seconds)} after their last use.`,
      );
    });

  const cancelLocalPull = () =>
    act(async () => {
      setLocalBusy("cancel");
      try {
        await api("/local-llm/pull/cancel", {});
        await localPoll.refresh();
        setSavedNotice("Cancelled local model download.");
      } finally {
        setLocalBusy(null);
      }
    });

  const deleteLocalModel = (modelTag: string) =>
    act(async () => {
      setLocalBusy(`del:${modelTag}`);
      setSavedNotice(null);
      try {
        await api("/local-llm/delete", {
          model: modelTag,
          ...(activeLocalEndpoint ? { endpoint: activeLocalEndpoint } : {}),
        });
        await localPoll.refresh();
        setSavedNotice(`Removed local model ${modelTag}.`);
      } finally {
        setLocalBusy(null);
      }
    });

  const useLocalModel = (modelTag: string, role: "crow" | "brain") =>
    act(async () => {
      setLocalBusy(`use:${role}:${modelTag}`);
      setSavedNotice(null);
      try {
        const res = await api<{
          ok: boolean;
          role: "crow" | "brain";
          provider: string;
          model: string;
          advisory?: string;
        }>("/local-llm/use", {
          model: modelTag,
          role,
          ...(activeLocalEndpoint ? { endpoint: activeLocalEndpoint } : {}),
        });
        if (role === "crow") {
          setCrowProvider(res.provider);
          setCrowModel(res.model);
          setSavedNotice(`Activated ${res.model} for Murder of Crows (local AUGUR).`);
        } else {
          setBrainAdvisory(res.advisory || localInfo?.brain_local_advisory || null);
          setSavedNotice(`Activated ${res.model} as Raven (local AUGUR).`);
        }
        await Promise.all([modelPoll.refresh(), crowRolePoll.refresh(), localPoll.refresh()]);
      } finally {
        setLocalBusy(null);
      }
    });

  const localCatalog = localInfo?.catalog ?? [];
  const localCustom = localInfo?.custom_installed ?? [];
  const installedCount = localCatalog.filter((m) => m.installed).length + localCustom.length;
  const filteredLocalCatalog = localCatalog.filter((m) => {
    if (localTier === "all") return true;
    if (localTier === "installed") return m.installed;
    return m.tier === localTier;
  });
  const reachableEndpoints = (localInfo?.endpoints ?? []).filter((e) => e.reachable);
  const currentEndpointObj = (localInfo?.endpoints ?? []).find((e) => e.id === activeLocalEndpoint);

  return (
    <div className="assistant-page">
      {/* Active provider summary */}
      <section className="card assistant-summary">
        <div className="assistant-summary-main">
          <div>
            <div className="assistant-summary-eyebrow">Active Raven (planner)</div>
            <div className="assistant-summary-title">
              <strong>{activeEntry?.label ?? activeName}</strong>
              <span className="badge kind">{info.model || "default model"}</span>
              {ravenBadge && (
                <span className={`badge ${ravenBadge.cls}`} title={info.model_reason}>
                  {ravenBadge.text}
                </span>
              )}
              <span className="badge kind" title="Execution runtime used for Raven (planner)">
                {runtimeBadgeLabel(activeEntry?.runtime)}
              </span>
              {info.effort && (
                <span className="badge kind" title="Reasoning effort passed to Raven">
                  effort: {info.effort}
                </span>
              )}
              <span className={`badge ${activeBoundary.cls}`}>{activeBoundary.label}</span>
              <span className={`badge ${info.signed_in ? "allow" : "ask"}`}>
                {info.signed_in ? "ready" : "setup needed"}
              </span>
            </div>
          </div>
          <div className="assistant-summary-actions">
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5 }}>
              <span className="muted">Effort</span>
              <select
                aria-label="Raven effort"
                value={info.effort ?? ""}
                disabled={!signedIn}
                onChange={(e) => void saveRavenEffort(e.target.value as "" | "low" | "medium" | "high" | "max")}
              >
                <option value="">Default</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="max">Max</option>
              </select>
            </label>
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
        {activeEntry?.local && (
          <div className="banner warn static" style={{ marginTop: 10, marginBottom: 0 }}>
            <strong>Local model active as Raven:</strong>{" "}
            {brainAdvisory ||
              localInfo?.brain_local_advisory ||
              "Local models are best suited for simple, bounded Crow worker tasks (log/config triage, summarization) rather than serving as the main Raven planner."}
          </div>
        )}
        {!signedIn && (
          <p className="muted" style={{ marginTop: 8, marginBottom: 0 }}>
            Log in with the operator passphrase (top right) to change providers or save API keys.
          </p>
        )}
      </section>

      {/* Murder of Crows: parallel scoped worker role */}
      {crowRole && crowRole.configured !== false && (
        <section className="card murder-role-card">
          <div className="assistant-summary-main">
            <div>
              <div className="assistant-summary-eyebrow">Murder of Crows (parallel worker role)</div>
              <div className="assistant-summary-title">
                <strong>{crowRole.label ?? crowRole.provider}</strong>
                <span className="badge kind">{crowRole.model || "default model"}</span>
                {crowBadge && (
                  <span className={`badge ${crowBadge.cls}`} title={crowRole.model_reason}>
                    {crowBadge.text}
                  </span>
                )}
                <span className="badge kind" title="Execution runtime used for Murder of Crows workers">
                  {runtimeBadgeLabel(crowRole.runtime ?? crowProviderEntry?.runtime)}
                </span>
                {crowRole.local && crowRole.thinking === false && (
                  <span className="badge kind" title="Sends reasoning_effort: none to local OpenAI-compatible endpoints">
                    thinking off
                  </span>
                )}
                {crowRole.effort && (
                  <span className="badge kind" title="Reasoning effort passed to Murder of Crows workers">
                    effort: {crowRole.effort}
                  </span>
                )}
                <span className={`badge ${crowRole.ready ? "allow" : "ask"}`}>
                  {crowRole.ready ? "ready" : "setup needed"}
                </span>
                {crowActiveCount > 0 && (
                  <span className="badge crow-live-badge">
                    {crowRole.active} active{crowRole.queued > 0 ? ` · ${crowRole.queued} queued` : ""}
                  </span>
                )}
              </div>
              {!crowRole.ready && crowRole.why && (
                <div className="muted" style={{ marginTop: 4, fontSize: 12.5 }}>
                  {crowRole.why}
                </div>
              )}
            </div>
            <div className="assistant-summary-actions">
              {crowActiveCount > 0 && (
                <button
                  type="button"
                  className="kill"
                  disabled={!signedIn}
                  onClick={() => void stopAllCrows()}
                >
                  Stop all crows
                </button>
              )}
              <button
                type="button"
                className="approve"
                disabled={!signedIn || crowSaving || crowActiveCount > 0}
                title={
                  crowActiveCount > 0
                    ? "Stop running crows before switching the worker model"
                    : "Save provider, model, and per-crow resource caps for parallel workers"
                }
                onClick={() => void saveCrowRole()}
              >
                {crowSaving ? "Saving…" : "Save worker role"}
              </button>
            </div>
          </div>

          <div className="murder-role-grid">
            <label className="field">
              <span>Worker provider</span>
              <select
                value={crowProvider || crowRole.provider}
                disabled={!signedIn || crowActiveCount > 0}
                onChange={(e) => {
                  const next = e.target.value;
                  setCrowProvider(next);
                  setCrowModel(next === crowRole.provider ? crowRole.model : "");
                  setCrowConfirmed(false);
                  setCrowAsk(false);
                }}
              >
                {catalog.map((p) => {
                  const locked = p.third_party && !info.third_party_allowed;
                  return (
                    <option key={p.name} value={p.name}>
                      {p.label}
                      {locked ? " (enable 3rd-party)" : ""}
                    </option>
                  );
                })}
              </select>
            </label>

            <ModelField
              title="Worker model"
              provider={crowProvider || crowRole.provider}
              value={crowModel}
              onChange={(next) => {
                setCrowModel(next);
                setCrowConfirmed(false);
                setCrowAsk(false);
              }}
              disabled={!signedIn || crowActiveCount > 0}
              signedIn={signedIn}
              allowDefault={!crowProviderEntry?.needs_model}
              placeholder={crowProviderEntry?.needs_model ? "Enter model id" : "default"}
              suggested={crowProviderEntry?.suggested ?? []}
              confirmed={crowConfirmed}
              onConfirm={setCrowConfirmed}
              askConfirm={crowAsk}
            />

            <label className="field">
              <span>Parallel crows</span>
              <input
                type="number"
                min={1}
                max={16}
                value={crowParallel}
                disabled={!signedIn || crowActiveCount > 0}
                onChange={(e) => setCrowParallel(Number(e.target.value))}
              />
            </label>

            <label className="field">
              <span>Max calls / crow</span>
              <input
                type="number"
                min={1}
                max={200}
                value={crowCalls}
                disabled={!signedIn || crowActiveCount > 0}
                onChange={(e) => setCrowCalls(Number(e.target.value))}
              />
            </label>

            <label className="field">
              <span>Max tokens / crow</span>
              <input
                type="number"
                min={1000}
                step={10000}
                value={crowTokens}
                disabled={!signedIn || crowActiveCount > 0}
                onChange={(e) => setCrowTokens(Number(e.target.value))}
              />
            </label>

            <label className="field">
              <span>Max seconds / crow</span>
              <input
                type="number"
                min={10}
                max={7200}
                step={30}
                value={crowSeconds}
                disabled={!signedIn || crowActiveCount > 0}
                onChange={(e) => setCrowSeconds(Number(e.target.value))}
              />
            </label>

            <label className="field">
              <span>Effort</span>
              <select
                value={crowEffort}
                disabled={!signedIn || crowActiveCount > 0}
                onChange={(e) => setCrowEffort(e.target.value as "" | "low" | "medium" | "high" | "max")}
              >
                <option value="">Default</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="max">Max</option>
              </select>
            </label>
          </div>

          {crowProviderEntry?.local && crowProviderEntry?.runtime === "augur_openai" && (
            <label
              className="muted"
              style={{ display: "flex", gap: "0.45rem", alignItems: "center", marginTop: "0.65rem", fontSize: 12.5 }}
            >
              <input
                type="checkbox"
                checked={crowThinking}
                disabled={!signedIn || crowActiveCount > 0}
                onChange={(e) => setCrowThinking(e.target.checked)}
              />
              <span>
                Enable model thinking{" "}
                <span style={{ opacity: 0.8 }}>
                  (uncheck to send <code>reasoning_effort: &quot;none&quot;</code> on local Ollama / Qwen3 for faster tool calls)
                </span>
              </span>
            </label>
          )}

          {crowRole.model_state === "not_offered" && (
            <div className="note">{crowRole.model_reason}. Choose another model and save.</div>
          )}
        </section>
      )}

      {/* Local Models: one-click deploy & use directly from CORVUS */}
      {localInfo && localInfo.configured !== false && (
        <section className="card local-llm-card">
          <div className="assistant-summary-main">
            <div>
              <div className="assistant-summary-eyebrow">Local Models (One-Click Deploy · Zero External Data)</div>
              <div className="assistant-summary-title">
                <strong>{currentEndpointObj?.label ?? "CORVUS Local Engine (Ollama)"}</strong>
                <span className={`badge ${localInfo.reachable ? "allow" : "ask"}`}>
                  {localInfo.reachable
                    ? `ready${currentEndpointObj?.version ? ` · v${currentEndpointObj.version}` : ""}`
                    : "engine offline"}
                </span>
                {installedCount > 0 && (
                  <span className="badge done">{installedCount} installed</span>
                )}
              </div>
              <div className="muted" style={{ marginTop: 4, fontSize: 12.5 }}>
                {localInfo.reachable
                  ? "Install a local model in one click and assign it to Crows (recommended for Snaffler/log triage) or Raven. Engagement data never leaves your machine."
                  : "Bundled Ollama sidecar (local-llm) is not reachable yet. Start CORVUS with Docker Compose or run Ollama on your host machine."}
              </div>
            </div>
            <div className="assistant-summary-actions">
              {reachableEndpoints.length > 1 && (
                <select
                  aria-label="Local Ollama engine"
                  value={activeLocalEndpoint}
                  disabled={isPulling}
                  onChange={(e) => setLocalEndpoint(e.target.value)}
                >
                  {reachableEndpoints.map((ep) => (
                    <option key={ep.id} value={ep.id}>
                      {ep.label}
                    </option>
                  ))}
                </select>
              )}
              <button
                type="button"
                className="ghost-btn"
                onClick={() => void localPoll.refresh()}
              >
                Refresh
              </button>
            </div>
          </div>

          <div className="local-llm-note muted">
            Tip: Local models shine as <strong>Crows</strong> (fast, private, bounded analysis). Using a small local model as <strong>Raven</strong> is supported, but cloud/frontier models are much stronger for complex multi-step orchestration.
            {" "}For NVIDIA GPU acceleration in Docker, start with <code>docker compose -f compose.yaml -f compose.local-llm.gpu.yaml up</code>.
          </div>

          <KeepAliveField keepAlive={localInfo.keep_alive} signedIn={signedIn} onSet={(s) => void setKeepAlive(s)} />

          {/* Active / recent download progress */}
          {localInfo.pull && (localInfo.pull.status === "pulling" || localInfo.pull.status === "error") && (
            <div className={`local-pull-box${localInfo.pull.status === "error" ? " is-error" : ""}`}>
              <div className="local-pull-head">
                <div>
                  <strong>
                    {localInfo.pull.status === "pulling" ? "Downloading " : "Download failed: "}
                    <code>{localInfo.pull.model}</code>
                  </strong>{" "}
                  <span className="muted">
                    — {localInfo.pull.status === "error" ? localInfo.pull.error : localInfo.pull.phase}
                  </span>
                </div>
                {localInfo.pull.status === "pulling" && (
                  <div className="local-pull-right">
                    <span className="muted">
                      {localInfo.pull.total_bytes > 0
                        ? `${formatBytes(localInfo.pull.completed_bytes)} / ${formatBytes(localInfo.pull.total_bytes)} (${localInfo.pull.percent}%)`
                        : `${localInfo.pull.percent}%`}
                    </span>
                    <button
                      type="button"
                      className="ghost-btn"
                      disabled={!signedIn || localBusy === "cancel"}
                      onClick={() => void cancelLocalPull()}
                    >
                      Cancel
                    </button>
                  </div>
                )}
              </div>
              {localInfo.pull.status === "pulling" && (
                <div className="local-pull-bar">
                  <div
                    className="local-pull-fill"
                    style={{ width: `${Math.max(3, Math.min(100, localInfo.pull.percent))}%` }}
                  />
                </div>
              )}
            </div>
          )}

          {/* Tier filter pills */}
          <div className="local-tier-tabs">
            {(
              [
                ["all", `All (${localCatalog.length})`],
                ["cpu", "CPU / No GPU"],
                ["gpu_mid", "GPU 8–12 GB"],
                ["gpu_high", "GPU 16–24+ GB"],
                ["installed", `Installed (${installedCount})`],
              ] as [LocalTierFilter, string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={`chip-btn${localTier === id ? " active" : ""}`}
                onClick={() => setLocalTier(id)}
              >
                {label}
              </button>
            ))}
          </div>

          {/* Curated model grid */}
          <div className="local-model-grid">
            {filteredLocalCatalog.map((m) => {
              const pullingThis = isPulling && localInfo.pull?.model === m.id;
              const targetTag = m.installed_name || m.id;
              return (
                <div
                  key={m.id}
                  className={`local-model-item${m.installed ? " is-installed" : ""}${m.active_crow || m.active_brain ? " is-used" : ""}`}
                >
                  <div className="local-model-top">
                    <div>
                      <div className="local-model-name">
                        <strong>{m.label}</strong>
                        <code className="local-model-tag">{m.id}</code>
                      </div>
                      <div className="local-model-badges">
                        <span className="badge kind">{tierBadgeLabel(m.tier)}</span>
                        <span className="badge">{m.params}</span>
                        <span className="muted">
                          {m.installed_size_bytes ? formatBytes(m.installed_size_bytes) : `~${m.size_gb} GB`}
                        </span>
                        {m.recommended && <span className="badge done">Recommended</span>}
                        {m.installed && <span className="badge allow">Installed</span>}
                        {m.running && <span className="badge allow">Loaded</span>}
                        {m.active_crow && <span className="badge crow-live-badge">Active Crows</span>}
                        {m.active_brain && <span className="badge ask">Active Raven</span>}
                      </div>
                    </div>
                  </div>
                  <div className="local-model-hw muted">{m.hardware}</div>
                  <div className="local-model-summary">{m.summary}</div>
                  <div className="local-model-actions">
                    {!m.installed ? (
                      <button
                        type="button"
                        className="send-btn"
                        disabled={!signedIn || !localInfo.reachable || isPulling || localBusy !== null}
                        title={
                          !signedIn
                            ? "Log in first (top right)"
                            : !localInfo.reachable
                              ? "Local Ollama engine is offline"
                              : isPulling
                                ? "Wait for the current download to finish"
                                : `Download ${m.id} (~${m.size_gb} GB)`
                        }
                        onClick={() => void pullLocalModel(m.id)}
                      >
                        {pullingThis ? `Downloading ${localInfo.pull?.percent ?? 0}%…` : `Install (~${m.size_gb} GB)`}
                      </button>
                    ) : (
                      <>
                        <button
                          type="button"
                          className="approve"
                          disabled={!signedIn || crowActiveCount > 0 || localBusy !== null}
                          title={
                            crowActiveCount > 0
                              ? "Stop running crows first"
                              : `Use ${targetTag} as your Murder of Crows local worker model`
                          }
                          onClick={() => void useLocalModel(targetTag, "crow")}
                        >
                          {m.active_crow ? "Crows active ✓" : "Use for Crows"}
                        </button>
                        <button
                          type="button"
                          className="ghost-btn"
                          disabled={!signedIn || localBusy !== null}
                          title={m.brain_note}
                          onClick={() => void useLocalModel(targetTag, "brain")}
                        >
                          {m.active_brain ? "Raven active ✓" : "Use for Raven"}
                        </button>
                        <button
                          type="button"
                          className="ghost-btn local-remove-btn"
                          disabled={!signedIn || isPulling || localBusy !== null}
                          title={`Delete ${targetTag} weights from Ollama storage`}
                          onClick={() => void deleteLocalModel(targetTag)}
                        >
                          Remove
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}

            {/* Custom installed models not in the curated catalog */}
            {(localTier === "all" || localTier === "installed") &&
              localCustom.map((m) => (
                <div
                  key={m.id}
                  className={`local-model-item is-installed${m.active_crow || m.active_brain ? " is-used" : ""}`}
                >
                  <div className="local-model-top">
                    <div>
                      <div className="local-model-name">
                        <strong>{m.label}</strong>
                      </div>
                      <div className="local-model-badges">
                        <span className="badge kind">Custom Ollama</span>
                        {m.parameter_size && <span className="badge">{m.parameter_size}</span>}
                        {m.size_bytes > 0 && <span className="muted">{formatBytes(m.size_bytes)}</span>}
                        <span className="badge allow">Installed</span>
                        {m.active_crow && <span className="badge crow-live-badge">Active Crows</span>}
                        {m.active_brain && <span className="badge ask">Active Raven</span>}
                      </div>
                    </div>
                  </div>
                  <div className="local-model-summary">Custom model installed in your local Ollama engine.</div>
                  <div className="local-model-actions">
                    <button
                      type="button"
                      className="approve"
                      disabled={!signedIn || crowActiveCount > 0 || localBusy !== null}
                      onClick={() => void useLocalModel(m.id, "crow")}
                    >
                      {m.active_crow ? "Crows active ✓" : "Use for Crows"}
                    </button>
                    <button
                      type="button"
                      className="ghost-btn"
                      disabled={!signedIn || localBusy !== null}
                      title={localInfo.brain_local_advisory}
                      onClick={() => void useLocalModel(m.id, "brain")}
                    >
                      {m.active_brain ? "Raven active ✓" : "Use for Raven"}
                    </button>
                    <button
                      type="button"
                      className="ghost-btn local-remove-btn"
                      disabled={!signedIn || isPulling || localBusy !== null}
                      onClick={() => void deleteLocalModel(m.id)}
                    >
                      Remove
                    </button>
                  </div>
                </div>
              ))}
          </div>

          {localTier === "installed" && installedCount === 0 && (
            <div className="muted" style={{ fontSize: 12.5 }}>
              No local models installed yet. Pick a hardware tier above and click <strong>Install</strong> on any model.
            </div>
          )}

          {/* Custom Ollama tag pull bar */}
          <form
            className="local-custom-pull"
            onSubmit={(e) => {
              e.preventDefault();
              void pullLocalModel(customPullTag);
            }}
          >
            <input
              type="text"
              value={customPullTag}
              disabled={!signedIn || !localInfo.reachable || isPulling}
              placeholder="Or pull any Ollama tag (e.g. mistral:7b, deepseek-r1:8b, gemma3:4b)…"
              onChange={(e) => setCustomPullTag(e.target.value)}
            />
            <button
              type="submit"
              className="ghost-btn"
              disabled={!signedIn || !localInfo.reachable || isPulling || !customPullTag.trim() || localBusy !== null}
            >
              Pull custom tag
            </button>
          </form>
        </section>
      )}

      <HostModelsCard act={act} signedIn={signedIn} />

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

      <McpClientCard act={act} signedIn={signedIn} />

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
                          {p.runtime === "augur_openai" && <span className="badge kind">AUGUR</span>}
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
            {selected.runtime === "augur_openai" && <span className="badge kind">AUGUR · Raven &amp; Crows</span>}
            {selected.runtime === "codex_cli" && <span className="badge kind">Codex CLI · Raven &amp; Crows</span>}
            {selected.runtime === "agy_cli" && <span className="badge kind">Antigravity CLI · Raven &amp; Crows</span>}
            {selected.name === activeName && <span className="badge allow">Active</span>}
          </div>
          {selected.note && <p className="muted config-note">{selected.note}</p>}

          {thirdPartyBlocked && (
            <div className="banner warn static" style={{ marginBottom: 12 }}>
              Enable <strong>Allow third-party LLM providers</strong> above before activating {selected.label}. You can still pre-fill settings below.
            </div>
          )}

          {selected.local && (
            <div className="banner warn static" style={{ marginBottom: 12 }}>
              <strong>Tip:</strong> Local models work best as <strong>Crows</strong> for simple, bounded tasks (log triage, config analysis). For <strong>Raven</strong>, larger cloud/frontier models generally handle complex multi-step orchestration better.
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
          ) : selected.name === "antigravity" ? (
            <div className="config-fields">
              <div className="oauth-box">
                <div className="oauth-head">
                  <div>
                    <strong>Google Antigravity (subscription):</strong>{" "}
                    <span className={info.agy_signed_in ? "ok-text" : "warn-text"}>
                      {info.agy_signed_in ? "Signed in" : "Not signed in"}
                    </span>
                  </div>
                  {info.agy_signed_in ? (
                    <button type="button" className="ghost-btn" disabled={!signedIn || agyBusy} onClick={() => void logoutAgy()}>
                      {agyBusy ? "Signing out…" : "Sign out"}
                    </button>
                  ) : (
                    (!agyOauth || agyOauth.state === "idle" || agyOauth.state === "error" || agyOauth.state === "done") && (
                      <button type="button" className="send-btn" disabled={!signedIn || agyBusy} onClick={() => void startAgySignIn()}>
                        {agyBusy ? "Starting sign-in…" : "Sign in with Google"}
                      </button>
                    )
                  )}
                </div>

                {!info.agy_signed_in && agyOauth && (agyOauth.state === "starting" || agyOauth.state === "awaiting_code" || agyOauth.state === "verifying") && (
                  <div className="oauth-steps">
                    {agyOauth.url ? (
                      <>
                        <div className="oauth-step">
                          <span className="oauth-step-num">1</span>
                          <div className="oauth-step-body">
                            <div>Open Google&apos;s sign-in page in a new tab and approve access:</div>
                            <div className="oauth-link-row">
                              <a className="oauth-open-btn" href={agyOauth.url} target="_blank" rel="noreferrer">
                                Open Google sign-in page ↗
                              </a>
                              <button type="button" className="ghost-btn" onClick={() => void navigator.clipboard.writeText(agyOauth.url ?? "")}>
                                Copy link
                              </button>
                            </div>
                          </div>
                        </div>

                        <div className="oauth-step">
                          <span className="oauth-step-num">2</span>
                          <div className="oauth-step-body">
                            <div>Paste the authorization code Google gives you (or the whole address the browser ends on):</div>
                            <form
                              className="oauth-code-row"
                              onSubmit={(e) => {
                                e.preventDefault();
                                void submitAgyCode();
                              }}
                            >
                              <input
                                value={agyCode}
                                disabled={!signedIn || agyBusy}
                                placeholder="Paste authorization code here"
                                autoComplete="off"
                                onChange={(e) => setAgyCode(e.target.value)}
                              />
                              <button type="submit" className="send-btn" disabled={!signedIn || agyBusy || !agyCode.trim()}>
                                {agyBusy || agyOauth.state === "verifying" ? "Signing in…" : "Complete sign-in"}
                              </button>
                              <button type="button" className="ghost-btn" disabled={agyBusy} onClick={() => void cancelAgySignIn()}>
                                Cancel
                              </button>
                            </form>
                          </div>
                        </div>
                      </>
                    ) : (
                      <div className="muted">Starting the Antigravity CLI sign-in…</div>
                    )}
                  </div>
                )}

                {agyOauth?.error && !info.agy_signed_in && (
                  <div className="error-text" style={{ marginTop: 8 }}>{agyOauth.error}</div>
                )}

                <div className="muted" style={{ marginTop: 10 }}>
                  The assistant gets the CORVUS tools and none of Antigravity&apos;s own; a run that reaches for anything else is ended
                  and reported as denied. The sign-in is the CLI&apos;s: CORVUS never reads it. No price per run is reported.
                </div>

                {!info.agy_signed_in && (
                  <details className="fold" style={{ marginTop: 10 }}>
                    <summary>Or sign in from a terminal</summary>
                    <div className="command" style={{ marginTop: 6 }}>
                      <code>docker compose exec assistant agy login --no-browser</code>
                      <button type="button" onClick={() => void navigator.clipboard.writeText("docker compose exec assistant agy login --no-browser")}>
                        copy
                      </button>
                    </div>
                  </details>
                )}
              </div>
            </div>
          ) : selected.name === "codex" ? (
            <div className="config-fields">
              <div className="oauth-box">
                <div className="oauth-head">
                  <div>
                    <strong>OpenAI Codex (ChatGPT subscription):</strong>{" "}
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
                    (!codexOauth || codexOauth.state === "idle" || codexOauth.state === "error" || codexOauth.state === "done") && (
                      <button
                        type="button"
                        className="send-btn"
                        disabled={!signedIn || codexBusy}
                        title={signedIn ? "Start device-code ChatGPT subscription sign-in" : "Log in first (top right)"}
                        onClick={() => void startCodexSignIn()}
                      >
                        {codexBusy ? "Starting sign-in…" : "Sign in with ChatGPT (Device Code)"}
                      </button>
                    )
                  )}
                </div>

                {!info.codex_signed_in && codexOauth && (codexOauth.state === "starting" || codexOauth.state === "awaiting_user") && (
                  <div className="oauth-steps">
                    {codexOauth.url && codexOauth.user_code ? (
                      <>
                        <div className="oauth-step">
                          <span className="oauth-step-num">1</span>
                          <div className="oauth-step-body">
                            <div>Open OpenAI&apos;s device sign-in page in a new tab:</div>
                            <div className="oauth-link-row">
                              <a className="oauth-open-btn" href={codexOauth.url} target="_blank" rel="noreferrer">
                                Open OpenAI device sign-in ↗
                              </a>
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
                              <code style={{ fontSize: "1.1rem", fontWeight: 700, letterSpacing: "0.08em", padding: "4px 10px" }}>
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
                  <div className="error-text" style={{ marginTop: 8 }}>{codexOauth.error}</div>
                )}

                {!info.codex_signed_in && (
                  <details className="fold" style={{ marginTop: 10 }}>
                    <summary>Or sign in from a terminal</summary>
                    <div className="command" style={{ marginTop: 6 }}>
                      <code>docker compose exec assistant codex login --device-auth</code>
                      <button
                        type="button"
                        onClick={() => void navigator.clipboard.writeText("docker compose exec assistant codex login --device-auth")}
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
            <ModelField
              title={`Model ${selected.needs_model ? "(required)" : "(optional: default uses the provider's own)"}`}
              provider={selected.name}
              value={modelDraft}
              onChange={(next) => {
                setModelDraft(next);
                setModelConfirmed(false);
                setModelAsk(false);
              }}
              disabled={!signedIn}
              signedIn={signedIn}
              allowDefault={!selected.needs_model}
              placeholder={selected.needs_model ? "Enter model id" : "default"}
              suggested={selected.suggested}
              confirmed={modelConfirmed}
              onConfirm={setModelConfirmed}
              askConfirm={modelAsk}
            />
            {selected.name === activeName && info.model_state === "not_offered" && (
              <div className="note">{info.model_reason}. Choose another model and save.</div>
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
              <button
                type="button"
                className="ghost-btn"
                disabled={!signedIn || saving}
                onClick={() => void saveProvider(false)}
              >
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
