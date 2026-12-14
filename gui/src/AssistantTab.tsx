import { useCallback, useEffect, useState } from "react";
import { api, AutonomyStatus, CrowRole, errorStatus, LocalLLMStatus, ModelChoice, ProviderInfo, usePoll } from "./api";
import { AssistantLocal } from "./AssistantLocal";
import { AssistantProviders } from "./AssistantProviders";
import {
  AssistantSection,
  boundaryInfo,
  EffortLevel,
  firstAssistantSection,
  isCrowDirty,
  isProviderReady,
  isRavenDirty,
  localTabBadge,
  partitionProviders,
  providerOptionSuffix,
  roleGlanceText,
  runtimeLabel,
} from "./assistantView";
import { McpClientCard } from "./McpClientCard";
import { ModelField } from "./ModelField";
import { modelBadge } from "./modelChoice";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

function ProviderSelect({
  label,
  value,
  catalog,
  info,
  disabled,
  onChange,
}: {
  label: string;
  value: string;
  catalog: ProviderInfo[];
  info: ModelChoice;
  disabled: boolean;
  onChange: (next: string) => void;
}) {
  const { ready, needsSetup } = partitionProviders(catalog, info);
  return (
    <label className="field">
      <span>{label}</span>
      <select value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
        {ready.length > 0 && (
          <optgroup label="Ready">
            {ready.map((p) => (
              <option key={p.name} value={p.name}>
                {p.label}
              </option>
            ))}
          </optgroup>
        )}
        {needsSetup.length > 0 && (
          <optgroup label="Needs setup">
            {needsSetup.map((p) => (
              <option key={p.name} value={p.name}>
                {p.label}
                {providerOptionSuffix(p, info)}
              </option>
            ))}
          </optgroup>
        )}
      </select>
    </label>
  );
}

export function AssistantTab({
  act,
  signedIn,
  openView,
}: {
  act: Act;
  signedIn: boolean;
  openView?: (view: string) => void;
}) {
  const [section, setSection] = useState<AssistantSection | null>(null);
  const [selectedProvider, setSelectedProvider] = useState<string>("");
  const [localEndpoint, setLocalEndpoint] = useState<string>("");
  const [brainAdvisory, setBrainAdvisory] = useState<string | null>(null);

  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [testingActive, setTestingActive] = useState(false);

  const modelPoll = usePoll<ModelChoice>("/assistant/model", 5000);
  const crowRolePoll = usePoll<CrowRole>("/murder/role", 5000);
  const autonomyPoll = usePoll<AutonomyStatus>("/autonomy", 8000);
  const localPath = localEndpoint
    ? `/local-llm/status?endpoint=${encodeURIComponent(localEndpoint)}`
    : "/local-llm/status";
  const localPoll = usePoll<LocalLLMStatus>(localPath, 4000);

  const info = modelPoll.data;
  const crowRole = crowRolePoll.data;
  const localInfo = localPoll.data;
  const catalog: ProviderInfo[] = info?.catalog ?? info?.providers ?? [];

  // Raven (planner) role draft state
  const [ravenProvider, setRavenProvider] = useState("");
  const [ravenModel, setRavenModel] = useState("");
  const [ravenEffort, setRavenEffort] = useState<EffortLevel>("");
  const [ravenConfirmed, setRavenConfirmed] = useState(false);
  const [ravenAsk, setRavenAsk] = useState(false);
  const [ravenSaving, setRavenSaving] = useState(false);
  const [ravenLoaded, setRavenLoaded] = useState(false);

  // Murder of Crows (parallel workers) role draft state
  const [crowProvider, setCrowProvider] = useState("");
  const [crowModel, setCrowModel] = useState("");
  const [crowParallel, setCrowParallel] = useState(4);
  const [crowCalls, setCrowCalls] = useState(12);
  const [crowTokens, setCrowTokens] = useState(200000);
  const [crowSeconds, setCrowSeconds] = useState(900);
  const [crowThinking, setCrowThinking] = useState(true);
  const [crowEffort, setCrowEffort] = useState<EffortLevel>("");
  const [crowConfirmed, setCrowConfirmed] = useState(false);
  const [crowAsk, setCrowAsk] = useState(false);
  const [crowSaving, setCrowSaving] = useState(false);
  const [crowLoaded, setCrowLoaded] = useState(false);

  // Choose initial section once config loads (Providers on fresh setup, Roles otherwise).
  useEffect(() => {
    if (!info || section !== null) return;
    setSection(firstAssistantSection(info));
  }, [info, section]);

  // Sync Raven fields once on initial load.
  useEffect(() => {
    if (!info || ravenLoaded) return;
    setRavenProvider(info.provider || "anthropic");
    setRavenModel(info.model || "");
    setRavenEffort(info.effort ?? "");
    setRavenLoaded(true);
  }, [info, ravenLoaded]);

  // Sync Crow fields once on initial load.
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

  // Fast-poll local model status while a model pull is in progress.
  useEffect(() => {
    if (localInfo?.pull?.status !== "pulling") return;
    const timer = setInterval(() => {
      void localPoll.refresh();
    }, 1200);
    return () => clearInterval(timer);
  }, [localInfo?.pull?.status, localPoll.refresh]);

  const refreshModel = useCallback(async () => {
    await modelPoll.refresh();
  }, [modelPoll.refresh]);

  const refreshRoles = useCallback(async () => {
    await Promise.all([modelPoll.refresh(), crowRolePoll.refresh()]);
  }, [modelPoll.refresh, crowRolePoll.refresh]);

  const refreshLocal = useCallback(async () => {
    await localPoll.refresh();
  }, [localPoll.refresh]);

  if (modelPoll.error && !info) {
    return (
      <div className="card">
        <h3>Assistant unavailable</h3>
        <p className="muted">
          Could not load assistant configuration ({modelPoll.error}). Make sure the <code>assistant</code> container is
          running.
        </p>
      </div>
    );
  }
  if (!info || catalog.length === 0) return <div className="empty">Loading assistant settings…</div>;

  const activeSection: AssistantSection = section ?? firstAssistantSection(info);
  const activeRavenName = info.provider || "anthropic";
  const activeRavenEntry = catalog.find((p) => p.name === activeRavenName);
  const draftRavenName = ravenProvider || activeRavenName;
  const draftRavenEntry = catalog.find((p) => p.name === draftRavenName);
  const draftRavenReady = draftRavenEntry ? isProviderReady(draftRavenEntry, info) : false;
  const draftRavenLocked = Boolean(draftRavenEntry?.third_party && !info.third_party_allowed);
  const ravenDirty = isRavenDirty(
    { provider: draftRavenName, model: ravenModel, effort: ravenEffort },
    info,
  );
  const ravenBadge = modelBadge(info.model_state);

  const hasCrows = Boolean(crowRole && crowRole.configured !== false);
  const crowActiveCount = (crowRole?.active ?? 0) + (crowRole?.queued ?? 0);
  const activeCrowEntry = catalog.find((p) => p.name === (crowRole?.provider || "anthropic"));
  const draftCrowName = crowProvider || crowRole?.provider || "anthropic";
  const draftCrowEntry = catalog.find((p) => p.name === draftCrowName);
  const draftCrowReady = draftCrowEntry ? isProviderReady(draftCrowEntry, info) : false;
  const draftCrowLocked = Boolean(draftCrowEntry?.third_party && !info.third_party_allowed);
  const crowDirty =
    hasCrows && crowRole
      ? isCrowDirty(
          {
            provider: draftCrowName,
            model: crowModel,
            parallel: crowParallel,
            calls: crowCalls,
            tokens: crowTokens,
            seconds: crowSeconds,
            thinking: crowThinking,
            effort: crowEffort,
          },
          crowRole,
        )
      : false;
  const crowBadge = modelBadge(crowRole?.model_state);

  const readyProviderCount = catalog.filter((p) => isProviderReady(p, info)).length;
  const localBadge = localTabBadge(localInfo);

  // A test result belongs to the provider it was run against: it goes when another is opened.
  const selectProvider = (providerName: string) => {
    if (providerName !== selectedProvider) setTestResult(null);
    setSelectedProvider(providerName);
  };

  const openProviderConfig = (providerName: string) => {
    selectProvider(providerName);
    setSection("providers");
  };

  const assignProviderToRole = (role: "raven" | "crow", providerName: string) => {
    if (role === "raven") {
      setRavenProvider(providerName);
      setRavenModel(providerName === info.provider ? info.model : "");
      setRavenConfirmed(false);
      setRavenAsk(false);
    } else if (crowRole) {
      setCrowProvider(providerName);
      setCrowModel(providerName === crowRole.provider ? crowRole.model : "");
      setCrowConfirmed(false);
      setCrowAsk(false);
    }
    setSection("roles");
  };

  const resetRavenDraft = () => {
    setRavenProvider(info.provider || "anthropic");
    setRavenModel(info.model || "");
    setRavenEffort(info.effort ?? "");
    setRavenConfirmed(false);
    setRavenAsk(false);
  };

  const resetCrowDraft = () => {
    if (!crowRole) return;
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
    setCrowConfirmed(false);
    setCrowAsk(false);
  };

  const saveRavenRole = () =>
    act(async () => {
      setRavenSaving(true);
      setSavedNotice(null);
      setTestResult(null);
      try {
        let res: ModelChoice;
        try {
          res = await api<ModelChoice>("/assistant/model", {
            provider: draftRavenName,
            model: ravenModel.trim(),
            effort: ravenEffort,
            override: ravenConfirmed,
          });
        } catch (err) {
          if (errorStatus(err) === 409) setRavenAsk(true);
          throw err;
        }
        setRavenConfirmed(false);
        setRavenAsk(false);
        setRavenProvider(res.provider || draftRavenName);
        setRavenModel(res.model || "");
        setRavenEffort(res.effort ?? ravenEffort);
        await modelPoll.refresh();
        const label = catalog.find((p) => p.name === res.provider)?.label ?? res.provider;
        setSavedNotice(`Saved Raven: ${label}${res.model ? ` (${res.model})` : ""}.`);
      } finally {
        setRavenSaving(false);
      }
    });

  const testActiveRaven = () =>
    act(async () => {
      setTestingActive(true);
      setTestResult(null);
      try {
        const res = await api<{ ok: boolean; detail: string }>("/assistant/test", { provider: activeRavenName });
        setTestResult(res);
      } finally {
        setTestingActive(false);
      }
    });

  const saveCrowRole = () =>
    act(async () => {
      setCrowSaving(true);
      setSavedNotice(null);
      try {
        let res: CrowRole;
        try {
          res = await api<CrowRole>("/murder/role", {
            provider: draftCrowName,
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
        setSavedNotice(`Saved Murder of Crows: ${res.label ?? res.provider}${res.model ? ` (${res.model})` : ""}.`);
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

  const handleActivatedLocal = (role: "crow" | "brain", provider: string, model: string, advisory?: string) => {
    if (role === "crow") {
      setCrowProvider(provider);
      setCrowModel(model);
      setCrowConfirmed(false);
      setCrowAsk(false);
    } else {
      setRavenProvider(provider);
      setRavenModel(model);
      setRavenConfirmed(false);
      setRavenAsk(false);
      setBrainAdvisory(advisory || null);
    }
  };

  const activeRavenBoundary = activeRavenEntry ? boundaryInfo(activeRavenEntry) : { label: "Anthropic", cls: "done" };
  const activeCrowBoundary = activeCrowEntry ? boundaryInfo(activeCrowEntry) : { label: "Anthropic", cls: "done" };
  const budget = autonomyPoll.data?.budget;

  return (
    <div className="assistant-page">
      {/* Sub-navigation + live status glance */}
      <div className="assistant-subnav">
        <div className="seg-group" role="tablist" aria-label="Assistant sections">
          <button
            type="button"
            role="tab"
            aria-selected={activeSection === "roles"}
            className={activeSection === "roles" ? "active" : ""}
            onClick={() => setSection("roles")}
          >
            Roles
            {(ravenDirty || crowDirty) && <span className="assistant-tab-dot" title="Unsaved changes" />}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeSection === "providers"}
            className={activeSection === "providers" ? "active" : ""}
            onClick={() => setSection("providers")}
          >
            Providers
            <span className="assistant-tab-count">{readyProviderCount}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeSection === "local"}
            className={activeSection === "local" ? "active" : ""}
            onClick={() => setSection("local")}
          >
            Local Engine
            {localBadge && <span className="assistant-tab-count">{localBadge}</span>}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeSection === "mcp"}
            className={activeSection === "mcp" ? "active" : ""}
            onClick={() => setSection("mcp")}
          >
            MCP Access
          </button>
        </div>

        <div className="assistant-glance">
          <button
            type="button"
            className="assistant-glance-pill"
            title="Active Raven (planner) — click to configure roles"
            onClick={() => setSection("roles")}
          >
            <span className={`assistant-status-dot ${info.signed_in ? "ok" : "warn"}`} />
            <span className="muted">Raven</span>
            <strong>{roleGlanceText(activeRavenEntry?.label ?? activeRavenName, info.model)}</strong>
          </button>
          {hasCrows && crowRole && (
            <button
              type="button"
              className="assistant-glance-pill"
              title="Murder of Crows (parallel workers) — click to configure roles"
              onClick={() => setSection("roles")}
            >
              <span className={`assistant-status-dot ${crowActiveCount > 0 ? "live" : crowRole.ready ? "ok" : "warn"}`} />
              <span className="muted">Crows</span>
              <strong>{roleGlanceText(crowRole.label ?? crowRole.provider, crowRole.model)}</strong>
              {crowActiveCount > 0 && <span className="badge crow-live-badge">{crowActiveCount} live</span>}
            </button>
          )}
        </div>
      </div>

      {/* Top feedback banners — always visible on every sub-tab */}
      {!signedIn && (
        <div className="banner warn static assistant-top-banner">
          <span>Log in with the operator passphrase (top right) to change models, save API keys, or pull local models.</span>
        </div>
      )}
      {savedNotice && (
        <div className="banner ok static assistant-top-banner">
          <span>{savedNotice}</span>
          <button type="button" className="ghost-btn" aria-label="Dismiss notice" onClick={() => setSavedNotice(null)}>
            ✕
          </button>
        </div>
      )}
      {testResult && (
        <div className={`banner ${testResult.ok ? "ok" : "error"} static assistant-top-banner`}>
          <span>
            {testResult.ok ? "✓ " : "✕ "}
            {testResult.detail}
          </span>
          <button type="button" className="ghost-btn" aria-label="Dismiss test result" onClick={() => setTestResult(null)}>
            ✕
          </button>
        </div>
      )}

      {/* SUB-TAB 1: ROLES (Symmetric Raven + Murder of Crows cards + Budget summary) */}
      <div className="assistant-section-stack" hidden={activeSection !== "roles"}>
        <div className={`assistant-roles-grid${hasCrows ? "" : " single"}`}>
          {/* Raven (Main Planner) */}
          <section className="card assistant-role-card">
            <div className="assistant-role-head">
              <div>
                <div className="assistant-summary-eyebrow">Raven · Main Planner</div>
                <div className="assistant-summary-title">
                  <strong>{activeRavenEntry?.label ?? activeRavenName}</strong>
                  {info.model && <span className="muted assistant-role-model">{info.model}</span>}
                  <span className={`badge ${info.signed_in ? "allow" : "ask"}`}>
                    {info.signed_in ? "ready" : "setup needed"}
                  </span>
                  {ravenBadge && (
                    <span className={`badge ${ravenBadge.cls}`} title={info.model_reason}>
                      {ravenBadge.text}
                    </span>
                  )}
                </div>
                <div className="assistant-meta-line muted">
                  <span>{runtimeLabel(activeRavenEntry?.runtime)}</span>
                  <span>·</span>
                  <span className={`assistant-boundary-dot tone-${activeRavenBoundary.cls}`}>
                    {activeRavenBoundary.label}
                  </span>
                  {info.effort && (
                    <>
                      <span>·</span>
                      <span>effort: {info.effort}</span>
                    </>
                  )}
                </div>
              </div>
              <div className="assistant-summary-actions">
                <button
                  type="button"
                  className="ghost-btn"
                  disabled={!signedIn || testingActive}
                  title={
                    signedIn
                      ? "Check whether the active Raven provider is reachable and authenticated"
                      : "Log in first (top right)"
                  }
                  onClick={() => void testActiveRaven()}
                >
                  {testingActive ? "Testing…" : "Test"}
                </button>
              </div>
            </div>

            <div className="assistant-role-body">
              <ProviderSelect
                label="Provider"
                value={draftRavenName}
                catalog={catalog}
                info={info}
                disabled={!signedIn}
                onChange={(next) => {
                  setRavenProvider(next);
                  setRavenModel(next === info.provider ? info.model : "");
                  setRavenConfirmed(false);
                  setRavenAsk(false);
                }}
              />

              {draftRavenEntry && !draftRavenReady && (
                <div className="banner warn static assistant-inline-cta">
                  <span>
                    {draftRavenLocked
                      ? `${draftRavenEntry.label} is blocked until third-party providers are enabled.`
                      : `${draftRavenEntry.label} needs sign-in or credentials before Raven can use it.`}
                  </span>
                  <button
                    type="button"
                    className="ghost-btn"
                    onClick={() => openProviderConfig(draftRavenEntry.name)}
                  >
                    Configure {draftRavenEntry.label} →
                  </button>
                </div>
              )}

              <ModelField
                title={`Model${draftRavenEntry?.needs_model ? " (required)" : ""}`}
                provider={draftRavenName}
                value={ravenModel}
                onChange={(next) => {
                  setRavenModel(next);
                  setRavenConfirmed(false);
                  setRavenAsk(false);
                }}
                disabled={!signedIn}
                signedIn={signedIn}
                allowDefault={!draftRavenEntry?.needs_model}
                placeholder={draftRavenEntry?.needs_model ? "Enter model id" : "default"}
                suggested={draftRavenEntry?.suggested ?? []}
                confirmed={ravenConfirmed}
                onConfirm={setRavenConfirmed}
                askConfirm={ravenAsk}
              />

              <label className="field">
                <span>Reasoning effort</span>
                <select
                  aria-label="Raven effort"
                  value={ravenEffort}
                  disabled={!signedIn}
                  onChange={(e) => setRavenEffort(e.target.value as EffortLevel)}
                >
                  <option value="">Default</option>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="max">Max</option>
                </select>
              </label>

              {draftRavenName === activeRavenName && info.model_state === "not_offered" && (
                <div className="note">{info.model_reason}. Choose another model and save.</div>
              )}

              {(draftRavenEntry?.local || activeRavenEntry?.local) && (
                <div className="banner warn static" style={{ margin: 0 }}>
                  <strong>Local Raven note:</strong>{" "}
                  {brainAdvisory ||
                    localInfo?.brain_local_advisory ||
                    "Local models shine as bounded Crows; cloud/frontier models handle multi-step Raven orchestration better."}
                </div>
              )}
            </div>

            <div className="assistant-role-footer">
              <button
                type="button"
                className="send-btn"
                disabled={
                  !signedIn ||
                  ravenSaving ||
                  !draftRavenReady ||
                  (Boolean(draftRavenEntry?.needs_model) && !ravenModel.trim())
                }
                title={
                  !signedIn
                    ? "Log in first (top right)"
                    : !draftRavenReady
                      ? "Configure this provider in the Providers tab first"
                      : draftRavenEntry?.needs_model && !ravenModel.trim()
                        ? "Choose or enter a model first"
                        : "Save Raven provider, model, and reasoning effort"
                }
                onClick={() => void saveRavenRole()}
              >
                {ravenSaving ? "Saving…" : "Save Raven"}
              </button>
              {ravenDirty && (
                <button type="button" className="ghost-btn" disabled={ravenSaving} onClick={resetRavenDraft}>
                  Reset
                </button>
              )}
              <button
                type="button"
                className="ghost-btn assistant-footer-right"
                onClick={() => openProviderConfig(draftRavenName)}
              >
                Provider settings →
              </button>
            </div>
          </section>

          {/* Murder of Crows (Parallel Workers) */}
          {hasCrows && crowRole && (
            <section className="card assistant-role-card murder-role-card">
              <div className="assistant-role-head">
                <div>
                  <div className="assistant-summary-eyebrow">Murder of Crows · Parallel Workers</div>
                  <div className="assistant-summary-title">
                    <strong>{crowRole.label ?? crowRole.provider}</strong>
                    {crowRole.model && <span className="muted assistant-role-model">{crowRole.model}</span>}
                    <span className={`badge ${crowRole.ready ? "allow" : "ask"}`}>
                      {crowRole.ready ? "ready" : "setup needed"}
                    </span>
                    {crowBadge && (
                      <span className={`badge ${crowBadge.cls}`} title={crowRole.model_reason}>
                        {crowBadge.text}
                      </span>
                    )}
                    {crowActiveCount > 0 && (
                      <span className="badge crow-live-badge">
                        {crowRole.active} active{crowRole.queued > 0 ? ` · ${crowRole.queued} queued` : ""}
                      </span>
                    )}
                  </div>
                  <div className="assistant-meta-line muted">
                    <span>{runtimeLabel(crowRole.runtime ?? activeCrowEntry?.runtime)}</span>
                    <span>·</span>
                    <span className={`assistant-boundary-dot tone-${activeCrowBoundary.cls}`}>
                      {activeCrowBoundary.label}
                    </span>
                    {crowRole.effort && (
                      <>
                        <span>·</span>
                        <span>effort: {crowRole.effort}</span>
                      </>
                    )}
                    {crowRole.local && crowRole.thinking === false && (
                      <>
                        <span>·</span>
                        <span>thinking off</span>
                      </>
                    )}
                  </div>
                  {!crowRole.ready && crowRole.why && (
                    <div className="muted" style={{ marginTop: 4, fontSize: 12 }}>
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
                </div>
              </div>

              <div className="assistant-role-body">
                <ProviderSelect
                  label="Provider"
                  value={draftCrowName}
                  catalog={catalog}
                  info={info}
                  disabled={!signedIn || crowActiveCount > 0}
                  onChange={(next) => {
                    setCrowProvider(next);
                    setCrowModel(next === crowRole.provider ? crowRole.model : "");
                    setCrowConfirmed(false);
                    setCrowAsk(false);
                  }}
                />

                {draftCrowEntry && !draftCrowReady && (
                  <div className="banner warn static assistant-inline-cta">
                    <span>
                      {draftCrowLocked
                        ? `${draftCrowEntry.label} is blocked until third-party providers are enabled.`
                        : `${draftCrowEntry.label} needs sign-in or credentials before Crows can use it.`}
                    </span>
                    <button
                      type="button"
                      className="ghost-btn"
                      onClick={() => openProviderConfig(draftCrowEntry.name)}
                    >
                      Configure {draftCrowEntry.label} →
                    </button>
                  </div>
                )}

                <ModelField
                  title={`Model${draftCrowEntry?.needs_model ? " (required)" : ""}`}
                  provider={draftCrowName}
                  value={crowModel}
                  onChange={(next) => {
                    setCrowModel(next);
                    setCrowConfirmed(false);
                    setCrowAsk(false);
                  }}
                  disabled={!signedIn || crowActiveCount > 0}
                  signedIn={signedIn}
                  allowDefault={!draftCrowEntry?.needs_model}
                  placeholder={draftCrowEntry?.needs_model ? "Enter model id" : "default"}
                  suggested={draftCrowEntry?.suggested ?? []}
                  confirmed={crowConfirmed}
                  onConfirm={setCrowConfirmed}
                  askConfirm={crowAsk}
                />

                <label className="field">
                  <span>Reasoning effort</span>
                  <select
                    aria-label="Worker effort"
                    value={crowEffort}
                    disabled={!signedIn || crowActiveCount > 0}
                    onChange={(e) => setCrowEffort(e.target.value as EffortLevel)}
                  >
                    <option value="">Default</option>
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="max">Max</option>
                  </select>
                </label>

                {draftCrowEntry?.local && draftCrowEntry?.runtime === "augur_openai" && (
                  <label className="assistant-check-row muted">
                    <input
                      type="checkbox"
                      checked={crowThinking}
                      disabled={!signedIn || crowActiveCount > 0}
                      onChange={(e) => setCrowThinking(e.target.checked)}
                    />
                    <span>
                      Enable model thinking{" "}
                      <span style={{ opacity: 0.8 }}>
                        (uncheck to send <code>reasoning_effort: &quot;none&quot;</code> on local Ollama / Qwen3 for
                        faster tool calls)
                      </span>
                    </span>
                  </label>
                )}

                {/* Per-crow resource limits */}
                <div className="assistant-limits-block">
                  <div className="assistant-limits-title">Per-crow limits</div>
                  <div className="assistant-limits-grid">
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
                      <span>Max calls</span>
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
                      <span>Max tokens</span>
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
                      <span>Max seconds</span>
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
                  </div>
                </div>

                {crowRole.model_state === "not_offered" && (
                  <div className="note">{crowRole.model_reason}. Choose another model and save.</div>
                )}
              </div>

              <div className="assistant-role-footer">
                <button
                  type="button"
                  className="approve"
                  disabled={
                    !signedIn ||
                    crowSaving ||
                    crowActiveCount > 0 ||
                    !draftCrowReady ||
                    (Boolean(draftCrowEntry?.needs_model) && !crowModel.trim())
                  }
                  title={
                    !signedIn
                      ? "Log in first (top right)"
                      : crowActiveCount > 0
                      ? "Stop running crows before switching the worker model"
                      : !draftCrowReady
                        ? "Configure this provider in the Providers tab first"
                        : draftCrowEntry?.needs_model && !crowModel.trim()
                          ? "Choose or enter a model first"
                          : "Save provider, model, and per-crow resource limits"
                  }
                  onClick={() => void saveCrowRole()}
                >
                  {crowSaving ? "Saving…" : "Save Workers"}
                </button>
                {crowDirty && (
                  <button
                    type="button"
                    className="ghost-btn"
                    disabled={crowSaving || crowActiveCount > 0}
                    onClick={resetCrowDraft}
                  >
                    Reset
                  </button>
                )}
                <button
                  type="button"
                  className="ghost-btn assistant-footer-right"
                  onClick={() => openProviderConfig(draftCrowName)}
                >
                  Provider settings →
                </button>
              </div>
            </section>
          )}
        </div>

        {/* Spend & Budget summary linked to Autonomy caps */}
        {budget && (
          <section className="card assistant-budget-strip">
            <div className="assistant-budget-left">
              <div className="assistant-summary-eyebrow" style={{ marginBottom: 2 }}>
                Engagement Spend &amp; Budget Caps
              </div>
              <div className="assistant-budget-metrics">
                <span className={`badge ${budget.exceeded ? "deny" : "allow"}`}>
                  {budget.exceeded ? `capped: ${budget.reasons.join(" · ")}` : "within budget"}
                </span>
                <span>
                  Turns: <strong>{budget.usage.turns}</strong>
                  {budget.budget.max_turns !== null && <span className="muted"> / {budget.budget.max_turns}</span>}
                </span>
                <span>
                  Spend: <strong>${budget.usage.cost_usd.toFixed(2)}</strong>
                  {budget.budget.max_cost_usd !== null && (
                    <span className="muted"> / ${budget.budget.max_cost_usd.toFixed(2)}</span>
                  )}
                </span>
                <span>
                  Tokens: <strong>{budget.usage.total_tokens.toLocaleString()}</strong>
                  {budget.budget.max_tokens !== null && (
                    <span className="muted"> / {budget.budget.max_tokens.toLocaleString()}</span>
                  )}
                </span>
              </div>
            </div>
            {openView && (
              <button type="button" className="ghost-btn" onClick={() => openView("Autonomy")}>
                Edit budget caps in Autonomy →
              </button>
            )}
          </section>
        )}
      </div>

      {/* SUB-TAB 2: PROVIDERS (Connections, OAuth, API keys, Third-party boundary) */}
      <div hidden={activeSection !== "providers"}>
        <AssistantProviders
          act={act}
          signedIn={signedIn}
          info={info}
          crowRole={crowRole}
          catalog={catalog}
          selectedName={selectedProvider}
          onSelectProvider={selectProvider}
          onRefreshModel={refreshModel}
          onNotify={setSavedNotice}
          onTestResult={setTestResult}
          onAssignRole={assignProviderToRole}
          onOpenLocalEngine={() => setSection("local")}
        />
      </div>

      {/* SUB-TAB 3: LOCAL ENGINE (Bundled Ollama catalog + Keep-alive + Host firewall ports) */}
      <div hidden={activeSection !== "local"}>
        <AssistantLocal
          act={act}
          signedIn={signedIn}
          localInfo={localInfo}
          localEndpoint={localEndpoint}
          onSelectEndpoint={setLocalEndpoint}
          crowActiveCount={crowActiveCount}
          onRefreshLocal={refreshLocal}
          onRefreshRoles={refreshRoles}
          onActivatedLocal={handleActivatedLocal}
          onNotify={setSavedNotice}
        />
      </div>

      {/* SUB-TAB 4: MCP ACCESS (External MCP client token) */}
      <div hidden={activeSection !== "mcp"}>
        <McpClientCard act={act} signedIn={signedIn} />
      </div>
    </div>
  );
}
