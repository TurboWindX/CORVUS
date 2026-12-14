import { useState } from "react";
import { api, LocalLLMStatus } from "./api";
import { HostModelsCard, KeepAliveField } from "./HostModels";
import { keepAliveLabel } from "./localModels";

type Act = (fn: () => Promise<unknown>) => Promise<void>;
type LocalTierFilter = "all" | "cpu" | "gpu_mid" | "gpu_high" | "installed";

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const gb = bytes / (1024 * 1024 * 1024);
  if (gb >= 1) return `${gb.toFixed(1)} GB`;
  const mb = bytes / (1024 * 1024);
  if (mb >= 1) return `${mb.toFixed(0)} MB`;
  return `${Math.round(bytes / 1024)} KB`;
}

function tierLabel(tier: "cpu" | "gpu_mid" | "gpu_high"): string {
  if (tier === "cpu") return "CPU friendly";
  if (tier === "gpu_mid") return "8–12 GB GPU";
  return "16–24+ GB GPU";
}

export function AssistantLocal({
  act,
  signedIn,
  localInfo,
  localEndpoint,
  onSelectEndpoint,
  crowActiveCount,
  onRefreshLocal,
  onRefreshRoles,
  onActivatedLocal,
  onNotify,
}: {
  act: Act;
  signedIn: boolean;
  localInfo: LocalLLMStatus | null | undefined;
  localEndpoint: string;
  onSelectEndpoint: (ep: string) => void;
  crowActiveCount: number;
  onRefreshLocal: () => Promise<void>;
  onRefreshRoles: () => Promise<void>;
  onActivatedLocal: (role: "crow" | "brain", provider: string, model: string, advisory?: string) => void;
  onNotify: (msg: string | null) => void;
}) {
  const [localTier, setLocalTier] = useState<LocalTierFilter>("all");
  const [customPullTag, setCustomPullTag] = useState("");
  const [localBusy, setLocalBusy] = useState<string | null>(null);

  const activeLocalEndpoint = localEndpoint || localInfo?.selected_endpoint || "";
  const isPulling = localInfo?.pull?.status === "pulling";

  const pullLocalModel = (modelTag: string) =>
    act(async () => {
      const clean = modelTag.trim();
      if (!clean) return;
      setLocalBusy(`pull:${clean}`);
      onNotify(null);
      try {
        await api("/local-llm/pull", {
          model: clean,
          ...(activeLocalEndpoint ? { endpoint: activeLocalEndpoint } : {}),
        });
        setCustomPullTag("");
        await onRefreshLocal();
        onNotify(`Started downloading ${clean}.`);
      } finally {
        setLocalBusy(null);
      }
    });

  const setKeepAlive = (seconds: number | null) =>
    act(async () => {
      await api("/local-llm/keep-alive", { seconds });
      await onRefreshLocal();
      onNotify(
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
        await onRefreshLocal();
        onNotify("Cancelled local model download.");
      } finally {
        setLocalBusy(null);
      }
    });

  const deleteLocalModel = (modelTag: string) =>
    act(async () => {
      setLocalBusy(`del:${modelTag}`);
      onNotify(null);
      try {
        await api("/local-llm/delete", {
          model: modelTag,
          ...(activeLocalEndpoint ? { endpoint: activeLocalEndpoint } : {}),
        });
        await onRefreshLocal();
        onNotify(`Removed local model ${modelTag}.`);
      } finally {
        setLocalBusy(null);
      }
    });

  const useLocalModel = (modelTag: string, role: "crow" | "brain") =>
    act(async () => {
      setLocalBusy(`use:${role}:${modelTag}`);
      onNotify(null);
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
        onActivatedLocal(role, res.provider, res.model, res.advisory || localInfo?.brain_local_advisory);
        onNotify(
          role === "crow"
            ? `Activated ${res.model} for Murder of Crows (local AUGUR).`
            : `Activated ${res.model} as Raven (local AUGUR).`,
        );
        await Promise.all([onRefreshRoles(), onRefreshLocal()]);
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
    <div className="assistant-section-stack">
      {localInfo && localInfo.configured !== false && (
        <section className="card local-llm-card">
          <div className="assistant-summary-main">
            <div>
              <div className="assistant-summary-eyebrow">Local Ollama Engine · Zero External Data</div>
              <div className="assistant-summary-title">
                <strong>{currentEndpointObj?.label ?? "CORVUS Local Engine (Ollama)"}</strong>
                <span className={`badge ${localInfo.reachable ? "allow" : "ask"}`}>
                  {localInfo.reachable
                    ? `ready${currentEndpointObj?.version ? ` · v${currentEndpointObj.version}` : ""}`
                    : "engine offline"}
                </span>
                {installedCount > 0 && <span className="badge done">{installedCount} installed</span>}
              </div>
              <div className="muted" style={{ marginTop: 4, fontSize: 12.5 }}>
                {localInfo.reachable
                  ? "Install a local model in one click and assign it to Crows (best for fast, private triage) or Raven."
                  : "Bundled Ollama sidecar is not reachable yet. Start CORVUS with Docker Compose or open a host engine port below."}
              </div>
            </div>
            <div className="assistant-summary-actions">
              {reachableEndpoints.length > 1 && (
                <select
                  aria-label="Local Ollama engine"
                  value={activeLocalEndpoint}
                  disabled={isPulling}
                  onChange={(e) => onSelectEndpoint(e.target.value)}
                >
                  {reachableEndpoints.map((ep) => (
                    <option key={ep.id} value={ep.id}>
                      {ep.label}
                    </option>
                  ))}
                </select>
              )}
              <button type="button" className="ghost-btn" onClick={() => void onRefreshLocal()}>
                Refresh
              </button>
            </div>
          </div>

          <KeepAliveField keepAlive={localInfo.keep_alive} signedIn={signedIn} onSet={(s) => void setKeepAlive(s)} />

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

          {/* Curated + custom installed model grid */}
          <div className="local-model-grid">
            {filteredLocalCatalog.map((m) => {
              const pullingThis = isPulling && localInfo.pull?.model === m.id;
              const targetTag = m.installed_name || m.id;
              const sizeStr = m.installed_size_bytes ? formatBytes(m.installed_size_bytes) : `~${m.size_gb} GB`;
              return (
                <div
                  key={m.id}
                  className={`local-model-item${m.installed ? " is-installed" : ""}${m.active_crow || m.active_brain ? " is-used" : ""}`}
                >
                  <div className="local-model-name">
                    <strong>{m.label}</strong>
                    <code className="local-model-tag">{m.id}</code>
                  </div>
                  <div className="local-model-hw muted">
                    {tierLabel(m.tier)} · {m.params} · {sizeStr}
                  </div>
                  {(m.recommended || m.installed || m.running || m.active_crow || m.active_brain) && (
                    <div className="local-model-badges">
                      {m.recommended && <span className="badge done">Recommended</span>}
                      {m.installed && <span className="badge allow">Installed</span>}
                      {m.running && <span className="badge allow">Loaded</span>}
                      {m.active_crow && <span className="badge crow-live-badge">Crows</span>}
                      {m.active_brain && <span className="badge ask">Raven</span>}
                    </div>
                  )}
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
                          {m.active_crow ? "Crows ✓" : "Use for Crows"}
                        </button>
                        <button
                          type="button"
                          className="ghost-btn"
                          disabled={!signedIn || localBusy !== null}
                          title={m.brain_note}
                          onClick={() => void useLocalModel(targetTag, "brain")}
                        >
                          {m.active_brain ? "Raven ✓" : "Use for Raven"}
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

            {(localTier === "all" || localTier === "installed") &&
              localCustom.map((m) => (
                <div
                  key={m.id}
                  className={`local-model-item is-installed${m.active_crow || m.active_brain ? " is-used" : ""}`}
                >
                  <div className="local-model-name">
                    <strong>{m.label}</strong>
                  </div>
                  <div className="local-model-hw muted">
                    Custom Ollama{m.parameter_size ? ` · ${m.parameter_size}` : ""}
                    {m.size_bytes > 0 ? ` · ${formatBytes(m.size_bytes)}` : ""}
                  </div>
                  <div className="local-model-badges">
                    <span className="badge allow">Installed</span>
                    {m.running && <span className="badge allow">Loaded</span>}
                    {m.active_crow && <span className="badge crow-live-badge">Crows</span>}
                    {m.active_brain && <span className="badge ask">Raven</span>}
                  </div>
                  <div className="local-model-summary">Custom model installed in your local Ollama engine.</div>
                  <div className="local-model-actions">
                    <button
                      type="button"
                      className="approve"
                      disabled={!signedIn || crowActiveCount > 0 || localBusy !== null}
                      onClick={() => void useLocalModel(m.id, "crow")}
                    >
                      {m.active_crow ? "Crows ✓" : "Use for Crows"}
                    </button>
                    <button
                      type="button"
                      className="ghost-btn"
                      disabled={!signedIn || localBusy !== null}
                      title={localInfo.brain_local_advisory}
                      onClick={() => void useLocalModel(m.id, "brain")}
                    >
                      {m.active_brain ? "Raven ✓" : "Use for Raven"}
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

          <div className="muted" style={{ fontSize: 12 }}>
            NVIDIA GPU in Docker:{" "}
            <code>docker compose -f compose.yaml -f compose.local-llm.gpu.yaml up</code>
          </div>
        </section>
      )}

      {/* Host firewall ports for local engines running on the operator's machine */}
      <HostModelsCard act={act} signedIn={signedIn} />
    </div>
  );
}
