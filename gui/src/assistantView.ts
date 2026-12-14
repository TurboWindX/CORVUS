import type { CrowRole, LocalLLMStatus, ModelChoice, ProviderInfo } from "./api";

export type AssistantSection = "roles" | "providers" | "local" | "mcp";

export type EffortLevel = "" | "low" | "medium" | "high" | "max";

export interface ProviderPartition {
  ready: ProviderInfo[];
  needsSetup: ProviderInfo[];
}

/** Whether a provider can be used right now (credentials present AND allowed by data policy). */
export function isProviderReady(provider: ProviderInfo, info: Pick<ModelChoice, "oauth_signed_in" | "third_party_allowed">): boolean {
  if (provider.third_party && !info.third_party_allowed) return false;
  if (provider.name === "anthropic") return Boolean(info.oauth_signed_in);
  return Boolean(provider.ready);
}

/** Whether a provider has credentials configured, ignoring the third-party policy lock. */
export function hasProviderAuth(provider: ProviderInfo, info: Pick<ModelChoice, "oauth_signed_in">): boolean {
  if (provider.name === "anthropic") return Boolean(info.oauth_signed_in);
  return Boolean(provider.ready);
}

/** Where the Assistant tab opens: at Providers until at least one provider is ready, otherwise Roles. */
export function firstAssistantSection(
  info: Pick<ModelChoice, "signed_in" | "oauth_signed_in" | "third_party_allowed" | "catalog" | "providers">,
): AssistantSection {
  if (info.signed_in) return "roles";
  const catalog = info.catalog ?? info.providers ?? [];
  if (catalog.some((p) => isProviderReady(p, info))) return "roles";
  return "providers";
}

/** Splits the provider catalog into ready-to-assign vs needs-setup groups for role dropdowns. */
export function partitionProviders(
  catalog: ProviderInfo[],
  info: Pick<ModelChoice, "oauth_signed_in" | "third_party_allowed">,
): ProviderPartition {
  const ready: ProviderInfo[] = [];
  const needsSetup: ProviderInfo[] = [];
  for (const p of catalog) {
    if (isProviderReady(p, info)) ready.push(p);
    else needsSetup.push(p);
  }
  return { ready, needsSetup };
}

/** Concise label for a provider option inside a Needs Setup optgroup. */
export function providerOptionSuffix(
  provider: ProviderInfo,
  info: Pick<ModelChoice, "oauth_signed_in" | "third_party_allowed">,
): string {
  if (provider.third_party && !info.third_party_allowed) return " (3rd-party locked)";
  if (!hasProviderAuth(provider, info)) return " (setup needed)";
  return "";
}

/** Short human-readable runtime label for metadata lines. */
export function runtimeLabel(runtime?: ProviderInfo["runtime"]): string {
  if (runtime === "augur_openai") return "AUGUR (OpenAI wire)";
  if (runtime === "codex_cli") return "Codex CLI";
  if (runtime === "agy_cli") return "Antigravity CLI";
  return "Claude CLI";
}

/** Data boundary classification for a provider. */
export function boundaryInfo(provider: Pick<ProviderInfo, "local" | "third_party">): { label: string; cls: string } {
  if (provider.local) return { label: "Local", cls: "allow" };
  if (!provider.third_party) return { label: "Anthropic", cls: "done" };
  return { label: "Third-party", cls: "ask" };
}

/** One-line auth hint for provider catalog cards. */
export function providerAuthHint(
  provider: ProviderInfo,
  info: Pick<ModelChoice, "oauth_signed_in" | "codex_signed_in" | "agy_signed_in">,
): string {
  if (provider.name === "anthropic") return info.oauth_signed_in ? "OAuth signed in" : "Sign-in needed";
  if (provider.name === "codex") return info.codex_signed_in ? "ChatGPT signed in" : "Device sign-in needed";
  if (provider.name === "antigravity") return info.agy_signed_in ? "Google signed in" : "Sign-in needed";
  if (provider.has_token) return provider.token_source === "env" ? "Key from env" : "Key saved";
  if (provider.local) return provider.ready ? "Endpoint ready" : "Not reachable";
  return "Credentials needed";
}

/** Compact status pill text for the Local Engine sub-tab. */
export function localTabBadge(localInfo: LocalLLMStatus | null | undefined): string | null {
  if (!localInfo || localInfo.configured === false) return null;
  if (localInfo.pull?.status === "pulling") return `${localInfo.pull.percent}%`;
  const installed =
    (localInfo.catalog?.filter((m) => m.installed).length ?? 0) + (localInfo.custom_installed?.length ?? 0);
  if (installed > 0) return String(installed);
  if (!localInfo.reachable) return "off";
  return null;
}

/** Short summary of a role's current provider + model for the top status glance. */
export function roleGlanceText(
  providerLabel: string,
  model: string,
): string {
  return model ? `${providerLabel} · ${model}` : providerLabel;
}

/** Checks whether the Raven draft differs from the persisted server state. */
export function isRavenDirty(
  draft: { provider: string; model: string; effort: EffortLevel },
  saved: Pick<ModelChoice, "provider" | "model" | "effort">,
): boolean {
  return (
    draft.provider !== (saved.provider || "anthropic") ||
    draft.model.trim() !== (saved.model || "").trim() ||
    draft.effort !== (saved.effort ?? "")
  );
}

/** Checks whether the Murder of Crows draft differs from the persisted server state. */
export function isCrowDirty(
  draft: {
    provider: string;
    model: string;
    parallel: number;
    calls: number;
    tokens: number;
    seconds: number;
    thinking: boolean;
    effort: EffortLevel;
  },
  saved: CrowRole,
): boolean {
  return (
    draft.provider !== (saved.provider || "anthropic") ||
    draft.model.trim() !== (saved.model || "").trim() ||
    draft.parallel !== (saved.limits?.parallel ?? 4) ||
    draft.calls !== (saved.limits?.calls ?? 12) ||
    draft.tokens !== (saved.limits?.tokens ?? 200000) ||
    draft.seconds !== (saved.limits?.seconds ?? 900) ||
    draft.thinking !== (saved.thinking ?? true) ||
    draft.effort !== (saved.effort ?? "")
  );
}
