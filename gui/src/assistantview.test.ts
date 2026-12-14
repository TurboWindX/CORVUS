import { describe, expect, it } from "vitest";
import type { CrowRole, LocalLLMStatus, ModelChoice, ProviderInfo } from "./api";
import {
  boundaryInfo,
  firstAssistantSection,
  hasProviderAuth,
  isCrowDirty,
  isProviderReady,
  isRavenDirty,
  localTabBadge,
  partitionProviders,
  providerAuthHint,
  providerOptionSuffix,
  roleGlanceText,
  runtimeLabel,
} from "./assistantView";

const claudeSub: ProviderInfo = {
  name: "anthropic",
  label: "Claude Subscription",
  category: "subscription",
  third_party: false,
  ready: true,
  reason: "",
  suggested: ["sonnet", "opus"],
  runtime: "claude_cli",
};

const glm: ProviderInfo = {
  name: "glm",
  label: "GLM (z.ai)",
  category: "subscription",
  third_party: true,
  ready: true,
  has_token: true,
  token_source: "saved",
  reason: "",
  suggested: ["glm-4.7-flash"],
  runtime: "augur_openai",
};

const openrouter: ProviderInfo = {
  name: "openrouter",
  label: "OpenRouter",
  category: "api",
  third_party: true,
  ready: false,
  has_token: false,
  reason: "No key",
  suggested: [],
  runtime: "augur_openai",
};

const ollama: ProviderInfo = {
  name: "ollama",
  label: "Ollama (Local)",
  category: "local",
  local: true,
  third_party: false,
  ready: true,
  reason: "",
  suggested: [],
  runtime: "augur_openai",
};

const baseInfo: ModelChoice = {
  provider: "anthropic",
  model: "sonnet",
  effort: "",
  third_party_allowed: false,
  oauth_signed_in: true,
  signed_in: true,
  providers: [claudeSub, glm, openrouter, ollama],
  catalog: [claudeSub, glm, openrouter, ollama],
};

describe("assistant section selection and provider readiness", () => {
  it("opens on Roles when a provider is ready, and Providers when nothing is ready yet", () => {
    expect(firstAssistantSection(baseInfo)).toBe("roles");
    expect(
      firstAssistantSection({
        ...baseInfo,
        signed_in: false,
        oauth_signed_in: false,
        catalog: [{ ...claudeSub, ready: false }, glm, openrouter],
      }),
    ).toBe("providers");
    // Even if active isn't signed in, if a local provider is ready, Roles is usable
    expect(
      firstAssistantSection({
        ...baseInfo,
        signed_in: false,
        oauth_signed_in: false,
        catalog: [claudeSub, ollama],
      }),
    ).toBe("roles");
  });

  it("enforces third-party policy in provider readiness while distinguishing stored auth", () => {
    expect(isProviderReady(claudeSub, baseInfo)).toBe(true);
    expect(isProviderReady(glm, baseInfo)).toBe(false);
    expect(hasProviderAuth(glm, baseInfo)).toBe(true);
    expect(isProviderReady(glm, { ...baseInfo, third_party_allowed: true })).toBe(true);
    expect(isProviderReady(openrouter, { ...baseInfo, third_party_allowed: true })).toBe(false);
    expect(isProviderReady(ollama, baseInfo)).toBe(true);
  });

  it("partitions providers into Ready vs Needs setup for role selectors", () => {
    const restricted = partitionProviders([claudeSub, glm, openrouter, ollama], baseInfo);
    expect(restricted.ready.map((p) => p.name)).toEqual(["anthropic", "ollama"]);
    expect(restricted.needsSetup.map((p) => p.name)).toEqual(["glm", "openrouter"]);

    const allowed = partitionProviders([claudeSub, glm, openrouter, ollama], {
      ...baseInfo,
      third_party_allowed: true,
    });
    expect(allowed.ready.map((p) => p.name)).toEqual(["anthropic", "glm", "ollama"]);
    expect(allowed.needsSetup.map((p) => p.name)).toEqual(["openrouter"]);
  });

  it("labels why an unready provider needs setup", () => {
    expect(providerOptionSuffix(glm, baseInfo)).toBe(" (3rd-party locked)");
    expect(providerOptionSuffix(openrouter, { ...baseInfo, third_party_allowed: true })).toBe(" (setup needed)");
    expect(providerOptionSuffix(claudeSub, baseInfo)).toBe("");
  });
});

describe("assistant display helpers and dirty tracking", () => {
  it("formats runtime, boundary, auth hints, and role glance text concisely", () => {
    expect(runtimeLabel("augur_openai")).toBe("AUGUR (OpenAI wire)");
    expect(runtimeLabel("codex_cli")).toBe("Codex CLI");
    expect(runtimeLabel("agy_cli")).toBe("Antigravity CLI");
    expect(runtimeLabel(undefined)).toBe("Claude CLI");

    expect(boundaryInfo(ollama)).toEqual({ label: "Local", cls: "allow" });
    expect(boundaryInfo(claudeSub)).toEqual({ label: "Anthropic", cls: "done" });
    expect(boundaryInfo(glm)).toEqual({ label: "Third-party", cls: "ask" });

    expect(providerAuthHint(claudeSub, baseInfo)).toBe("OAuth signed in");
    expect(providerAuthHint(glm, baseInfo)).toBe("Key saved");
    expect(providerAuthHint(openrouter, baseInfo)).toBe("Credentials needed");
    expect(providerAuthHint(ollama, baseInfo)).toBe("Endpoint ready");

    expect(roleGlanceText("Claude Subscription", "sonnet")).toBe("Claude Subscription · sonnet");
    expect(roleGlanceText("Claude Subscription", "")).toBe("Claude Subscription");
  });

  it("computes Local Engine tab badge from pull progress, installed count, or offline state", () => {
    const baseLocal: LocalLLMStatus = {
      configured: true,
      selected_endpoint: "bundled",
      reachable: true,
      endpoints: [],
      catalog: [],
      custom_installed: [],
      pull: null,
    };
    expect(localTabBadge(null)).toBeNull();
    expect(localTabBadge({ ...baseLocal, configured: false })).toBeNull();
    expect(localTabBadge({ ...baseLocal, reachable: false })).toBe("off");
    expect(localTabBadge(baseLocal)).toBeNull();
    expect(
      localTabBadge({
        ...baseLocal,
        custom_installed: [
          { id: "qwen3:8b", label: "qwen3:8b", size_bytes: 1, parameter_size: "8B", quantization: "", running: false, active_brain: false, active_crow: false },
        ],
      }),
    ).toBe("1");
    expect(
      localTabBadge({
        ...baseLocal,
        pull: {
          model: "qwen3:8b",
          endpoint: "bundled",
          status: "pulling",
          phase: "downloading",
          percent: 64,
          completed_bytes: 64,
          total_bytes: 100,
          error: "",
          started: "",
          finished: null,
        },
      }),
    ).toBe("64%");
  });

  it("detects unsaved changes for Raven and Murder of Crows", () => {
    expect(isRavenDirty({ provider: "anthropic", model: "sonnet", effort: "" }, baseInfo)).toBe(false);
    expect(isRavenDirty({ provider: "anthropic", model: "opus", effort: "" }, baseInfo)).toBe(true);
    expect(isRavenDirty({ provider: "anthropic", model: "sonnet", effort: "high" }, baseInfo)).toBe(true);

    const savedCrow: CrowRole = {
      provider: "glm",
      model: "glm-4.7-flash",
      limits: { parallel: 4, calls: 12, tokens: 200000, seconds: 900 },
      ready: true,
      thinking: true,
      effort: "",
      active: 0,
      queued: 0,
    };
    const matchingDraft = {
      provider: "glm",
      model: "glm-4.7-flash",
      parallel: 4,
      calls: 12,
      tokens: 200000,
      seconds: 900,
      thinking: true,
      effort: "" as const,
    };
    expect(isCrowDirty(matchingDraft, savedCrow)).toBe(false);
    expect(isCrowDirty({ ...matchingDraft, parallel: 6 }, savedCrow)).toBe(true);
    expect(isCrowDirty({ ...matchingDraft, thinking: false }, savedCrow)).toBe(true);
  });
});
