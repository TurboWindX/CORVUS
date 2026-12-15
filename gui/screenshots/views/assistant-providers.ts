import type { ModelChoice, ProviderInfo } from "../../src/api";
import { catalog, modelChoice, provider } from "../fixtures.ts";
import type { Shot } from "../shot.ts";
import { localLLM } from "./assistant-local.ts";

const shared = (name: string): ProviderInfo => {
  const entry = catalog.find((candidate) => candidate.name === name);
  if (!entry) throw new Error(`the shared catalog has no provider ${name}`);
  return entry;
};

/** The shared catalog and three more of the core's providers, so that every kind fills its rows.
 *  None of the three is set up: the providers that are ready stay Claude and GLM, as in every picture. */
const providers: ProviderInfo[] = [
  shared("anthropic"),
  shared("codex"),
  provider("antigravity", "Google Antigravity (Subscription)", "subscription", {
    reason: "not signed in",
    suggested: ["gemini-4-neon-high", "gemini-4-carbon-medium"],
    needs_token: false,
    needs_model: false,
    runtime: "agy_cli",
    cost_known: false,
  }),
  shared("glm"),
  shared("anthropic_api"),
  shared("bedrock"),
  shared("openrouter"),
  provider("openai", "OpenAI API (AUGUR)", "api", {
    default_base_url: "https://api.openai.com/v1",
    needs_base_url: true,
    runtime: "augur_openai",
    cost_known: false,
    note: "Direct OpenAI Chat Completions via AUGUR (zero bridge) — works for both Raven and Murder of Crows.",
  }),
  shared("ollama"),
  provider("custom_openai", "Custom OpenAI-Compatible (AUGUR)", "local", {
    local: true,
    third_party: false,
    reason: "no endpoint saved",
    default_base_url: "http://host.docker.internal:8000/v1",
    needs_base_url: true,
    needs_token: false,
    runtime: "augur_openai",
    note:
      "Any local or self-hosted OpenAI-compatible server (vLLM, llama.cpp, Ollama /v1, LM Studio /v1) via AUGUR — " +
      "works for both Raven and Murder of Crows.",
  }),
];

const model: ModelChoice = {
  ...modelChoice,
  providers: providers.filter((entry) => entry.ready),
  catalog: providers,
};

/** Assistant, Providers section: the catalog by kind, the third-party switch, and the settings of the
 *  provider the crows run on (its endpoint, its saved key, the roles it can be given). */
export const shot: Shot = {
  file: "assistant-providers.png",
  title: "Assistant: providers",
  caption:
    "Subscriptions, API keys and local engines, the switch that allows third-party providers, and one provider's settings.",
  view: "Assistant",
  steps: ['.assistant-subnav button:has-text("Providers")', '.provider-card:has-text("Z.ai GLM")'],
  ready: [".assistant-policy", ".provider-card.selected", ".assistant-config .config-fields", ".assistant-assign-bar"],
  answers: { "/assistant/model": model, "/local-llm/status": localLLM },
};
