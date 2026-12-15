import type { LocalCatalogModel, LocalLLMStatus } from "../../src/api";
import type { HostLLMState } from "../../src/localModels";
import type { Shot } from "../shot.ts";

const GB = 1_000_000_000;

/** One model of the engine's curated list, as the core describes it before it looks at what is installed. */
function model(
  id: string,
  label: string,
  tier: LocalCatalogModel["tier"],
  hardware: string,
  size_gb: number,
  params: string,
  summary: string,
  extra: Partial<LocalCatalogModel> = {},
): LocalCatalogModel {
  return {
    id,
    label,
    tier,
    hardware,
    size_gb,
    params,
    recommended_role: "crow",
    summary,
    brain_note: "Best used as a Crow worker paired with a frontier Raven planner.",
    recommended: false,
    installed: false,
    installed_name: "",
    installed_size_bytes: null,
    running: false,
    active_brain: false,
    active_crow: false,
    ...extra,
  };
}

const installed = (name: string, bytes: number): Partial<LocalCatalogModel> => ({
  installed: true,
  installed_name: name,
  installed_size_bytes: bytes,
});

const QWEN25_7B = Math.round(4.68 * GB);
const QWEN3_14B = Math.round(9.28 * GB);
const DEEPSEEK_R1_8B = Math.round(5.23 * GB);

const catalog: LocalCatalogModel[] = [
  model(
    "qwen2.5:7b",
    "Qwen 2.5 7B",
    "cpu",
    "CPU (12 GB RAM) or 8 GB GPU",
    4.7,
    "7B",
    "Fast non-thinking 7B model with reliable tool calling (proven 6/6 on CPU in seconds). Top local Crow pick without thinking overhead.",
    { recommended: true, ...installed("qwen2.5:7b", QWEN25_7B) },
  ),
  model(
    "qwen3:4b",
    "Qwen 3 4B",
    "cpu",
    "CPU only · 8 GB RAM",
    2.6,
    "4B",
    "Compact CPU-friendly model with structured output and tool use. Turn off thinking in the Crow role for faster CPU runs.",
    { recommended: true },
  ),
  model(
    "qwen2.5-coder:3b",
    "Qwen 2.5 Coder 3B",
    "cpu",
    "CPU only · 6 GB RAM",
    1.9,
    "3B",
    "Ultra-lightweight code and config specialist for low-RAM machines. Fast at filtering scripts, XML, and YAML.",
  ),
  model(
    "llama3.2:3b",
    "Llama 3.2 3B",
    "cpu",
    "CPU only · 6 GB RAM",
    2.0,
    "3B",
    "Compact general-purpose CPU model for quick summaries and lightweight Crow tasks.",
  ),
  model(
    "qwen3:8b",
    "Qwen 3 8B",
    "gpu_mid",
    "8-12 GB VRAM GPU or 16 GB Mac",
    5.2,
    "8B",
    "Best all-around balance of speed, accuracy, and tool-calling reliability for local Crows on a mid-range GPU.",
    { recommended: true },
  ),
  model(
    "qwen2.5-coder:7b",
    "Qwen 2.5 Coder 7B",
    "gpu_mid",
    "8-12 GB VRAM GPU or 16 GB Mac",
    4.7,
    "7B",
    "Code and config specialist — excels at spotting real credentials vs. template boilerplate in share files.",
  ),
  model(
    "qwen3:14b",
    "Qwen 3 14B",
    "gpu_high",
    "16-24 GB VRAM GPU",
    9.3,
    "14B",
    "High-accuracy local model for nuanced Crow triage and offline/air-gapped Raven sessions.",
    { recommended: true, recommended_role: "both", running: true, ...installed("qwen3:14b", QWEN3_14B) },
  ),
  model(
    "qwen2.5-coder:14b",
    "Qwen 2.5 Coder 14B",
    "gpu_high",
    "16-24 GB VRAM GPU",
    9.0,
    "14B",
    "Heavy code, script, and configuration analyst with low false-positive rates on complex outputs.",
    { recommended_role: "both" },
  ),
  model(
    "qwen3:30b-a3b",
    "Qwen 3 30B-A3B (MoE)",
    "gpu_high",
    "24 GB VRAM GPU or 32 GB RAM",
    18.6,
    "30B (3B active)",
    "Mixture-of-Experts model with 30B capacity at 3B inference speed — top offline choice for Raven or Crows.",
    { recommended_role: "both" },
  ),
];

/** The bundled engine is up, on a GPU, with two of the curated models and one of the operator's own.
 *  The 14B one is loaded: it was tried a few minutes ago, and stays for the half hour set here. */
export const localLLM: LocalLLMStatus = {
  configured: true,
  selected_endpoint: "bundled",
  reachable: true,
  endpoints: [
    {
      id: "bundled",
      label: "CORVUS Engine (Bundled Ollama)",
      base_url: "http://10.213.252.3:11434",
      openai_url: "http://10.213.252.3:11434/v1",
      reachable: true,
      version: "0.21.3",
      installed: [
        {
          name: "qwen2.5:7b",
          size_bytes: QWEN25_7B,
          modified_at: "2026-12-08T09:14:52Z",
          parameter_size: "7.6B",
          quantization: "Q4_K_M",
          family: "qwen2",
        },
        {
          name: "qwen3:14b",
          size_bytes: QWEN3_14B,
          modified_at: "2026-12-08T09:31:40Z",
          parameter_size: "14.8B",
          quantization: "Q4_K_M",
          family: "qwen3",
        },
        {
          name: "deepseek-r1:8b",
          size_bytes: DEEPSEEK_R1_8B,
          modified_at: "2026-12-09T14:02:33Z",
          parameter_size: "8.2B",
          quantization: "Q4_K_M",
          family: "qwen3",
        },
      ],
      running: [{ name: "qwen3:14b", size_vram: Math.round(10.6 * GB), size: Math.round(10.6 * GB) }],
      error: "",
    },
    {
      id: "host",
      label: "Host Ollama (Native)",
      base_url: "http://host.docker.internal:11434",
      openai_url: "http://host.docker.internal:11434/v1",
      reachable: true,
      version: "0.21.3",
      installed: [],
      running: [],
      error: "",
    },
  ],
  catalog,
  custom_installed: [
    {
      id: "deepseek-r1:8b",
      label: "deepseek-r1:8b",
      size_bytes: DEEPSEEK_R1_8B,
      parameter_size: "8.2B",
      quantization: "Q4_K_M",
      running: false,
      active_brain: false,
      active_crow: false,
    },
  ],
  pull: null,
  keep_alive: { seconds: 1800, min_seconds: 60, max_seconds: 604800, applies_to: "bundled" },
  brain_local_advisory:
    "Local models are best suited for bounded Crow worker tasks (log/config triage, summarization, and file " +
    "analysis). Using a local model as the main Raven planner can reduce multi-step planning accuracy and " +
    "tool-calling reliability — especially below 14B.",
  brain_is_local: false,
  crow_is_local: false,
  crow_local_verified: false,
};

/** The operator opened the port of an Ollama of their own on this machine. */
export const hostLLM: HostLLMState = {
  available: true,
  reason: "",
  allowed: true,
  ports: [11434],
  addresses: ["192.168.65.254"],
  source: "operator",
  locked: true,
  problem: "",
};

/** Assistant, Local Engine section: the bundled engine's models for one size of GPU, how long one
 *  stays loaded, and this machine's ports. The whole list is three rows and pushes the last card
 *  off the page, so one hardware tier is opened. */
export const shot: Shot = {
  file: "assistant-local.png",
  title: "Assistant: local engine",
  caption:
    "The bundled Ollama engine with its models by GPU size, and the ports of this machine the assistant may reach.",
  view: "Assistant",
  steps: ['.assistant-subnav button:has-text("Local Engine")', '.local-tier-tabs .chip-btn:has-text("GPU 16")'],
  ready: [
    ".local-tier-tabs .chip-btn.active:has-text(\"GPU 16\")",
    ".local-model-item.is-installed",
    ".local-keep-alive select",
    ".host-models-card .config-actions",
  ],
  answers: { "/local-llm/status": localLLM, "/assistant/host-llm": hostLLM },
};
