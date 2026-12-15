import type { Shot } from "../shot.ts";
import { hostLLM, localLLM } from "./assistant-local.ts";

/** Assistant, Roles section: the model of Raven and of the crows side by side, and the spend. */
export const shot: Shot = {
  file: "assistant.png",
  title: "Assistant: one model for Raven, one for the crows",
  caption:
    "The planner's model and the workers' model, side by side, with the per-worker limits.",
  view: "Assistant",
  ready: [".assistant-role-card.murder-role-card", ".assistant-role-card .model-field select", ".assistant-budget-strip"],
  // The local engine of the Local Engine picture, so the section's tab reads the same in both.
  answers: { "/local-llm/status": localLLM, "/assistant/host-llm": hostLLM },
};
