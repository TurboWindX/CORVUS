// What the Assistant tab shows for a model: a choice from the provider's list where there is
// one, free text where there is none. The list and every rule come from the assistant service
// (GET /api/assistant/models, and the refusals of a save); nothing here knows a provider.

import type { ModelList } from "./api.generated";

export type ModelState = "verified" | "unverified" | "not_offered";

export interface ModelOption {
  value: string;
  label: string;
  missing?: boolean; // the saved model, which the list does not hold
}

/** Is there a list to choose from? An unknown source has none: its models are always empty. */
export function hasList(list: ModelList | null | undefined): list is ModelList {
  return !!list && (list.source === "live" || list.source === "curated");
}

/** The listed id a value stands for: itself, or for a local tag the same name with `:latest`. */
export function matchListed(list: ModelList | null | undefined, value: string): string | null {
  if (!hasList(list)) return null;
  const wanted = value.trim();
  if (!wanted) return null;
  const ids = list.models.map((m) => m.id);
  if (ids.includes(wanted)) return wanted;
  if (!wanted.includes(":") && ids.includes(`${wanted}:latest`)) return `${wanted}:latest`;
  if (wanted.endsWith(":latest") && ids.includes(wanted.slice(0, -":latest".length))) {
    return wanted.slice(0, -":latest".length);
  }
  return null;
}

/** The options of the select. The saved value stays visible when the list does not hold it. */
export function modelOptions(list: ModelList, value: string, allowDefault: boolean): ModelOption[] {
  const options: ModelOption[] = [];
  const current = value.trim();
  if (allowDefault) options.push({ value: "", label: "default" });
  else if (!current) options.push({ value: "", label: "Choose a model" });
  if (current && matchListed(list, current) === null) {
    options.push({ value: current, label: `${current} (not on the list)`, missing: true });
  }
  for (const model of list.models) {
    options.push({ value: model.id, label: model.label ? `${model.label} (${model.id})` : model.id });
  }
  return options;
}

/** A model typed where no list can confirm it is saved only when the operator says so. */
export function needsConfirm(list: ModelList | null | undefined, value: string): boolean {
  return !!list && !hasList(list) && value.trim() !== "";
}

/** One line under the field: where the choices come from. */
export function listNote(list: ModelList | null | undefined, loading: boolean): string {
  if (loading) return "Reading the model list…";
  if (!list) return "";
  if (list.source === "curated") return "A fixed list kept by CORVUS.";
  if (list.source === "live") {
    const count = `${list.models.length} model${list.models.length === 1 ? "" : "s"}`;
    const at = list.checked_at ? new Date(list.checked_at) : null;
    const when = at && !Number.isNaN(at.getTime()) ? ` at ${at.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}` : "";
    return `${count} read from the provider${when}.`;
  }
  return `No model list: ${list.error || "the provider gave none"}.`;
}

/** The badge beside a saved model, or null when it is on its provider's list. */
export function modelBadge(state: ModelState | undefined): { text: string; cls: string } | null {
  if (state === "unverified") return { text: "unverified model", cls: "ask" };
  if (state === "not_offered") return { text: "model not offered", cls: "deny" };
  return null;
}
