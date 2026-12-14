import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ModelList } from "./api.generated";
import { ModelFieldView } from "./ModelField";
import { hasList, listNote, matchListed, modelBadge, modelOptions, needsConfirm } from "./modelChoice";

const live: ModelList = {
  provider: "openai",
  models: [
    { id: "alpha-1", label: null },
    { id: "beta-2", label: "Beta Two" },
  ],
  source: "live",
  checked_at: "2026-12-13T20:15:00+00:00",
  error: "",
};
const curated: ModelList = {
  provider: "anthropic",
  models: [
    { id: "opus", label: null },
    { id: "sonnet", label: null },
  ],
  source: "curated",
  checked_at: null,
  error: "",
};
const none: ModelList = { provider: "bedrock", models: [], source: "unknown", checked_at: null, error: "no list here" };
const tags: ModelList = { ...live, provider: "ollama", models: [{ id: "qwen3:latest", label: null }, { id: "llama3.3", label: null }] };

describe("a model is a choice where the provider has a list", () => {
  it("knows when there is a list to choose from", () => {
    expect(hasList(live)).toBe(true);
    expect(hasList(curated)).toBe(true);
    expect(hasList(none)).toBe(false);
    expect(hasList(null)).toBe(false);
    expect(hasList(undefined)).toBe(false);
  });

  it("offers the provider's default only where the provider has one", () => {
    expect(modelOptions(curated, "", true).map((o) => o.value)).toEqual(["", "opus", "sonnet"]);
    expect(modelOptions(curated, "", true)[0].label).toBe("default");
    // a provider that needs a model: nothing is chosen for the operator
    expect(modelOptions(live, "", false)[0]).toEqual({ value: "", label: "Choose a model" });
    expect(modelOptions(live, "alpha-1", false).map((o) => o.value)).toEqual(["alpha-1", "beta-2"]);
  });

  it("labels a model with its name and its id", () => {
    const options = modelOptions(live, "alpha-1", false);
    expect(options.map((o) => o.label)).toEqual(["alpha-1", "Beta Two (beta-2)"]);
  });

  it("keeps a saved model the list does not hold in sight, marked", () => {
    const options = modelOptions(curated, " Astra-123123 ", true);
    expect(options[1]).toEqual({ value: "Astra-123123", label: "Astra-123123 (not on the list)", missing: true });
    expect(options.filter((o) => o.missing)).toHaveLength(1);
    expect(modelOptions(curated, "opus", true).some((o) => o.missing)).toBe(false);
  });

  it("takes a local tag and the same name with :latest as one model", () => {
    expect(matchListed(tags, "qwen3")).toBe("qwen3:latest");
    expect(matchListed(tags, "qwen3:latest")).toBe("qwen3:latest");
    expect(matchListed(tags, "llama3.3:latest")).toBe("llama3.3");
    expect(matchListed(tags, "qwen3:4b")).toBeNull();
    expect(matchListed(tags, "")).toBeNull();
    expect(matchListed(none, "anything")).toBeNull();
    expect(modelOptions(tags, "qwen3", false).some((o) => o.missing)).toBe(false);
  });
});

describe("a model no list can confirm", () => {
  it("needs the operator's confirmation only when it is typed and there is no list", () => {
    expect(needsConfirm(none, "my-model")).toBe(true);
    expect(needsConfirm(none, "  ")).toBe(false);
    expect(needsConfirm(live, "my-model")).toBe(false); // the backend refuses that one: a confirmation does not help
    expect(needsConfirm(curated, "my-model")).toBe(false);
    expect(needsConfirm(null, "my-model")).toBe(false); // nothing is known yet
  });

  it("says where the choices come from", () => {
    expect(listNote(null, false)).toBe("");
    expect(listNote(null, true)).toBe("Reading the model list…");
    expect(listNote(curated, false)).toBe("A fixed list kept by CORVUS.");
    expect(listNote(live, false)).toMatch(/^2 models read from the provider at /);
    expect(listNote({ ...live, models: [live.models[0]], checked_at: "not a date" }, false)).toBe("1 model read from the provider.");
    expect(listNote(none, false)).toBe("No model list: no list here.");
    expect(listNote({ ...none, error: "" }, false)).toBe("No model list: the provider gave none.");
  });

  it("is badged beside the saved value, and a listed one is not", () => {
    expect(modelBadge("verified")).toBeNull();
    expect(modelBadge(undefined)).toBeNull();
    expect(modelBadge("unverified")).toEqual({ text: "unverified model", cls: "ask" });
    expect(modelBadge("not_offered")).toEqual({ text: "model not offered", cls: "deny" });
  });
});

describe("the model field as it is drawn", () => {
  const nothing = () => undefined;
  const draw = (over: Partial<Parameters<typeof ModelFieldView>[0]>) =>
    renderToStaticMarkup(
      createElement(ModelFieldView, {
        title: "Worker model",
        list: live,
        loading: false,
        manual: false,
        onManual: nothing,
        onRefresh: nothing,
        value: "beta-2",
        onChange: nothing,
        disabled: false,
        signedIn: true,
        allowDefault: false,
        placeholder: "Enter model id",
        suggested: ["old-1"],
        confirmed: false,
        onConfirm: nothing,
        askConfirm: false,
        ...over,
      }),
    );

  it("is a select with a refresh button where the provider gave a list", () => {
    const html = draw({});
    expect(html).toContain("<select");
    expect(html).not.toContain('type="text"');
    expect(html).toContain('<option value="beta-2" selected="">Beta Two (beta-2)</option>');
    expect(html).toContain("Refresh list");
    expect(html).toContain("Enter a model id manually");
    expect(html).not.toContain("old-1"); // unverified examples are not shown beside a real list
    expect(html).not.toContain("unverified model");
  });

  it("has no refresh for a fixed list, and shows a saved model the list does not hold", () => {
    const html = draw({ list: curated, value: "Astra-123123", allowDefault: true });
    expect(html).not.toContain("Refresh list");
    expect(html).toContain('<option value="Astra-123123" selected="">Astra-123123 (not on the list)</option>');
    expect(html).toContain('<option value="">default</option>');
  });

  it("is free text when the operator asks for it, with the way back", () => {
    const html = draw({ manual: true });
    expect(html).toContain('type="text"');
    expect(html).not.toContain("<select");
    expect(html).toContain("Choose from the list");
  });

  it("is free text with a confirmation where no list exists", () => {
    const html = draw({ list: none, value: "my-profile" });
    expect(html).toContain('type="text"');
    expect(html).toContain('type="checkbox"');
    expect(html).toContain("Save as an unverified model");
    expect(html).toContain("No model list: no list here.");
    expect(html).toContain("Examples, not verified:");
    expect(html).toContain("old-1");
    expect(html).not.toContain("Enter a model id manually");
    expect(draw({ list: none, value: "" })).not.toContain('type="checkbox"'); // nothing typed, nothing to confirm
  });

  it("asks for the confirmation when the backend did, even beside a list", () => {
    expect(draw({ askConfirm: true })).toContain("Save as an unverified model");
    expect(draw({ askConfirm: false })).not.toContain("Save as an unverified model");
  });

  it("draws what the provider sent as text, never as markup", () => {
    const hostile: ModelList = { ...live, models: [{ id: "x", label: "<img src=x onerror=1>" }], error: "" };
    const html = draw({ list: hostile, value: "x" });
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
  });

  it("is disabled as a whole while it may not be changed", () => {
    const html = draw({ disabled: true, signedIn: false, list: none, value: "my-profile" });
    expect(html.match(/disabled=""/g)?.length).toBeGreaterThanOrEqual(3);
  });
});
