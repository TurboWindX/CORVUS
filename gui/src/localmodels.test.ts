import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { HostModelsView, KeepAliveField } from "./HostModels";
import { HostLLMState, hostLine, keepAliveLabel, keepAliveOptions, parsePorts, sourceLine } from "./localModels";

const closed: HostLLMState = {
  available: true,
  reason: "",
  allowed: false,
  ports: [1234, 8000, 11434],
  addresses: [],
  source: "environment",
  locked: true,
  problem: "",
};
const open: HostLLMState = { ...closed, allowed: true, ports: [1234, 11434], addresses: ["192.168.65.254"], source: "operator" };
const nothing = () => {};

function draw(state: HostLLMState | null, draft: string, signedIn = true): string {
  return renderToStaticMarkup(
    createElement(HostModelsView, { state, signedIn, draft, onDraft: nothing, onSet: nothing, onReset: nothing }),
  );
}

describe("ports of this machine", () => {
  it("reads what is typed, in order and once each", () => {
    expect(parsePorts("11434, 1234 11434")).toEqual({ ports: [1234, 11434], error: "" });
    expect(parsePorts("")).toEqual({ ports: [], error: "" });
    expect(parsePorts(" 8000;1234 ")).toEqual({ ports: [1234, 8000], error: "" });
  });

  it("refuses what core would refuse", () => {
    expect(parsePorts("22").error).toBe("Port 22 is outside 1024-65535.");
    expect(parsePorts("70000").error).toBe("Port 70000 is outside 1024-65535.");
    expect(parsePorts("ollama").error).toBe('"ollama" is not a port.');
    expect(parsePorts("11434-11440").error).toContain("is not a port");
    expect(parsePorts("2000 2001 2002 2003 2004 2005 2006 2007 2008").error).toBe("At most 8 ports.");
  });

  it("says what the assistant can reach", () => {
    expect(hostLine(closed)).toBe("Closed: the assistant cannot reach this machine.");
    expect(hostLine(open)).toBe("Open: the assistant reaches this machine (192.168.65.254) on ports 1234, 11434.");
    expect(hostLine({ ...open, addresses: [] })).toContain("nothing is reachable");
    expect(hostLine({ ...open, locked: false, problem: "nft failed" })).toContain("not in place: nft failed");
    expect(hostLine({ ...closed, available: false })).toBe("This stack cannot change it from here.");
    expect(sourceLine(closed)).toContain("environment variables decide");
    expect(sourceLine(open)).toBe("");
  });

  it("requires an operator choice and a preview before offering a reset", () => {
    const environment = { allow: false, ports: [8000] };
    expect(draw({ ...open, environment }, "")).toContain("Restore environment defaults");
    expect(draw({ ...closed, environment }, "")).not.toContain("Restore environment defaults");
    expect(draw({ ...open, environment }, "", false)).not.toContain("Restore environment defaults");
    expect(draw(open, "")).not.toContain("Restore environment defaults");
    expect(draw({ ...closed, source: "invalid" }, "")).toContain("Save closed");
    expect(draw({ ...closed, locked: false }, "")).toContain("unconfirmed");
  });

  it("offers to open when closed, and to change or close when open", () => {
    const shut = draw(closed, "11434");
    expect(shut).toContain(">Open<");
    expect(shut).not.toContain(">Close<");
    expect(shut).toContain("closed");
    const opened = draw(open, "1234, 11434");
    expect(opened).toContain(">Close<");
    expect(opened).toMatch(/<button type="button" disabled="">Change ports<\/button>/);
    expect(draw(open, "1234")).toMatch(/<button type="button">Change ports<\/button>/);
  });

  it("does not offer to open ports it cannot read, or none", () => {
    expect(draw(closed, "22")).toMatch(/<button type="button" disabled="">Open<\/button>/);
    expect(draw(closed, "")).toMatch(/<button type="button" disabled="">Open<\/button>/);
    expect(draw(closed, "22")).toContain("Port 22 is outside 1024-65535.");
  });

  it("says so when the stack has no control for it, or nobody is signed in", () => {
    const old = draw({ ...closed, available: false, reason: "assistant-gate control socket is not configured" }, "");
    expect(old).toContain("docker compose up --build -d");
    expect(old).not.toContain("<input");
    const out = draw(null, "", false);
    expect(out).toContain("Sign in to open or close it.");
    expect(out).not.toContain("<button");
  });
});

describe("how long a local model stays loaded", () => {
  it("names a time shortly", () => {
    expect([300, 1800, 7200, 86400, 90, 45].map(keepAliveLabel)).toEqual(["5 min", "30 min", "2 h", "1 d", "90 s", "45 s"]);
  });

  it("offers the engine's own, the presets, and a present value that is none of them", () => {
    expect(keepAliveOptions(null).map((o) => o.value)).toEqual(["", "300", "1800", "7200", "28800", "86400"]);
    expect(keepAliveOptions(600).map((o) => o.label)).toEqual([
      "Engine's own setting", "5 min", "10 min", "30 min", "2 h", "8 h", "1 d",
    ]);
  });

  it("is shown for a bundled engine only, with the present value chosen", () => {
    const field = (seconds: number | null, applies_to: string, signedIn = true) =>
      renderToStaticMarkup(
        createElement(KeepAliveField, {
          keepAlive: { seconds, min_seconds: 60, max_seconds: 604800, applies_to },
          signedIn,
          onSet: nothing,
        }),
      );
    expect(field(1800, "")).toBe("");
    expect(renderToStaticMarkup(createElement(KeepAliveField, { keepAlive: undefined, signedIn: true, onSet: nothing }))).toBe("");
    expect(field(1800, "bundled")).toContain('<option value="1800" selected="">30 min</option>');
    expect(field(null, "bundled")).toContain('<option value="" selected="">Engine&#x27;s own setting</option>');
    expect(field(null, "bundled", false)).toContain("disabled");
  });
});
