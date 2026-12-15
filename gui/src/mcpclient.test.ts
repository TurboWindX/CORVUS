import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { McpClientView } from "./McpClientCard";
import { mcpConfig, McpTokenState, mcpUrl, requiredLine, tokenLine } from "./mcpClient";

const none: McpTokenState = { set: false, created_at: null, ends_with: null, required: true };
const held: McpTokenState = { set: true, created_at: "2026-12-14T15:02:11+00:00", ends_with: "x9Qk", required: true };
const nothing = () => {};

function draw(state: McpTokenState | null, fresh: string | null, signedIn = true): string {
  return renderToStaticMarkup(
    createElement(McpClientView, {
      state,
      fresh,
      origin: "http://127.0.0.1:8787",
      signedIn,
      onMake: nothing,
      onRevoke: nothing,
      onDone: nothing,
    }),
  );
}

describe("the operator's MCP client token", () => {
  it("names the endpoint of the core the page came from", () => {
    expect(mcpUrl("http://127.0.0.1:8787")).toBe("http://127.0.0.1:8787/mcp");
    expect(mcpUrl("https://corvus.corp.example/")).toBe("https://corvus.corp.example/mcp");
  });

  it("writes a config a client can read, with the token as a bearer", () => {
    expect(JSON.parse(mcpConfig("http://127.0.0.1:8787", "corvus_mcp_abc"))).toEqual({
      mcpServers: {
        corvus: { type: "http", url: "http://127.0.0.1:8787/mcp", headers: { Authorization: "Bearer corvus_mcp_abc" } },
      },
    });
  });

  it("says which token there is by its end, never the token", () => {
    expect(tokenLine(none)).toBe("No token has been made.");
    expect(tokenLine(held)).toBe("A token ending in x9Qk, made 2026-12-14 15:02:11 UTC.");
    expect(tokenLine({ ...held, created_at: null })).toBe("A token ending in x9Qk.");
  });

  it("shows the authentication requirement even before issuing a client token", () => {
    expect(requiredLine(held)).toBe("Every MCP request requires a valid token.");
    expect(draw(none, null)).toContain(requiredLine(held));
    expect(requiredLine({ ...none, required: false })).toContain("allows anonymous MCP requests");
  });

  it("offers to make a token when there is none, and to replace or revoke the one there is", () => {
    const empty = draw(none, null);
    expect(empty).toContain("Make a token");
    expect(empty).not.toContain("Revoke");
    const kept = draw(held, null);
    expect(kept).toContain("Replace token");
    expect(kept).toContain("Revoke");
    expect(kept).not.toContain("Copy token");
  });

  it("shows a token only when it was just made, with the config to paste", () => {
    const shown = draw(held, "corvus_mcp_just-made");
    expect(shown).toContain("Copy the token now.");
    expect(shown).toContain("Bearer corvus_mcp_just-made");
    expect(draw(held, null)).not.toContain("corvus_mcp_");
  });

  it("offers nothing to somebody who is not signed in", () => {
    const out = draw(null, null, false);
    expect(out).toContain("Sign in to make or revoke the token.");
    expect(out).not.toContain("<button");
  });
});
