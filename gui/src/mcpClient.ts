/**
 * The token of an MCP client of the operator's own (an editor, a second assistant): what core says
 * of it, and the text the card shows. Pure, so that the wording is tested without a browser.
 */

export interface McpTokenState {
  set: boolean;
  created_at: string | null;
  /** The token's last four characters, to tell it by. */
  ends_with: string | null;
  /** Whether a call with no token is refused at this moment. */
  required: boolean;
  /** The token itself: only in the answer that made it. */
  token?: string;
}

/** The address such a client connects to: the MCP endpoint of the core this page came from. */
export function mcpUrl(origin: string): string {
  return `${origin.replace(/\/+$/, "")}/mcp`;
}

/** The entry for a client that reads a `.mcp.json`. */
export function mcpConfig(origin: string, token: string): string {
  return JSON.stringify(
    { mcpServers: { corvus: { type: "http", url: mcpUrl(origin), headers: { Authorization: `Bearer ${token}` } } } },
    null,
    2,
  );
}

/** One line on the token there is, or that there is none. */
export function tokenLine(state: McpTokenState): string {
  if (!state.set) return "No token has been made.";
  const made = state.created_at ? `, made ${state.created_at.replace("T", " ").replace(/(\+00:00|Z)$/, " UTC")}` : "";
  return `A token ending in ${state.ends_with ?? "????"}${made}.`;
}

/** What a client with no token meets right now. */
export function requiredLine(state: McpTokenState): string {
  return state.required
    ? "A call with no token is refused right now."
    : "A call with no token is answered right now, and refused whenever workers are running.";
}
