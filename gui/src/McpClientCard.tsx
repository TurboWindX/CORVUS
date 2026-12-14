import { useEffect, useState } from "react";
import { api, usePoll } from "./api";
import { mcpConfig, McpTokenState, mcpUrl, requiredLine, tokenLine } from "./mcpClient";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

/** The card as it is drawn. `fresh` is a token made a moment ago: the one time it is shown. */
export function McpClientView({
  state,
  fresh,
  origin,
  signedIn,
  onMake,
  onRevoke,
  onDone,
}: {
  state: McpTokenState | null;
  fresh: string | null;
  origin: string;
  signedIn: boolean;
  onMake: () => void;
  onRevoke: () => void;
  onDone: () => void;
}) {
  return (
    <section className="card mcp-client-card">
      <div className="card-head">
        <h3>Your own MCP client</h3>
      </div>
      <div className="muted">
        An editor or a second assistant of yours can use the CORVUS tools at <code>{mcpUrl(origin)}</code>. It proposes,
        as Raven does; nothing runs without your approval. Give it the token made here. Raven and the workers have
        their own and do not use this one.
      </div>
      {!signedIn ? (
        <div className="muted">Sign in to make or revoke the token.</div>
      ) : state === null ? (
        <div className="muted">Reading the token's state...</div>
      ) : (
        <>
          <div>
            {tokenLine(state)} <span className="muted">{requiredLine(state)}</span>
          </div>
          {fresh && (
            <div className="banner warn static">
              <div>
                <strong>Copy the token now.</strong> It is not kept in a form that can be shown again.
              </div>
              <pre>{mcpConfig(origin, fresh)}</pre>
              <div className="config-actions">
                <button type="button" onClick={() => void navigator.clipboard.writeText(fresh)}>
                  Copy token
                </button>
                <button type="button" onClick={() => void navigator.clipboard.writeText(mcpConfig(origin, fresh))}>
                  Copy config
                </button>
                <button type="button" className="ghost-btn" onClick={onDone}>
                  Done
                </button>
              </div>
            </div>
          )}
          <div className="config-actions">
            <button type="button" onClick={onMake}>
              {state.set ? "Replace token" : "Make a token"}
            </button>
            {state.set && (
              <button type="button" className="ghost-btn" onClick={onRevoke}>
                Revoke
              </button>
            )}
            {state.set && <span className="muted">Replacing it ends the one in use at once.</span>}
          </div>
        </>
      )}
    </section>
  );
}

export function McpClientCard({ act, signedIn }: { act: Act; signedIn: boolean }) {
  const poll = usePoll<McpTokenState>("/mcp-token", 5000, signedIn);
  const [fresh, setFresh] = useState<string | null>(null);

  // a token on the screen does not outlive the session that made it
  useEffect(() => {
    if (!signedIn) setFresh(null);
  }, [signedIn]);

  const make = () =>
    act(async () => {
      const made = await api<McpTokenState>("/mcp-token", {});
      setFresh(made.token ?? null);
      await poll.refresh();
    });
  const revoke = () =>
    act(async () => {
      await api<McpTokenState>("/mcp-token/revoke", {});
      setFresh(null);
      await poll.refresh();
    });

  return (
    <McpClientView
      state={signedIn ? poll.data : null}
      fresh={fresh}
      origin={window.location.origin}
      signedIn={signedIn}
      onMake={() => void make()}
      onRevoke={() => void revoke()}
      onDone={() => setFresh(null)}
    />
  );
}
