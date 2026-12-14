import { useEffect, useState } from "react";
import { api, CoerceRecord, RelaySession, usePoll } from "./api";
import { describeRelayLive } from "./relaylive";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

// The scenarios, with the scenario-scoped option fields each one takes. Mirrors RelayStartSpec's
// per-scenario validation; the form shows only the options that belong to the chosen scenario.
// `responder` marks the three Responder modes: they have no relay target, the first field holds
// the targets instead (addresses or ranges, comma-separated).
type ScenarioRow = { value: string; label: string; adWrite?: boolean; opts: string[]; responder?: boolean };
const SCENARIOS: ScenarioRow[] = [
  { value: "smb_dump", label: "SMB → dump SAM hashes", opts: [] },
  { value: "smb_exec", label: "SMB → execute command", opts: ["command"] },
  { value: "ldap_rbcd", label: "LDAP → RBCD (AD write)", adWrite: true, opts: ["add_computer", "escalate_user"] },
  { value: "ldap_shadowcred", label: "LDAP → Shadow Credentials (AD write)", adWrite: true, opts: ["shadow_target"] },
  { value: "ldap_dump", label: "LDAP → dump domain info", opts: [] },
  { value: "adcs_esc8", label: "AD CS → ESC8 (mint cert)", opts: ["template"] },
  { value: "mssql_query", label: "MSSQL → run query", opts: ["query"] },
  { value: "sccm_policies", label: "SCCM MP → NAA creds (CRED-8)", opts: [] },
  { value: "sccm_dp", label: "SCCM DP → loot files (CRED-6)", opts: [] },
  { value: "responder_listen", label: "Responder → listen (answers nothing, passive)", opts: [], responder: true },
  { value: "responder_capture", label: "Responder → capture servers (no poisoning)", opts: [], responder: true },
  { value: "responder_poison", label: "Responder → poison name requests (targets only)", opts: ["names", "wpad"], responder: true },
];

const METHODS = ["All", "Petitpotam", "Printerbug", "DFSCoerce", "ShadowCoerce", "MSEven"];

const OPT_LABEL: Record<string, string> = {
  names: "names to answer, comma-separated (optional: every name when empty)",
  wpad: "WPAD rogue proxy: type ON to start it",
  command: "command to run on the target",
  add_computer: "computer account to add (e.g. EVIL$)",
  escalate_user: "existing account to grant delegation",
  shadow_target: "account to take over (user or computer$)",
  template: "AD CS template (optional)",
  query: "SQL query to run",
};

function statusBadge(status: string) {
  return <span className={`badge ${status}`}>{status.replace(/_/g, " ")}</span>;
}

function CoerceForm({
  session,
  act,
  refresh,
  signedIn,
}: {
  session: RelaySession;
  act: Act;
  refresh: () => void;
  signedIn: boolean;
}) {
  const [victim, setVictim] = useState("");
  const [method, setMethod] = useState("All");
  const [domain, setDomain] = useState("");
  const [username, setUsername] = useState("");
  const [credentialId, setCredentialId] = useState("");

  const fire = () =>
    act(async () => {
      await api(`/relay/${session.id}/coerce`, {
        victim: victim.trim(), method, domain: domain.trim(),
        username: username.trim(), credential_id: credentialId.trim(),
      });
      setVictim("");
      refresh();
    });

  const ready = victim.trim() && domain.trim() && username.trim() && credentialId.trim();
  return (
    <form
      className="coerce-form"
      onSubmit={(event) => {
        event.preventDefault();
        if (ready) void fire();
      }}
    >
      <strong>Coerce a victim → this listener</strong>
      <span className="muted">A separate gated act: the victim is re-checked against scope at fire time.</span>
      <input placeholder="victim IP (a DC / server)" value={victim} onChange={(e) => setVictim(e.target.value)} />
      <select value={method} onChange={(e) => setMethod(e.target.value)}>
        {METHODS.map((m) => (
          <option key={m}>{m}</option>
        ))}
      </select>
      <input placeholder="domain (corp.example)" value={domain} onChange={(e) => setDomain(e.target.value)} />
      <input placeholder="trigger username" value={username} onChange={(e) => setUsername(e.target.value)} />
      <input placeholder="depot credential id" value={credentialId} onChange={(e) => setCredentialId(e.target.value)} />
      <button disabled={!signedIn || !ready}>Fire coercion</button>
    </form>
  );
}

function CoerceRow({ c }: { c: CoerceRecord }) {
  return (
    <li className={`step ${c.status}`}>
      <div className="step-head">
        {statusBadge(c.status)}
        <strong>{c.victim}</strong>
        <span className="muted">
          {c.method}
          {c.fired_at && ` · ${new Date(c.fired_at).toLocaleTimeString()}`}
        </span>
      </div>
      {c.note && <span className="muted">{c.note}</span>}
    </li>
  );
}

function SessionCard({
  session,
  act,
  refresh,
  signedIn,
}: {
  session: RelaySession;
  act: Act;
  refresh: () => void;
  signedIn: boolean;
}) {
  const [polled, setPolled] = useState<RelaySession | null>(null);
  const [pollError, setPollError] = useState<string | null>(null);

  // Ask the runner for live status while this tab is open and the session is listening.
  // Polling stops automatically when the tab unmounts or the session leaves "listening".
  useEffect(() => {
    if (session.status !== "listening") {
      setPolled(null);
      setPollError(null);
      return;
    }
    let alive = true;
    const probe = async () => {
      try {
        const next = await api<RelaySession>(`/relay/${session.id}`);
        if (!alive) return;
        setPolled(next);
        setPollError(null);
        if (next.status !== "listening") {
          refresh();
        }
      } catch (err) {
        if (alive) setPollError((err as Error).message);
      }
    };
    void probe();
    const timer = setInterval(() => void probe(), 3000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [session.id, session.status, refresh]);

  const active = session.status === "listening" && polled?.id === session.id ? polled : session;
  const view = describeRelayLive(active, { polled: polled?.id === session.id, pollError });

  const adWrite = SCENARIOS.find((s) => s.value === active.scenario)?.adWrite;
  const act1 = (what: "approve" | "stop") =>
    act(async () => {
      await api(`/relay/${active.id}/${what}`, {});
      refresh();
    });

  const listenerBadgeClass =
    view.listenerState === "died"
      ? "failed"
      : view.listenerState === "up"
        ? "listening"
        : view.listenerState === "unreachable"
          ? "ask"
          : "";

  return (
    <article className="card">
      <div className="card-head">
        {statusBadge(active.status)}
        <h3>
          {SCENARIOS.find((s) => s.value === active.scenario)?.label ?? active.scenario}
          {adWrite && <span className="badge ask" title="This scenario modifies Active Directory"> AD write</span>}
        </h3>
        <span className="muted">
          {active.id} · → {active.requested_target} · listener {active.listener_ip} · by {active.requested_by}
          {active.decided_by && ` · ${active.decided_by}`} · {new Date(active.created).toLocaleString()}
        </span>
      </div>

      {view.show && (
        <div
          className={`relay-live${view.listenerState === "died" ? " died" : view.landed ? " landed" : ""}`}
        >
          {view.listenerLabel &&
            (listenerBadgeClass ? (
              <span className={`badge ${listenerBadgeClass}`}>{view.listenerLabel}</span>
            ) : (
              <span className="muted">{view.listenerLabel}</span>
            ))}

          {view.landed && <span className="badge landed">{view.landedLabel}</span>}
          {view.landedItems.map((label) => (
            <span key={label} className="badge allow">
              {label}
            </span>
          ))}
          {view.note && <span className="muted">{view.note}</span>}
          {pollError && <span className="error-text">live check failed: {pollError}</span>}
        </div>
      )}

      {active.note && <p className={view.warn ? "error-text" : "note"}>{active.note}</p>}

      {SCENARIOS.find((s) => s.value === active.scenario)?.responder && active.resolver && (
        <p className="note">
          {active.status === "listening" ? "Heard so far" : "Heard"}:{" "}
          {Number(active.resolver.requests ?? 0)} name request(s) from {Number(active.resolver.asking_hosts ?? 0)} host(s)
          {active.scenario === "responder_poison" && `, ${Number(active.resolver.answered ?? 0)} answered`}
          {`, ${Number(active.resolver.captures ?? 0)} authentication(s) captured`}
          {Array.isArray(active.resolver.names) && active.resolver.names.length > 0 && (
            <>
              {" · most asked for: "}
              {active.resolver.names
                .slice(0, 8)
                .map((entry) => (Array.isArray(entry) ? `${entry[0]} (${entry[1]})` : String(entry)))
                .join(", ")}
            </>
          )}
          . Names are text hosts printed on the network. Captures reach the depot at the stop.
        </p>
      )}

      {active.status === "pending_approval" && (
        <div className="decide">
          <button className="approve" disabled={!signedIn} onClick={() => act1("approve")}>
            Approve &amp; start listener
          </button>
          <span className="muted">
            {active.scenario === "responder_listen"
              ? "Passive: it answers nothing. It stays up until it is stopped."
              : "Intrusive. Bringing the listener up draws one from the mandate's plan budget."}
          </span>
        </div>
      )}

      {active.status === "listening" && (
        <>
          <CoerceForm session={active} act={act} refresh={refresh} signedIn={signedIn} />
          <div className="decide">
            <button disabled={!signedIn} onClick={() => act1("stop")}>Stop &amp; collect loot</button>
            <span className="muted">
              An idle listener keeps catching auth — stop it when done. Each coercion also draws one from the mandate
              budget.
            </span>
          </div>
        </>
      )}

      {active.status === "failed" && view.canStop && (
        <div className="decide">
          <button onClick={() => act1("stop")}>Stop &amp; collect loot</button>
          <span className="muted">
            The listener ended on the runner; stopping still collects whatever it wrote before exiting.
          </span>
        </div>
      )}

      {view.execOutput && (
        <div className="target-output-box">
          <div className="muted">Command output (target text — bounded sample)</div>
          <pre className="target-output">{view.execOutput}</pre>
        </div>
      )}

      {active.coercions.length > 0 && (
        <>
          <h4 className="muted">Coercions</h4>
          <ol className="steps">
            {active.coercions.map((c) => (
              <CoerceRow key={c.id} c={c} />
            ))}
          </ol>
        </>
      )}

      {active.loot.length > 0 && (
        <div className="table-wrap">
          <table className="scope">
            <tbody>
              <tr>
                <th>Loot → depot</th>
                <td>
                  {active.loot.map((l, i) => (
                    <span key={i} className="muted">
                      {i > 0 && " · "}
                      {l.kind}
                      {l.account && ` (${l.account})`}
                      {l.loot_id && ` [${l.loot_id}]`}
                    </span>
                  ))}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      )}

      {active.changes.length > 0 && (
        <div className="table-wrap">
          <table className="scope">
            <tbody>
              {active.changes.map((ch, i) => (
                <tr key={i}>
                  <th>{ch.reverted ? "AD write (reverted)" : "AD write — revert"}</th>
                  <td>
                    <span className={`badge ${ch.reverted ? "allow" : "ask"}`}>{ch.kind}</span> {ch.object}
                    {ch.value && ` → ${ch.value}`}
                    {ch.revert_hint && <div className="muted">{ch.revert_hint}</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </article>
  );
}

export function RelayTab({ act, signedIn }: { act: Act; signedIn: boolean }) {
  const { data, refresh } = usePoll<{ sessions: RelaySession[] }>("/relays", 1500);
  const [scenario, setScenario] = useState("smb_dump");
  const [relayTarget, setRelayTarget] = useState("");
  const [listenerIp, setListenerIp] = useState("");
  const [opts, setOpts] = useState<Record<string, string>>({});

  const current = SCENARIOS.find((s) => s.value === scenario)!;
  const setOpt = (name: string, value: string) => setOpts((prev) => ({ ...prev, [name]: value }));

  const create = () =>
    act(async () => {
      const list = (text: string) =>
        text
          .split(",")
          .map((item) => item.trim())
          .filter(Boolean);
      const body: Record<string, unknown> = {
        scenario,
        listener_ip: listenerIp.trim(),
      };
      if (current.responder) {
        body.targets = list(relayTarget); // a Responder session has no relay target: it has targets
      } else {
        body.relay_target = relayTarget.trim();
      }
      for (const name of current.opts) {
        const value = opts[name]?.trim();
        if (!value) continue;
        if (name === "names") body.names = list(value);
        else if (name === "wpad") body.wpad = !/^(off|no|false|0)$/i.test(value);
        else body[name] = value;
      }
      await api("/relay", body);
      setRelayTarget("");
      setOpts({});
      void refresh();
    });

  const sessions = data?.sessions ?? [];
  return (
    <div className="plans">
      {!signedIn && (
        <div className="banner warn static">Read-only. Log in with the operator passphrase to start or drive relays.</div>
      )}
      <form
        className="card new-plan"
        onSubmit={(event) => {
          event.preventDefault();
          if (relayTarget.trim() && listenerIp.trim()) void create();
        }}
      >
        <strong>New relay listener</strong>
        <span className="muted">
          Intrusive: a persistent listener that captures a coerced victim's auth and acts as it. Gated like DCSync; an
          AD-write scenario leaves state the harness records so you can revert it. For SCCM site takeover, point a
          generic scenario at the site system: MSSQL at the site DB (TAKEOVER-1), SMB there or at the SMS provider
          (TAKEOVER-2/6), or the LDAP scenarios at the DC (TAKEOVER-8).
        </span>
        <select value={scenario} onChange={(event) => setScenario(event.target.value)}>
          {SCENARIOS.map((s) => (
            <option key={s.value} value={s.value}>
              {s.label}
            </option>
          ))}
        </select>
        <input
          placeholder={
            current.responder
              ? current.value === "responder_poison"
                ? "targets to answer: addresses or ranges, comma-separated"
                : "targets watched: addresses or ranges, comma-separated"
              : "relay target (host we relay TO)"
          }
          value={relayTarget}
          onChange={(e) => setRelayTarget(e.target.value)}
        />
        <input placeholder="listener IP (victim is coerced here)" value={listenerIp} onChange={(e) => setListenerIp(e.target.value)} />
        {current.opts.map((name) => (
          <input
            key={name}
            placeholder={OPT_LABEL[name] ?? name}
            value={opts[name] ?? ""}
            onChange={(e) => setOpt(name, e.target.value)}
          />
        ))}
        <button disabled={!signedIn || !relayTarget.trim() || !listenerIp.trim()}>Propose listener</button>
      </form>

      {sessions.length === 0 && (
        <div className="empty">No relay sessions. Start a listener above, or ask the assistant to set one up.</div>
      )}
      {sessions.map((session) => (
        <SessionCard key={session.id} session={session} act={act} refresh={refresh} signedIn={signedIn} />
      ))}
    </div>
  );
}
