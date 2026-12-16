import { useState } from "react";
import { api, Engagement, NetworkInfo, PivotSession, UplinkFence, usePoll } from "./api";

function reportAge(seconds: number): string {
  if (seconds < 90) return "just now";
  if (seconds < 5400) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)} h ago`;
  return `${Math.round(seconds / 86400)} days ago`;
}

// Shown only by a core inside the vendor-VPN VM. The fence is rules on the host's virtual switch:
// what is here is what the host said of them, with its age, and nothing in the VM checked it.
function UplinkFenceCard({ fence }: { fence: UplinkFence }) {
  let tone = "deny";
  let line: string;
  if (!fence.reported) {
    line =
      fence.reason === "none"
        ? "No report since this VM started: the uplink may be open."
        : "A report is there and cannot be read: the uplink may be open.";
  } else if (fence.state === "fenced") {
    tone = "allow";
    line = `On: the uplink carries ${fence.gateways.join(", ")}${fence.dhcp ? " and the VM's DHCP lease" : ""}, nothing else.`;
  } else if (fence.state === "open") {
    line = "Off: the uplink is open. If the VPN drops, traffic can fall back to the host's internet connection.";
  } else {
    line = "Rules that are not the fence's are on the uplink: take it as open.";
  }
  return (
    <section className="card">
      <div className="card-head">
        <h3>Uplink fence (on the host)</h3>
        <span className="muted">reported by the host · not verified from inside this VM</span>
      </div>
      <p>
        <span className={`dot ${tone}`} /> {line}
      </p>
      <p className="muted">
        {fence.reported ? `Reported ${reportAge(fence.age_s)} (${fence.written_at}). ` : ""}
        This VM carries a VPN client the egress lock cannot see; the fence is set and read on the host, as
        administrator: <code>.\vantage.ps1 fence &lt;gateway address&gt;</code>, <code>.\vantage.ps1 status</code>.
      </p>
    </section>
  );
}

function List({ title, items, tone, empty }: { title: string; items: string[]; tone: string; empty: string }) {
  return (
    <div className="overlay-col">
      <h4>{title}</h4>
      {items.length === 0 ? (
        <p className="muted">{empty}</p>
      ) : (
        <ul>
          {items.map((item) => (
            <li key={item}>
              <span className={`dot ${tone}`} /> {item}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} kB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

type NetworkView = "egress" | "pivots" | "diagnostics";

export function NetworkTab({
  scope,
  act,
  signedIn,
}: {
  scope?: Engagement["scope"];
  act?: (fn: () => Promise<unknown>) => Promise<void>;
  signedIn?: boolean;
}) {
  const [view, setView] = useState<NetworkView>("egress");
  const { data, error } = usePoll<NetworkInfo>("/network", 4000);
  const pivotsPoll = usePoll<{ pivots: PivotSession[] }>("/pivots", 3000);
  const [agentAddr, setAgentAddr] = useState("");
  const [cidrsText, setCidrsText] = useState("");
  const [listenPort, setListenPort] = useState("443");
  const [agentPath, setAgentPath] = useState("");
  const [reconnect, setReconnect] = useState(false);
  const [transport, setTransport] = useState<"ligolo" | "ssh">("ligolo");
  const [sshUser, setSshUser] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [credentialId, setCredentialId] = useState("");
  const [viaPivot, setViaPivot] = useState("");
  // per pivot id: the host key fingerprint the operator confirmed for it (an SSH pivot is pinned to it)
  const [confirmed, setConfirmed] = useState<Record<string, string>>({});
  // ... and the certificate fingerprint its agent printed where it started (a ligolo agent on a
  // hop past the first: the proxy calls it, and takes it for that and nothing else)
  const [agentPrints, setAgentPrints] = useState<Record<string, string>>({});
  const isSsh = transport === "ssh";

  if (error && !data) return <div className="banner error">{error}</div>;
  if (!data) return <div className="empty">Loading…</div>;
  const vantage = data.vantage;

  const lock = vantage.egress;
  const sealed = !data.egress.problem;
  const pivots = pivotsPoll.data?.pivots ?? [];
  const livePivots = pivots.filter((p) => p.status === "active");
  const pendingPivots = pivots.filter((p) => p.status === "pending_approval" || p.status === "waiting_agent");

  const proposePivot = () => {
    if (!act) return;
    const cidrs = cidrsText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    void act(async () => {
      await api("/pivots", {
        agent_addr: agentAddr.trim(),
        cidrs,
        listen_port: Number(listenPort) || 443,
        reconnect,
        agent_path: agentPath.trim(),
        via_pivot: viaPivot,
        ...(isSsh
          ? {
              transport: "ssh",
              ssh_user: sshUser.trim(),
              ssh_port: Number(sshPort) || 22,
              credential_id: credentialId.trim(),
            }
          : {}),
      });
      setAgentAddr("");
      setCidrsText("");
      setAgentPath("");
      setSshUser("");
      setCredentialId("");
      setViaPivot("");
      await pivotsPoll.refresh();
    });
  };

  return (
    <div className="network tab-page">
      {error && <div className="banner error">{error}</div>}
      <div className="tab-subnav">
        <div className="seg-group" role="tablist" aria-label="Network sections">
          <button
            type="button"
            role="tab"
            aria-selected={view === "egress"}
            className={view === "egress" ? "active" : ""}
            onClick={() => setView("egress")}
          >
            Egress &amp; Reachability
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === "pivots"}
            className={view === "pivots" ? "active" : ""}
            onClick={() => setView("pivots")}
          >
            Pivots (Perches)
            {pivots.length > 0 && <span className="tab-count">{pivots.length}</span>}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === "diagnostics"}
            className={view === "diagnostics" ? "active" : ""}
            onClick={() => setView("diagnostics")}
          >
            Diagnostics
          </button>
        </div>

        <div className="tab-subnav-meta">
          <span className={`badge ${sealed ? "allow" : "deny"}`}>
            {sealed ? `egress sealed · ${lock?.interface || data.egress.adapter || "ok"}` : "egress problem"}
          </span>
          {livePivots.length > 0 && (
            <button type="button" className="badge allow" onClick={() => setView("pivots")}>
              {livePivots.length} pivot{livePivots.length === 1 ? "" : "s"} active
            </button>
          )}
          {pendingPivots.length > 0 && (
            <button type="button" className="badge ask" onClick={() => setView("pivots")}>
              {pendingPivots.length} pending
            </button>
          )}
        </div>
      </div>

      {/* EGRESS & REACHABILITY */}
      <div className="tab-section-stack" hidden={view !== "egress"}>
        <section className={`card egress ${sealed ? "sealed" : "open"}`}>
          <h3>
            <span className={`dot ${sealed ? "allow" : "deny"}`} /> Egress lock
          </h3>
          {sealed ? (
            <p>
              Tool traffic can leave through <strong>{lock?.interface}</strong> only
              {lock?.addresses?.length ? ` (${lock.addresses.join(", ")})` : ""}. Everything else is dropped by the
              runner's firewall, and nothing is sent if this adapter goes away.
            </p>
          ) : (
            <p className="error-text">Nothing can be sent. {data.egress.problem}</p>
          )}
          <table>
            <tbody>
              <tr>
                <th>Adapter named in scope.yaml</th>
                <td>{data.egress.adapter ?? "none (egress.adapter is not set)"}</td>
              </tr>
              <tr>
                <th>Firewall</th>
                <td>
                  {lock?.locked ? "in place, default drop" : "NOT in place"}
                  {lock?.checked && <span className="muted"> · checked {new Date(lock.checked).toLocaleTimeString()}</span>}
                </td>
              </tr>
              <tr>
                <th>Packets stopped</th>
                <td>
                  {lock?.blocked_packets ?? "—"}
                  {!!lock?.blocked_packets && (
                    <span className="muted"> · something tried to leave another way and was dropped</span>
                  )}
                </td>
              </tr>
            </tbody>
          </table>
          {!!lock?.chain?.length && (
            <>
              <h4>
                VPN chain <span className="muted">this machine → {lock.chain.map((hop) => hop.name).join(" → ")} → targets</span>
              </h4>
              <table className="chain">
                <thead>
                  <tr>
                    <th>Hop</th>
                    <th>Adapter</th>
                    <th>State</th>
                    <th>Connects to</th>
                    <th>Carried by</th>
                    <th>Our address</th>
                    <th>Received / sent</th>
                  </tr>
                </thead>
                <tbody>
                  {lock.chain.map((hop, index) => (
                    <tr key={hop.name} title={hop.log.join(String.fromCharCode(10))}>
                      <td>
                        <strong>{hop.name}</strong> <span className="muted">{hop.type}</span>
                      </td>
                      <td>{hop.adapter}</td>
                      <td>
                        <span className={`dot ${hop.state === "connected" ? "allow" : hop.state === "failed" ? "deny" : "ask"}`} />{" "}
                        {hop.state}
                        {hop.problem && <div className="error-text">{hop.problem}</div>}
                        {hop.restarts > 0 && <span className="muted"> · restarted {hop.restarts}×</span>}
                      </td>
                      <td>{hop.remotes.join(", ") || "—"}</td>
                      <td>{index === 0 ? "plain network, to this server only" : `${lock.chain![index - 1].adapter} only`}</td>
                      <td>{hop.addresses.filter((a) => !a.startsWith("fe80")).join(", ") || "—"}</td>
                      <td>
                        {hop.rx_bytes == null ? "—" : `${bytes(hop.rx_bytes)} / ${bytes(hop.tx_bytes ?? 0)}`}
                        {hop.state === "connected" && hop.rx_bytes === 0 && (
                          <div className="error-text">nothing received: tunnel is up but carries no answers</div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {lock.chain.some((hop) => hop.removed_from_profile.length > 0) && (
                <p className="muted">
                  Left out of the profiles before use:{" "}
                  {lock.chain
                    .filter((hop) => hop.removed_from_profile.length)
                    .map((hop) => `${hop.name}: ${hop.removed_from_profile.join(", ")}`)
                    .join(" · ")}
                </p>
              )}
            </>
          )}
        </section>

        <section className="card">
          <h3>Scope against reachability</h3>
          <div className="overlay">
            <List title="In scope, reachable" items={data.overlay.in_scope_reachable} tone="allow" empty="None." />
            <List
              title="In scope, no route"
              items={data.overlay.in_scope_no_route}
              tone="ask"
              empty="None. Every in-scope range has a route."
            />
            <List
              title="Reachable, not in scope"
              items={data.overlay.reachable_not_in_scope}
              tone="deny"
              empty="None. Nothing routed lies outside scope."
            />
          </div>
          {data.default_route && (
            <p className="note">
              {sealed
                ? `The runner has a default route. Routes are not the fence: the egress lock drops whatever does not leave through ${lock?.interface}, and scope decides what may be targeted.`
                : "The runner has a default route. Nothing can be sent while the egress lock reports a problem."}
            </p>
          )}
        </section>

        <section className="card">
          <h3>Nest (primary vantage)</h3>
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>State</th>
                <th>Tools</th>
                <th>Jobs</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>
                  Nest <span className="muted">({vantage.id})</span>
                </td>
                <td>{vantage.kind}</td>
                <td>
                  <span className={`dot ${vantage.reachable ? "allow" : "deny"}`} />{" "}
                  {vantage.reachable ? "reachable" : `unreachable: ${vantage.error ?? ""}`}
                </td>
                <td>{Object.values(vantage.tools ?? {}).join(", ") || "—"}</td>
                <td>{vantage.running_jobs ?? 0}</td>
              </tr>
            </tbody>
          </table>
        </section>

        {data.uplink_fence && <UplinkFenceCard fence={data.uplink_fence} />}
      </div>

      {/* PIVOTS (PERCHES) */}
      <div className="tab-section-stack" hidden={view !== "pivots"}>
        <section className="card">
          <div className="card-head">
            <h3>Perches — governed pivots (TUN in the gate)</h3>
            <span className="muted">
              operator-only · nothing privileged in the gate or the runner · CIDR-locked nftables
            </span>
          </div>
          {pivots.length === 0 ? (
            <p className="muted">
              No perches (pivot sessions) yet. Propose one below (or from chat) once you hold a jump host to route an
              isolated in-scope subnet through <code>pivot0</code>.
            </p>
          ) : (
            pivots.map((p) => {
              const tone =
                p.status === "active"
                  ? "allow"
                  : p.status === "waiting_agent" || p.status === "pending_approval"
                    ? "ask"
                    : "deny";
              return (
                <div key={p.id} className="card" style={{ marginTop: "0.75rem" }}>
                  <div className="card-head">
                    <span className={`dot ${tone}`} />
                    <strong>
                      {p.interface || "pivot"} via {p.agent_addr}
                    </strong>
                    <span className="badge kind">{p.status.replace(/_/g, " ")}</span>
                    <span className="muted">
                      {p.id} ·{" "}
                      {p.via_pivot
                        ? `through ${pivots.find((q) => q.id === p.via_pivot)?.interface ?? "a pivot that is gone"} · `
                        : ""}
                      {p.kind === "ssh"
                        ? `ssh ${p.ssh_user}@${p.agent_addr}:${p.ssh_port ?? 22}`
                        : `ligolo · port ${p.listen_port}`}
                      {p.requested_by ? ` · by ${p.requested_by}` : ""}
                    </span>
                    {signedIn && act && p.status === "pending_approval" && (
                      <div style={{ marginLeft: "auto", display: "flex", gap: "0.5rem" }}>
                        <button
                          type="button"
                          className="primary"
                          disabled={
                            (p.kind === "ssh" && !confirmed[p.id]) ||
                            (!!p.via_pivot && p.kind !== "ssh" && !(agentPrints[p.id] ?? "").trim())
                          }
                          title={
                            p.kind === "ssh" && !confirmed[p.id]
                              ? "Confirm one of the jump host's keys first"
                              : p.via_pivot && p.kind !== "ssh" && !(agentPrints[p.id] ?? "").trim()
                                ? "Paste the fingerprint the agent printed where it started"
                                : undefined
                          }
                          onClick={() =>
                            void act(async () => {
                              await api(
                                `/pivots/${p.id}/approve`,
                                p.kind === "ssh"
                                  ? { host_key: confirmed[p.id] }
                                  : p.via_pivot
                                    ? { agent_fingerprint: agentPrints[p.id] }
                                    : {},
                              );
                              await pivotsPoll.refresh();
                            })
                          }
                        >
                          {p.kind === "ssh" ? "Approve & log in" : p.via_pivot ? "Approve & call the agent" : "Approve & Start"}
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void act(async () => {
                              await api(`/pivots/${p.id}/reject`, {});
                              await pivotsPoll.refresh();
                            })
                          }
                        >
                          Reject
                        </button>
                      </div>
                    )}
                    {signedIn && act && (p.status === "waiting_agent" || p.status === "active") && (
                      <button
                        type="button"
                        className="danger"
                        style={{ marginLeft: "auto" }}
                        onClick={() =>
                          void act(async () => {
                            await api(`/pivots/${p.id}/stop`, {});
                            await pivotsPoll.refresh();
                          })
                        }
                      >
                        Stop pivot
                      </button>
                    )}
                  </div>
                  <table className="scope">
                    <tbody>
                      <tr>
                        <th>Allowed CIDRs</th>
                        <td>{p.targets.join(", ") || "—"}</td>
                      </tr>
                      {p.excluded_cidrs.length > 0 && (
                        <tr>
                          <th>Trimmed (excluded)</th>
                          <td className="error-text">{p.excluded_cidrs.join(", ")}</td>
                        </tr>
                      )}
                      {p.kind === "ssh" && (
                        <tr>
                          <th>SSH login</th>
                          <td>
                            <code>
                              {p.ssh_user}@{p.agent_addr}:{p.ssh_port ?? 22}
                            </code>{" "}
                            <span className="muted">with depot item {p.credential_id}; nothing is put on the jump host</span>
                          </td>
                        </tr>
                      )}
                      {p.kind === "ssh" && p.host_key?.fingerprint && p.status !== "pending_approval" && (
                        <tr>
                          <th>Pinned host key</th>
                          <td>
                            <code>{p.host_key.fingerprint}</code>
                          </td>
                        </tr>
                      )}
                      {p.kind === "ssh" && p.status === "pending_approval" && (
                        <tr>
                          <th>
                            Jump host's keys
                            <br />
                            <span className="muted">confirm one against what you know of this host</span>
                          </th>
                          <td style={{ display: "grid", gap: "0.3rem" }}>
                            {(p.host_keys ?? []).map((key) => (
                              <label key={key.fingerprint} style={{ display: "flex", gap: "0.4rem", alignItems: "center" }}>
                                <input
                                  type="radio"
                                  name={`hostkey-${p.id}`}
                                  checked={confirmed[p.id] === key.fingerprint}
                                  onChange={() => setConfirmed((old) => ({ ...old, [p.id]: key.fingerprint }))}
                                />
                                <span>
                                  {key.type} <code>{key.fingerprint}</code>
                                </span>
                              </label>
                            ))}
                          </td>
                        </tr>
                      )}
                      {p.via_pivot && p.status === "pending_approval" && p.kind !== "ssh" && (
                        <tr>
                          <th>
                            Agent's fingerprint
                            <br />
                            <span className="muted">the agent prints it where it starts (TLS Certificate fingerprint is: …)</span>
                          </th>
                          <td>
                            <input
                              type="text"
                              placeholder="Paste that line's fingerprint"
                              value={agentPrints[p.id] ?? ""}
                              onChange={(e) => setAgentPrints((old) => ({ ...old, [p.id]: e.target.value }))}
                            />
                          </td>
                        </tr>
                      )}
                      {p.fingerprint && (
                        <tr>
                          <th>Gate TLS fingerprint</th>
                          <td>
                            <code>{p.fingerprint}</code>
                          </td>
                        </tr>
                      )}
                      {p.agent_commands?.linux && (
                        <tr>
                          <th>Agent (Linux)</th>
                          <td>
                            <div className="command">
                              <code>{p.agent_commands.linux}</code>
                              <button
                                type="button"
                                onClick={() => void navigator.clipboard.writeText(p.agent_commands?.linux ?? "")}
                              >
                                copy
                              </button>
                            </div>
                          </td>
                        </tr>
                      )}
                      {p.agent_commands?.windows && (
                        <tr>
                          <th>Agent (Windows)</th>
                          <td>
                            <div className="command">
                              <code>{p.agent_commands.windows}</code>
                              <button
                                type="button"
                                onClick={() => void navigator.clipboard.writeText(p.agent_commands?.windows ?? "")}
                              >
                                copy
                              </button>
                            </div>
                          </td>
                        </tr>
                      )}
                      {p.agent_commands?.note && (
                        <tr>
                          <th>About the agent</th>
                          <td>{p.agent_commands.note}</td>
                        </tr>
                      )}
                      {p.note && (
                        <tr>
                          <th>Status note</th>
                          <td>{p.note}</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                  {p.route_context && (
                    <details style={{ marginTop: "0.5rem" }}>
                      <summary className="muted">Jump-host routing context (untrusted operator reference)</summary>
                      <pre style={{ marginTop: "0.4rem", whiteSpace: "pre-wrap" }}>{p.route_context}</pre>
                    </details>
                  )}
                </div>
              );
            })
          )}
        </section>

        {signedIn && act && (
          <section className="card">
            <div className="card-head">
              <h3>Propose new pivot</h3>
              <span className="muted">
                A pivot&apos;s own traffic uses ports firewalls pass (22, 443, 8443, 3389, …)
              </span>
            </div>
            <div className="pivot-form-grid">
              <label className="field">
                <span>Jump host IP</span>
                <input
                  type="text"
                  placeholder="10.213.77.20"
                  value={agentAddr}
                  onChange={(e) => setAgentAddr(e.target.value)}
                />
              </label>
              <label className="field">
                <span>Target CIDRs</span>
                <input
                  type="text"
                  placeholder="10.220.2.0/24"
                  value={cidrsText}
                  onChange={(e) => setCidrsText(e.target.value)}
                />
              </label>
              <label className="field">
                <span>Route via</span>
                <select
                  value={viaPivot}
                  onChange={(e) => setViaPivot(e.target.value)}
                  title="A hop past the first rides another pivot: its jump host must be one of that pivot's addresses"
                >
                  <option value="">over the egress adapter</option>
                  {livePivots.map((p) => (
                    <option key={p.id} value={p.id}>
                      through {p.interface} ({p.agent_addr})
                    </option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>Transport</span>
                <select
                  value={transport}
                  onChange={(e) => setTransport(e.target.value as "ligolo" | "ssh")}
                  title="How the tunnel is carried"
                >
                  <option value="ligolo">Ligolo agent on jump host</option>
                  <option value="ssh">SSH login from harness</option>
                </select>
              </label>
              {isSsh ? (
                <>
                  <label className="field">
                    <span>SSH user</span>
                    <input type="text" placeholder="operator" value={sshUser} onChange={(e) => setSshUser(e.target.value)} />
                  </label>
                  <label className="field">
                    <span>SSH port</span>
                    <input type="number" placeholder="22" value={sshPort} onChange={(e) => setSshPort(e.target.value)} />
                  </label>
                  <label className="field">
                    <span>Depot credential ID</span>
                    <input
                      type="text"
                      placeholder="password or private key item id"
                      value={credentialId}
                      onChange={(e) => setCredentialId(e.target.value)}
                    />
                  </label>
                </>
              ) : (
                <>
                  <label className="field">
                    <span>Listen / agent port</span>
                    <input
                      type="number"
                      placeholder="443"
                      title="Where the agent calls in (or, on a later hop, listens): a port firewalls pass"
                      value={listenPort}
                      onChange={(e) => setListenPort(e.target.value)}
                    />
                  </label>
                  <label className="field">
                    <span>Remote binary path (optional)</span>
                    <input
                      type="text"
                      placeholder="for Left open tracking"
                      value={agentPath}
                      onChange={(e) => setAgentPath(e.target.value)}
                    />
                  </label>
                </>
              )}
            </div>

            <div className="pivot-form-footer">
              {isSsh ? (
                <span className="muted">
                  The jump host&apos;s keys are read by a scan that sends nothing; you confirm one before the login.
                </span>
              ) : (
                <label className="assistant-check-row muted">
                  <input type="checkbox" checked={reconnect} onChange={(e) => setReconnect(e.target.checked)} />
                  <span>Allow 5 min agent reconnect (off by default for immediate kill-switch exit)</span>
                </label>
              )}
              <button
                type="button"
                className="send-btn"
                disabled={!agentAddr.trim() || !cidrsText.trim() || (isSsh && (!sshUser.trim() || !credentialId.trim()))}
                onClick={proposePivot}
              >
                Propose pivot
              </button>
            </div>
          </section>
        )}
      </div>

      {/* DIAGNOSTICS (Interfaces, Routes, Scope file) */}
      <div className="tab-section-stack" hidden={view !== "diagnostics"}>
        <section className="card two-col">
          <div>
            <h3>Interfaces</h3>
            <table>
              <tbody>
                {(vantage.interfaces ?? []).map((item) => (
                  <tr key={item.name}>
                    <td>{item.name}</td>
                    <td>{item.state}</td>
                    <td>{item.addresses.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div>
            <h3>Routes</h3>
            <table>
              <tbody>
                {(vantage.routes ?? []).map((route) => (
                  <tr key={`${route.dst}-${route.dev}`}>
                    <td>{route.dst}</td>
                    <td>{route.dev}</td>
                    <td>{route.gateway ?? "direct"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {scope && (
          <section className="card">
            <h3>Scope file</h3>
            <table>
              <tbody>
                {Object.entries(scope).map(([tier, list]) => (
                  <tr key={tier}>
                    <th>{tier.replace(/_/g, " ")}</th>
                    <td>{[...list.cidrs, ...list.domains].join(", ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}
      </div>
    </div>
  );
}
