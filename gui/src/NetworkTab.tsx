import { Engagement, NetworkInfo, usePoll } from "./api";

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

export function NetworkTab({ scope }: { scope?: Engagement["scope"] }) {
  const { data, error } = usePoll<NetworkInfo>("/network", 4000);
  if (error) return <div className="banner error">{error}</div>;
  if (!data) return <div className="empty">Loading…</div>;
  const vantage = data.vantage;

  const lock = vantage.egress;
  const sealed = !data.egress.problem;

  return (
    <div className="network">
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
        <h3>Vantage points</h3>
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
              <td>{vantage.id}</td>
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
  );
}
