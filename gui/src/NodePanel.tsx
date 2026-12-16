import { ReactNode } from "react";
import { Finding, GraphNode, HostDetail, IntelMatchesPayload, LootItem, NetworkInfo, PivotSession, PortRecord, usePoll } from "./api";
import { what, who } from "./DepotTab";
import { DirectoryHost, PrincipalPanel } from "./DirectoryBits";

const when = (value?: string) => (value ? new Date(value).toLocaleString() : "—");

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  const shown = rows.filter(([, value]) => value !== undefined && value !== null && value !== "" && value !== false);
  if (shown.length === 0) return null;
  return (
    <table className="facts">
      <tbody>
        {shown.map(([name, value]) => (
          <tr key={name}>
            <th>{name}</th>
            <td>{value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function uptime(seconds?: number) {
  if (seconds === undefined) return undefined;
  const days = Math.floor(seconds / 86400);
  return days ? `${days} d ${Math.floor((seconds % 86400) / 3600)} h` : `${Math.floor(seconds / 3600)} h`;
}

function PortFacts({ port }: { port: PortRecord }) {
  return (
    <Facts
      rows={[
        ["State", `${port.state}${port.reason ? ` (${port.reason})` : ""}`],
        ["Service", port.service],
        ["Product", [port.product, port.version].filter(Boolean).join(" ")],
        ["Extra info", port.extrainfo],
        ["OS type", port.ostype],
        ["Device type", port.devicetype],
        ["Tunnel", port.tunnel],
        [
          "Identified by",
          port.method &&
            `${port.method === "table" ? "port number only (not probed)" : port.method}${
              port.confidence !== undefined ? `, confidence ${port.confidence}/10` : ""
            }`,
        ],
        ["CPE", port.cpe?.length ? port.cpe.join(", ") : undefined],
        ["First seen", port.first_seen && when(port.first_seen)],
        ["Last seen", port.last_seen && when(port.last_seen)],
        ["Seen by", port.sources?.join(", ")],
        ...Object.entries(port.scripts ?? {}).map(([id, output]): [string, ReactNode] => [`script ${id}`, <code>{output}</code>]),
      ]}
    />
  );
}

function FindingBlock({ finding }: { finding: Finding }) {
  return (
    <div className="panel-item">
      <span className={`badge ${finding.status}`}>{finding.status}</span>{" "}
      <span className={`badge ${finding.severity}`}>{finding.severity}</span> <strong>{finding.title}</strong>
      <div className="muted">
        {finding.asset} · {finding.id} · proposed by {finding.proposed_by}
        {finding.decided_by && ` · decided by ${finding.decided_by}`}
      </div>
      {finding.description && <p>{finding.description}</p>}
      {finding.evidence.map((ref, index) => (
        <div key={index}>
          <code className="quote">{ref.quote}</code>
          <span className="muted">
            {ref.plan} / {ref.step}
          </span>
        </div>
      ))}
    </div>
  );
}

function LootList({ title, items, total, empty }: { title: string; items: LootItem[]; total: number; empty: string }) {
  return (
    <section>
      <h4>
        {title} ({total})
      </h4>
      {total === 0 && <p className="muted">{empty}</p>}
      {items.map((item) => (
        <div className="panel-item" key={item.id}>
          <span className="badge">{item.kind}</span> <strong>{who(item)}</strong> {what(item)}{" "}
          {item.cracked && <span className="tag done">cracked</span>}
          {item.status !== "untested" && <span className={`tag ${item.status}`}>{item.status.replace("_", " ")}</span>}
          <div className="muted">
            {item.id}
            {item.works_on.length > 0 &&
              ` · works on ${item.works_on.map((w) => `${w.asset}${w.privilege ? ` (${w.privilege})` : ""}`).join(", ")}`}
          </div>
        </div>
      ))}
      {total > items.length && <p className="muted">First {items.length} shown. The rest is in the Depot tab.</p>}
    </section>
  );
}

function HostAdvisories({
  address,
  focusPort,
  openAdvisories,
}: {
  address: string;
  focusPort?: string;
  openAdvisories?: (host: string) => void;
}) {
  const { data } = usePoll<IntelMatchesPayload>(`/intel/matches?host=${encodeURIComponent(address)}`, 12000);
  if (!data) return null;
  const all = focusPort ? data.matches.filter((m) => m.port === focusPort) : data.matches;
  const shown = all.slice(0, 4);
  return (
    <section>
      <div className="panel-subhead">
        <h4>Potential advisories ({all.length})</h4>
        {openAdvisories && (
          <button type="button" className="link-btn" onClick={() => openAdvisories(address)}>
            View all →
          </button>
        )}
      </div>
      {all.length === 0 ? (
        <p className="muted">
          No cached CVE/KEV matches for this {focusPort ? "service" : "host"}.
        </p>
      ) : (
        <>
          {shown.map((match) => (
            <div className="panel-item" key={match.id}>
              <div className="intel-badges">
                <strong className="mono">{match.cve_id}</strong>
                {match.kev && <span className="badge high">KEV</span>}
                {match.epss !== null && (
                  <span className={`badge ${match.epss >= 0.5 ? "ask" : ""}`}>
                    EPSS {(match.epss * 100).toFixed(match.epss >= 0.1 ? 0 : 1)}%
                  </span>
                )}
                <span className={`badge ${match.confidence === "exact_version" ? "ask" : ""}`}>
                  {match.confidence === "exact_version" ? "exact" : "product only"}
                </span>
              </div>
              <div>{match.title}</div>
              <div className="muted">
                {match.port} · {match.detected}
              </div>
            </div>
          ))}
          {all.length > shown.length && (
            <p className="muted">+{all.length - shown.length} more in the Advisories tab.</p>
          )}
        </>
      )}
    </section>
  );
}

function HostPanel({
  address,
  focusPort,
  openAdvisories,
}: {
  address: string;
  focusPort?: string;
  openAdvisories?: (host: string) => void;
}) {
  const { data, error } = usePoll<HostDetail>(`/hosts/${encodeURIComponent(address)}`, 4000);
  if (error && !data) return <p className="error-text">{error}</p>;
  if (!data) return <p className="muted">Loading…</p>;
  const { host } = data;
  const ports = Object.entries(host.ports).sort(([, a], [, b]) => a.port - b.port);
  const focused = focusPort ? host.ports[focusPort] : undefined;

  return (
    <>
      {focused && (
        <section>
          <h4>
            {focusPort} on {address}
          </h4>
          <PortFacts port={focused} />
        </section>
      )}

      <section>
        <h4>Host</h4>
        <Facts
          rows={[
            ["Address", host.address],
            ["Names", host.hostnames?.join(", ")],
            ["State", `${host.state}${host.reason ? ` (${host.reason})` : ""}`],
            ["MAC", [host.mac, host.mac_vendor && `(${host.mac_vendor})`].filter(Boolean).join(" ")],
            ["OS guesses", host.os_guesses?.join("; ")],
            ["Round trip", host.rtt_ms !== undefined ? `${host.rtt_ms} ms` : undefined],
            ["Hops away", host.distance],
            ["Uptime", uptime(host.uptime_seconds)],
            ["First seen", when(host.first_seen)],
            ["Last seen", when(host.last_seen)],
            ["Found by", data.plans.map((plan) => plan.id).join(", ")],
          ]}
        />
      </section>

      {data.directory && <DirectoryHost computer={data.directory} facts={(rows) => <Facts rows={rows} />} />}

      <section>
        <h4>Ports ({ports.length})</h4>
        {ports.length === 0 && (
          <p className="muted">
            None recorded.{" "}
            {data.checks.some((check) => check.check === "port_scan")
              ? "The scans run so far found nothing open."
              : "No port scan has run against this host."}
          </p>
        )}
        {ports.map(([key, port]) => (
          <details className="fold" key={key} open={key === focusPort}>
            <summary>
              <span className={`dot ${port.state === "open" ? "allow" : "ask"}`} /> <strong>{key}</strong> {port.service}{" "}
              <span className="muted">{[port.product, port.version].filter(Boolean).join(" ")}</span>
            </summary>
            <PortFacts port={port} />
          </details>
        ))}
      </section>

      <HostAdvisories address={address} focusPort={focusPort} openAdvisories={openAdvisories} />

      <section>
        <h4>Not covered yet ({data.gaps.length})</h4>
        {data.gaps.length === 0 ? (
          <p className="muted">No gaps for the checks this harness knows about.</p>
        ) : (
          data.gaps.map((gap) => (
            <div className="panel-item" key={gap.kind + gap.target}>
              <span className="badge ask">{gap.kind.replace(/_/g, " ")}</span> <span className="muted">{gap.detail}</span>
            </div>
          ))
        )}
      </section>

      <section>
        <h4>Findings ({data.findings.length})</h4>
        {data.findings.length === 0 && <p className="muted">None.</p>}
        {data.findings.map((finding) => (
          <FindingBlock key={finding.id} finding={finding} />
        ))}
      </section>

      <LootList
        title="Loot found here"
        items={data.loot.found_here}
        total={data.loot.found_here_total}
        empty="Nothing in the depot came from this host."
      />
      <LootList
        title="Credentials that work here"
        items={data.loot.works_here}
        total={data.loot.works_here_total}
        empty="No credential is known to work on this host."
      />

      <section>
        <h4>Checks run ({data.checks.length})</h4>
        <table className="facts">
          <tbody>
            {data.checks.map((check) => (
              <tr key={check.plan + check.step}>
                <th>{check.check.replace(/_/g, " ")}</th>
                <td>
                  {[check.ports, check.profile].filter(Boolean).join(" · ")}
                  <div className="muted">
                    {check.plan} / {check.step} · {when(check.at)}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section>
        <details className="fold">
          <summary>History ({host.observations?.length ?? 0} sightings)</summary>
          {(host.observations ?? [])
            .slice()
            .reverse()
            .map((seen, index) => (
              <div className="panel-item" key={index}>
                {when(seen.at)} · {seen.check.replace(/_/g, " ")} · {seen.state}
                <div className="muted">
                  {seen.plan} / {seen.step}
                  {seen.open.length > 0 && ` · open: ${seen.open.join(", ")}`}
                </div>
              </div>
            ))}
          {!host.observations?.length && <p className="muted">Recorded before history was kept.</p>}
        </details>
      </section>

      <section>
        <details className="fold">
          <summary>Raw tool output ({data.raw.length})</summary>
          {data.raw.map((raw) => (
            <div key={raw.file}>
              <div className="muted">{raw.file}</div>
              <pre>{raw.excerpt.replace(/></g, ">\n<")}</pre>
            </div>
          ))}
        </details>
      </section>
    </>
  );
}

function FindingPanel({ id }: { id: string }) {
  const { data } = usePoll<Finding[]>("/findings", 4000);
  const finding = data?.find((item) => item.id === id);
  if (!data) return <p className="muted">Loading…</p>;
  if (!finding) return <p className="muted">This finding no longer exists.</p>;
  return (
    <section>
      <FindingBlock finding={finding} />
      <p className="muted">Confirm or dismiss it in the Findings tab.</p>
    </section>
  );
}

function VantagePanel() {
  const { data } = usePoll<NetworkInfo>("/network", 5000);
  if (!data) return <p className="muted">Loading…</p>;
  const { vantage } = data;
  return (
    <section>
      <Facts
        rows={[
          ["Type", vantage.kind],
          ["State", vantage.reachable ? "reachable" : `not reachable${vantage.error ? ` (${vantage.error})` : ""}`],
          ["Tools", Object.values(vantage.tools ?? {}).join(", ")],
          ["Running jobs", vantage.running_jobs ?? 0],
          ["Interfaces", vantage.interfaces?.map((item) => `${item.name} ${item.addresses.join(" ")}`).join("; ")],
          ["Routes", vantage.routes?.map((route) => `${route.dst} via ${route.gateway ?? route.dev}`).join("; ")],
          ["Default route", data.default_route ? "yes" : "no"],
        ]}
      />
      <p className="muted">More in the Network tab.</p>
    </section>
  );
}

const bytes = (value: unknown) =>
  typeof value === "number" ? (value >= 1048576 ? `${(value / 1048576).toFixed(1)} MB` : `${Math.round(value / 1024)} kB`) : undefined;

/** A `pivot` node: one routed tunnel, as the session record and the gate's live answer tell it. */
function PivotPanel({ id }: { id: string }) {
  const { data, error } = usePoll<{ pivots: PivotSession[] }>("/pivots", 4000);
  if (error && !data) return <p className="error-text">{error}</p>;
  const pivot = data?.pivots.find((item) => item.id === id);
  if (!pivot) return <p className="muted">{data ? "This pivot no longer exists." : "Loading…"}</p>;
  const agent = pivot.agent_info ?? {};
  return (
    <>
      <section>
        <h4>Perch (governed pivot)</h4>
        <Facts
          rows={[
            ["State", pivot.status.replace("_", " ")],
            ["Tunnel interface", pivot.interface],
            ["Reached through", pivot.carrier],
            ["Jump host (agent)", pivot.agent_addr],
            ["Proxy listens on", pivot.listen_addr && `${pivot.listen_addr}:${pivot.listen_port}`],
            ["Routed through it", pivot.targets?.join(", ")],
            ["Cut out by the scope", pivot.excluded_cidrs?.join(", ")],
            ["Agent", typeof agent.agent_name === "string" ? `${agent.agent_name}${typeof agent.remote === "string" ? ` from ${agent.remote}` : ""}` : undefined],
            ["Traffic", [bytes(agent.rx_bytes) && `received ${bytes(agent.rx_bytes)}`, bytes(agent.tx_bytes) && `sent ${bytes(agent.tx_bytes)}`]
              .filter(Boolean)
              .join(" · ")],
            ["Approved by", pivot.approved_by ?? pivot.decided_by],
            ["Started", pivot.started_at ? when(pivot.started_at) : undefined],
            ["Stopped", pivot.stopped_at ? when(pivot.stopped_at) : undefined],
            ["Agent binary", pivot.agent_path],
          ]}
        />
        {pivot.note && <p className="muted">{pivot.note}</p>}
      </section>
      {pivot.status !== "stopped" && pivot.status !== "lost" && pivot.cleanup_hint && (
        <section>
          <h4>Left on the jump host</h4>
          <p>{pivot.cleanup_hint}</p>
          {pivot.agent_commands && (
            <details className="fold">
              <summary>Agent commands</summary>
              <pre>{Object.entries(pivot.agent_commands)
                .map(([platform, command]) => `${platform}:\n${command}`)
                .join("\n\n")}</pre>
            </details>
          )}
        </section>
      )}
      <p className="muted">Start, stop and approve it in the Network tab.</p>
    </>
  );
}

export function NodePanel({
  node,
  close,
  openAdvisories,
}: {
  node: GraphNode;
  close: () => void;
  openAdvisories?: (host: string) => void;
}) {
  // ids: host:<address> · svc:<address>:<port>/<proto> · finding:<id> · vantage:<name> · pivot:<id>
  const rest = node.id.slice(node.id.indexOf(":") + 1);
  const cut = rest.lastIndexOf(":");
  return (
    <aside className="node-panel">
      <div className="panel-head">
        <div>
          <span className="muted">
            {node.kind === "vantage"
              ? "nest · home vantage"
              : node.kind === "pivot"
                ? "perch · pivot"
                : node.kind === "principal"
                  ? `directory ${node.principal_type}`
                  : node.kind}
          </span>
          <h3>{node.kind === "service" ? `${rest.slice(0, cut)} : ${rest.slice(cut + 1)}` : node.label}</h3>
        </div>
        <button onClick={close}>Close</button>
      </div>
      {node.kind === "host" && <HostPanel address={rest} openAdvisories={openAdvisories} />}
      {node.kind === "service" && (
        <HostPanel address={rest.slice(0, cut)} focusPort={rest.slice(cut + 1)} openAdvisories={openAdvisories} />
      )}
      {node.kind === "finding" && <FindingPanel id={rest} />}
      {node.kind === "vantage" && <VantagePanel />}
      {node.kind === "pivot" && <PivotPanel id={rest} />}
      {node.kind === "principal" && <PrincipalPanel sid={rest} facts={(rows) => <Facts rows={rows} />} />}
    </aside>
  );
}
