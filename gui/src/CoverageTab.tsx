import { Coverage, usePoll } from "./api";

const GAP_LABEL: Record<string, string> = {
  range_not_swept: "Range never swept",
  range_partly_swept: "Range partly swept",
  host_not_port_scanned: "Host never port-scanned",
  ports_partly_scanned: "Only some ports scanned",
  service_not_identified: "Service not identified",
};

export function CoverageTab() {
  const { data } = usePoll<Coverage>("/coverage", 3000);
  if (!data) return <div className="empty">Loading…</div>;

  return (
    <div className="coverage">
      <section className="card">
        <h3>
          <span className={`dot ${data.verdict === "covered" ? "allow" : data.verdict === "not covered" ? "deny" : "ask"}`} />{" "}
          Verdict: {data.verdict}
        </h3>
        <p className="muted">{data.statement}</p>
        <h3>Not covered yet ({data.gaps.length})</h3>
        {data.gaps.length === 0 ? (
          <p className="muted">
            {data.checks_completed === 0 ? "Nothing has run yet." : "No gaps for the checks this harness knows about."}
          </p>
        ) : (
          <ul className="gap-list">
            {data.gaps.map((gap) => (
              <li key={`${gap.kind}-${gap.target}`}>
                <span className="badge ask">{GAP_LABEL[gap.kind] ?? gap.kind}</span> <strong>{gap.target}</strong>{" "}
                <span className="muted">{gap.detail}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card">
        <h3>In-scope ranges</h3>
        <table>
          <thead>
            <tr>
              <th>Range</th>
              <th>Swept for live hosts</th>
            </tr>
          </thead>
          <tbody>
            {data.ranges.map((range) => (
              <tr key={range.range}>
                <td>{range.range}</td>
                <td>
                  <span className="bar">
                    <span style={{ width: `${range.percent}%` }} />
                  </span>
                  {range.percent}% · {range.swept_addresses} of {range.testable_addresses} testable addresses
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="card">
        <h3>Live hosts</h3>
        {data.hosts.length === 0 ? (
          <p className="muted">None discovered yet.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Host</th>
                <th>Ports scanned</th>
                <th>Open</th>
                <th>Services identified</th>
                <th>Not identified</th>
              </tr>
            </thead>
            <tbody>
              {data.hosts.map((host) => (
                <tr key={host.address}>
                  <td>{host.address}</td>
                  <td>
                    <span className={`dot ${host.all_ports_scanned ? "allow" : host.port_scans.length ? "ask" : "deny"}`} />{" "}
                    {host.port_scans.join(", ") || "never"}
                  </td>
                  <td>{host.open_ports}</td>
                  <td>{host.services_identified.join(", ") || "—"}</td>
                  <td>{host.services_not_identified.join(", ") || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
