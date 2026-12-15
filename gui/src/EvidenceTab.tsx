import { api, Evidence, EvidenceRecord, usePoll } from "./api";

const text = (value: unknown) => (Array.isArray(value) ? value.join(", ") : String(value ?? ""));

/** A record's fields as "key: value" pairs, for what has no sentence of its own. */
const fields = (payload: EvidenceRecord["payload"], skip: string[] = []) =>
  Object.entries(payload)
    .filter(([key]) => !skip.includes(key))
    .map(([key, value]) => `${key}: ${typeof value === "object" ? JSON.stringify(value) : String(value)}`)
    .join(" · ");

/** One readable line per record. The full record stays one click away. */
function summary({ kind, payload: p }: EvidenceRecord): string {
  const where = [p.plan, p.step].filter(Boolean).join(" / ");
  switch (kind) {
    case "core_started":
      return `version ${text(p.version)}, runner ${p.reachable ? "reachable" : "not reachable"}`;
    case "plan_created": {
      // Only a scan plan records a transport, a profile and ports.
      const how = [text(p.transport), text(p.profile), p.ports ? `${text(p.ports)} ports` : ""].filter(Boolean).join(", ");
      return `${where}: ${text(p.playbook)} on ${text(p.requested)}${how ? ` (${how})` : ""} → ${text(p.status).replace("_", " ")}`;
    }
    case "plan_approved":
    case "plan_rejected":
      return where;
    case "plan_finished":
      return `${where}: ${text(p.status)}${p.error ? ` (${text(p.error)})` : ""}`;
    case "step_started":
      return `${where}: ${text((p.argv as string[] | undefined)?.join(" "))}`;
    case "step_rendered":
      return `${where}: ${text(p.command)}`;
    case "step_part":
      return `${where}: sweep part ${text(p.part)} of ${text(p.of)}, ${text(p.hosts_up)} up`;
    case "step_finished":
      // A scan step counts hosts and ports; a step of any other tool records what that tool found.
      return p.hosts_up === undefined
        ? `${where}: ${fields(p, ["plan", "step"])}`
        : `${where}: ${text(p.hosts_up)} up, ${text(p.open_ports)} open ports, output from ${text(p.source)}`;
    case "finding_proposed":
      return `${text(p.finding)}: ${text(p.title)} (${text(p.severity)}) on ${text(p.asset)}`;
    case "finding_decided":
      return `${text(p.finding)}: ${text(p.status)}`;
    case "kill_switch":
      return p.engaged ? "engaged" : "released";
    case "auth_failed":
      return `${text(p.what)}: ${text(p.reason)}`;
    case "autonomy_level":
      return `L${text(p.from)} → L${text(p.to)}`;
    case "mandate_created":
      return p.unlimited
        ? `${text(p.mandate)}: ${text(p.name)}, ${text(p.playbooks)} on ${text(p.targets)}, up to ${text(p.ceiling)}, no limit until stopped`
        : `${text(p.mandate)}: ${text(p.name)}, ${text(p.playbooks)} on ${text(p.targets)}, up to ${text(p.ceiling)}, ${text(p.max_plans)} plans, until ${new Date(text(p.expires)).toLocaleString()}`;
    case "mandate_used":
      return `${text(p.mandate)} approved ${text(p.plan)} (${text(p.plans_used)} of ${text(p.max_plans)})`;
    case "loot_imported":
      return `${text(p.id)}: ${text(p.file) || "pasted"} read as ${text(p.parser)}, ${text(p.records)} records, ${text(p.added)} new`;
    case "loot_added":
      return `${text(p.item)}: ${text(p.kind)} for ${text(p.account) || "—"}, from ${text(p.origin)}`;
    case "loot_read":
      return `secret values read: ${text(p.items)}`;
    case "loot_updated":
    case "loot_deleted":
      return text(p.item);
    case "hashes_exported":
      return `${text(p.accounts)} hashes in ${Object.keys((p.files as object) ?? {}).length} files`;
    case "hashes_cracked":
      return `${text(p.lines)} lines, ${text(p.matched)} matched, ${text(p.hashes_cracked)} accounts cracked`;
    case "depot_wiped":
      return `${text(p.items)} items destroyed`;
    case "mandate_revoked":
      return `${text(p.mandate)}: ${text(p.reason)}`;
    case "harness_issue":
      return `[${text(p.kind)}]${p.tool ? ` ${text(p.tool)}` : ""}${p.plan ? ` (${text(p.plan)})` : ""}: ${text(p.detail)}`;
    case "harness_issues_acknowledged":
      return `${text(p.count)} issue(s) acknowledged`;
    default:
      return fields(p);
  }
}

export function EvidenceTab({
  act,
  signedIn,
}: {
  act?: (fn: () => Promise<unknown>) => Promise<void>;
  signedIn?: boolean;
} = {}) {
  const { data, refresh } = usePoll<Evidence>("/evidence?limit=300", 3000);
  if (!data) return <div className="empty">Loading…</div>;
  const openIssues = data.open_harness_issues ?? [];

  const acknowledgeIssues = () => {
    if (!act) return;
    void act(async () => {
      await api("/evidence/issues/ack", {});
      await refresh();
    });
  };

  return (
    <div className="evidence">
      <div className={data.intact ? "banner ok" : "banner error"}>
        {data.intact
          ? "Hash chain intact: no record has been edited or removed."
          : `Hash chain broken at record ${data.first_bad_seq}. The log was modified.`}
      </div>
      {openIssues.length > 0 && (
        <section className="card" style={{ marginBottom: "0.75rem", borderColor: "var(--ask)" }}>
          <div className="card-head">
            <strong>
              {openIssues.length} harness issue{openIssues.length === 1 ? "" : "s"} reported
            </strong>
            <span className="muted">flagged by Raven or Crows for operator review</span>
            {signedIn && act && (
              <button type="button" style={{ marginLeft: "auto" }} onClick={acknowledgeIssues}>
                Acknowledge all
              </button>
            )}
          </div>
          <ul style={{ margin: "0.5rem 0 0", paddingLeft: "1.2rem" }}>
            {openIssues.map((issue) => (
              <li key={issue.seq} style={{ marginBottom: "0.3rem" }}>
                <span className="badge ask" style={{ marginRight: "0.4rem" }}>
                  {text(issue.payload.kind)}
                </span>
                <strong>{issue.operator}</strong>
                {issue.payload.tool ? ` · ${text(issue.payload.tool)}` : ""}
                {issue.payload.plan ? ` (${text(issue.payload.plan)})` : ""}: {text(issue.payload.detail)}
              </li>
            ))}
          </ul>
        </section>
      )}
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Time</th>
            <th>Who</th>
            <th>Event</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>
          {data.records.map((record) => (
            <tr key={record.seq}>
              <td>{record.seq}</td>
              <td title={new Date(record.ts).toLocaleString()}>{new Date(record.ts).toLocaleTimeString()}</td>
              <td>{record.operator}</td>
              <td>{record.kind.replace(/_/g, " ")}</td>
              <td>
                <details className="fold">
                  <summary>{summary(record) || "—"}</summary>
                  <code>{JSON.stringify(record.payload, null, 1)}</code>
                  <div className="muted">hash {record.hash}</div>
                </details>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
