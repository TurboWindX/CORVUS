import { DragEvent, ReactNode, useState } from "react";
import { DirectoryBrief, DirectoryComputer, DirectoryObject, GraphData, upload, usePoll } from "./api";

function Who({ item }: { item: DirectoryBrief }) {
  return (
    <span className="who">
      {item.name} <span className="muted">{item.type}</span>
      {item.tier_zero && <span className="tag deny">tier zero</span>}
      {!item.enabled && <span className="tag">disabled</span>}
    </span>
  );
}

function People({ title, items, collected, empty }: { title: string; items: DirectoryBrief[]; collected: boolean; empty: string }) {
  return (
    <div className="panel-item">
      <strong>
        {title} ({items.length})
      </strong>
      {!collected && <div className="muted">Not collected for this computer.</div>}
      {collected && items.length === 0 && <div className="muted">{empty}</div>}
      {items.map((item) => (
        <div key={item.sid}>
          <Who item={item} />
        </div>
      ))}
    </div>
  );
}

const yes = (value: boolean | null | undefined, text = "yes") => (value ? text : undefined);

/** What the directory says about a scanned host. */
export function DirectoryHost({ computer, facts }: { computer: DirectoryComputer; facts: (rows: [string, ReactNode][]) => ReactNode }) {
  const held = computer.held_admins ?? [];
  return (
    <section>
      <h4>Directory</h4>
      {facts([
        ["Computer", computer.name],
        ["Operating system", computer.os],
        ["Domain controller", yes(computer.domain_controller)],
        ["Unconstrained delegation", yes(computer.unconstrained_delegation)],
        ["LAPS", computer.laps === null || computer.laps === undefined ? undefined : computer.laps ? "yes" : "no"],
        ["May delegate to", computer.delegates_to.join(", ")],
        ["Description", computer.description],
        ["Member of", computer.groups.join(", ")],
      ])}
      {held.length > 0 && (
        <div className="panel-item held">
          <strong>Accounts we hold that are administrator here ({held.length})</strong>
          {held.map((item) => (
            <div key={item.sid}>
              {item.name} <span className="muted">{item.loot.join(", ")}</span>
            </div>
          ))}
        </div>
      )}
      <People
        title="Local administrators"
        items={computer.local_groups.admin ?? []}
        collected={!!computer.local_groups_collected.admin}
        empty="None listed."
      />
      <People title="Sessions seen" items={computer.sessions} collected={computer.sessions_collected} empty="None seen." />
      {(["rdp", "psremote", "dcom"] as const).map(
        (role) =>
          (computer.local_groups[role]?.length ?? 0) > 0 && (
            <People
              key={role}
              title={{ rdp: "Remote Desktop users", psremote: "PowerShell remoting users", dcom: "DCOM users" }[role]}
              items={computer.local_groups[role]}
              collected
              empty=""
            />
          ),
      )}
    </section>
  );
}

/** A user or group clicked in the graph. */
export function PrincipalPanel({ sid, facts }: { sid: string; facts: (rows: [string, ReactNode][]) => ReactNode }) {
  const { data, error } = usePoll<DirectoryObject>(`/directory/object?name=${encodeURIComponent(sid)}`, 15000);
  if (error && !data) return <p className="error-text">{error}</p>;
  if (!data) return <p className="muted">Loading…</p>;
  return (
    <section>
      {facts([
        ["Type", data.type],
        ["Tier zero", yes(data.tier_zero, "yes: controls the domain")],
        ["Enabled", data.enabled ? undefined : "no"],
        ["Kerberoastable", yes(data.kerberoastable)],
        ["AS-REP roastable", yes(data.asrep_roastable)],
        ["Password never expires", yes(data.password_never_expires)],
        ["Description", data.description],
        ["SID", data.sid],
      ])}
      {data.admin_on && (
        <div className="panel-item">
          <strong>Local administrator on ({data.admin_on.total})</strong>
          {data.admin_on.total === 0 && <div className="muted">No computer in the collected data.</div>}
          {data.admin_on.computers.map((name) => (
            <div key={name}>{name}</div>
          ))}
        </div>
      )}
      {data.sessions_on && (
        <div className="panel-item">
          <strong>Sessions seen on ({data.sessions_on.total})</strong>
          {data.sessions_on.computers.map((name) => (
            <div key={name}>{name}</div>
          ))}
        </div>
      )}
      <div className="panel-item">
        <strong>Member of ({data.groups.length})</strong>
        <div className="muted">{data.groups.join(", ") || "No group in the collected data."}</div>
      </div>
    </section>
  );
}

/** Drop a SharpHound zip on the graph (or pick it) to feed the directory data. */
export function useDirectoryFeed(refresh: () => void) {
  const [state, setState] = useState<{ busy?: boolean; message?: string; error?: string }>({});
  const feed = (file?: File | null) => {
    if (!file) return;
    setState({ busy: true });
    upload<{ counts: Record<string, number>; file: string }>("/directory/import", file)
      .then((result) => {
        const counts = Object.entries(result.counts).map(([kind, n]) => `${n} ${kind}s`).join(", ");
        setState({ message: `Read ${result.file}: ${counts}.` });
        refresh();
      })
      .catch((problem: Error) => setState({ error: problem.message }));
  };
  const drop = {
    onDragOver: (event: DragEvent) => event.preventDefault(),
    onDrop: (event: DragEvent) => {
      event.preventDefault();
      feed(event.dataTransfer.files[0]);
    },
  };
  return { state, feed, drop };
}

export function DirectoryBar({ info, feed, state }: {
  info?: GraphData["directory"];
  feed: (file?: File | null) => void;
  state: { busy?: boolean; message?: string; error?: string };
}) {
  return (
    <div className="directory-bar">
      <strong>Directory</strong>{" "}
      {info ? (
        <span>
          computers: {info.computers} · matched to scanned hosts: {info.matched_hosts} · accounts held: {info.held_accounts}
          {info.principals_not_shown > 0 && ` · ${info.principals_not_shown} accounts not drawn`}
        </span>
      ) : (
        <span className="muted">no data. Drop a SharpHound zip on the graph, or choose it:</span>
      )}{" "}
      <label className="pick">
        {info ? "add a collection" : "choose file"}
        <input type="file" accept=".zip,.json" disabled={state.busy} onChange={(e) => { feed(e.target.files?.[0]); e.target.value = ""; }} />
      </label>
      {state.busy && <span className="muted"> reading…</span>}
      {state.message && <span className="muted"> {state.message}</span>}
      {state.error && <span className="error-text"> {state.error}</span>}
    </div>
  );
}
