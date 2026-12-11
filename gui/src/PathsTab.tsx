import { useState } from "react";
import { usePoll } from "./api";

/**
 * Read-only routes from a held credential to domain admin, computed by the harness over the
 * directory collection and the depot. It runs nothing: each step says what it would take, the
 * tool that takes it, and whether the harness can run it. Names come from the collection (the
 * client's data) and are shown as text.
 */

interface Step {
  type: string;
  principal: string;
  sid: string;
  needs: string;
  action_class: string;
  technique: string;
  automated: boolean;
  tool?: string;
  changes_directory?: boolean;
  left_open?: boolean;
  missing?: string;
}

interface Path {
  from: string;
  from_sid: string;
  to: string;
  to_sid: string;
  length: number;
  steps: Step[];
  action_classes: string[];
  automated?: boolean;
}

interface Paths {
  loaded: boolean;
  goal?: string;
  held_accounts?: number;
  paths: Path[];
  blind_spots?: string[];
  reason?: string;
  note?: string;
}

const TYPE: Record<string, string> = {
  admin_to: "local admin",
  session: "session",
  kerberoast: "Kerberoast",
  asrep: "AS-REP roast",
  unconstrained: "unconstrained delegation",
  member_of: "group",
  member: "group",
  sid_history: "SID history",
  acl_shadowcred: "shadow credentials",
  acl_roast: "targeted Kerberoast",
  acl_reset: "password reset",
  acl_addmember: "add to group",
  acl_grant: "grant rights",
  acl_dcsync: "grant DCSync",
  dcsync: "DCSync",
  laps: "LAPS",
  rbcd: "RBCD",
  allowed_to_act: "allowed to act",
  constrained: "constrained delegation",
  gpo: "group policy",
};

function PathCard({ path, n }: { path: Path; n: number }) {
  return (
    <article className="card path">
      <div className="card-head">
        <span className="badge">{path.length === 0 ? "already have it" : `${path.length} step${path.length > 1 ? "s" : ""}`}</span>
        {path.length > 0 && path.automated === false && (
          <span className="badge ask" title="A step needs something the harness cannot do yet. It is shown for the operator; it is not a plan to propose.">
            lead for the operator
          </span>
        )}
        <h3>
          Route {n}: {path.from} → {path.to}
        </h3>
        <span className="muted">{path.action_classes.join(", ")}</span>
      </div>
      {path.steps.length === 0 ? (
        <p className="muted">The held credential is already domain admin.</p>
      ) : (
        <ol className="path-steps">
          {path.steps.map((step, i) => (
            <li key={i}>
              <span className={`badge ${step.action_class}`}>{TYPE[step.type] ?? step.type}</span>
              <span>{step.needs}</span>
              {step.technique && <span className="attck" title="MITRE ATT&CK technique">{step.technique}</span>}
              {step.tool && <span className="tag"> {step.tool} </span>}
              {step.changes_directory && (
                <span className="tag done" title="This step writes to the directory and puts it back in the same run.">
                  {" "}reverted{" "}
                </span>
              )}
              {step.left_open && (
                <span className="tag ask" title="This step writes to the directory and keeps the write, because the next step needs it. The plan says so until the step's last 'then' entry has taken it off.">
                  {" "}kept until undone{" "}
                </span>
              )}
              {!step.automated && step.action_class !== "passive" && (
                <span className="muted"> · not run by the harness yet{step.missing ? `: ${step.missing}` : ""}</span>
              )}
            </li>
          ))}
        </ol>
      )}
    </article>
  );
}

export function PathsTab() {
  const [goal, setGoal] = useState("");
  const [query, setQuery] = useState("");
  const { data } = usePoll<Paths>(`/paths${query ? `?goal=${encodeURIComponent(query)}` : ""}`, 4000);

  if (data && !data.loaded) {
    return (
      <div className="empty">
        No directory data. Feed a SharpHound collection on the Workspace graph, then routes to domain admin appear here.
      </div>
    );
  }

  return (
    <div className="paths">
      <form
        className="card"
        onSubmit={(event) => {
          event.preventDefault();
          setQuery(goal.trim());
        }}
      >
        <strong>Routes to domain admin</strong>
        <p className="muted">
          Computed from the directory collection and the credentials the depot holds. Read-only: nothing is sent and no
          step is run. Over group membership, local admin, sessions, roasting, unconstrained delegation and the rights
          collected on every object. Routes the harness can run whole come first; a "lead" needs something the harness
          cannot do yet.
        </p>
        <div className="row">
          <input placeholder="goal: a user, group or SID (empty = any domain admin)" value={goal} onChange={(e) => setGoal(e.target.value)} />
          <button>Find routes</button>
          {query && (
            <button type="button" onClick={() => { setGoal(""); setQuery(""); }}>
              Clear
            </button>
          )}
        </div>
      </form>

      {data && (
        <div className="muted path-sub">
          Goal: {data.goal} · credentials held: {data.held_accounts ?? 0}
        </div>
      )}
      {data?.reason && <div className="banner warn static">{data.reason}</div>}
      {data?.paths.map((path, i) => <PathCard key={`${path.from_sid}-${path.to_sid}-${i}`} path={path} n={i + 1} />)}
      {data?.blind_spots && data.blind_spots.length > 0 && (
        <div className="card blind">
          <strong>Not collected</strong>
          <ul>
            {data.blind_spots.map((spot) => (
              <li key={spot} className="muted">
                {spot}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
