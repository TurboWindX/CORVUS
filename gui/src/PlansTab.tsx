import { useState } from "react";
import { api, Plan, Step, usePoll } from "./api";
import { emptySought, summarizeStep } from "./plansummary";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

function StepRow({ plan, step, act, refresh }: { plan: Plan; step: Step; act: Act; refresh: () => void }) {
  const [text, setText] = useState("");
  const waiting = step.status === "waiting_output";
  const isScan = step.mode != null; // nmap steps set a mode; collect/enum/acting steps do not
  const info = isScan
    ? { text: "", cameBackEmpty: emptySought(step.result), isCleanSuccess: step.status === "done", targetOutput: "" }
    : summarizeStep(plan.kind, step.result, step.status);
  const empty = info.cameBackEmpty;
  const summary = info.text;
  const targetOutput = info.targetOutput;
  // The expected output file's extension drives the picker and the paste hint (XML for nmap, else whatever it is).
  const ext = step.output_file?.includes(".") ? step.output_file.slice(step.output_file.lastIndexOf(".")) : "";

  const submit = (body: string) =>
    act(async () => {
      await api(`/plans/${plan.id}/steps/${step.id}/output`, { text: body });
      setText("");
      refresh();
    });

  return (
    <li className={`step ${step.status}${empty ? " step-empty" : ""}`}>
      <div className="step-head">
        <span className={`badge ${!info.isCleanSuccess && step.status === "done" ? "ask" : step.status}`}>
          {step.status.replace("_", " ")}
          {empty && step.status === "done" ? " (empty)" : ""}
        </span>
        <strong>{step.title}</strong>
        {empty && (
          <span
            className="badge ask"
            title="Zero results: either nothing was there to find, or the tool did not report a refused login."
          >
            no {empty}
          </span>
        )}
        {isScan && step.result.hosts_up !== undefined && (
          <span className="muted">
            {String(step.result.hosts_up)} up · {String(step.result.open_ports)} open ports
            {Number(step.result.outside_plan_dropped) > 0 && ` · ${step.result.outside_plan_dropped} outside plan dropped`}
          </span>
        )}
        {summary && <span className="muted">{summary}</span>}
      </div>
      {step.command && (
        <div className="command">
          <code>{step.command}</code>
          <button onClick={() => void navigator.clipboard.writeText(step.command ?? "")}>copy</button>
        </div>
      )}
      {targetOutput && (
        <div className="target-output-box">
          <div className="muted">Command output (target text — bounded sample)</div>
          <pre className="target-output">{targetOutput}</pre>
        </div>
      )}
      {step.error && <div className="error-text">{step.error}</div>}
      {waiting && (
        <div className="upload">
          <p>
            Run the command on the client box, then bring back <code>{step.output_file}</code>: pick the file or paste
            its content.
          </p>
          <input
            type="file"
            accept={ext || undefined}
            onChange={async (event) => {
              const file = event.target.files?.[0];
              if (file) submit(await file.text());
            }}
          />
          <textarea
            placeholder={`…or paste the ${ext ? ext.slice(1).toUpperCase() : "output"} here`}
            value={text}
            onChange={(event) => setText(event.target.value)}
          />
          <button disabled={!text.trim()} onClick={() => submit(text)}>
            Submit output
          </button>
        </div>
      )}
    </li>
  );
}

/** Number of addresses in an IPv4 network written as a.b.c.d/n (0 when it is not one). */
function size(network: string): number {
  const [address, prefix = "32"] = network.split("/");
  return address.includes(":") ? 0 : 2 ** (32 - Number(prefix));
}

function Targets({ plan }: { plan: Plan }) {
  if (plan.targets.length === 0) return <>nothing</>;
  const pieces = plan.scope.flatMap((part) => part.pieces);
  const allowed = pieces.filter((piece) => piece.verdict === "allow").reduce((sum, piece) => sum + size(piece.network), 0);
  const total = pieces.reduce((sum, piece) => sum + size(piece.network), 0);
  // One contiguous range, or too few pieces to be worth folding: show them as they are.
  if (plan.targets.length <= 2 || total === 0) return <>{plan.targets.join(", ")}</>;
  return (
    <details className="fold">
      <summary>
        {plan.requested_targets.join(", ")} · {allowed} of {total} addresses
        {total > allowed && ` (${total - allowed} trimmed)`}
      </summary>
      <code>{plan.targets.join(" ")}</code>
    </details>
  );
}

function PlanCard({ plan, act, refresh }: { plan: Plan; act: Act; refresh: () => void }) {
  const pieces = plan.scope.flatMap((part) => part.pieces);
  const trimmed = pieces.filter((piece) => piece.verdict !== "allow");
  const emptyStep = plan.steps.map((s) => emptySought(s.result)).find(Boolean) ?? "";
  const decide = (what: "approve" | "reject") =>
    act(async () => {
      await api(`/plans/${plan.id}/${what}`, {});
      refresh();
    });

  return (
    <article className={`card${emptyStep ? " card-empty" : ""}`}>
      <div className="card-head">
        <span className={`badge ${emptyStep && plan.status === "done" ? "ask" : plan.status}`}>
          {plan.status.replace("_", " ")}
          {emptyStep && plan.status === "done" ? " · empty" : ""}
        </span>
        {emptyStep && (
          <span
            className="badge ask"
            title="Came back with nothing: check step evidence before assuming there was nothing to find (a login may have been refused)."
          >
            came back empty: no {emptyStep}
          </span>
        )}
        <span className="badge kind">{plan.kind.replace("_", " ")}</span>
        <h3>{plan.title}</h3>
        <span className="muted">
          {plan.id}
          {plan.kind === "scan" && ` · ${plan.transport} · ${plan.profile} · ${plan.port_range} ports`} · by{" "}
          {plan.requested_by}
          {plan.decided_by && plan.status !== "pending_approval" && ` · decided by ${plan.decided_by}`} ·{" "}
          {new Date(plan.created).toLocaleString()}
        </span>
      </div>

      <div className="table-wrap">
        <table className="scope">
          <tbody>
            <tr>
              <th>Will run against</th>
              <td>
                <Targets plan={plan} />
              </td>
            </tr>
            {trimmed.map((piece) => (
              <tr key={piece.network}>
                <th>Trimmed</th>
                <td>
                  {piece.network} <span className={`badge ${piece.verdict}`}>{piece.verdict}</span>{" "}
                  <span className="muted">{piece.rule}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {plan.note && <p className="note">{plan.note}</p>}
      {plan.autonomy && <p className="muted">{plan.autonomy}</p>}

      <ol className="steps">
        {plan.steps.map((step) => (
          <StepRow key={step.id} plan={plan} step={step} act={act} refresh={refresh} />
        ))}
      </ol>

      {plan.status === "pending_approval" && (
        <div className="decide">
          <button className="approve" onClick={() => decide("approve")}>
            Approve plan
          </button>
          <button onClick={() => decide("reject")}>Reject</button>
          <span className="muted">Later commands depend on earlier results; each is re-checked against scope before it runs.</span>
        </div>
      )}
    </article>
  );
}

export function PlansTab({ act, signedIn }: { act: Act; signedIn: boolean }) {
  const { data, refresh } = usePoll<Plan[]>("/plans", 1500);
  const [targets, setTargets] = useState("");
  const [profile, setProfile] = useState("careful");
  const [transport, setTransport] = useState("execute");
  const [ports, setPorts] = useState("top");

  const create = () =>
    act(async () => {
      await api("/plans", { targets: targets.split(/[\s,]+/).filter(Boolean), profile, transport, ports });
      setTargets("");
      void refresh();
    });

  return (
    <div className="plans">
      {!signedIn && (
        <div className="banner warn static">Read-only. Log in with the operator passphrase to create or approve plans.</div>
      )}
      <details className="card new-plan-fold">
        <summary>＋ New scan (nmap) — the assistant usually proposes plans for you</summary>
        <form
          className="new-plan"
          onSubmit={(event) => {
            event.preventDefault();
            void create();
          }}
        >
        <input placeholder="10.213.77.0/24 or dc01.corp.local" value={targets} onChange={(event) => setTargets(event.target.value)} />
        <select value={profile} onChange={(event) => setProfile(event.target.value)}>
          <option>careful</option>
          <option>normal</option>
          <option>fast</option>
        </select>
        <select value={ports} onChange={(event) => setPorts(event.target.value)}>
          <option value="top">top ports</option>
          <option value="internal">internal (curated AD/DB/mgmt)</option>
          <option value="all">all ports (slow)</option>
        </select>
        <select value={transport} onChange={(event) => setTransport(event.target.value)}>
          <option value="execute">execute (harness runs it)</option>
          <option value="render">render (I run it by hand)</option>
        </select>
        <button disabled={!targets.trim()}>Create plan</button>
        </form>
      </details>

      {data?.length === 0 && <div className="empty">No plans yet. Ask the assistant to scan a range, or create one above.</div>}
      {data?.map((plan) => <PlanCard key={plan.id} plan={plan} act={act} refresh={() => void refresh()} />)}
    </div>
  );
}
