import { useState } from "react";
import { api, GraphData, Mission, NextStep, Plan, usePoll } from "./api";
import { Console, ConsoleSize } from "./Console";
import { LiveGraph, NodeAction } from "./GraphTab";
import { MissionPanel } from "./MissionPanel";
import { NodePanel } from "./NodePanel";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

/**
 * The one screen the work happens on: the graph in the middle, the assistant's console
 * under it, and on the right either the Mission panel or the details of what was clicked.
 */
export function Workspace({
  act,
  signedIn,
  mission,
  plans,
  refreshPlans,
  leftOpenCount,
  refreshMission,
  openView,
  openAdvisories,
  visible,
}: {
  act: Act;
  signedIn: boolean;
  mission: Mission | null;
  plans: Plan[];
  refreshPlans: () => void;
  leftOpenCount: number;
  refreshMission: () => void;
  openView: (view: string) => void;
  openAdvisories: (host: string) => void;
  /** The workspace stays alive behind the other pages, so the conversation, the draft and the layout are kept. */
  visible: boolean;
}) {
  const sending = plans.some((plan) => plan.status === "running" || plan.status === "approved");
  const graph = usePoll<GraphData>("/graph", sending ? 1000 : 3000, visible); // pause while Workspace is hidden
  const [selected, setSelected] = useState<string | null>(null);
  const [kick, setKick] = useState(0);
  const [size, setSize] = useState<ConsoleSize>("normal");

  /** Send a message to the assistant. Throws when it cannot be sent; callers show the reason. */
  const ask = async (text: string) => {
    await api("/assistant/turn", { text });
    setSize((held) => (held === "small" ? "normal" : held));
    setKick((n) => n + 1);
  };

  /** Create a plan. It waits for approval in the console like any other. */
  const propose = (targets: string[], ports: "top" | "all") =>
    act(async () => {
      await api("/plans", { targets, ports });
      refreshPlans();
      refreshMission();
    });

  const run = (step: NextStep) => {
    if (step.kind === "plan" && step.targets) void propose(step.targets, step.ports ?? "top");
    else if (step.kind === "ask" && step.text) void act(() => ask(step.text ?? ""));
    else if (step.kind === "view" && step.view) openView(step.view);
  };

  const onNode = (action: NodeAction) => {
    if (action.kind === "scan-all") void propose([action.address], "all");
    else void act(() => ask(`Host ${action.address}: what is open, what stands out, and what would you check next?`));
  };

  const node = graph.data?.nodes.find((item) => item.id === selected);
  return (
    <div className="workspace">
      <div className="workspace-left">
        <LiveGraph
          data={graph.data}
          refresh={() => void graph.refresh()}
          selected={selected}
          select={setSelected}
          stop={(plan) => void act(async () => { await api(`/plans/${plan}/cancel`, {}); refreshPlans(); })}
          act={onNode}
          signedIn={signedIn}
          visible={visible}
        />
        <Console
          act={act}
          signedIn={signedIn}
          plans={plans}
          refreshPlans={() => { refreshPlans(); refreshMission(); }}
          chips={mission?.chips ?? []}
          kick={kick}
          ask={ask}
          openView={openView}
          size={size}
          setSize={setSize}
          visible={visible}
        />
      </div>
      <div className="side">
        {node ? (
          <NodePanel node={node} close={() => setSelected(null)} openAdvisories={openAdvisories} />
        ) : (
          <MissionPanel
            mission={mission}
            signedIn={signedIn}
            run={run}
            leftOpenCount={leftOpenCount}
            openLeftOpen={() => openView("Left open")}
            openCoverage={() => openView("Coverage")}
            onSelectHost={(addr) => setSelected(`host:${addr}`)}
          />
        )}
      </div>
    </div>
  );
}
