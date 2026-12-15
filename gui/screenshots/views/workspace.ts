import type { Shot } from "../shot.ts";

/** The Workspace: the graph, the assistant's console with a plan waiting, the Mission panel. */
export const shot: Shot = {
  file: "workspace.png",
  title: "Workspace: live topology, mission and inline approvals",
  caption:
    "The graph of what has been found, the mission's state and next step, and the assistant's console with the plan that waits for approval.",
  view: "Workspace",
  ready: [".react-flow__node.host", ".react-flow__node.finding", ".console .chat-msg.assistant", ".plan-mini", ".mission .host"],
};
