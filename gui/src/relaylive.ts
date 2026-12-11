import type { RelaySession } from "./api";

export type ListenerState = "up" | "died" | "unreachable" | "checking" | "not_reported" | "idle";

export interface RelayLiveView {
  show: boolean;
  listenerState: ListenerState;
  listenerLabel: string;
  landed: boolean;
  landedLabel: string;
  landedItems: string[];
  note: string;
  execOutput: string;
  canStop: boolean;
  warn: boolean;
}

/**
 * Derive the live-status presentation for one relay session, handling:
 * - missing `live` property altogether (older core that predates live runner probing),
 * - `failed` listener on the runner while session status may still say `listening`,
 * - `unreachable` runner,
 * - landed flags and bounded `exec_output`.
 */
export function describeRelayLive(
  session: RelaySession,
  opts?: { polled?: boolean; pollError?: string | null },
): RelayLiveView {
  const hasLiveField = session.live !== undefined && session.live !== null;
  const live = hasLiveField ? session.live! : {};
  const liveStatus = typeof live.status === "string" ? live.status : "";
  const landed = Boolean(
    live.landed || live.sam_done || live.lsa_done || live.exec_done || live.cert_minted || live.computer_added,
  );

  const landedItems: string[] = [];
  if (live.sam_done) landedItems.push("SAM dumped");
  if (live.lsa_done) landedItems.push("LSA dumped");
  if (live.exec_done) landedItems.push("command ran");
  if (live.cert_minted) landedItems.push("certificate minted");
  if (live.computer_added) landedItems.push("computer added");
  if (Array.isArray(live.adcs_services) && live.adcs_services.length > 0) {
    landedItems.push(`AD CS: ${live.adcs_services.join(", ")}`);
  }

  let listenerState: ListenerState = "idle";
  let listenerLabel = "";
  if (session.status === "failed" || liveStatus === "failed") {
    listenerState = "died";
    listenerLabel = "listener died";
  } else if (liveStatus === "unreachable") {
    listenerState = "unreachable";
    listenerLabel = "runner unreachable";
  } else if (session.status === "listening" && liveStatus === "listening") {
    listenerState = "up";
    listenerLabel = "listener up";
  } else if (session.status === "listening" && !hasLiveField) {
    listenerState = "not_reported";
    listenerLabel = "live status not reported by this core";
  } else if (session.status === "listening") {
    listenerState = opts?.polled ? "not_reported" : "checking";
    listenerLabel = opts?.polled ? "live status not reported by this core" : "checking listener…";
  }

  const show =
    listenerState !== "idle" ||
    landed ||
    landedItems.length > 0 ||
    Boolean(live.note) ||
    Boolean(opts?.pollError);

  const execOutput = typeof session.exec_output === "string" ? session.exec_output : "";
  const canStop = session.status === "listening" || session.status === "failed";
  const warn = listenerState === "died" || session.note.includes("WARNING");

  return {
    show,
    listenerState,
    listenerLabel,
    landed,
    landedLabel: landed ? "something has landed" : "",
    landedItems,
    note: typeof live.note === "string" ? live.note : "",
    execOutput,
    canStop,
    warn,
  };
}
