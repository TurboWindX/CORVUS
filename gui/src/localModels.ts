/**
 * Two settings of the local models that the operator makes in the GUI, and the text shown for
 * them: which ports of this machine the assistant may reach, and how long a model of the bundled
 * engine stays loaded. Pure, so that the wording and the checks are tested without a browser.
 */

export type HostPortChoice = { allow: boolean; ports: number[] };
export type HostPortReset = { previous: HostPortChoice; environment: HostPortChoice };

export interface HostLLMState {
  /** False when this stack has no control socket to the assistant's firewall. */
  available: boolean;
  reason: string;
  allowed: boolean;
  ports: number[];
  /** The addresses of this machine as the assistant's container sees them; empty when closed. */
  addresses: string[];
  /** An invalid saved choice keeps host access closed until the operator replaces it. */
  source: string;
  environment?: HostPortChoice;
  reset_problem?: string;
  locked: boolean;
  problem: string;
}

export interface KeepAliveState {
  /** Seconds a model stays loaded after its last use; null: the engine's own setting. */
  seconds: number | null;
  min_seconds: number;
  max_seconds: number;
  /** "bundled" when there is a bundled engine to apply it to. */
  applies_to: string;
}

export const MIN_HOST_PORT = 1024;
export const MAX_HOST_PORTS = 8;

/** The ports typed into the field ("11434, 1234"), or why they are not accepted. */
export function parsePorts(text: string): { ports: number[]; error: string } {
  const seen = new Set<number>();
  for (const piece of text.split(/[\s,;]+/)) {
    if (!piece) continue;
    if (!/^\d{1,5}$/.test(piece)) return { ports: [], error: `"${piece}" is not a port.` };
    const port = Number(piece);
    if (port < MIN_HOST_PORT || port > 65535) {
      return { ports: [], error: `Port ${port} is outside ${MIN_HOST_PORT}-65535.` };
    }
    seen.add(port);
  }
  if (seen.size > MAX_HOST_PORTS) return { ports: [], error: `At most ${MAX_HOST_PORTS} ports.` };
  return { ports: [...seen].sort((a, b) => a - b), error: "" };
}

/** One line on what the assistant can reach on this machine right now. */
export function hostLine(state: HostLLMState): string {
  if (!state.available) return "This stack cannot change it from here.";
  if (!state.locked) return `The assistant's firewall is not in place: ${state.problem || "no reason given"}.`;
  if (!state.allowed) return "Closed: the assistant cannot reach this machine.";
  const ports = state.ports.join(", ");
  if (state.addresses.length === 0) {
    return `Open on ports ${ports}, but the address of this machine was not found: nothing is reachable.`;
  }
  return `Open: the assistant reaches this machine (${state.addresses.join(", ")}) on ports ${ports}.`;
}

/** Identify effective defaults even when they match a previous manual choice. */
export function sourceLine(state: HostLLMState): string {
  return state.available && state.source === "environment"
    ? "The stack's environment variables decide."
    : "";
}

export const KEEP_ALIVE_PRESETS = [300, 1800, 7200, 28800, 86400];

export function keepAliveLabel(seconds: number): string {
  if (seconds % 86400 === 0) return `${seconds / 86400} d`;
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  if (seconds % 60 === 0) return `${seconds / 60} min`;
  return `${seconds} s`;
}

/** The choices of the field: the engine's own, the presets, and the present value if it is none of them. */
export function keepAliveOptions(current: number | null): { value: string; label: string }[] {
  const values = [...KEEP_ALIVE_PRESETS];
  if (current !== null && !values.includes(current)) values.push(current);
  values.sort((a, b) => a - b);
  return [
    { value: "", label: "Engine's own setting" },
    ...values.map((seconds) => ({ value: String(seconds), label: keepAliveLabel(seconds) })),
  ];
}
