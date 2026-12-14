/**
 * Pure navigation-rail status indicators derived from already-polled engagement state.
 * Kept pure so every badge/dot rule is unit-tested with Vitest and adds zero extra network requests.
 */

import type { Engagement, IntelStatus, Mission, NetworkInfo, PivotSession, Plan, RelaySession } from "./api";
import { collectLeftOpen } from "./leftopen";
import { describeRelayLive } from "./relaylive";

export type IndicatorTone = "accent" | "allow" | "ask" | "deny" | "muted";

export interface NavIndicator {
  /** Short pill text (e.g. "2" or "L2"), or empty when rendering a status dot only. */
  label?: string;
  /** Render a compact status dot instead of a text pill when `label` is omitted. */
  dot?: boolean;
  /** Gentle pulse animation for actively running/listening states. */
  pulse?: boolean;
  tone: IndicatorTone;
  title: string;
}

export interface NavStatusInput {
  mission: Mission | null;
  plans: Plan[];
  relays: RelaySession[];
  pivots?: PivotSession[];
  engagement: Engagement | null;
  network: NetworkInfo | null;
  intel?: IntelStatus | null;
}

export function deriveNavIndicators(input: NavStatusInput): Record<string, NavIndicator> {
  const out: Record<string, NavIndicator> = {};
  const { mission, plans, relays, pivots = [], engagement, network, intel } = input;

  // Plans: waiting approval count takes priority; otherwise show a live dot when something runs.
  const waiting = mission?.waiting.length ?? plans.filter((p) => p.status === "pending_approval").length;
  const running =
    mission?.running.length ?? plans.filter((p) => p.status === "running" || p.status === "approved").length;
  if (waiting > 0) {
    out.Plans = {
      label: String(waiting),
      tone: "ask",
      title: `${waiting} plan${waiting === 1 ? "" : "s"} waiting for operator approval`,
    };
  } else if (running > 0) {
    out.Plans = {
      dot: true,
      pulse: true,
      tone: "accent",
      title: `${running} plan${running === 1 ? "" : "s"} running`,
    };
  }

  // Relay: failed/unreachable listener > landed > pending approval > listening.
  const pendingRelays = relays.filter((s) => s.status === "pending_approval").length;
  const activeRelays = relays.filter((s) => s.status === "listening");
  if (activeRelays.length > 0) {
    const views = activeRelays.map((s) => describeRelayLive(s, { polled: true }));
    if (views.some((v) => v.listenerState === "died" || v.listenerState === "unreachable")) {
      out.Relay = {
        dot: true,
        tone: "deny",
        title: "A relay listener died or the runner is unreachable",
      };
    } else if (views.some((v) => v.landed)) {
      out.Relay = {
        dot: true,
        tone: "ask",
        title: "Relay listener active — something has landed",
      };
    } else {
      out.Relay = {
        dot: true,
        pulse: true,
        tone: "allow",
        title: `${activeRelays.length} relay listener${activeRelays.length === 1 ? "" : "s"} up`,
      };
    }
  } else if (pendingRelays > 0) {
    out.Relay = {
      label: String(pendingRelays),
      tone: "ask",
      title: `${pendingRelays} relay session${pendingRelays === 1 ? "" : "s"} waiting for approval`,
    };
  }

  // Left open: unreverted AD/SQL/relay writes and open pivots/agents; red if any failed auto-revert is urgent.
  const leftOpen = collectLeftOpen(plans, relays, pivots).open;
  if (leftOpen.length > 0) {
    const urgent = leftOpen.some((item) => item.urgent);
    out["Left open"] = {
      label: String(leftOpen.length),
      tone: urgent ? "deny" : "ask",
      title: urgent
        ? `${leftOpen.length} change${leftOpen.length === 1 ? "" : "s"} left open (includes failed auto-revert)`
        : `${leftOpen.length} change${leftOpen.length === 1 ? "" : "s"} left open`,
    };
  }

  // Cracking: active dot when a crack plan is running.
  const crackingNow = plans.some((p) => p.kind === "crack" && (p.status === "running" || p.status === "approved"));
  if (crackingNow) {
    out.Cracking = {
      dot: true,
      pulse: true,
      tone: "accent",
      title: "Hashcat cracking in progress",
    };
  }

  // Findings: subtle muted count of proposed findings awaiting review.
  const proposed = mission?.findings.proposed ?? 0;
  if (proposed > 0) {
    out.Findings = {
      label: String(proposed),
      tone: "muted",
      title: `${proposed} proposed finding${proposed === 1 ? "" : "s"} to review`,
    };
  }

  // Evidence: unacknowledged harness issues reported by Raven or Crows during unattended runs.
  const harnessIssues = mission?.harness_issues ?? 0;
  if (harnessIssues > 0) {
    out.Evidence = {
      label: String(harnessIssues),
      tone: "ask",
      title: `${harnessIssues} unacknowledged harness issue${harnessIssues === 1 ? "" : "s"} reported by the assistant`,
    };
  }

  // Advisories: surface only high-signal unreviewed CVE/KEV matches (exact version or KEV with EPSS >= 50%).
  const highSignal = intel?.matches_summary?.unreviewed_high_signal ?? 0;
  if (highSignal > 0) {
    out.Advisories = {
      label: String(highSignal),
      tone: "ask",
      title: `${highSignal} high-signal CVE/KEV match${highSignal === 1 ? "" : "es"} to review`,
    };
  }

  // Network: red dot on egress problem, quiet green dot when egress is sealed.
  if (network?.egress) {
    if (network.egress.problem) {
      out.Network = {
        dot: true,
        tone: "deny",
        title: `Egress blocked: ${network.egress.problem}`,
      };
    } else if (network.vantage.egress?.locked) {
      out.Network = {
        dot: true,
        tone: "allow",
        title: `Egress sealed via ${network.vantage.egress.interface ?? "adapter"}`,
      };
    }
  }

  // Autonomy: compact L0–L3 level pill colored by risk ceiling.
  if (engagement) {
    const lvl = engagement.autonomy_level;
    const tone: IndicatorTone = lvl >= 3 ? "deny" : lvl === 2 ? "ask" : "muted";
    out.Autonomy = {
      label: `L${lvl}`,
      tone,
      title: `Autonomy level L${lvl}`,
    };
  }

  return out;
}
