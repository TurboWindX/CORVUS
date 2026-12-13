import type { PivotSession, Plan, RelaySession, Step } from "./api";

export interface LeftOpenItem {
  id: string;
  source: "plan" | "relay" | "pivot";
  refId: string;
  kind: string;
  title: string;
  what: string;
  howToClose: string;
  manualRevert: string;
  when: string;
  urgent: boolean;
  closedBy?: { planId: string; title: string; when: string };
}

type MatchKey =
  | { kind: "dacl"; changeKind: string; changeObject: string; right: string; principal: string }
  | { kind: "delegation"; delegateTo: string; delegateFrom: string }
  | { kind: "addcomputer"; computer: string }
  | { kind: "mssql"; op: string; host: string; linkedServer: string }
  | { kind: "plugin"; pluginId: string; run: string }
  | { kind: "other" };

const DACL_INVERSES = new Set(["remove_rights", "restore_ownership", "remove_group_member"]);
const MSSQL_CLOSES: Record<string, string> = {
  rollback: "privesc",
  disable_cmdshell: "enable_cmdshell",
  link_disable_cmdshell: "link_enable_cmdshell",
};

function str(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function norm(value: unknown): string {
  return str(value).toLowerCase();
}

function normComputer(value: unknown): string {
  return norm(value).replace(/\$+$/, "");
}

/**
 * What one plugin run was run with, as one string: its targets and its arguments, whatever order
 * they were written in. A cleanup closes a run only when it was given the same.
 */
function pluginRun(acting: Record<string, unknown>): string {
  const targets = Array.isArray(acting.targets) ? acting.targets.map((t) => norm(t)).sort() : [];
  const given = acting.arguments && typeof acting.arguments === "object" ? (acting.arguments as Record<string, unknown>) : {};
  const args = Object.keys(given)
    .sort()
    .map((name) => [name, given[name]]);
  return JSON.stringify([targets, args]);
}

function timestamp(iso: string): number {
  const parsed = Date.parse(iso);
  return Number.isNaN(parsed) ? 0 : parsed;
}

function planWhen(plan: Plan, step?: Step): string {
  return step?.finished || plan.finished || plan.created || "";
}

function describePlanWrite(plan: Plan, step: Step): { what: string; key: MatchKey } {
  const r = step.result ?? {};
  const acting = step.acting ?? {};
  const op = str(r.operation) || str(acting.operation);
  const changeKind = str(r.change_kind);
  const changeObject = str(r.change_object);

  if (plan.kind === "dacl") {
    const what =
      changeKind || changeObject
        ? `${changeKind || op || "dacl"} on ${changeObject || str(acting.target)}`
        : `${op || "dacl write"} on ${str(acting.target)}`;
    return {
      what: what.trim(),
      key:
        changeKind && changeObject
          ? {
              kind: "dacl",
              changeKind: changeKind.toLowerCase(),
              changeObject: changeObject.toLowerCase(),
              right: norm(acting.right),
              principal: norm(acting.principal),
            }
          : { kind: "other" },
    };
  }

  if (plan.kind === "delegation") {
    const to = str(r.delegate_to) || changeObject || str(acting.delegate_to);
    const from = str(r.delegate_from) || str(acting.delegate_from);
    const what = `${changeKind || op || "rbcd"} on ${to}${from ? ` (from ${from})` : ""}`;
    return {
      what: what.trim(),
      key: to
        ? { kind: "delegation", delegateTo: to.toLowerCase(), delegateFrom: from.toLowerCase() }
        : { kind: "other" },
    };
  }

  if (plan.kind === "addcomputer") {
    const computer = str(r.computer) || str(acting.computer_name);
    return {
      what: computer ? `machine account ${computer}` : "machine account added",
      key: computer ? { kind: "addcomputer", computer: normComputer(computer) } : { kind: "other" },
    };
  }

  if (plan.kind === "mssql") {
    const host = str(acting.host) || plan.targets[0] || "";
    const linked = str(acting.linked_server) || str(r.server);
    const what = `${op || "write"} on ${host}${linked ? ` → linked ${linked}` : ""}`;
    return {
      what: what.trim(),
      key:
        op && host
          ? { kind: "mssql", op: op.toLowerCase(), host: host.toLowerCase(), linkedServer: linked.toLowerCase() }
          : { kind: "other" },
    };
  }

  if (plan.kind === "plugin") {
    const pluginId = str(acting.plugin_id);
    const targets = Array.isArray(acting.targets) ? acting.targets.map((t) => str(t)).filter(Boolean) : [];
    return {
      what: `what plugin ${pluginId || "?"} left on ${targets.join(", ") || plan.targets.join(", ")}`,
      key: pluginId ? { kind: "plugin", pluginId, run: pluginRun(acting) } : { kind: "other" },
    };
  }

  const fallback =
    changeKind || changeObject ? `${changeKind || op || plan.kind} on ${changeObject}` : op || plan.kind;
  return { what: fallback.trim(), key: { kind: "other" } };
}

/**
 * Returns match score: 0 = no match, 1 = base match (change_kind/object or delegate_to),
 * 2 = exact match including optional fields (right/principal or delegate_from).
 */
function closingMatchScore(plan: Plan, step: Step, key: MatchKey): number {
  if (plan.status !== "done") return 0;
  const r = step.result ?? {};
  const acting = step.acting ?? {};
  const op = norm(r.operation) || norm(acting.operation);

  if (key.kind === "dacl" && plan.kind === "dacl") {
    if (!DACL_INVERSES.has(op) || r.reverted !== true) return 0;
    if (norm(r.change_kind) !== key.changeKind || norm(r.change_object) !== key.changeObject) return 0;
    const closeRight = norm(acting.right);
    const closePrincipal = norm(acting.principal);
    if (key.right && closeRight && key.right !== closeRight) return 0;
    if (key.principal && closePrincipal && key.principal !== closePrincipal) return 0;
    return (key.right && closeRight) || (key.principal && closePrincipal) ? 2 : 1;
  }

  if (key.kind === "delegation" && plan.kind === "delegation") {
    if (op !== "rbcd_remove" || (r.reverted !== true && r.removed !== true)) return 0;
    const to = norm(r.delegate_to) || norm(acting.delegate_to);
    if (!to || to !== key.delegateTo) return 0;
    const from = norm(r.delegate_from) || norm(acting.delegate_from);
    if (key.delegateFrom && from && key.delegateFrom !== from) return 0;
    return key.delegateFrom && from ? 2 : 1;
  }

  if (key.kind === "addcomputer" && plan.kind === "addcomputer") {
    if (op !== "delete" || r.removed !== true) return 0;
    const computer = normComputer(r.computer || acting.computer_name);
    return computer !== "" && computer === key.computer ? 2 : 0;
  }

  if (key.kind === "mssql" && plan.kind === "mssql") {
    const closes = MSSQL_CLOSES[op];
    if (!closes || closes !== key.op || r.error || r.changed !== true) return 0;
    const host = norm(acting.host || plan.targets[0]);
    if (!host || host !== key.host) return 0;
    if (key.op === "link_enable_cmdshell") {
      const linked = norm(acting.linked_server || r.server);
      return linked !== "" && linked === key.linkedServer ? 2 : 0;
    }
    return 2;
  }

  if (key.kind === "plugin" && plan.kind === "plugin") {
    // the plugin's own cleanup run, ended cleanly, with the targets and arguments of the run it closes
    if (acting.cleanup !== true || r.ok !== true) return 0;
    return str(acting.plugin_id) === key.pluginId && pluginRun(acting) === key.run ? 2 : 0;
  }

  return 0;
}

/**
 * Collect every directory / SQL Server write still in place from finished plans and relay sessions.
 * Each later closing plan closes at most ONE matching earlier kept write (preferring the most
 * specific match, then earliest open write), so two kept writes on the same object with only one
 * closing plan still leave the second write open.
 */
export function collectLeftOpen(
  plans: Plan[],
  relays: RelaySession[],
  pivots: PivotSession[] = [],
): { open: LeftOpenItem[]; closed: LeftOpenItem[] } {
  const ordered = [...plans].sort((a, b) => timestamp(planWhen(a)) - timestamp(planWhen(b)));
  const entries: { item: LeftOpenItem; key: MatchKey; at: number }[] = [];

  for (const plan of ordered) {
    for (const step of plan.steps) {
      const r = step.result ?? {};
      const kept =
        plan.status === "done" && (r.left_open === true || r.left_so === true || r.left_in_domain === true);
      const revertFailed = r.revert_failed === true;
      if (!kept && !revertFailed) continue;

      const { what, key } = describePlanWrite(plan, step);
      const when = planWhen(plan, step);
      const manualRevert = str(r.manual_revert);
      const howToClose = plan.note.trim() || manualRevert;
      entries.push({
        item: {
          id: `${plan.id}:${step.id}`,
          source: "plan",
          refId: plan.id,
          kind: plan.kind,
          title: plan.title,
          what,
          howToClose,
          manualRevert: manualRevert && manualRevert !== howToClose ? manualRevert : "",
          when,
          urgent: revertFailed,
        },
        key,
        at: timestamp(when),
      });
    }
  }

  // Match each closing plan 1-to-1 against the best (most specific, then earliest) unclosed entry.
  for (const plan of ordered) {
    if (plan.status !== "done") continue;
    for (const step of plan.steps) {
      const closedWhen = planWhen(plan, step);
      const closedAt = timestamp(closedWhen);
      let best: { item: LeftOpenItem; key: MatchKey; at: number } | null = null;
      let bestScore = 0;
      for (const entry of entries) {
        if (entry.item.closedBy) continue;
        if (closedAt < entry.at) continue;
        const score = closingMatchScore(plan, step, entry.key);
        if (score > bestScore) {
          bestScore = score;
          best = entry;
        }
      }
      if (best) {
        best.item.closedBy = { planId: plan.id, title: plan.title, when: closedWhen };
      }
    }
  }

  const open: LeftOpenItem[] = [];
  const closed: LeftOpenItem[] = [];
  for (const { item } of entries) {
    if (item.closedBy) closed.push(item);
    else open.push(item);
  }

  for (const session of relays) {
    session.changes.forEach((ch, idx) => {
      if (ch.reverted) return;
      open.push({
        id: `${session.id}:${idx}`,
        source: "relay",
        refId: session.id,
        kind: `relay:${session.scenario}`,
        title: `Relay ${session.scenario} → ${session.requested_target}`,
        what: `${ch.kind} on ${ch.object}${ch.value ? ` → ${ch.value}` : ""}`,
        howToClose: ch.revert_hint || session.note || "Revert manually in Active Directory.",
        manualRevert: "",
        when: ch.when || session.created,
        urgent: false,
      });
    });
  }

  for (const pivot of pivots) {
    if (!pivot.started_at || pivot.agent_removed) continue;
    const where = pivot.agent_path ? ` at ${pivot.agent_path}` : "";
    open.push({
      id: `${pivot.id}:agent`,
      source: "pivot",
      refId: pivot.id,
      kind: `pivot:${pivot.kind}`,
      title: `Pivot agent on ${pivot.agent_addr} (${pivot.interface || "ligolo"})`,
      what: `ligolo-ng agent binary placed on ${pivot.agent_addr}${where} (${pivot.status})`,
      howToClose:
        pivot.cleanup_hint ||
        `Stop the ligolo-ng agent process and remove the binary${where} on ${pivot.agent_addr}.`,
      manualRevert: "",
      when: pivot.started_at || pivot.created,
      urgent: pivot.status === "active" || pivot.status === "waiting_agent",
    });
  }

  open.sort((a, b) => timestamp(b.when) - timestamp(a.when));
  closed.sort((a, b) => timestamp(b.when) - timestamp(a.when));
  return { open, closed };
}
