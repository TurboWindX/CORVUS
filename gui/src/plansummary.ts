function str(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function strList(value: unknown): string[] {
  return Array.isArray(value) ? value.map(str).filter(Boolean) : [];
}

/** What a plan went looking for and did not get ("" when not flagged empty). */
export function emptySought(result: Record<string, unknown> | null | undefined): string {
  const value = result?.came_back_empty;
  if (typeof value === "string" && value.trim()) return value.trim();
  if (value === true) return "results";
  return "";
}

/**
 * A short "key value · key value" line from a step's result. Scalars only — nested lists/dicts are
 * skipped, and long strings (hashes, paths) are dropped so the head stays a summary, not a data dump.
 */
export function summarizeResult(result: Record<string, unknown>): string {
  return Object.entries(result)
    .filter(([key, value]) => {
      if (key === "came_back_empty" || key === "output") return false;
      if (typeof value === "number" || typeof value === "boolean") return true;
      return typeof value === "string" && value.length <= 32;
    })
    .map(([key, value]) => `${key.replace(/_/g, " ")} ${value}`)
    .join(" · ");
}

export interface StepSummary {
  text: string;
  cameBackEmpty: string;
  isCleanSuccess: boolean;
  targetOutput: string;
}

function summarizeNxcReads(result: Record<string, unknown>): string {
  const mod = str(result.module) || "read";
  const meta =
    result.metadata && typeof result.metadata === "object"
      ? (result.metadata as Record<string, unknown>)
      : {};
  const secretsFound = Number(result.secrets_found ?? 0);
  const err = str(meta.error) || str(result.error);
  const parts: string[] = [mod];

  if (mod === "pre2k") {
    const pre = strList(meta.precreated);
    const tgts = strList(meta.tgt_accounts);
    const count = Number(meta.count ?? pre.length);
    const tgtCount = Number(meta.tgt_count ?? tgts.length);
    const preview = pre.length > 0 ? ` (${pre.slice(0, 4).join(", ")}${pre.length > 4 ? "…" : ""})` : "";
    parts.push(`${count} pre-created${preview}`);
    parts.push(`${tgtCount} TGT`);
    parts.push(`${secretsFound} secret${secretsFound === 1 ? "" : "s"} stored`);
  } else if (mod === "webdav") {
    const hosts = strList(meta.hosts);
    if (meta.enabled === true) {
      parts.push(`WebClient enabled${hosts.length ? ` on ${hosts.join(", ")}` : ""}`);
    } else {
      parts.push("WebClient not enabled");
    }
  } else if (mod === "timeroast") {
    const rids = Array.isArray(meta.rids) ? meta.rids : [];
    const count = Number(meta.count ?? rids.length);
    parts.push(`${count} RID${count === 1 ? "" : "s"}`);
    parts.push(`${secretsFound} hash${secretsFound === 1 ? "" : "es"} stored`);
  } else {
    const metaNames = Object.entries(meta)
      .filter(([, v]) => Array.isArray(v) && v.length > 0)
      .map(([k, v]) => `${(v as unknown[]).length} ${k.replace(/_/g, " ")}`);
    if (metaNames.length > 0) parts.push(metaNames.join(", "));
    else if (meta.count !== undefined) parts.push(`${Number(meta.count)} rows`);
    parts.push(`${secretsFound} secret${secretsFound === 1 ? "" : "s"} stored`);
  }

  if (err) parts.push(`error: ${err}`);
  return parts.join(" · ");
}

/** Readable summary for a step result across all plan kinds. */
export function summarizeStep(
  kind: string,
  result: Record<string, unknown> | null | undefined,
  stepStatus = "done",
): StepSummary {
  const r = result ?? {};
  const cameBackEmpty = emptySought(r);
  const targetOutput = typeof r.output === "string" && r.output ? r.output : "";
  const err = str(r.error);

  if (Object.keys(r).length === 0) {
    return {
      text: "",
      cameBackEmpty: "",
      isCleanSuccess: stepStatus === "done",
      targetOutput: "",
    };
  }

  let text = "";

  if (kind === "addcomputer") {
    const op = str(r.operation);
    const computer = str(r.computer);
    if (op === "delete") {
      if (r.removed) {
        const closed = Number(r.depot_items_closed || 0);
        text = `deleted ${computer || "machine account"}${closed > 0 ? ` · ${closed} depot item${closed === 1 ? "" : "s"} closed` : ""}`;
      } else {
        text = `not deleted${err ? `: ${err}` : ""}`;
      }
    } else if (r.added) {
      const parts = [`added ${computer || "machine account"}`];
      if (r.password_stored) parts.push("password in depot");
      if (r.left_in_domain) parts.push("left in domain");
      text = parts.join(" · ");
    } else {
      text = `not added${err ? `: ${err}` : ""}`;
    }
  } else if (kind === "coerce") {
    const victim = str(r.victim);
    const listener = str(r.listener);
    const method = str(r.method);
    const exploited = Number(r.exploited || 0);
    const vuln = strList(r.vulnerable);
    const parts: string[] = [];
    if (victim && listener) parts.push(`${victim} → ${listener}${method ? ` (${method})` : ""}`);
    parts.push(exploited > 0 ? `exploited ${exploited}` : "not triggered");
    parts.push(vuln.length > 0 ? `vulnerable: ${vuln.join(", ")}` : "none vulnerable");
    text = parts.join(" · ");
  } else if (kind === "cert_auth") {
    const account = str(r.account);
    const parts: string[] = [];
    if (account) parts.push(account);
    if (r.hash_stored) parts.push("NT hash stored");
    if (r.ticket_stored) parts.push("TGT stored");
    if (err) parts.push(`error: ${err}`);
    text = parts.length > 0 ? parts.join(" · ") : "no credential recovered";
  } else if (kind === "gettgt") {
    const account = str(r.account);
    const parts: string[] = [];
    if (account) parts.push(account);
    parts.push(r.ticket_stored ? "TGT stored in depot" : "no ticket stored");
    if (err) parts.push(`error: ${err}`);
    text = parts.join(" · ");
  } else if (kind === "nxc_reads") {
    text = summarizeNxcReads(r);
  } else if (kind === "mssql") {
    const op = str(r.operation);
    const parts: string[] = [];
    if (op === "logins") {
      parts.push(`logins: ${Number(r.count ?? 0)}`);
    } else if (op === "links") {
      const links = Array.isArray(r.links) ? r.links : [];
      const names = links
        .map((row) => (row && typeof row === "object" ? str((row as Record<string, unknown>).server) : ""))
        .filter(Boolean);
      parts.push(
        `links: ${Number(r.count ?? links.length)}${names.length ? ` (${names.slice(0, 5).join(", ")}${names.length > 5 ? "…" : ""})` : ""}`,
      );
    } else if (op === "priv" || op === "privesc" || op === "rollback") {
      parts.push(op);
      if (r.sysadmin) parts.push("sysadmin");
      if (r.db_owner) parts.push("db_owner");
      if (Array.isArray(r.impersonations) && r.impersonations.length > 0) {
        parts.push(`${r.impersonations.length} impersonation${r.impersonations.length === 1 ? "" : "s"}`);
      }
      if (r.changed) parts.push(op === "rollback" ? "sysadmin removed" : "changed");
      if (r.left_so) parts.push("left on server");
    } else if (
      op === "enable_cmdshell" ||
      op === "disable_cmdshell" ||
      op === "link_enable_cmdshell" ||
      op === "link_disable_cmdshell"
    ) {
      const state = str(r.state);
      const server = str(r.server);
      parts.push(`xp_cmdshell ${state || (r.changed ? "changed" : op)}${server ? ` on ${server}` : ""}`);
      if (r.left_so) parts.push("left on server");
    } else if (op === "exec" || op === "link_exec") {
      const bytes = Number(r.output_bytes ?? 0);
      parts.push(`${op}: ${r.ran ? "ran" : "not run"}${bytes > 0 ? ` (${bytes} B)` : ""}`);
    } else {
      text = summarizeResult(r);
    }
    if (!text) {
      if (err) parts.push(`error: ${err}`);
      text = parts.join(" · ");
    }
  } else {
    text = summarizeResult(r);
  }

  const quality = r.completeness as { state?: unknown; reason?: unknown } | undefined;
  const state = str(quality?.state);
  const qualified = quality !== undefined && state !== "complete";
  const isCleanSuccess = stepStatus === "done" && !cameBackEmpty && !err && !qualified;
  if (cameBackEmpty) {
    const emptyNote = `came back empty (no ${cameBackEmpty})`;
    text = text ? `${emptyNote} · ${text}` : emptyNote;
  }

  if (qualified) {
    const label = state === "partial" ? "Partial result" : state === "failed" ? "Read failed" : "Unverified result";
    const reason = str(quality?.reason).replace(/_/g, " ");
    text = [reason ? `${label} (${reason})` : label, text].filter(Boolean).join(" · ");
  }
  return { text, cameBackEmpty, isCleanSuccess, targetOutput };
}
