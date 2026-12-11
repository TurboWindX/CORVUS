import type { DirectorySummary, LootItem } from "./api";

export interface TicketRow {
  id: string;
  account: string;
  realm: string;
  label: string;
  added: string;
  ageHours: number;
  hoverText: string;
  status: string;
}

export interface CertificateRow {
  id: string;
  account: string;
  realm: string;
  label: string;
  waitingForLogin: boolean;
  status: string;
}

export interface ExportOnlyHashRow {
  id: string;
  account: string;
  realm: string;
  hashType: string;
  description: string;
  cracked: boolean;
  machine: boolean;
  blank: boolean;
  status: string;
}

export interface DepotSections {
  tickets: TicketRow[];
  certificates: CertificateRow[];
  exportOnly: ExportOnlyHashRow[];
  exportableCount: number;
  exportHasMachine: boolean;
}

/**
 * Partition depot items into the three dedicated overview sections:
 *   1. Tickets (`kind === "ticket"`), with age in hours and the TGT lifetime hover note.
 *   2. Certificates (`kind === "certificate"`), annotated with `directory_summary.certificates`.
 *   3. Kept for export (`kind === "hash"`, `hashcat_mode === null`, `hash_type` not empty / `"unknown"`).
 *
 * Every item lands in at most one of the three sections, or in none. Never reads or exposes
 * secret values.
 */
export function partitionDepotItems(
  items: LootItem[],
  directory?: DirectorySummary | null,
  nowMs: number = Date.now(),
): DepotSections {
  const waitingIds = new Set<string>();
  const waitingNames = new Set<string>();
  for (const acct of directory?.certificates?.accounts ?? []) {
    if (acct.name) waitingNames.add(acct.name.trim().toLowerCase());
    for (const id of acct.loot ?? []) waitingIds.add(id);
  }

  const tickets: TicketRow[] = [];
  const certificates: CertificateRow[] = [];
  const exportOnly: ExportOnlyHashRow[] = [];

  for (const item of items) {
    if (item.kind === "ticket") {
      const added = item.first_seen || item.last_seen || "";
      const parsed = Date.parse(added);
      const rawHours = Number.isNaN(parsed) ? 0 : Math.max(0, (nowMs - parsed) / 3_600_000);
      const ageHours = Math.round(rawHours * 10) / 10;
      const whole = Math.floor(rawHours);
      const unit = whole === 1 ? "hour" : "hours";
      tickets.push({
        id: item.id,
        account: item.account,
        realm: item.realm,
        label: item.label,
        added,
        ageHours,
        hoverText: `added ${whole} ${unit} ago; a ticket-granting ticket normally lives ten hours`,
        status: item.status,
      });
    } else if (item.kind === "certificate") {
      const waitingForLogin =
        waitingIds.has(item.id) ||
        (Boolean(item.account) && waitingNames.has(item.account.trim().toLowerCase()));
      certificates.push({
        id: item.id,
        account: item.account,
        realm: item.realm,
        label: item.label,
        waitingForLogin,
        status: item.status,
      });
    } else if (
      item.kind === "hash" &&
      item.hashcat_mode === null &&
      Boolean(item.hash_type) &&
      item.hash_type.trim().toLowerCase() !== "unknown"
    ) {
      const tags = item.tags ?? [];
      exportOnly.push({
        id: item.id,
        account: item.account,
        realm: item.realm,
        hashType: item.hash_type,
        description: item.hash_name || item.hash_type,
        cracked: Boolean(item.cracked),
        machine: tags.includes("machine"),
        blank: tags.includes("blank"),
        status: item.status,
      });
    }
  }

  const uncrackedExport = exportOnly.filter((h) => !h.cracked && !h.blank);
  return {
    tickets,
    certificates,
    exportOnly,
    exportableCount: uncrackedExport.length,
    exportHasMachine: uncrackedExport.some((h) => h.machine),
  };
}
