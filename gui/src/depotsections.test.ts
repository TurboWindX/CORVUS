import { describe, expect, it } from "vitest";
import type { DirectorySummary, LootItem } from "./api";
import { partitionDepotItems } from "./depotsections";

function makeItem(overrides: Partial<LootItem> & { id: string; kind: string }): LootItem {
  return {
    account: "alice",
    realm: "corp.example",
    hash_type: "",
    hashcat_mode: null,
    file: null,
    hash_name: "",
    label: "",
    found_on: [],
    works_on: [],
    status: "untested",
    tags: [],
    meta: {},
    note: "",
    cracked: false,
    cracked_as: null,
    cracked_from: [],
    shared_by: 1,
    sources: [],
    sightings: 1,
    first_seen: "2026-12-10T08:00:00Z",
    last_seen: "2026-12-10T08:00:00Z",
    ...overrides,
  };
}

describe("partitionDepotItems", () => {
  it("places every item in at most one of the three sections, or in none", () => {
    const items: LootItem[] = [
      makeItem({ id: "t1", kind: "ticket", account: "alice", first_seen: "2026-12-10T08:00:00Z" }),
      makeItem({ id: "c1", kind: "certificate", account: "dc01$" }),
      makeItem({ id: "c2", kind: "certificate", account: "bob" }),
      makeItem({
        id: "h1",
        kind: "hash",
        account: "RID-1001",
        hash_type: "sntp_ms",
        hashcat_mode: null,
        hash_name: "SNTP-MS timeroast (hashcat >= 7.0 mode 31300)",
        tags: ["machine"],
      }),
      // None of the three sections:
      makeItem({ id: "h2", kind: "hash", hash_type: "nt", hashcat_mode: 1000, hash_name: "NT hash" }),
      makeItem({ id: "h3", kind: "hash", hash_type: "unknown", hashcat_mode: null, hash_name: "not recognised" }),
      makeItem({ id: "h4", kind: "hash", hash_type: "", hashcat_mode: null }),
      makeItem({ id: "p1", kind: "password", account: "carol" }),
    ];

    const directory: DirectorySummary = {
      loaded: true,
      certificates: {
        total: 1,
        accounts: [{ name: "DC01$", loot: ["c1"] }],
      },
    };

    const nowMs = Date.parse("2026-12-10T11:30:00Z"); // 3.5 hours after 08:00
    const res = partitionDepotItems(items, directory, nowMs);

    // Partition disjointness check
    const ids = [
      ...res.tickets.map((x) => x.id),
      ...res.certificates.map((x) => x.id),
      ...res.exportOnly.map((x) => x.id),
    ];
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).toEqual(["t1", "c1", "c2", "h1"]);

    // Tickets details
    expect(res.tickets[0].ageHours).toBe(3.5);
    expect(res.tickets[0].hoverText).toBe("added 3 hours ago; a ticket-granting ticket normally lives ten hours");

    // Certificates waitingForLogin annotation
    expect(res.certificates.find((c) => c.id === "c1")?.waitingForLogin).toBe(true);
    expect(res.certificates.find((c) => c.id === "c2")?.waitingForLogin).toBe(false);

    // Kept for export details
    expect(res.exportOnly[0].hashType).toBe("sntp_ms");
    expect(res.exportOnly[0].description).toContain("SNTP-MS");
    expect(res.exportableCount).toBe(1);
    expect(res.exportHasMachine).toBe(true);
  });

  it("handles singular 1 hour hover text and excludes cracked hashes from exportableCount", () => {
    const items: LootItem[] = [
      makeItem({ id: "t1", kind: "ticket", first_seen: "2026-12-10T10:00:00Z" }),
      makeItem({ id: "h1", kind: "hash", hash_type: "yescrypt", hashcat_mode: null, hash_name: "yescrypt", cracked: true }),
    ];
    const nowMs = Date.parse("2026-12-10T11:15:00Z");
    const res = partitionDepotItems(items, null, nowMs);
    expect(res.tickets[0].hoverText).toBe("added 1 hour ago; a ticket-granting ticket normally lives ten hours");
    expect(res.exportOnly).toHaveLength(1);
    expect(res.exportableCount).toBe(0);
  });
});
