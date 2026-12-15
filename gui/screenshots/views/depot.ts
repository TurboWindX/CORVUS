import type { DirectorySummary, FileQuota, LootItem, LootListing } from "../../src/api";
import { at } from "../fixtures.ts";
import type { Shot } from "../shot.ts";

/*
 * The depot of the invented engagement, as GET /loot lists it: no secret value is in a listing, and
 * none is here. How it got there, in the order it happened:
 *   17:19  AS-REP roast against DC01: l.brandt asks for no pre-authentication
 *   17:21  the operator cracks that hash on a machine of their own and imports the potfile: the first login
 *   17:22  timeroast against DC01: an SNTP-MS hash, which the runner's hashcat has no mode for
 *   17:24  Kerberoast as l.brandt: svc_sql and svc_backup
 *   17:26  the first crack run recovers svc_sql, local administrator on SQL01
 *   17:28  a deployment script kept from a share on FILE01
 *   17:30  SAM and LSA dump of SQL01 as svc_sql
 *   17:31  a ticket-granting ticket for svc_sql
 *   17:33  the operator adds a client certificate found beside the script
 *   17:34  the second crack run starts, and recovers SQL01's local Administrator
 * The Cracking page (cracking.ts) shows this same depot.
 */

const DC01 = "10.42.10.10";
const SQL01 = "10.42.10.12";
const FILE01 = "10.42.10.20";
const REALM = "MERIDIAN";

/** The two crack plans of the Cracking page: the one that ended, and the one that runs. */
export const TGS_CRACK = "plan-5c08aeca";
export const RUNNING_CRACK = "plan-c4e19a49";
const DUMP = "plan-7a31f6af";
const POTFILE = "imp-3d81c0a7";

/** hash type -> [hashcat mode, name], as core/src/turboharness/loot_parsers.py has them. */
const HASH_TYPES: Record<string, [number | null, string]> = {
  nt: [1000, "NT hash"],
  dcc2: [2100, "Domain cached credentials 2 (mscash2)"],
  krb5tgs_rc4: [13100, "Kerberoast, RC4 (etype 23)"],
  krb5asrep_rc4: [18200, "AS-REP roast, RC4 (etype 23)"],
  sntp_ms: [null, "SNTP-MS (timeroast); hashcat 7.0 mode 31300, newer than the runner's"],
};

type Source = LootItem["sources"][number];

const source = (origin: string, tool: string, time: string, more: Partial<Source> = {}): Source => ({
  origin,
  tool,
  file: "",
  line: null,
  at: time,
  by: "runner",
  ...more,
});

/** One item as the depot lists it; what is left out is what the depot leaves empty. */
function item(
  id: string,
  kind: LootItem["kind"],
  account: string,
  realm: string,
  from: Source,
  more: Partial<LootItem> = {},
): LootItem {
  const hashType = more.hash_type ?? "";
  return {
    id,
    kind,
    account,
    realm,
    hash_type: hashType,
    hashcat_mode: kind === "hash" ? (HASH_TYPES[hashType]?.[0] ?? null) : null,
    hash_name: kind === "hash" ? (HASH_TYPES[hashType]?.[1] ?? "") : "",
    label: "",
    found_on: [],
    works_on: [],
    status: "untested",
    tags: [],
    meta: {},
    note: "",
    file: null,
    cracked_as: null,
    cracked: !!more.cracked_as,
    cracked_from: [],
    shared_by: 1,
    sources: [from],
    sightings: 1,
    first_seen: from.at,
    last_seen: from.at,
    ...more,
  };
}

const worksOn = (asset: string, service: string, privilege: string, time: string) => ({
  asset,
  service,
  privilege,
  at: time,
  source: "netexec",
});

const dump = source(`secretsdump:${DUMP}`, "secretsdump.py", at("17:30"));
const kerberoast = source("kerberoast:plan-6d20c4dc", "impacket", at("17:24"));

/** Newest first, as the depot lists them. */
export const items: LootItem[] = [
  item("loot-9f3a1c07d2", "password", "Administrator", "", source(`crack:${RUNNING_CRACK}`, "hashcat", at("17:34")), {
    label: "cracked from nt hash",
    found_on: [SQL01],
    cracked_from: ["loot-41c7e09b35"],
  }),
  item("loot-c81e44a9b0", "certificate", "svc_web", REALM, source("operator", "", at("17:33"), { by: "operator" }), {
    label: "web01-clientauth.pfx",
    found_on: [FILE01],
    note: "Client authentication certificate, beside the deployment script on IT$.",
  }),
  item("loot-6b20d5f1e8", "ticket", "svc_sql", REALM, source("gettgt:plan-90e6b30b", "impacket", at("17:31")), {
    label: "svc_sql.ccache",
    found_on: [DC01],
    status: "valid",
    note: "ticket-granting ticket asked for with the account's hash or key (a login until it expires)",
  }),
  item("loot-41c7e09b35", "hash", "Administrator", "", dump, {
    hash_type: "nt",
    found_on: [SQL01],
    meta: { rid: "500", dump: "sam" },
    cracked_as: "loot-9f3a1c07d2",
  }),
  item("loot-58e1b3c960", "hash", "thalvorsen_admin", REALM, dump, {
    hash_type: "dcc2",
    found_on: [SQL01],
    meta: { dump: "cached" },
  }),
  item("loot-e2640a8b17", "hash", "SQL01$", REALM, dump, {
    hash_type: "nt",
    found_on: [SQL01],
    tags: ["machine"],
    meta: { dump: "lsa" },
  }),
  item("loot-a6139e5d0f", "file", "", "", source("snaffle:plan-3f9d12f1", "snaffler", at("17:28")), {
    label: "Deploy-WebApp.ps1",
    found_on: [FILE01],
    tags: ["snaffle", "kept_file"],
    file: {
      name: "Deploy-WebApp.ps1",
      size: 2841,
      sha256: "5d0e9a41c7b26f38e1a04d927c53b8f6102e7da94c6b35f08a1d2e794b60c3f5",
      kind: "kept",
      path: "\\\\FILE01\\IT$\\scripts",
      mime: "text/plain",
    },
  }),
  item("loot-b4f08d61c5", "password", "svc_sql", REALM, source(`crack:${TGS_CRACK}`, "hashcat", at("17:26")), {
    label: "cracked from krb5tgs_rc4 hash",
    found_on: [DC01],
    works_on: [worksOn(SQL01, "smb", "admin", at("17:27"))],
    status: "valid",
    cracked_from: ["loot-1e7a93b0c4"],
  }),
  item("loot-1e7a93b0c4", "hash", "svc_sql", REALM, kerberoast, {
    hash_type: "krb5tgs_rc4",
    found_on: [DC01],
    cracked_as: "loot-b4f08d61c5",
  }),
  item("loot-82c4f6a09e", "hash", "svc_backup", REALM, kerberoast, {
    hash_type: "krb5tgs_rc4",
    found_on: [DC01],
  }),
  item("loot-f5b7203d8c", "hash", "RID-1113", REALM, source("nxc_reads:plan-1c84e7ce", "netexec", at("17:22")), {
    hash_type: "sntp_ms",
    found_on: [DC01],
    note: "SNTP-MS timeroast hash (hashcat >= 7.0 mode 31300 --username)",
  }),
  item(
    "loot-730d1fa5e2",
    "password",
    "l.brandt",
    REALM,
    source(POTFILE, "hashcat", at("17:21"), { file: "hashcat.potfile", line: 1, by: "operator" }),
    {
      label: "cracked from krb5asrep_rc4 hash",
      found_on: [DC01],
      works_on: [worksOn(DC01, "ldap", "user", at("17:22"))],
      status: "valid",
      cracked_from: ["loot-c0e94b6a31"],
    },
  ),
  item("loot-c0e94b6a31", "hash", "l.brandt", REALM, source("recon_asrep:plan-0a5f8ea8", "impacket", at("17:19")), {
    hash_type: "krb5asrep_rc4",
    found_on: [DC01],
    cracked_as: "loot-730d1fa5e2",
  }),
];

type HashRow = LootListing["summary"]["hashes"][number];

/** The hashes by type, counted as the depot counts them (core/src/turboharness/depot.py, summary). */
function hashRows(all: LootItem[]): HashRow[] {
  const rows = new Map<string, HashRow>();
  // oldest first, as the depot holds them: types with as many hashes stay in the order they came
  for (const one of [...all].reverse()) {
    if (one.kind !== "hash") continue;
    const row = rows.get(one.hash_type) ?? {
      type: one.hash_type,
      name: one.hash_name,
      hashcat_mode: one.hashcat_mode,
      total: 0,
      cracked: 0,
      blank: 0,
      machine: 0,
      to_crack: 0,
    };
    row.total += 1;
    if (one.cracked) row.cracked += 1;
    else if (one.tags.includes("blank")) row.blank += 1;
    else if (one.tags.includes("machine")) row.machine += 1;
    else row.to_crack += 1;
    rows.set(one.hash_type, row);
  }
  return [...rows.values()].sort((a, b) => b.total - a.total);
}

function kinds(all: LootItem[]): Record<string, number> {
  const count: Record<string, number> = {};
  for (const one of all) count[one.kind] = (count[one.kind] ?? 0) + 1;
  return count;
}

export const listing: LootListing = {
  summary: {
    locked: false,
    lock_reason: "",
    total: items.length,
    kinds: kinds(items),
    valid: items.filter((one) => one.status === "valid").length,
    hashes: hashRows(items),
    imports: 1,
  },
  matching: items.length,
  items,
  imports: [
    {
      id: POTFILE,
      parser: "hashcat",
      file: "hashcat.potfile",
      sha256: "b83f0c5e17a94d2687e1c40f9a35d7b2c6e80f41a97d35b0e2684c1f7a09d3e6",
      records: 1,
      added: 1,
      at: at("17:21"),
    },
  ],
};

/** The client certificate belongs to an account nothing logs in as yet: one cert_auth away. */
export const directory: DirectorySummary = {
  loaded: true,
  certificates: { total: 1, accounts: [{ name: "svc_web", loot: ["loot-c81e44a9b0"] }] },
};

export const quota: FileQuota = { quota_gb: 20, quota_bytes: 20 * 1024 ** 3, stored_bytes: 2841, files: 1 };

/** What the Depot page asks for, in every one of its sections. */
export const depotAnswers = {
  "/loot": listing,
  "/directory": directory,
  "/loot/files/quota": quota,
};

/** Depot, Loot section: what the engagement holds, where each item was found and where it works. */
export const shot: Shot = {
  file: "depot.png",
  title: "Depot: encrypted credentials",
  caption:
    "Passwords, hashes, Kerberos tickets, certificates and files, with where each was found and where it works. Values stay hidden until revealed.",
  view: "Depot",
  ready: ["table.loot tbody tr", "select.status.valid", ".tab-subnav .badge.done"],
  answers: depotAnswers,
};
