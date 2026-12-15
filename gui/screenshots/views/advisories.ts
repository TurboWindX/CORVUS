import type { IntelMatch, IntelMatchesPayload, IntelMatchesSummary, IntelStatus } from "../../src/api";
import { at, CVE, intelMatches, intelStatus } from "../fixtures.ts";
import type { Shot } from "../shot.ts";

/*
 * The matcher's answer for the lab (core/src/turboharness/intel.py): the one advisory that names
 * the detected version, and the product-only matches the operator has to check a patch level for.
 * A match id is "<CVE>@<asset>", a reason is the matcher's own sentence, and the list is in its
 * order: exact version first, then by EPSS. Matches triaged as patched or not applicable are
 * counted in the summary and left out of the list, as the page asks for them by default.
 *
 * The CVE ids are public ones of the CISA catalog, each on the product it belongs to. The hosts,
 * the triage and the notes are invented.
 */

const VERIFY = "verify patch level against vendor advisory";
const APPLY_UPDATES = "Apply updates per vendor instructions.";

function match(
  cve: string,
  asset: string,
  service: string,
  detected: string,
  advisory: Pick<IntelMatch, "vendor" | "product" | "title" | "description" | "date_added" | "due_date" | "epss"> &
    Partial<IntelMatch>,
): IntelMatch {
  const [host, port] = asset.split(/:(?=\d+\/)/);
  return {
    id: `${cve}@${asset}`,
    cve_id: cve,
    host,
    asset,
    port,
    service,
    detected,
    confidence: "product_only",
    reason: `matched ${detected} against ${advisory.vendor} ${advisory.product} — ${VERIFY}`,
    required_action: APPLY_UPDATES,
    known_ransomware: "Unknown",
    kev: true,
    epss_percentile: null,
    cvss: null,
    fixed_version: "",
    references: [`https://nvd.nist.gov/vuln/detail/${cve}`],
    triage: "unreviewed",
    triage_note: "",
    triage_updated_at: null,
    ...advisory,
  };
}

const tomcat: IntelMatch = {
  ...intelMatches.matches[0],
  id: `${CVE}@10.42.10.15:8080/tcp`,
  reason: "matched Apache Tomcat 10.1.34 against Apache Tomcat (version 10.1.34 referenced in advisory)",
  description:
    "Path equivalence in Apache Tomcat's partial PUT handling: remote code execution, information disclosure " +
    "or content injection. Affects 10.1.0-M1 to 10.1.34.",
  required_action:
    "Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, " +
    "or discontinue use of the product if mitigations are unavailable.",
  references: [`https://nvd.nist.gov/vuln/detail/${CVE}`, "https://tomcat.apache.org/security-10.html"],
};

const adds = {
  vendor: "Microsoft",
  product: "Active Directory",
  title: "Microsoft Active Directory Domain Services Privilege Escalation Vulnerability",
  description:
    "Microsoft Active Directory Domain Services contains an unspecified vulnerability that allows for privilege escalation.",
  date_added: "2022-04-11",
  due_date: "2022-05-02",
  reason: `banner mentions 'Active Directory' — ${VERIFY}`,
  triage: "needs_verification",
  triage_note: "Patch level of DC01 is not readable from LDAP. Check with the nopac scan before reporting.",
  triage_updated_at: at("17:12"),
} as const;

const ldap = ["10.42.10.10:389/tcp", "ldap", "Microsoft Windows Active Directory LDAP"] as const;

const matches: IntelMatch[] = [
  tomcat,
  match("CVE-2021-42287", ...ldap, { ...adds, epss: 0.94, epss_percentile: 0.999 }),
  match("CVE-2021-42278", ...ldap, { ...adds, epss: 0.92, epss_percentile: 0.997 }),
];

/** Four more were matched on the product alone and set aside by the operator: three N/A, one patched. */
const DISMISSED = 4;

const summary: IntelMatchesSummary = {
  total: matches.length + DISMISSED,
  visible: matches.length,
  kev: matches.filter((entry) => entry.kev).length,
  exact_version: matches.filter((entry) => entry.confidence === "exact_version").length,
  unreviewed_high_signal: matches.filter(
    (entry) =>
      entry.triage === "unreviewed" && (entry.confidence === "exact_version" || (entry.kev && (entry.epss ?? 0) >= 0.5)),
  ).length,
  dismissed: DISMISSED,
};

const payload: IntelMatchesPayload = { summary, matches };

/** The three feeds the core keeps, under its own keys; nothing was imported by hand in this lab. */
const status: IntelStatus = {
  ...intelStatus,
  feeds: {
    cisa_kev: { ...intelStatus.feeds.kev },
    first_epss: { ...intelStatus.feeds.epss },
    offline_bundle: { name: "Offline / Custom", status: "idle", count: 0, last_synced: null, error: null },
  },
  matches_summary: summary,
};

/** Advisories: the feeds, the matches on discovered services, and the exact-version one opened. */
export const shot: Shot = {
  file: "advisories.png",
  title: "Advisories: CISA KEV and EPSS matches",
  caption:
    "Known-exploited vulnerabilities matched against the services found, marked by whether the version matched or only the product.",
  view: "Advisories",
  steps: [".intel-row-head"],
  ready: [".intel-feed-pill", ".intel-kpis", ".intel-row.open .intel-triage-bar", ".intel-row:nth-child(3)"],
  answers: {
    "/intel/status": status,
    "/intel/matches": payload,
  },
};
