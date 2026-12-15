import type { Finding, Mission } from "../../src/api";
import { findings as shared, mission, SQL_PLAN } from "../fixtures.ts";
import type { Shot } from "../shot.ts";

/*
 * Three findings of the lab, newest first as the core lists them: the two every picture shares
 * (ESC1 confirmed, SMB signing proposed) and an older one the lab owner fixed and Raven retested,
 * which is why WEB01 has no 8009/tcp in the other pictures. Every quote is a line a tool prints
 * (certipy's text report, NetExec's host line, nmap's XML), short enough to be checked verbatim.
 * The digest beside it is the one of the step's raw output, so two quotes of one step carry the same.
 *
 * The retest stays folded, as the page shows it: opened, the list no longer fits the picture.
 */

/** A digest of the right shape for a raw output that does not exist: derived from a name, not from data. */
function invented(name: string): string {
  let state = 2166136261;
  for (const char of name) state = Math.imul(state ^ char.charCodeAt(0), 16777619);
  let hex = "";
  while (hex.length < 64) {
    state = Math.imul(state ^ (state >>> 15), 2246822507) + 0x9e3779b9;
    hex += (state >>> 0).toString(16).padStart(8, "0");
  }
  return hex.slice(0, 64);
}

const ref = (plan: string, step: string, quote: string) => ({ plan, step, quote, sha256: invented(`${plan}/${step}`) });

const [esc1Shared, signingShared] = shared;

const esc1: Finding = {
  ...esc1Shared,
  evidence: [
    ref(SQL_PLAN, "find", "Enrollee Supplies Subject           : True"),
    ref(
      SQL_PLAN,
      "find",
      "ESC1                              : 'MERIDIAN.LOCAL\\\\Domain Users' can enroll, enrollee supplies subject and template allows client authentication",
    ),
  ],
};

const signing: Finding = {
  ...signingShared,
  evidence: [
    ref(
      "plan-7be110b1",
      "smb",
      "SMB         10.42.10.12     445    SQL01            [*] Windows Server 2019 Build 17763 x64 (name:SQL01) (domain:meridian.local) (signing:False) (SMBv1:False)",
    ),
  ],
};

const RESCAN = "plan-6a90d4ad";

const ajp: Finding = {
  id: "finding-1e47e417",
  title: "AJP connector exposed on WEB01",
  severity: "low",
  asset: "10.42.10.15:8009/tcp",
  description:
    "Tomcat's AJP connector answers from the whole lab network. Only the nginx on the same host has a reason to reach it.",
  evidence: [
    ref("plan-2c7f05c0", "services", '<service name="ajp13" product="Apache Jserv" extrainfo="Protocol v1.3" method="probed" conf="10"/>'),
  ],
  references: [],
  status: "confirmed",
  handling: "fixed",
  retests: [
    {
      id: "rt-8b3e",
      verdict: "fixed",
      summary: "8009/tcp on WEB01 is closed: the scan that found the connector open now counts the port with the closed ones.",
      axes: {
        reachability: "WEB01 answers from the runner over wg0 as before: 80/tcp and 8080/tcp are open in the same scan.",
        preconditions: "None then, none now: a TCP connection to 8009 from any lab address.",
        reproducibility: `The top 1000 ports scanned again in ${RESCAN}: six are open, 8009/tcp is one of the 994 closed.`,
        scope: "10.42.10.15 is in scope. Only the port scan was repeated.",
        impact: "AJP requests can no longer be sent to Tomcat from another host.",
      },
      evidence: [ref(RESCAN, "ports", '<extraports state="closed" count="994">')],
      proposed_by: esc1Shared.proposed_by,
      created: "2026-12-10T17:24:00Z",
    },
  ],
  proposed_by: esc1Shared.proposed_by,
  decided_by: esc1Shared.decided_by,
  created: "2026-12-09T16:41:00Z",
  decided: "2026-12-09T16:44:00Z",
};

const findings: Finding[] = [esc1, signing, ajp];

const count = (status: Finding["status"]) => findings.filter((finding) => finding.status === status).length;

/** The rail counts the proposed findings from the mission: it says what the list says. */
const missionWithFindings: Mission = {
  ...mission,
  findings: { proposed: count("proposed"), confirmed: count("confirmed") },
};

/** Findings: confirmed and proposed, each bound to quoted tool output; one fixed, with its retest. */
export const shot: Shot = {
  file: "findings.png",
  title: "Findings: bound to evidence",
  caption:
    "Each finding quotes the tool output it rests on. The operator confirms or dismisses; a retest records the fix.",
  view: "Findings",
  ready: [".findings article:nth-of-type(3) .retests", ".findings .decide .approve", ".findings .badge.fixed"],
  answers: {
    "/findings": findings,
    "/mission": missionWithFindings,
  },
};
