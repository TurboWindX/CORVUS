import { at } from "../fixtures.ts";
import type { Shot } from "../shot.ts";
import { listing, RUNNING_CRACK, TGS_CRACK } from "./depot.ts";

/*
 * The Cracking page over the depot of depot.ts: one crack plan that ended (it recovered svc_sql
 * from the two Kerberoast hashes) and one that runs (the NT hash of SQL01's local Administrator
 * fell at once; the cached domain logon is slow, and the Kerberoast hash that is left waits its turn).
 */

// What GET /cracking answers, as gui/src/CrackingTab.tsx reads it (the types are local to that file).
interface Attempt {
  mode?: number;
  name?: string;
  hashes?: number;
  status?: string;
  ended?: boolean;
  speed?: string;
}

/** Counts and account names only: a recovered password is never on a plan. */
interface CrackResult {
  hashes?: number;
  cracked?: number;
  wordlist?: string;
  rules?: string | null;
  by_type?: Record<string, { hashes: number; cracked: number }>;
  accounts_cracked?: string[];
  attempts?: Attempt[];
  progress?: { status?: string; speed?: string; recovered?: number[]; wordlist?: number[] };
}

interface CrackPlan {
  id: string;
  title: string;
  status: string;
  note: string;
  requested_by: string;
  decided_by: string | null;
  created: string;
  steps: { id: string; status: string; command: string | null; error: string | null; result: CrackResult }[];
  progress: { percent: number | null; task: string | null };
}

interface Cracking {
  plans: CrackPlan[];
  running: boolean;
  to_crack: Record<string, { hashes: number; cracked: number; left: number }>;
}

const ROCKYOU = 14344385; // words in rockyou.txt
const BEST64 = 77; // rules in hashcat's best64.rule: each word is tried that many times

/** The command a crack plan shows: one hashcat run per mode, no hash and no password on it. */
function command(modes: number[], rules?: string): string {
  return modes
    .map(
      (mode) =>
        `hashcat -m ${mode} -a 0 -w 4 --potfile-disable --restore-disable --logfile-disable --status ` +
        `--status-timer 10 --outfile-format 1,2 -o <workspace>/cracked-${mode}.txt <workspace>/hashes-${mode}.txt ` +
        `/opt/wordlists/rockyou.txt` +
        (rules ? ` -r /usr/share/hashcat/rules/${rules}.rule` : ""),
    )
    .join(" && ");
}

// Three modes, the first ended and the second barely begun: (1 + 0.0007) of 3.
const DCC2_DONE = 742400;
const PERCENT = Math.round((1000 * (1 + DCC2_DONE / (ROCKYOU * BEST64))) / 3) / 10;

const running: CrackPlan = {
  id: RUNNING_CRACK,
  title: "Crack 3 hashes: 1 dcc2, 1 krb5tgs_rc4, 1 nt (rockyou.txt + best64)",
  status: "running",
  note: "",
  requested_by: "operator",
  decided_by: "operator",
  created: at("17:34"),
  steps: [
    {
      id: "crack",
      status: "running",
      command: command([1000, 2100, 13100], "best64"),
      error: null,
      result: {
        hashes: 3,
        cracked: 1,
        wordlist: "rockyou.txt",
        rules: "best64",
        by_type: {
          krb5tgs_rc4: { hashes: 1, cracked: 0 },
          nt: { hashes: 1, cracked: 1 },
          dcc2: { hashes: 1, cracked: 0 },
        },
        accounts_cracked: ["Administrator"],
        attempts: [{ mode: 1000, name: "NT hash", hashes: 1, status: "cracked", ended: true, speed: "38.4 MH/s" }],
        progress: { status: "running", speed: "6.1 kH/s", recovered: [0, 1], wordlist: [DCC2_DONE, ROCKYOU * BEST64] },
      },
    },
  ],
  progress: { percent: PERCENT, task: "hashcat: 1 of 3 recovered, 6.1 kH/s" },
};

const ended: CrackPlan = {
  id: TGS_CRACK,
  title: "Crack 2 hashes: 2 krb5tgs_rc4 (rockyou.txt)",
  status: "done",
  note: "",
  requested_by: "brain",
  decided_by: "operator",
  created: at("17:25"),
  steps: [
    {
      id: "crack",
      status: "done",
      command: command([13100]),
      error: null,
      result: {
        hashes: 2,
        cracked: 1,
        wordlist: "rockyou.txt",
        rules: null,
        by_type: { krb5tgs_rc4: { hashes: 2, cracked: 1 } },
        accounts_cracked: ["MERIDIAN\\svc_sql"],
        attempts: [
          { mode: 13100, name: "Kerberoast, RC4 (etype 23)", hashes: 2, status: "exhausted", ended: true, speed: "1.3 MH/s" },
        ],
        progress: { status: "exhausted", speed: "1.3 MH/s", recovered: [1, 2], wordlist: [ROCKYOU, ROCKYOU] },
      },
    },
  ],
  progress: { percent: null, task: null },
};

/** Newest first; what is left to crack is counted off the depot, as the core counts it. */
const cracking: Cracking = {
  plans: [running, ended],
  running: true,
  to_crack: Object.fromEntries(
    listing.summary.hashes.map((row) => [row.type, { hashes: row.total, cracked: row.cracked, left: row.to_crack }]),
  ),
};

/** Cracking: what the depot holds to crack, a hashcat run in progress and the one before it. */
export const shot: Shot = {
  file: "cracking.png",
  title: "Cracking: hashcat runs",
  caption:
    "The hashes the depot holds by type, and the hashcat runs with the accounts they recovered.",
  view: "Cracking",
  height: 1150,
  ready: [".cracking table tbody tr", ".cracking .badge.running", ".cracking .bar", ".cracking .tag.done"],
  answers: { "/cracking": cracking },
};
