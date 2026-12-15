import type { Shot } from "../shot.ts";

/*
 * The Paths page: the routes from the two accounts the depot holds (l.brandt and svc_sql, see
 * depot.ts) to domain admin, as core/src/turboharness/paths.py words them over an invented
 * directory collection of meridian.local. Three routes, all of them ones the harness can run whole:
 * a fourth card does not fit the picture, so the collection holds no lead for the operator.
 */

// What GET /paths answers, as gui/src/PathsTab.tsx reads it (the types are local to that file).
interface Step {
  type: string;
  principal: string;
  sid: string;
  needs: string;
  action_class: string;
  technique: string;
  automated: boolean;
  tool?: string;
  changes_directory?: boolean;
  left_open?: boolean;
  missing?: string;
}

interface Path {
  from: string;
  from_sid: string;
  to: string;
  to_sid: string;
  length: number;
  steps: Step[];
  action_classes: string[];
  automated?: boolean;
}

interface Paths {
  loaded: boolean;
  goal?: string;
  held_accounts?: number;
  paths: Path[];
  blind_spots?: string[];
  reason?: string;
  note?: string;
}

const DOMAIN_SID = "S-1-5-21-3072663084-364016917-1341370565";
const sid = (rid: number) => `${DOMAIN_SID}-${rid}`;
const name = (account: string) => `${account}@MERIDIAN.LOCAL`;

const BRANDT = { name: name("L.BRANDT"), sid: sid(1104) };
const SVC_SQL = { name: name("SVC_SQL"), sid: sid(1108) };
const SVC_BACKUP = { name: name("SVC_BACKUP"), sid: sid(1109) };
const HALVORSEN = { name: name("THALVORSEN_ADMIN"), sid: sid(1105) };
const OSEI = { name: name("KOSEI_ADMIN"), sid: sid(1106) };
const SERVER_ADMINS = { name: name("SERVER ADMINS"), sid: sid(1121) };
const SQL01 = { name: "SQL01.MERIDIAN.LOCAL", sid: sid(1113) };
const FILE01 = { name: "FILE01.MERIDIAN.LOCAL", sid: sid(1115) };
const DOMAIN_ADMIN = { name: "domain admin of MERIDIAN.LOCAL", sid: DOMAIN_SID };

type Node = { name: string; sid: string };

/** One step the harness can run: what it reaches, the sentence of paths.py, the technique, the tool. */
function step(type: string, to: Node, needs: string, technique: string, tool: string, more: Partial<Step> = {}): Step {
  return {
    type,
    principal: to.name,
    sid: to.sid,
    needs,
    action_class: "intrusive",
    technique,
    automated: true,
    changes_directory: false,
    left_open: false,
    tool,
    missing: "",
    ...more,
  };
}

const adminTo = (who: Node, computer: Node) =>
  step("admin_to", computer, `Run code on ${computer.name} as ${who.name} (local administrator there).`, "T1021.002", "secretsdump");

const session = (computer: Node, user: Node) =>
  step(
    "session",
    user,
    `Dump credentials on ${computer.name} (controlled) to take ${user.name}'s, whose session is on it.`,
    "T1003.001",
    "lsass",
  );

function route(from: Node, to: Node, steps: Step[]): Path {
  return {
    from: from.name,
    from_sid: from.sid,
    to: to.name,
    to_sid: to.sid,
    length: steps.length,
    steps,
    action_classes: ["intrusive"],
    automated: steps.every((one) => one.automated),
  };
}

const paths: Paths = {
  loaded: true,
  goal: "domain admin (any tier-zero principal, a domain controller, or the replication rights)",
  held_accounts: 2,
  blind_spots: [],
  note:
    "Routes over group membership, local admin, sessions, roasting, unconstrained delegation and the rights " +
    "collected on every object. No step is run. Each step names the tool that takes it and what the caller still " +
    "has to supply; a step with automated=false is a lead for the operator, not a plan to propose.",
  paths: [
    // svc_sql is local administrator on SQL01, where a domain admin is logged on
    route(SVC_SQL, HALVORSEN, [adminTo(SVC_SQL, SQL01), session(SQL01, HALVORSEN)]),
    // svc_backup has a service principal name and the replication rights
    route(BRANDT, DOMAIN_ADMIN, [
      step("kerberoast", SVC_BACKUP, `Request ${SVC_BACKUP.name}'s service ticket and crack it.`, "T1558.003", "kerberoast"),
      step(
        "dcsync",
        DOMAIN_ADMIN,
        `${SVC_BACKUP.name} holds the replication rights on the domain: dump every hash (DCSync).`,
        "T1003.006",
        "dcsync",
      ),
    ]),
    // l.brandt may add members to a group that administers FILE01, where another domain admin is logged on
    route(BRANDT, OSEI, [
      step(
        "acl_addmember",
        SERVER_ADMINS,
        `With write rights on the group ${SERVER_ADMINS.name}, add ${BRANDT.name} to it.`,
        "T1098",
        "dacl",
        { left_open: true },
      ),
      adminTo(SERVER_ADMINS, FILE01),
      session(FILE01, OSEI),
    ]),
  ],
};

/** Paths: routes from the held accounts to domain admin, each step with its technique and the tool that takes it. */
export const shot: Shot = {
  file: "paths.png",
  title: "Paths: routes to domain admin",
  caption:
    "Routes from the accounts held to domain admin, computed from the directory collection, each step with its ATT&CK technique and the tool that takes it.",
  view: "Paths",
  ready: [".card.path .path-steps li", ".card.path .tag.ask", ".path-sub"],
  answers: { "/paths": paths },
};
