import type { GraphNode } from "./api";

export type GraphViewMode = "compact" | "key" | "all";

const VIEW_STORAGE_KEY = "turboharness.graph.view";

const PRIORITY_PORTS: Record<number, number> = {
  88: 10,
  389: 11,
  636: 12,
  3268: 13,
  3269: 14,
  445: 15,
  1433: 16,
  80: 17,
  443: 18,
  8080: 19,
  8443: 20,
  5985: 21,
  5986: 22,
  3389: 23,
  22: 24,
  21: 25,
  25: 26,
  53: 27,
  3306: 28,
  5432: 29,
  135: 30,
  139: 31,
  47001: 35,
};

const SHORT_NAMES: Record<number, string> = {
  21: "ftp",
  22: "ssh",
  25: "smtp",
  53: "dns",
  80: "http",
  88: "krb",
  135: "rpc",
  139: "smb",
  389: "ldap",
  443: "https",
  445: "smb",
  636: "ldaps",
  1433: "mssql",
  3268: "gc",
  3269: "gcs",
  3306: "mysql",
  3389: "rdp",
  5432: "pg",
  5985: "winrm",
  5986: "winrms",
  8080: "http",
  8443: "https",
  47001: "winrm",
};

const NOTABLE_HIGH_SERVICES = new Set([
  "http",
  "https",
  "http-proxy",
  "ssl/http",
  "ssh",
  "rdp",
  "ms-wbt-server",
  "ms-sql-s",
  "mysql",
  "postgresql",
  "wsman",
  "wsmans",
  "winrm",
  "ldap",
  "ldaps",
  "kerberos-sec",
  "microsoft-ds",
]);

export function loadGraphViewMode(): GraphViewMode {
  try {
    const saved = window.localStorage.getItem(VIEW_STORAGE_KEY);
    if (saved === "compact" || saved === "key" || saved === "all") return saved;
  } catch {
    // ignore storage errors
  }
  return "compact";
}

export function saveGraphViewMode(mode: GraphViewMode): void {
  try {
    window.localStorage.setItem(VIEW_STORAGE_KEY, mode);
  } catch {
    // ignore storage errors
  }
}

export function parsePortNumber(node: GraphNode): number | null {
  const fromLabel = /^(\d+)/.exec(node.label.trim());
  if (fromLabel) return Number(fromLabel[1]);
  const fromId = /:(\d+)(?:\/|$)/.exec(node.id);
  if (fromId) return Number(fromId[1]);
  return null;
}

export function isEphemeralRpc(node: GraphNode, hasFindings: boolean): boolean {
  if (hasFindings) return false;
  const port = parsePortNumber(node);
  if (port === null || port < 49152) return false;
  const svc = (node.service ?? "").trim().toLowerCase();
  if (!svc) return true;
  if (NOTABLE_HIGH_SERVICES.has(svc)) return false;
  return true;
}

export function servicePriority(node: GraphNode): number {
  const port = parsePortNumber(node);
  if (port !== null && port in PRIORITY_PORTS) return PRIORITY_PORTS[port];
  if (port !== null && port >= 49152) return 200;
  if (node.service && node.service !== "unknown") return 80;
  return 120;
}

export function shortServiceTag(node: GraphNode): string {
  const port = parsePortNumber(node);
  if (port === null) return node.label;
  const alias = SHORT_NAMES[port];
  if (alias) return `${port} ${alias}`;
  const svc = (node.service ?? "").trim().toLowerCase();
  if (!svc || svc === "unknown" || svc === "tcpwrapped") return String(port);
  const compact = svc.replace(/^ms-/, "").replace(/^microsoft-/, "").slice(0, 7);
  return `${port} ${compact}`;
}

export interface HostServiceSummary {
  pills: { id: string; tag: string; hasFinding: boolean }[];
  extraCount: number;
  totalCount: number;
  ephemeralCount: number;
  ephemeralRange: string | null;
}

export function summarizeHostServices(
  services: GraphNode[],
  children: Map<string, string[]>,
  maxPills = 5,
): HostServiceSummary {
  const sorted = [...services].sort((a, b) => {
    const af = (children.get(a.id)?.length ?? 0) > 0 ? 0 : 1;
    const bf = (children.get(b.id)?.length ?? 0) > 0 ? 0 : 1;
    if (af !== bf) return af - bf;
    const ap = servicePriority(a);
    const bp = servicePriority(b);
    if (ap !== bp) return ap - bp;
    return (parsePortNumber(a) ?? 99999) - (parsePortNumber(b) ?? 99999);
  });

  const ephemeralPorts: number[] = [];
  for (const svc of services) {
    const hasFindings = (children.get(svc.id)?.length ?? 0) > 0;
    if (isEphemeralRpc(svc, hasFindings)) {
      const p = parsePortNumber(svc);
      if (p !== null) ephemeralPorts.push(p);
    }
  }
  ephemeralPorts.sort((a, b) => a - b);
  const ephemeralRange =
    ephemeralPorts.length > 1
      ? `${ephemeralPorts[0]}–${ephemeralPorts[ephemeralPorts.length - 1]}`
      : ephemeralPorts.length === 1
        ? String(ephemeralPorts[0])
        : null;

  const shown = sorted.slice(0, maxPills);
  return {
    pills: shown.map((svc) => ({
      id: svc.id,
      tag: shortServiceTag(svc),
      hasFinding: (children.get(svc.id)?.length ?? 0) > 0,
    })),
    extraCount: Math.max(0, sorted.length - shown.length),
    totalCount: services.length,
    ephemeralCount: ephemeralPorts.length,
    ephemeralRange,
  };
}

export interface EphemeralBucket {
  id: string;
  hostId: string;
  count: number;
  range: string | null;
}

export interface HostChildSelection {
  visibleChildIds: string[];
  ephemeralBucket: EphemeralBucket | null;
}

export function selectHostChildren(
  hostId: string,
  childIds: string[],
  byId: Map<string, GraphNode>,
  children: Map<string, string[]>,
  mode: GraphViewMode,
  expandedHosts: Set<string>,
): HostChildSelection {
  const expanded = expandedHosts.has(hostId);
  if (mode === "all" || expanded) {
    return { visibleChildIds: childIds, ephemeralBucket: null };
  }

  const directFindings: string[] = [];
  const visibleServices: string[] = [];
  const foldedEphemeralPorts: number[] = [];

  for (const cid of childIds) {
    const node = byId.get(cid);
    if (!node) continue;
    if (node.kind !== "service") {
      directFindings.push(cid);
      continue;
    }
    const hasFindings = (children.get(cid)?.length ?? 0) > 0;
    if (mode === "compact") {
      if (hasFindings) visibleServices.push(cid);
    } else {
      // key mode
      if (isEphemeralRpc(node, hasFindings)) {
        const p = parsePortNumber(node);
        if (p !== null) foldedEphemeralPorts.push(p);
      } else {
        visibleServices.push(cid);
      }
    }
  }

  let ephemeralBucket: EphemeralBucket | null = null;
  if (mode === "key" && foldedEphemeralPorts.length > 0) {
    foldedEphemeralPorts.sort((a, b) => a - b);
    const range =
      foldedEphemeralPorts.length > 1
        ? `${foldedEphemeralPorts[0]}–${foldedEphemeralPorts[foldedEphemeralPorts.length - 1]}`
        : String(foldedEphemeralPorts[0]);
    ephemeralBucket = {
      id: `ephemeral:${hostId}`,
      hostId,
      count: foldedEphemeralPorts.length,
      range,
    };
  }

  return {
    visibleChildIds: [...visibleServices, ...directFindings],
    ephemeralBucket,
  };
}
