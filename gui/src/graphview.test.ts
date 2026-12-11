import { describe, expect, it } from "vitest";
import type { GraphNode } from "./api";
import { isEphemeralRpc, parsePortNumber, selectHostChildren, summarizeHostServices } from "./graphview";

function svc(host: string, port: number, service?: string, product?: string): GraphNode {
  return {
    id: `service:${host}:${port}/tcp`,
    kind: "service",
    label: `${port}/tcp`,
    service,
    product,
  };
}

describe("graphview", () => {
  it("parses port numbers and classifies ephemeral RPC ports while preserving findings", () => {
    const rpc = svc("10.2.10.12", 49664, "msrpc", "Microsoft Windows RPC");
    const bareHigh = svc("10.2.10.12", 56044);
    const highHttp = svc("10.2.10.12", 50000, "http", "Custom HTTP");
    const smb = svc("10.2.10.12", 445, "microsoft-ds");

    expect(parsePortNumber(rpc)).toBe(49664);
    expect(isEphemeralRpc(rpc, false)).toBe(true);
    expect(isEphemeralRpc(bareHigh, false)).toBe(true);
    expect(isEphemeralRpc(rpc, true)).toBe(false);
    expect(isEphemeralRpc(highHttp, false)).toBe(false);
    expect(isEphemeralRpc(smb, false)).toBe(false);
  });

  it("prioritizes high-signal services and services with findings in host summaries", () => {
    const host = "10.2.10.10";
    const services = [
      svc(host, 49664),
      svc(host, 49665),
      svc(host, 135, "msrpc"),
      svc(host, 445, "microsoft-ds"),
      svc(host, 88, "kerberos-sec"),
      svc(host, 389, "ldap"),
      svc(host, 1433, "ms-sql-s"),
      svc(host, 9999, "custom"),
    ];
    const children = new Map<string, string[]>([
      [`service:${host}:9999/tcp`, ["finding:f-1"]],
    ]);

    const summary = summarizeHostServices(services, children, 4);
    expect(summary.totalCount).toBe(8);
    expect(summary.extraCount).toBe(4);
    expect(summary.ephemeralCount).toBe(2);
    expect(summary.ephemeralRange).toBe("49664–49665");
    expect(summary.pills.map((p) => p.tag)).toEqual(["9999 custom", "88 krb", "389 ldap", "445 smb"]);
    expect(summary.pills[0].hasFinding).toBe(true);
  });

  it("folds services cleanly across compact, key, all, and per-host expanded states", () => {
    const hostId = "host:10.2.10.12";
    const nodes: GraphNode[] = [
      { id: hostId, kind: "host", label: "10.2.10.12" },
      svc("10.2.10.12", 80, "http"),
      svc("10.2.10.12", 445, "microsoft-ds"),
      svc("10.2.10.12", 49664),
      svc("10.2.10.12", 56044, "msrpc"),
      { id: "finding:f-host", kind: "finding", label: "Host finding", severity: "medium", status: "proposed" },
      { id: "finding:f-svc", kind: "finding", label: "HTTP finding", severity: "high", status: "confirmed" },
    ];
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const childIds = [
      "service:10.2.10.12:80/tcp",
      "service:10.2.10.12:445/tcp",
      "service:10.2.10.12:49664/tcp",
      "service:10.2.10.12:56044/tcp",
      "finding:f-host",
    ];
    const children = new Map<string, string[]>([
      [hostId, childIds],
      ["service:10.2.10.12:80/tcp", ["finding:f-svc"]],
    ]);

    // Compact: keeps service with finding + direct host finding
    const compact = selectHostChildren(hostId, childIds, byId, children, "compact", new Set());
    expect(compact.visibleChildIds).toEqual(["service:10.2.10.12:80/tcp", "finding:f-host"]);
    expect(compact.ephemeralBucket).toBeNull();

    // Key: keeps non-ephemeral services + direct finding, folds ephemeral into one bucket
    const key = selectHostChildren(hostId, childIds, byId, children, "key", new Set());
    expect(key.visibleChildIds).toEqual([
      "service:10.2.10.12:80/tcp",
      "service:10.2.10.12:445/tcp",
      "finding:f-host",
    ]);
    expect(key.ephemeralBucket).toEqual({
      id: `ephemeral:${hostId}`,
      hostId,
      count: 2,
      range: "49664–56044",
    });

    // Per-host expand in compact mode shows every child
    const expanded = selectHostChildren(hostId, childIds, byId, children, "compact", new Set([hostId]));
    expect(expanded.visibleChildIds).toEqual(childIds);
    expect(expanded.ephemeralBucket).toBeNull();

    // All mode shows every child
    const all = selectHostChildren(hostId, childIds, byId, children, "all", new Set());
    expect(all.visibleChildIds).toEqual(childIds);
    expect(all.ephemeralBucket).toBeNull();
  });
});
