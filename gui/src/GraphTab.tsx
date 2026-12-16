import { Background, Controls, Edge, Node, Position, ReactFlow, ReactFlowInstance, useNodesState } from "@xyflow/react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Activity, GraphData, GraphNode } from "./api";
import { DirectoryBar, useDirectoryFeed } from "./DirectoryBits";
import { ExplorationView } from "./ExplorationView";
import {
  EphemeralBucket,
  GraphViewMode,
  HostServiceSummary,
  loadGraphViewMode,
  saveGraphViewMode,
  selectHostChildren,
  summarizeHostServices,
} from "./graphview";

const ROW = 52;
const GAP = 22;
const FRESH_MS = 12000; // how long a node that just appeared stays highlighted
const FIT_PADDING = "10%"; // room left on each side when the graph is fitted, so the toolbar covers no node

const DOING: Record<string, string> = {
  host_discovery: "looking for live hosts",
  port_scan: "port scan",
  service_detection: "identifying services",
};

interface HostRenderOpts {
  summary?: HostServiceSummary;
  mode: GraphViewMode;
  expanded: boolean;
  toggleHost: (hostId: string) => void;
}

function label(node: GraphNode, hostOpts?: HostRenderOpts) {
  if (node.kind === "finding") {
    return (
      <div>
        <strong>{node.label}</strong>
        <div className="sub">
          {node.severity} · {node.status}
        </div>
      </div>
    );
  }
  if (node.kind === "principal") {
    return (
      <div>
        <strong>{node.label}</strong>
        <div className="sub">
          {node.principal_type}
          {node.tier_zero && " · tier zero"}
        </div>
        <div className="sub">
          {node.held ? `credential held · admin on ${node.admin_on_total}` : "session seen on a scanned host"}
        </div>
      </div>
    );
  }
  if (node.kind === "service") {
    return (
      <div>
        <strong>{node.label}</strong> {node.service}
        {node.product && <div className="sub">{node.product}</div>}
      </div>
    );
  }
  const busy = node.activity && !node.activity.done;
  const summary = hostOpts?.summary;
  const showCompactPills =
    node.kind === "host" && hostOpts?.mode === "compact" && !hostOpts.expanded && summary && summary.totalCount > 0;
  const showCollapseChip =
    node.kind === "host" &&
    hostOpts &&
    hostOpts.mode !== "all" &&
    hostOpts.expanded &&
    summary &&
    summary.totalCount > 0;
  return (
    <div>
      <div className="host-head">
        <strong>{node.label}</strong>
        {showCompactPills && (
          <button
            type="button"
            className="host-ports-toggle"
            title="Expand all open ports for this host"
            onClick={(event) => {
              event.stopPropagation();
              hostOpts.toggleHost(node.id);
            }}
          >
            {summary.totalCount} ports ▸
          </button>
        )}
        {showCollapseChip && (
          <button
            type="button"
            className="host-ports-toggle expanded"
            title="Collapse ports for this host"
            onClick={(event) => {
              event.stopPropagation();
              hostOpts.toggleHost(node.id);
            }}
          >
            {summary.totalCount} ports ▾
          </button>
        )}
      </div>
      {node.kind === "vantage" && <div className="sub">{node.activity ? "sending…" : "home vantage"}</div>}
      {node.kind === "pivot" && (
        <div className="sub">
          {[node.interface || "pivot", (node.cidrs ?? []).join(", ")].filter(Boolean).join(" · ")}
        </div>
      )}
      {node.hostnames && node.hostnames.length > 0 && <div className="sub">{node.hostnames.join(", ")}</div>}
      {node.directory && (
        <div className="sub">
          {node.directory.name}
          {node.directory.domain_controller && " · DC"}
        </div>
      )}
      {node.kind === "host" && !!node.loot && <div className="sub loot">loot: {node.loot}</div>}
      {node.kind === "host" && node.activity && (
        <div className="sub live">
          {busy ? `${DOING[node.activity.mode] ?? node.activity.mode}…` : "done, waiting for the others"}
          {!!node.live_ports && ` ${node.live_ports} open so far`}
        </div>
      )}
      {node.kind === "host" && !node.activity && node.open_ports === 0 && (
        <div className="sub">
          {node.port_scans?.length ? `no open ports (${node.port_scans.join(", ")})` : "ports not scanned"}
        </div>
      )}
      {showCompactPills && (
        <div className="host-port-pills">
          {summary.pills.map((pill) => (
            <span key={pill.id} className={`port-pill ${pill.hasFinding ? "has-finding" : ""}`}>
              {pill.tag}
            </span>
          ))}
          {summary.extraCount > 0 && (
            <button
              type="button"
              className="port-pill more"
              title="Click to expand all ports on this host"
              onClick={(event) => {
                event.stopPropagation();
                hostOpts.toggleHost(node.id);
              }}
            >
              +{summary.extraCount} more
            </button>
          )}
        </div>
      )}
    </div>
  );
}

/** Vantage on the left, hosts in a column, each host's services to its right. */
function layout(
  graph: GraphData,
  fresh: Set<string>,
  mode: GraphViewMode,
  expandedHosts: Set<string>,
  toggleHost: (hostId: string) => void,
): { nodes: Node[]; edges: Edge[] } {
  const children = new Map<string, string[]>();
  for (const edge of graph.edges) {
    children.set(edge.source, [...(children.get(edge.source) ?? []), edge.target]);
  }
  const byId = new Map(graph.nodes.map((node) => [node.id, node]));
  const position = new Map<string, { x: number; y: number }>();
  const hostSummaries = new Map<string, HostServiceSummary>();
  const buckets = new Map<string, EphemeralBucket>();

  let y = 0;
  for (const host of graph.nodes.filter((node) => node.kind === "host")) {
    const allChildIds = children.get(host.id) ?? [];
    const serviceNodes = allChildIds
      .map((id) => byId.get(id))
      .filter((n): n is GraphNode => !!n && n.kind === "service");
    const summary = summarizeHostServices(serviceNodes, children);
    hostSummaries.set(host.id, summary);

    const { visibleChildIds, ephemeralBucket } = selectHostChildren(
      host.id,
      allChildIds,
      byId,
      children,
      mode,
      expandedHosts,
    );
    const expanded = expandedHosts.has(host.id);
    const hasCompactPills = mode === "compact" && !expanded && summary.totalCount > 0;
    const rightColumnIds = ephemeralBucket ? [...visibleChildIds, ephemeralBucket.id] : visibleChildIds;
    if (ephemeralBucket) buckets.set(ephemeralBucket.id, ephemeralBucket);

    // a host box grows with the lines under its address: names, loot, what is being done to it, and compact port pills
    const lines =
      1 +
      (host.hostnames?.length ? 1 : 0) +
      (host.directory ? 1 : 0) +
      (host.loot ? 1 : 0) +
      (host.activity || host.open_ports === 0 ? 1 : 0);
    const pillRows = hasCompactPills ? Math.ceil((summary.pills.length + (summary.extraCount > 0 ? 1 : 0)) / 3) : 0;
    const own = 32 + 22 * lines + (pillRows > 0 ? 12 + pillRows * 24 : 0);
    const height = Math.max(rightColumnIds.length * ROW, own);
    const top = y + (height - rightColumnIds.length * ROW) / 2;
    position.set(host.id, { x: 300, y: y + (height - own) / 2 });
    // findings on the host itself share the service column; findings on a service sit to its right
    rightColumnIds.forEach((id, index) => {
      position.set(id, { x: 620, y: top + index * ROW });
      if (!buckets.has(id)) {
        (children.get(id) ?? []).forEach((finding, n) =>
          position.set(finding, { x: 920 + n * 240, y: top + index * ROW }),
        );
      }
    });
    y += height + GAP;
  }
  for (const vantage of graph.nodes.filter((node) => node.kind === "vantage")) {
    position.set(vantage.id, { x: 0, y: Math.max(0, y / 2 - ROW / 2) });
  }
  const pivotNodes = graph.nodes.filter((node) => node.kind === "pivot");
  pivotNodes.forEach((pnode, index) => {
    const childYs = (children.get(pnode.id) ?? [])
      .map((cid) => position.get(cid)?.y)
      .filter((py): py is number => typeof py === "number");
    const py = childYs.length
      ? (Math.min(...childYs) + Math.max(...childYs)) / 2
      : Math.max(0, y / 2 - ROW / 2) + (index + 1) * (ROW + 24);
    position.set(pnode.id, { x: 150, y: py });
  });
  // directory accounts in their own column, left of everything, lines to the hosts they touch
  graph.nodes
    .filter((node) => node.kind === "principal")
    .forEach((node, index) => position.set(node.id, { x: -360, y: index * (ROW + 36) }));

  // Only draw nodes the server actually sent (plus folded ephemeral summary nodes in Key mode).
  const nodes: Node[] = [...position.entries()].flatMap(([id, pos]) => {
    const bucket = buckets.get(id);
    if (bucket) {
      return [
        {
          id,
          position: pos,
          data: {
            label: (
              <div>
                <strong>
                  +{bucket.count} ephemeral / RPC {bucket.count === 1 ? "port" : "ports"}
                </strong>
                <div className="sub">
                  {bucket.range ? `${bucket.range} · ` : ""}click to expand host
                </div>
              </div>
            ),
          },
          className: "node service ephemeral",
          sourcePosition: Position.Right,
          targetPosition: Position.Left,
          draggable: true,
        },
      ];
    }
    const node = byId.get(id);
    if (!node) return [];
    const doing = node.activity ? (node.activity.done ? "scanned" : "scanning") : "";
    const hostOpts: HostRenderOpts | undefined =
      node.kind === "host"
        ? {
            summary: hostSummaries.get(node.id),
            mode,
            expanded: expandedHosts.has(node.id),
            toggleHost,
          }
        : undefined;
    return [
      {
        id,
        position: pos,
        data: { label: label(node, hostOpts) },
        className: `node ${node.kind} ${node.severity ?? ""} ${node.status ?? ""} ${
          node.kind === "host" && node.open_ports === 0 && !node.activity ? "quiet" : ""
        } ${node.kind === "host" && mode === "compact" && !expandedHosts.has(node.id) ? "compact-host" : ""} ${
          node.held ? "held" : ""
        } ${node.tier_zero ? "tier-zero" : ""} ${doing} ${fresh.has(id) ? "fresh" : ""}`,
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        draggable: true,
      },
    ];
  });
  const edges: Edge[] = graph.edges
    .filter((edge) => position.has(edge.source) && position.has(edge.target))
    .map((edge) => {
      const target = byId.get(edge.target);
      const sending = edge.source.startsWith("vantage:") && !!target?.activity && !target.activity.done;
      return {
        id: `${edge.source}->${edge.target}${edge.kind ? `:${edge.kind}` : ""}`,
        source: edge.source,
        target: edge.target,
        label: edge.kind === "admin" ? "admin" : edge.kind === "session" ? "session" : undefined,
        className: `${edge.kind ?? ""} ${sending ? "sending" : ""}`,
        animated: edge.kind === "admin" || sending,
      };
    });
  for (const bucket of buckets.values()) {
    edges.push({
      id: `${bucket.hostId}->${bucket.id}`,
      source: bucket.hostId,
      target: bucket.id,
      className: "ephemeral-edge",
    });
  }
  return { nodes, edges };
}

function elapsed(since: string): string {
  const seconds = Math.max(0, Math.round((Date.now() - new Date(since).getTime()) / 1000));
  return seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
}

/** What is being sent right now, one line per running step. */
function ActivityStrip({ items, stop, canStop }: { items: Activity[]; stop: (plan: string) => void; canStop: boolean }) {
  if (items.length === 0) return null;
  return (
    <div className="activity">
      {items.map((item) => (
        <div key={item.plan} className="activity-row">
          <span className="pulse-dot" />
          <strong>{item.step_title}</strong>
          <span className="muted">
            {item.mode === "host_discovery"
              ? `${item.addresses} addresses${item.part ? ` · part ${item.part.n} of ${item.part.of}: ${item.part.targets.join(", ")}` : ""}`
              : `${item.targets.slice(0, 2).join(", ")}${item.target_count > 2 ? ` +${item.target_count - 2}` : ""} · ${item.hosts_finished} of ${
                  item.target_count
                } hosts done`}
            {item.open_ports_seen > 0 && ` · ${item.open_ports_seen} open ports seen`} · {elapsed(item.started)}
          </span>
          <span className="bar">
            <span style={{ width: `${item.percent ?? 4}%` }} className={item.percent === null ? "unknown" : ""} />
          </span>
          <span className="muted">{item.percent === null ? "running" : `${Math.round(item.percent)}%`}</span>
          <button disabled={!canStop} title={canStop ? "Stop this plan" : "Log in to stop a plan"} onClick={() => stop(item.plan)}>
            Stop
          </button>
        </div>
      ))}
    </div>
  );
}

export interface NodeAction {
  kind: "scan-all" | "ask";
  address: string;
}

export function LiveGraph({
  data,
  refresh,
  selected,
  select,
  stop,
  act,
  signedIn,
  visible,
}: {
  data: GraphData | null;
  refresh: () => void;
  selected: string | null;
  select: (id: string | null) => void;
  stop: (plan: string) => void;
  act: (action: NodeAction) => void;
  signedIn: boolean;
  /** false while another page is shown: the graph keeps its state but has no size to fit into */
  visible: boolean;
}) {
  const directory = useDirectoryFeed(refresh);
  const fitted = useRef(""); // layout signature the view was last fitted to
  const seen = useRef<Map<string, number> | null>(null); // node id -> when it first appeared
  const moved = useRef(new Map<string, { x: number; y: number }>()); // nodes the operator dragged
  const flowRef = useRef<ReactFlowInstance | null>(null);
  const [menu, setMenu] = useState<{ x: number; y: number; address: string } | null>(null);
  const [surface, setSurface] = useState<"assets" | "exploration">("assets");
  const [viewMode, setViewMode] = useState<GraphViewMode>(() => loadGraphViewMode());
  const [expandedHosts, setExpandedHosts] = useState<Set<string>>(() => new Set());
  const [freshIds, setFreshIds] = useState<Set<string>>(() => new Set());
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);

  const toggleHost = useCallback((hostId: string) => {
    moved.current.clear();
    setExpandedHosts((prev) => {
      const next = new Set(prev);
      if (next.has(hostId)) next.delete(hostId);
      else next.add(hostId);
      return next;
    });
  }, []);

  const changeViewMode = useCallback((next: GraphViewMode) => {
    setViewMode(next);
    saveGraphViewMode(next);
    setExpandedHosts(new Set());
    moved.current.clear();
  }, []);

  useEffect(() => {
    if (!data) return;
    const now = Date.now();
    const first = seen.current === null;
    const known = seen.current ?? new Map<string, number>();
    for (const node of data.nodes) {
      // what was there when the page opened is not news
      if (!known.has(node.id)) known.set(node.id, first ? 0 : now);
    }
    seen.current = known;
    const nextFresh = new Set([...known].filter(([, at]) => at > 0 && now - at < FRESH_MS).map(([id]) => id));
    setFreshIds(nextFresh);
    if (nextFresh.size === 0) return;
    const oldest = Math.min(...[...nextFresh].map((id) => known.get(id) ?? now));
    const remaining = Math.max(50, FRESH_MS - (now - oldest));
    const timer = setTimeout(() => {
      const cutoff = Date.now();
      setFreshIds(new Set([...known].filter(([, at]) => at > 0 && cutoff - at < FRESH_MS).map(([id]) => id)));
    }, remaining);
    return () => clearTimeout(timer);
  }, [data]);

  const flow = useMemo(
    () => layout(data ?? { nodes: [], edges: [] }, freshIds, viewMode, expandedHosts, toggleHost),
    [data, freshIds, viewMode, expandedHosts, toggleHost],
  );

  useEffect(() => {
    setNodes(flow.nodes.map((node) => ({ ...node, position: moved.current.get(node.id) ?? node.position, selected: node.id === selected })));
  }, [flow, selected, setNodes]);

  // @xyflow/react 13 reads a number as pixels (0.24 was no margin at all): a share of the canvas is a string.
  const FIT = { duration: 300, padding: FIT_PADDING, maxZoom: 1.0 } as const;
  const hosts = data?.nodes.filter((node) => node.kind === "host").length ?? 0;
  const expandedKey = [...expandedHosts].sort().join(",");
  const layoutSig = `${flow.nodes.length}:${viewMode}:${expandedKey}`;
  useEffect(() => {
    // something new changes the picture: bring everything back into view (once it can be seen)
    if (!visible || flow.nodes.length === 0 || fitted.current === layoutSig) return;
    const timer = setTimeout(() => {
      fitted.current = layoutSig;
      void flowRef.current?.fitView(FIT);
    }, 140);
    return () => clearTimeout(timer);
  }, [flow.nodes.length, layoutSig, visible]);

  // The console can be made taller or smaller: when the room for the graph changes, fit it
  // again. Coming back from another page (no size while hidden) is not a change.
  const canvas = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const element = canvas.current;
    if (!element) return;
    let known = "";
    let timer: ReturnType<typeof setTimeout> | undefined;
    const observer = new ResizeObserver(() => {
      const { width, height } = element.getBoundingClientRect();
      if (width < 1 || height < 1) return;
      const now = `${Math.round(width)}x${Math.round(height)}`;
      if (known && known !== now) {
        clearTimeout(timer);
        timer = setTimeout(() => void flowRef.current?.fitView({ duration: 250, padding: FIT_PADDING, maxZoom: 1.0 }), 150);
      }
      known = now;
    });
    observer.observe(element);
    return () => {
      observer.disconnect();
      clearTimeout(timer);
    };
  }, []);

  useEffect(() => {
    if (!menu) return;
    const close = () => setMenu(null);
    window.addEventListener("click", close);
    window.addEventListener("keydown", close);
    return () => {
      window.removeEventListener("click", close);
      window.removeEventListener("keydown", close);
    };
  }, [menu]);

  const activity = data?.activity ?? [];
  return (
    <div className="graph" {...directory.drop}>
      <ActivityStrip items={activity} stop={stop} canStop={signedIn} />
      <DirectoryBar info={data?.directory} feed={directory.feed} state={directory.state} />
      <div className="graph-canvas" ref={canvas}>
        {surface === "assets" && hosts === 0 && (
          <div className="empty graph-empty-hero">
            <img src="/corvus-logo.png" alt="" aria-hidden="true" className="corvus-empty-logo" />
            <div>
              {activity.length
                ? "Looking for live hosts…"
                : "No hosts yet. Start with the first step in the Mission panel, or ask the assistant below."}
            </div>
          </div>
        )}
        <div className="graph-toolbar">
          <div className="seg-group graph-view-seg" role="group" aria-label="Graph surface">
            <button
              type="button"
              className={surface === "assets" ? "active" : ""}
              title="Asset topology graph (hosts, services, findings)"
              onClick={() => setSurface("assets")}
            >
              Assets
            </button>
            <button
              type="button"
              className={surface === "exploration" ? "active" : ""}
              title="Exploration & dead-end ledger (what was tried, what failed, what is ruled out)"
              onClick={() => setSurface("exploration")}
            >
              Exploration
            </button>
          </div>
          {surface === "assets" && (
            <>
              <span className="graph-toolbar-sep" aria-hidden="true" />
              <div className="seg-group graph-view-seg" role="group" aria-label="Port detail level">
                <button
                  type="button"
                  className={viewMode === "compact" ? "active" : ""}
                  title="Compact: show key services as pills on each host; click a host's ports chip to expand"
                  onClick={() => changeViewMode("compact")}
                >
                  Compact
                </button>
                <button
                  type="button"
                  className={viewMode === "key" ? "active" : ""}
                  title="Key: show notable services and fold dynamic RPC/ephemeral ports (49152+) per host"
                  onClick={() => changeViewMode("key")}
                >
                  Key
                </button>
                <button
                  type="button"
                  className={viewMode === "all" ? "active" : ""}
                  title="All: show every open port as its own node"
                  onClick={() => changeViewMode("all")}
                >
                  All
                </button>
              </div>
              <span className="graph-toolbar-sep" aria-hidden="true" />
              <button
                type="button"
                title="Center and fit graph"
                onClick={() => void flowRef.current?.fitView(FIT)}
              >
                Fit
              </button>
              <button type="button" title="Refresh graph data" onClick={refresh}>
                Refresh
              </button>
            </>
          )}
        </div>
        {surface === "exploration" ? (
          <ExplorationView signedIn={signedIn} onSelectHost={select} />
        ) : (
          <>
            {hosts > 0 && (
              <div className="graph-hint">Click a host for details · right-click to act · drag to arrange</div>
            )}
            <ReactFlow
              nodes={nodes}
              edges={flow.edges}
              onNodesChange={onNodesChange}
              onInit={(instance) => {
                flowRef.current = instance;
              }}
              fitView
              fitViewOptions={{ padding: FIT_PADDING, maxZoom: 1.0 }}
              forceColorMode="dark"
              proOptions={{ hideAttribution: false }}
              onNodeClick={(_, clicked) => {
                if (clicked.id.startsWith("ephemeral:")) {
                  toggleHost(clicked.id.slice("ephemeral:".length));
                  return;
                }
                select(clicked.id);
              }}
              onNodeDrag={(_, dragged) => moved.current.set(dragged.id, dragged.position)}
              onNodeDragStop={(_, dragged) => moved.current.set(dragged.id, dragged.position)}
              onNodeContextMenu={(event, clicked) => {
                if (!clicked.id.startsWith("host:")) return;
                event.preventDefault();
                setMenu({ x: event.clientX, y: event.clientY, address: clicked.id.slice(5) });
              }}
              onPaneClick={() => select(null)}
            >
              <Background color="#2f2128" gap={22} size={1.25} />
              <Controls showInteractive={false} />
            </ReactFlow>
          </>
        )}
      </div>
      {menu && (
        <div className="node-menu" style={{ left: menu.x, top: menu.y }}>
          <div className="muted">{menu.address}</div>
          <button onClick={() => select(`host:${menu.address}`)}>Show details</button>
          <button
            disabled={!signedIn}
            title={signedIn ? "Creates a plan; it waits for your approval" : "Log in first"}
            onClick={() => act({ kind: "scan-all", address: menu.address })}
          >
            Scan all ports…
          </button>
          <button disabled={!signedIn} onClick={() => act({ kind: "ask", address: menu.address })}>
            Ask the assistant about this host
          </button>
        </div>
      )}
    </div>
  );
}
