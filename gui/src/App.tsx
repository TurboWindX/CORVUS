import { Component, ReactNode, useCallback, useEffect, useState } from "react";
import { api, AuthState, Engagement, EngagementsPayload, IntelStatus, logout, Mission, NetworkInfo, onSessionEnd, PivotSession, Plan, RelaySession, setToken, usePoll } from "./api";
import { AdvisoriesTab } from "./AdvisoriesTab";
import { AssistantTab } from "./AssistantTab";
import { AutonomyTab } from "./AutonomyTab";
import { ChatTab } from "./ChatTab";
import { CoverageTab } from "./CoverageTab";
import { CrackingTab } from "./CrackingTab";
import { DepotTab } from "./DepotTab";
import { EngagementTab } from "./EngagementTab";
import { EvidenceTab } from "./EvidenceTab";
import { FindingsTab } from "./FindingsTab";
import { collectLeftOpen } from "./leftopen";
import { LeftOpenTab } from "./LeftOpenTab";
import { LabTab } from "./LabTab";
import { BrandMark, CollapseIcon, NavIcon } from "./NavIcons";
import { deriveNavIndicators, NavIndicator } from "./navstatus";
import { NetworkTab } from "./NetworkTab";
import { PathsTab } from "./PathsTab";
import { PlansTab } from "./PlansTab";
import { RelayTab } from "./RelayTab";
import { Workspace } from "./Workspace";

// Workspace is where the work happens; the others are grouped reference pages behind the rail.
const TABS = [
  "Workspace",
  "Chat",
  "Plans",
  "Relay",
  "Left open",
  "Paths",
  "Depot",
  "Cracking",
  "Coverage",
  "Advisories",
  "Findings",
  "Evidence",
  "Scope",
  "Assistant",
  "Network",
  "Lab",
  "Autonomy",
] as const;
type Tab = (typeof TABS)[number];
type Act = (fn: () => Promise<unknown>) => Promise<void>;

const NAV_GROUPS: { label: string; items: readonly Tab[] }[] = [
  { label: "Operate", items: ["Plans", "Relay", "Left open"] },
  { label: "Intel & Loot", items: ["Paths", "Depot", "Cracking"] },
  { label: "Audit", items: ["Coverage", "Advisories", "Findings", "Evidence"] },
];
const FOOTER_TABS: readonly Tab[] = ["Scope", "Assistant", "Network", "Lab", "Autonomy"];
const PAGE_SUBTITLE: Partial<Record<Tab, string>> = {
  Plans: "Approval queue and execution history across every playbook",
  Relay: "Live NTLM relay listeners, coercions, and captured writes",
  "Left open": "Active Directory, SQL Server, and relay changes still in place",
  Paths: "Attack paths and privilege escalation chains from collected directory data",
  Depot: "Encrypted credentials, Kerberos tickets, certificates, and exportable hashes",
  Cracking: "Offline hashcat runs and cracked credential tracking",
  Coverage: "Scope completeness, tested hosts, and remaining gaps",
  Advisories: "Synced CISA KEV & FIRST EPSS vulnerability intelligence matched against discovered services",
  Findings: "Evidence-bound findings quoted verbatim from tool output",
  Evidence: "Append-only, hash-chained audit trail of every action and decision",
  Scope: "Create, switch, or edit engagements, target CIDRs, exclusions, and VPN tunnels",
  Assistant: "Assign Raven & Crows models, connect LLM providers, manage local engines, and MCP access",
  Network: "Egress firewall lock, VPN chain, and in-scope routing",
  Lab: "Connect to a Ludus server, deploy cyber ranges, and manage VM snapshots",
  Autonomy: "Approval ceiling and signed mandates for unattended execution",
};
const RAIL_COLLAPSE_KEY = "turboharness.rail.collapsed";

function loadCollapsed(): boolean {
  try {
    return localStorage.getItem(RAIL_COLLAPSE_KEY) === "1";
  } catch {
    return false;
  }
}

function RailItem({
  name,
  active,
  collapsed,
  indicator,
  onClick,
}: {
  name: Tab;
  active: boolean;
  collapsed: boolean;
  indicator?: NavIndicator;
  onClick: () => void;
}) {
  const tip = indicator ? `${name} — ${indicator.title}` : name;
  return (
    <button
      type="button"
      className={`rail-item${active ? " active" : ""}`}
      title={collapsed || indicator ? tip : undefined}
      aria-current={active ? "page" : undefined}
      onClick={onClick}
    >
      <span className="rail-icon">
        <NavIcon name={name} />
        {indicator && (
          <span
            className={`rail-corner-dot tone-${indicator.tone}${indicator.pulse ? " pulse" : ""}`}
            aria-hidden="true"
          />
        )}
      </span>
      <span className="rail-label">{name}</span>
      {indicator && (
        indicator.label ? (
          <span className={`rail-pill tone-${indicator.tone}`} title={indicator.title}>
            {indicator.label}
          </span>
        ) : (
          <span
            className={`rail-dot tone-${indicator.tone}${indicator.pulse ? " pulse" : ""}`}
            title={indicator.title}
          />
        )
      )}
    </button>
  );
}

/** A crash in one tab shows a message there instead of blanking the whole app. */
class TabBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div className="banner error">
          This view failed to render: {this.state.error.message}
          <button style={{ marginLeft: 12 }} onClick={() => this.setState({ error: null })}>
            Retry
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

/** First run: claim the instance with the one-time token and choose a passphrase. */
function SetupForm({ act, done }: { act: Act; done: () => void }) {
  const [setupToken, setSetupToken] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [repeat, setRepeat] = useState("");
  const ready = setupToken.trim() && passphrase.length >= 12 && passphrase === repeat;

  return (
    <form
      className="card auth"
      onSubmit={(event) => {
        event.preventDefault();
        void act(async () => {
          await api("/setup", { setup_token: setupToken, passphrase });
          const { token } = await api<{ token: string }>("/login", { passphrase });
          setToken(token);
          done();
        });
      }}
    >
      <div className="auth-hero">
        <img src="/corvus-logo.png" alt="CORVUS" className="corvus-hero-logo" />
      </div>
      <h3>First run: set the operator passphrase</h3>
      <p className="muted">
        The one-time setup token is printed in the core log (<code>docker compose logs core</code>). The passphrase is
        what approves plans. Only you should know it; it is stored as a hash and cannot be recovered.
      </p>
      <input placeholder="one-time setup token" value={setupToken} onChange={(e) => setSetupToken(e.target.value)} />
      <input
        type="password"
        placeholder="passphrase (12+ characters)"
        value={passphrase}
        onChange={(e) => setPassphrase(e.target.value)}
      />
      <input type="password" placeholder="repeat passphrase" value={repeat} onChange={(e) => setRepeat(e.target.value)} />
      <button disabled={!ready}>Set passphrase</button>
    </form>
  );
}

function LoginForm({ act, done }: { act: Act; done: () => void }) {
  const [passphrase, setPassphrase] = useState("");
  return (
    <form
      className="login"
      onSubmit={(event) => {
        event.preventDefault();
        void act(async () => {
          const { token } = await api<{ token: string }>("/login", { passphrase });
          setToken(token);
          setPassphrase("");
          done();
        });
      }}
    >
      <input
        type="password"
        placeholder="operator passphrase"
        value={passphrase}
        onChange={(event) => setPassphrase(event.target.value)}
      />
      <button disabled={!passphrase}>Log in</button>
    </form>
  );
}

export function App() {
  const auth = usePoll<AuthState>("/auth", 5000);
  const [notice, setNotice] = useState("");
  const refreshAuth = useCallback(() => void auth.refresh(), [auth.refresh]);
  // Drop private views immediately, even if the follow-up auth check stalls.
  useEffect(() => onSessionEnd(auth.invalidate), [auth.invalidate]);
  const signOut = () => {
    void logout().catch(() => {
      setNotice("Signed out of this tab. The server could not confirm session revocation.");
    });
  };
  const act: Act = async (fn) => {
    try {
      await fn();
      setNotice("");
    } catch (err) {
      setNotice((err as Error).message);
      refreshAuth();
    }
  };
  if (auth.data?.authenticated) {
    return <OperatorApp refreshAuth={refreshAuth} signOut={signOut} />;
  }
  return (
    <main>
      {auth.data?.setup_required ? (
        <SetupForm act={act} done={refreshAuth} />
      ) : (
        <section className="card auth">
          <div className="auth-hero">
            <img src="/corvus-logo.png" alt="CORVUS" className="corvus-hero-logo" />
          </div>
          <h3>Operator login</h3>
          {auth.data && <LoginForm act={act} done={refreshAuth} />}
        </section>
      )}
      {(notice || auth.error) && <div className="banner error" role="alert">{notice || auth.error}</div>}
    </main>
  );
}

function OperatorApp({ refreshAuth, signOut }: { refreshAuth: () => void; signOut: () => void }) {
  const [tab, setTab] = useState<Tab>("Workspace");
  const [railCollapsed, setRailCollapsed] = useState<boolean>(loadCollapsed);
  const mission = usePoll<Mission>("/mission", 3000);
  const plans = usePoll<Plan[]>("/plans", 1500);
  const relays = usePoll<{ sessions: RelaySession[] }>("/relays", 5000);
  const pivots = usePoll<{ pivots: PivotSession[] }>("/pivots", 5000);
  const openView = (view: string) => setTab((TABS as readonly string[]).includes(view) ? (view as Tab) : "Workspace");
  const [notice, setNotice] = useState<string | null>(null);
  const [engMenuOpen, setEngMenuOpen] = useState(false);
  const engagement = usePoll<Engagement>("/engagement", 3000);
  const engagements = usePoll<EngagementsPayload>("/engagements", 8000);
  const network = usePoll<NetworkInfo>("/network", 5000);
  const intel = usePoll<IntelStatus>("/intel/status", 15000);
  const [advisoryHostFilter, setAdvisoryHostFilter] = useState("");
  const openAdvisories = (host: string) => {
    setAdvisoryHostFilter(host);
    setTab("Advisories");
  };
  const egress = network.data?.egress;
  const adapter = network.data?.vantage.egress?.interface;

  const refreshAllAfterEngagementChange = () => {
    void engagement.refresh();
    void engagements.refresh();
    void mission.refresh();
    void plans.refresh();
    void relays.refresh();
    void pivots.refresh();
    void network.refresh();
    void intel.refresh();
  };

  useEffect(() => {
    if (!engMenuOpen) return;
    const close = () => setEngMenuOpen(false);
    window.addEventListener("click", close);
    return () => window.removeEventListener("click", close);
  }, [engMenuOpen]);

  const toggleRail = () =>
    setRailCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(RAIL_COLLAPSE_KEY, next ? "1" : "0");
      } catch {
        /* ignore storage quota/privacy mode */
      }
      return next;
    });

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b" && !e.altKey && !e.shiftKey) {
        e.preventDefault();
        toggleRail();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  /** Run an operator action; show the error instead of failing silently. */
  const act: Act = async (fn) => {
    try {
      await fn();
      setNotice(null);
    } catch (err) {
      setNotice((err as Error).message);
      refreshAuth();
    }
  };

  const killed = engagement.data?.kill_switch ?? false;
  const stopping = engagement.data?.stopping ?? false;
  const shutdownErrors = engagement.data?.shutdown_errors ?? [];
  const planList = plans.data ?? [];
  const relayList = relays.data?.sessions ?? [];
  const pivotList = pivots.data?.pivots ?? [];
  const leftOpenCount = collectLeftOpen(planList, relayList, pivotList).open.length;
  const indicators = deriveNavIndicators({
    mission: mission.data,
    plans: planList,
    relays: relayList,
    pivots: pivotList,
    engagement: engagement.data,
    network: network.data,
    intel: intel.data,
  });

  return (
    <div className={`app${railCollapsed ? " rail-collapsed" : ""}`}>
      <header>
        <div className="brand-zone">
          <button
            type="button"
            className="brand-btn"
            title="CORVUS — return to Workspace"
            onClick={() => setTab("Workspace")}
          >
            <BrandMark />
            <span className="brand-name">CORVUS</span>
          </button>
        </div>
        <div className="header-context">
          <div className="eng-switcher" onClick={(e) => e.stopPropagation()}>
            <button
              type="button"
              className="eng-switch-trigger"
              title="Active engagement — click to switch or edit scope"
              onClick={() => setEngMenuOpen((v) => !v)}
            >
              <span>{engagement.data?.name ?? "…"}</span>
              <span className="eng-caret" aria-hidden="true">▾</span>
            </button>
            {engMenuOpen && (
              <div className="eng-dropdown">
                {(engagements.data?.engagements ?? []).map((item) => (
                  <button
                    key={item.name}
                    type="button"
                    className={`eng-drop-item${item.active ? " active" : ""}`}
                    disabled={item.active || !engagements.data?.writable}
                    onClick={() => {
                      setEngMenuOpen(false);
                      void act(async () => {
                        await api(`/engagements/${encodeURIComponent(item.name)}/select`, {});
                        refreshAllAfterEngagementChange();
                      });
                    }}
                  >
                    <span>{item.name}</span>
                    <span className="muted">{item.active ? "active" : item.kind}</span>
                  </button>
                ))}
                <div className="eng-drop-sep" />
                <button
                  type="button"
                  className="eng-drop-item"
                  onClick={() => {
                    setEngMenuOpen(false);
                    setTab("Scope");
                  }}
                >
                  <span>+ New / Edit scope & VPN…</span>
                </button>
              </div>
            )}
          </div>
          {engagement.data && (
            <button
              type="button"
              className="level-chip"
              title={`In scope:\n${engagement.data.scope.in_scope?.cidrs?.join("\n") || "nothing"}\nExcluded:\n${
                engagement.data.scope.excluded?.cidrs?.join("\n") || "nothing"
              }\nClick to edit scope`}
              onClick={() => setTab("Scope")}
            >
              scope{" "}
              {engagement.data.scope.in_scope?.cidrs?.length === 1
                ? engagement.data.scope.in_scope.cidrs[0]
                : `${engagement.data.scope.in_scope?.cidrs?.length ?? 0} ranges`}
            </button>
          )}
          {engagement.data && (
            <button
              type="button"
              className={`level-chip l${engagement.data.autonomy_level}`}
              title="Autonomy level: how much may run without your approval"
              onClick={() => setTab("Autonomy")}
            >
              L{engagement.data.autonomy_level}
            </button>
          )}
          {egress && (
            <button
              type="button"
              className={`level-chip egress-chip ${egress.problem ? "open" : "sealed"}`}
              title={egress.problem ?? "Tool traffic can leave through this adapter only"}
              onClick={() => setTab("Network")}
            >
              <span className={`chip-dot ${egress.problem ? "deny" : "allow"}`} aria-hidden="true" />
              {egress.problem ? "egress blocked" : `egress ${adapter}`}
            </button>
          )}
        </div>
        <span className="spacer" />
        <div className="controls">
          <span className="session-pill" title="Operator session active in this browser tab">
            <span className="chip-dot allow" aria-hidden="true" />
            operator
          </span>
          <button type="button" className="ghost-btn" onClick={signOut}>
            Log out
          </button>
          <button
            type="button"
            className={killed ? "kill engaged" : "kill"}
            disabled={stopping}
            onClick={() =>
              act(async () => {
                await api("/killswitch", {
                  engaged: !killed || shutdownErrors.length > 0,
                });
                await engagement.refresh();
              })
            }
          >
            {stopping ? "Stopping…" : killed && shutdownErrors.length ? "Retry shutdown" : killed ? "Kill switch ON · release" : "Kill switch"}
          </button>
        </div>
      </header>

      {engagement.error && <div className="banner error">Core unreachable: {engagement.error}</div>}
      {killed && <div className="banner error">Kill switch engaged. New actions are blocked.</div>}
      {killed && !stopping && shutdownErrors.length > 0 && (
        <div className="banner error" role="alert">Shutdown incomplete for {shutdownErrors.join(", ")}.</div>
      )}
      {egress?.problem && (
        <div className="banner error">Egress lock: nothing can be sent. {egress.problem}</div>
      )}
      {notice && (
        <div className="banner warn" onClick={() => setNotice(null)}>
          {notice}
        </div>
      )}

      <div className="shell">
        <nav className={`rail${railCollapsed ? " collapsed" : ""}`} aria-label="Primary navigation">
          <div className="rail-primary">
            <RailItem
              name="Workspace"
              active={tab === "Workspace"}
              collapsed={railCollapsed}
              indicator={indicators.Workspace}
              onClick={() => setTab("Workspace")}
            />
            <RailItem
              name="Chat"
              active={tab === "Chat"}
              collapsed={railCollapsed}
              indicator={indicators.Chat}
              onClick={() => setTab("Chat")}
            />
          </div>

          <div className="rail-groups">
            {NAV_GROUPS.map((group) => (
              <div key={group.label} className="rail-group">
                <div className="rail-section">{group.label}</div>
                {group.items.map((name) => (
                  <RailItem
                    key={name}
                    name={name}
                    active={name === tab}
                    collapsed={railCollapsed}
                    indicator={indicators[name]}
                    onClick={() => setTab(name)}
                  />
                ))}
              </div>
            ))}
          </div>

          <div className="rail-footer">
            {FOOTER_TABS.map((name) => (
              <RailItem
                key={name}
                name={name}
                active={name === tab}
                collapsed={railCollapsed}
                indicator={indicators[name]}
                onClick={() => setTab(name)}
              />
            ))}
            <button
              type="button"
              className="rail-collapse-btn"
              onClick={toggleRail}
              title={railCollapsed ? "Expand sidebar (Ctrl+B)" : "Collapse sidebar (Ctrl+B)"}
              aria-label={railCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            >
              <span className="rail-icon">
                <CollapseIcon collapsed={railCollapsed} />
              </span>
              <span className="rail-label">Collapse</span>
            </button>
          </div>
        </nav>
        <main className={tab === "Workspace" || tab === "Chat" ? "work" : ""}>
          <div className="work-keep" style={{ display: tab === "Workspace" ? "flex" : "none" }}>
            <TabBoundary>
              <Workspace
                act={act}
                signedIn
                mission={mission.data}
                plans={planList}
                refreshPlans={() => void plans.refresh()}
                leftOpenCount={leftOpenCount}
                refreshMission={() => void mission.refresh()}
                openView={openView}
                openAdvisories={openAdvisories}
                visible={tab === "Workspace"}
              />
            </TabBoundary>
          </div>
          {tab === "Chat" && (
            <div className="work-keep" style={{ display: "flex" }}>
              <TabBoundary key="Chat">
                <ChatTab
                  act={act}
                  signedIn
                  plans={planList}
                  refreshPlans={() => {
                    void plans.refresh();
                    void mission.refresh();
                  }}
                  openView={openView}
                />
              </TabBoundary>
            </div>
          )}
          {tab !== "Workspace" && tab !== "Chat" && (
            <div className="page-shell">
              <div className="page-header">
                <span className="page-header-icon" aria-hidden="true">
                  <NavIcon name={tab} />
                </span>
                <div className="page-header-text">
                  <h2>{tab}</h2>
                  {PAGE_SUBTITLE[tab] && <p className="muted">{PAGE_SUBTITLE[tab]}</p>}
                </div>
              </div>
              <TabBoundary key={tab}>
                {tab === "Plans" && <PlansTab act={act} signedIn />}
                {tab === "Relay" && <RelayTab act={act} signedIn />}
                {tab === "Left open" && <LeftOpenTab act={act} signedIn />}
                {tab === "Coverage" && <CoverageTab />}
                {tab === "Advisories" && (
                  <AdvisoriesTab
                    signedIn
                    hostFilter={advisoryHostFilter}
                    onClearHostFilter={() => setAdvisoryHostFilter("")}
                    onIntelChanged={() => void intel.refresh()}
                  />
                )}
                {tab === "Findings" && <FindingsTab act={act} signedIn />}
                {tab === "Depot" && <DepotTab act={act} signedIn />}
                {tab === "Cracking" && <CrackingTab act={act} signedIn />}
                {tab === "Paths" && <PathsTab />}
                {tab === "Scope" && (
                  <EngagementTab act={act} signedIn onChanged={refreshAllAfterEngagementChange} />
                )}
                {tab === "Assistant" && (
                  <AssistantTab act={act} signedIn openView={(view) => setTab(view as Tab)} />
                )}
                {tab === "Network" && <NetworkTab scope={engagement.data?.scope} act={act} signedIn />}
                {tab === "Lab" && <LabTab signedIn engagementKind={engagement.data?.kind}
                  engagementName={engagement.data?.name} onChanged={refreshAllAfterEngagementChange} />}
                {tab === "Autonomy" && <AutonomyTab act={act} signedIn engagement={engagement.data} />}
                {tab === "Evidence" && <EvidenceTab act={act} signedIn />}
              </TabBoundary>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
