import { ChangeEvent, useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  IntelCatalogItem,
  IntelMatch,
  IntelMatchesPayload,
  IntelStatus,
  IntelTriageStatus,
  safeHttpUrl,
  usePoll,
} from "./api";

const when = (value?: string | null) => (value ? new Date(value).toLocaleString() : "Never");

function fmtEpss(epss: number | null): string | null {
  if (epss === null || epss === undefined) return null;
  return `${(epss * 100).toFixed(epss >= 0.1 ? 0 : 1)}%`;
}

function triageLabel(status: IntelTriageStatus): string {
  switch (status) {
    case "needs_verification":
      return "Needs check";
    case "not_applicable":
      return "N/A";
    case "patched":
      return "Patched";
    case "verified":
      return "Verified";
    default:
      return "Unreviewed";
  }
}

export function AdvisoriesTab({
  signedIn,
  hostFilter: initialHostFilter = "",
  onClearHostFilter,
  onIntelChanged,
}: {
  signedIn: boolean;
  hostFilter?: string;
  onClearHostFilter?: () => void;
  onIntelChanged?: () => void;
}) {
  const statusPoll = usePoll<IntelStatus>("/intel/status", 15000);
  const [mode, setMode] = useState<"matches" | "catalog">("matches");
  const [hostFilter, setHostFilter] = useState(initialHostFilter);
  const [kevOnly, setKevOnly] = useState(false);
  const [exactOnly, setExactOnly] = useState(false);
  const [highEpss, setHighEpss] = useState(false);
  const [showDismissed, setShowDismissed] = useState(false);
  const [catalogQuery, setCatalogQuery] = useState("");
  const [catalogItems, setCatalogItems] = useState<IntelCatalogItem[]>([]);
  const [catalogLoading, setCatalogLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [importing, setImporting] = useState(false);
  const [banner, setBanner] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (initialHostFilter) {
      setHostFilter(initialHostFilter);
      setMode("matches");
    }
  }, [initialHostFilter]);

  const matchQuery = new URLSearchParams();
  if (hostFilter.trim()) matchQuery.set("host", hostFilter.trim());
  if (kevOnly) matchQuery.set("kev_only", "true");
  if (exactOnly) matchQuery.set("exact_only", "true");
  if (highEpss) matchQuery.set("min_epss", "0.5");
  if (showDismissed) matchQuery.set("include_dismissed", "true");
  const matchesPath = `/intel/matches${matchQuery.toString() ? `?${matchQuery.toString()}` : ""}`;
  const matchesPoll = usePoll<IntelMatchesPayload>(matchesPath, 8000);

  const loadCatalog = useCallback(async () => {
    setCatalogLoading(true);
    try {
      const qs = new URLSearchParams();
      if (catalogQuery.trim()) qs.set("q", catalogQuery.trim());
      if (kevOnly) qs.set("kev_only", "true");
      if (highEpss) qs.set("min_epss", "0.5");
      qs.set("limit", "120");
      const res = await api<{ items: IntelCatalogItem[]; total: number }>(`/intel/catalog?${qs.toString()}`);
      setCatalogItems(res.items);
    } catch (err) {
      setBanner({ kind: "error", text: (err as Error).message });
    } finally {
      setCatalogLoading(false);
    }
  }, [catalogQuery, kevOnly, highEpss]);

  useEffect(() => {
    if (mode !== "catalog") return;
    const timer = setTimeout(() => void loadCatalog(), 160);
    return () => clearTimeout(timer);
  }, [mode, loadCatalog, statusPoll.data?.total_advisories]);

  const syncOnline = async () => {
    setSyncing(true);
    setBanner(null);
    try {
      const res = await api<IntelStatus>("/intel/sync", {});
      await Promise.all([statusPoll.refresh(), matchesPoll.refresh()]);
      onIntelChanged?.();
      const errs = Object.values(res.feeds)
        .map((f) => f.error)
        .filter(Boolean);
      if (errs.length > 0) {
        setBanner({ kind: "error", text: errs.join(" · ") });
      } else {
        setBanner({
          kind: "ok",
          text: `Synced ${res.kev_count} CISA KEV advisories (${res.epss_enriched} enriched with FIRST EPSS).`,
        });
      }
    } catch (err) {
      setBanner({ kind: "error", text: (err as Error).message });
    } finally {
      setSyncing(false);
    }
  };

  const handleImportFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setImporting(true);
    setBanner(null);
    try {
      const text = await file.text();
      const res = await api<IntelStatus>("/intel/import", { content: text });
      await Promise.all([statusPoll.refresh(), matchesPoll.refresh()]);
      onIntelChanged?.();
      setBanner({
        kind: "ok",
        text: `Imported ${res.imported ?? 0} advisories from ${file.name} (${res.total_advisories} cached).`,
      });
    } catch (err) {
      setBanner({ kind: "error", text: (err as Error).message });
    } finally {
      setImporting(false);
    }
  };

  const setTriage = async (match: IntelMatch, status: IntelTriageStatus) => {
    setBusyId(match.id);
    setBanner(null);
    try {
      const note = noteDrafts[match.id] ?? match.triage_note ?? "";
      await api("/intel/triage", { match_id: match.id, status, note });
      await Promise.all([matchesPoll.refresh(), statusPoll.refresh()]);
      onIntelChanged?.();
    } catch (err) {
      setBanner({ kind: "error", text: (err as Error).message });
    } finally {
      setBusyId(null);
    }
  };

  const intel = statusPoll.data;
  const feeds = intel ? Object.entries(intel.feeds) : [];
  const matches = matchesPoll.data?.matches ?? [];
  const summary = matchesPoll.data?.summary ?? intel?.matches_summary;

  return (
    <div className="advisories-page">
      {banner && <div className={`banner ${banner.kind}`}>{banner.text}</div>}

      <div className="card">
        <div className="card-head">
          <h3>Vulnerability Intelligence Feeds</h3>
          <span className="muted">
            Local cache of authoritative CISA KEV &amp; FIRST EPSS catalogs for asset-to-advisory triage
          </span>
          <div className="spacer" />
          <input
            ref={fileRef}
            type="file"
            accept=".json,application/json"
            style={{ display: "none" }}
            onChange={(e) => void handleImportFile(e)}
          />
          <button
            type="button"
            disabled={!signedIn || importing}
            title={signedIn ? "Import an offline CISA KEV JSON or custom advisory bundle" : "Sign in first"}
            onClick={() => fileRef.current?.click()}
          >
            {importing ? "Importing…" : "Import offline JSON"}
          </button>
          <button
            type="button"
            className="primary"
            disabled={!signedIn || syncing}
            title={signedIn ? "Fetch latest CISA KEV catalog and FIRST EPSS probabilities" : "Sign in first"}
            onClick={() => void syncOnline()}
          >
            {syncing ? "Syncing…" : "Sync CISA KEV + EPSS"}
          </button>
        </div>

        <div className="intel-feed-grid">
          {feeds.map(([key, feed]) => (
            <div key={key} className="intel-feed-pill">
              <div className="intel-feed-top">
                <span
                  className={`dot ${
                    feed.status === "ok"
                      ? "allow"
                      : feed.status === "error"
                        ? "deny"
                        : "muted"
                  }`}
                />
                <strong>{feed.name}</strong>
                <span className="badge">{feed.count.toLocaleString()}</span>
              </div>
              <div className="muted">
                {feed.error ? <span className="error-text">{feed.error}</span> : `Synced: ${when(feed.last_synced)}`}
              </div>
            </div>
          ))}
        </div>

        {summary && (
          <div className="intel-kpis">
            <span className="badge">Cached: {(intel?.total_advisories ?? 0).toLocaleString()}</span>
            <span className={`badge ${summary.kev > 0 ? "high" : ""}`}>Scope KEV matches: {summary.kev}</span>
            <span className={`badge ${summary.exact_version > 0 ? "ask" : ""}`}>
              Exact version: {summary.exact_version}
            </span>
            <span className="badge">Dismissed (patched / N/A): {summary.dismissed}</span>
          </div>
        )}
      </div>

      <div className="card">
        <div className="intel-toolbar">
          <div className="seg-group" role="group" aria-label="Advisories view">
            <button
              type="button"
              className={mode === "matches" ? "active" : ""}
              onClick={() => setMode("matches")}
            >
              Scope Matches ({summary?.visible ?? matches.length})
            </button>
            <button
              type="button"
              className={mode === "catalog" ? "active" : ""}
              onClick={() => setMode("catalog")}
            >
              Catalog Search
            </button>
          </div>

          {mode === "matches" ? (
            <>
              <input
                type="search"
                className="intel-search"
                placeholder="Filter by host IP…"
                value={hostFilter}
                onChange={(e) => {
                  setHostFilter(e.target.value);
                  if (!e.target.value && onClearHostFilter) onClearHostFilter();
                }}
              />
              {hostFilter && (
                <button
                  type="button"
                  onClick={() => {
                    setHostFilter("");
                    onClearHostFilter?.();
                  }}
                >
                  Clear host
                </button>
              )}
              <label className="intel-check">
                <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
                KEV only
              </label>
              <label className="intel-check">
                <input type="checkbox" checked={exactOnly} onChange={(e) => setExactOnly(e.target.checked)} />
                Exact version
              </label>
              <label className="intel-check">
                <input type="checkbox" checked={highEpss} onChange={(e) => setHighEpss(e.target.checked)} />
                EPSS ≥ 50%
              </label>
              <label className="intel-check">
                <input type="checkbox" checked={showDismissed} onChange={(e) => setShowDismissed(e.target.checked)} />
                Show patched / N/A
              </label>
            </>
          ) : (
            <>
              <input
                type="search"
                className="intel-search wide"
                placeholder="Search CVE ID, vendor, product, or description (e.g. IIS, SQL Server, OpenSSH, PHP)…"
                value={catalogQuery}
                onChange={(e) => setCatalogQuery(e.target.value)}
              />
              <label className="intel-check">
                <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
                KEV only
              </label>
              <label className="intel-check">
                <input type="checkbox" checked={highEpss} onChange={(e) => setHighEpss(e.target.checked)} />
                EPSS ≥ 50%
              </label>
            </>
          )}
        </div>

        {(intel?.total_advisories ?? 0) === 0 ? (
          <div className="empty">
            No advisories cached yet. Click <strong>Sync CISA KEV + EPSS</strong> above (or import an offline JSON
            bundle) to match discovered services against known exploited vulnerabilities.
          </div>
        ) : mode === "matches" ? (
          matches.length === 0 ? (
            <div className="empty">
              No advisory matches for the current filters. Run service detection scans on your hosts or broaden the
              filter toggles above.
            </div>
          ) : (
            <div className="intel-list">
              {matches.map((match) => {
                const isOpen = expanded === match.id;
                const epssText = fmtEpss(match.epss);
                const draft = noteDrafts[match.id] ?? match.triage_note ?? "";
                return (
                  <div key={match.id} className={`intel-row ${isOpen ? "open" : ""}`}>
                    <div
                      className="intel-row-head"
                      onClick={() => setExpanded(isOpen ? null : match.id)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setExpanded(isOpen ? null : match.id);
                        }
                      }}
                    >
                      <div className="intel-row-main">
                        <div className="intel-badges">
                          <strong className="mono">{match.cve_id}</strong>
                          {match.kev && <span className="badge high">KEV</span>}
                          {epssText && (
                            <span className={`badge ${(match.epss ?? 0) >= 0.5 ? "ask" : ""}`}>EPSS {epssText}</span>
                          )}
                          {match.known_ransomware === "Known" && <span className="badge high">Ransomware</span>}
                          <span className={`badge ${match.confidence === "exact_version" ? "ask" : ""}`}>
                            {match.confidence === "exact_version" ? "Exact version" : "Product only · verify patch"}
                          </span>
                          {match.triage !== "unreviewed" && (
                            <span className={`badge ${match.triage === "patched" ? "done" : match.triage === "verified" ? "high" : ""}`}>
                              {triageLabel(match.triage)}
                            </span>
                          )}
                        </div>
                        <div className="intel-title">{match.title}</div>
                        <div className="muted">
                          <span className="mono">{match.asset}</span> · {match.detected}
                          {match.date_added && ` · KEV added ${match.date_added}`}
                        </div>
                      </div>
                      <span className="muted intel-chevron">{isOpen ? "▾" : "▸"}</span>
                    </div>

                    {isOpen && (
                      <div className="intel-row-body">
                        <p>{match.description || "No description provided."}</p>
                        <div className="intel-meta-grid">
                          <div>
                            <span className="muted">Match basis:</span> {match.reason}
                          </div>
                          {match.required_action && (
                            <div>
                              <span className="muted">Required remediation:</span> {match.required_action}
                            </div>
                          )}
                          {match.fixed_version && (
                            <div>
                              <span className="muted">Fixed version:</span> {match.fixed_version}
                            </div>
                          )}
                          {match.due_date && (
                            <div>
                              <span className="muted">CISA due date:</span> {match.due_date}
                            </div>
                          )}
                        </div>
                        {match.references.length > 0 && (
                          <div className="intel-refs">
                            <span className="muted">References:</span>{" "}
                            {match.references.map((url) => {
                              const href = safeHttpUrl(url);
                              const label = url.replace(/^https?:\/\//, "").slice(0, 56);
                              return href ? (
                                <a key={url} href={href} target="_blank" rel="noopener noreferrer">
                                  {label}
                                </a>
                              ) : (
                                <span key={url} className="muted">
                                  {label}
                                </span>
                              );
                            })}
                          </div>
                        )}
                        <div className="intel-triage-bar">
                          <input
                            type="text"
                            placeholder="Optional patch / verification note…"
                            value={draft}
                            disabled={!signedIn}
                            onChange={(e) => setNoteDrafts((prev) => ({ ...prev, [match.id]: e.target.value }))}
                          />
                          <button
                            type="button"
                            disabled={!signedIn || busyId === match.id}
                            onClick={() => void setTriage(match, "needs_verification")}
                          >
                            Needs check
                          </button>
                          <button
                            type="button"
                            disabled={!signedIn || busyId === match.id}
                            onClick={() => void setTriage(match, "verified")}
                          >
                            Verified gap
                          </button>
                          <button
                            type="button"
                            disabled={!signedIn || busyId === match.id}
                            onClick={() => void setTriage(match, "patched")}
                          >
                            Patched
                          </button>
                          <button
                            type="button"
                            disabled={!signedIn || busyId === match.id}
                            onClick={() => void setTriage(match, "not_applicable")}
                          >
                            N/A
                          </button>
                          {match.triage !== "unreviewed" && (
                            <button
                              type="button"
                              disabled={!signedIn || busyId === match.id}
                              onClick={() => void setTriage(match, "unreviewed")}
                            >
                              Reset
                            </button>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )
        ) : catalogLoading ? (
          <div className="empty">Searching local advisory catalog…</div>
        ) : catalogItems.length === 0 ? (
          <div className="empty">No cached advisories match your search.</div>
        ) : (
          <table className="intel-catalog-table">
            <thead>
              <tr>
                <th>CVE</th>
                <th>Vendor / Product</th>
                <th>Advisory</th>
                <th>Signals</th>
                <th>Added</th>
              </tr>
            </thead>
            <tbody>
              {catalogItems.map((item) => {
                const epssText = fmtEpss(item.epss);
                return (
                  <tr key={item.cve_id}>
                    <td className="mono">
                      {(() => {
                        const href = safeHttpUrl(item.references[0]);
                        return href ? (
                          <a href={href} target="_blank" rel="noopener noreferrer">
                            {item.cve_id}
                          </a>
                        ) : (
                          item.cve_id
                        );
                      })()}
                    </td>
                    <td>
                      <strong>{item.vendor}</strong>
                      <div className="muted">{item.product}</div>
                    </td>
                    <td>
                      <div>{item.title}</div>
                      {item.required_action && <div className="muted">{item.required_action}</div>}
                    </td>
                    <td>
                      <div className="intel-badges">
                        {item.kev && <span className="badge high">KEV</span>}
                        {epssText && <span className={`badge ${(item.epss ?? 0) >= 0.5 ? "ask" : ""}`}>EPSS {epssText}</span>}
                        {item.known_ransomware === "Known" && <span className="badge high">Ransomware</span>}
                      </div>
                    </td>
                    <td className="muted mono">{item.date_added || "—"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
