import { useEffect, useRef, useState } from "react";
import { PluginTrust } from "./PluginTrust";
import { api, EngagementsPayload, NetworkInfo, ScopeConfigData, ScopeHop, upload, usePoll } from "./api";

type Act = (fn: () => Promise<unknown>) => Promise<void>;

function splitLines(text: string): string[] {
  return text
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function joinLines(items: string[]): string {
  return items.join("\n");
}

function approxIpv4Count(cidrs: string[]): number {
  let total = 0;
  for (const raw of cidrs) {
    const m = /^(\d{1,3}\.){3}\d{1,3}(?:\/(\d{1,2}))?$/.exec(raw.trim());
    if (!m) continue;
    const prefix = m[2] === undefined ? 32 : Number(m[2]);
    if (prefix >= 0 && prefix <= 32) total += 2 ** (32 - prefix);
  }
  return total;
}

function emptyConfig(name = ""): ScopeConfigData {
  return {
    engagement: name,
    kind: "lab",
    authorization: { purpose: "", authorized_by: "", reference: "", contact: "" },
    window: { not_before: null, not_after: null },
    egress: { adapter: "", chain: [] },
    in_scope: { cidrs: [], domains: [] },
    excluded: { cidrs: [], domains: [] },
    auth_dependency: { cidrs: [], domains: [] },
    third_party_infra: { cidrs: [], domains: [] },
  };
}

const PRESETS: Record<string, () => ScopeConfigData> = {
  blank: () => emptyConfig("new-engagement"),
  docker_lab: () => ({
    ...emptyConfig("my-lab"),
    kind: "lab",
    authorization: { purpose: "Local Docker lab test", authorized_by: "operator", reference: "own lab", contact: "" },
    egress: { adapter: "10.213.77.0/24", chain: [] },
    in_scope: { cidrs: ["10.213.77.0/24"], domains: [] },
    excluded: { cidrs: ["10.213.77.1/32", "10.213.77.2/32"], domains: [] },
  }),
  goad_ludus: () => ({
    ...emptyConfig("goad-ludus"),
    kind: "lab",
    authorization: {
      purpose: "Security audit of Active Directory lab range (GOAD on Ludus)",
      authorized_by: "operator",
      reference: "own lab",
      contact: "",
    },
    egress: {
      adapter: "wg0",
      chain: [{ name: "ludus", type: "wireguard", config: "vpn/ludus.conf", adapter: "wg0", auth: null }],
    },
    in_scope: { cidrs: ["10.2.10.0/24"], domains: [] },
    excluded: { cidrs: ["10.2.10.254/32"], domains: [] },
  }),
};

export function EngagementTab({
  act,
  signedIn,
  onChanged,
}: {
  act: Act;
  signedIn: boolean;
  onChanged: () => void;
}) {
  const [selectedName, setSelectedName] = useState<string>("");
  const query = selectedName ? `/engagements?name=${encodeURIComponent(selectedName)}` : "/engagements";
  const engPoll = usePoll<EngagementsPayload>(query, 5000);
  const netPoll = usePoll<NetworkInfo>("/network", 2500);
  const data = engPoll.data;

  const [creating, setCreating] = useState(false);
  const [editorTab, setEditorTab] = useState<"scope" | "egress" | "basics">("scope");
  const [name, setName] = useState("");
  const [kind, setKind] = useState<"client" | "lab" | "ctf">("lab");
  const [purpose, setPurpose] = useState("");
  const [authorizedBy, setAuthorizedBy] = useState("");
  const [reference, setReference] = useState("");
  const [contact, setContact] = useState("");
  const [notBefore, setNotBefore] = useState("");
  const [notAfter, setNotAfter] = useState("");
  const [inScopeCidrs, setInScopeCidrs] = useState("");
  const [inScopeDomains, setInScopeDomains] = useState("");
  const [excludedCidrs, setExcludedCidrs] = useState("");
  const [excludedDomains, setExcludedDomains] = useState("");
  const [authDepDomains, setAuthDepDomains] = useState("");
  const [thirdPartyDomains, setThirdPartyDomains] = useState("");
  const [egressMode, setEgressMode] = useState<"adapter" | "chain">("adapter");
  const [adapter, setAdapter] = useState("");
  const [hops, setHops] = useState<ScopeHop[]>([]);

  const [showImport, setShowImport] = useState(false);
  const [importYaml, setImportYaml] = useState("");
  const [showPasteVpn, setShowPasteVpn] = useState(false);
  const [pasteVpnName, setPasteVpnName] = useState("ludus.conf");
  const [pasteVpnText, setPasteVpnText] = useState("");
  const [confirmReset, setConfirmReset] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteWithData, setDeleteWithData] = useState(true);
  const [busy, setBusy] = useState(false);
  const [bannerOk, setBannerOk] = useState<string | null>(null);
  const loadedKey = useRef<string>("");

const toLocalInputValue = (iso: string | null | undefined): string => {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
};

  const loadIntoForm = (cfg: ScopeConfigData) => {
    setName(cfg.engagement);
    setKind(cfg.kind);
    setPurpose(cfg.authorization.purpose ?? "");
    setAuthorizedBy(cfg.authorization.authorized_by ?? "");
    setReference(cfg.authorization.reference ?? "");
    setContact(cfg.authorization.contact ?? "");
    setNotBefore(toLocalInputValue(cfg.window.not_before));
    setNotAfter(toLocalInputValue(cfg.window.not_after));
    setInScopeCidrs(joinLines(cfg.in_scope.cidrs));
    setInScopeDomains(joinLines(cfg.in_scope.domains));
    setExcludedCidrs(joinLines(cfg.excluded.cidrs));
    setExcludedDomains(joinLines(cfg.excluded.domains));
    setAuthDepDomains(joinLines(cfg.auth_dependency.domains));
    setThirdPartyDomains(joinLines(cfg.third_party_infra.domains));
    if (cfg.egress.chain.length > 0) {
      setEgressMode("chain");
      setHops(cfg.egress.chain.map((h) => ({ ...h })));
      setAdapter(cfg.egress.adapter ?? cfg.egress.chain[cfg.egress.chain.length - 1].adapter);
    } else {
      setEgressMode("adapter");
      setHops([]);
      setAdapter(cfg.egress.adapter ?? "");
    }
    setConfirmReset(false);
    setConfirmDelete(false);
    setDeleteWithData(cfg.kind !== "client");
  };

  useEffect(() => {
    if (!data || creating) return;
    const key = `${data.detail.config.engagement}:${data.detail.yaml}`;
    if (loadedKey.current !== key) {
      loadedKey.current = key;
      loadIntoForm(data.detail.config);
    }
  }, [data, creating]);

  if (engPoll.error && !data) return <div className="banner error">{engPoll.error}</div>;
  if (!data) return <div className="empty">Loading engagements…</div>;

  const canWrite = signedIn && data.writable;
  const vpnFiles = creating ? [] : data.detail.vpn_files;
  const parsedInScope = splitLines(inScopeCidrs);
  const ipv4Total = approxIpv4Count(parsedInScope);

  const normalizeForDiff = (cfg: ScopeConfigData): string =>
    JSON.stringify({
      engagement: cfg.engagement.trim(),
      kind: cfg.kind,
      authorization: {
        purpose: (cfg.authorization.purpose ?? "").trim(),
        authorized_by: (cfg.authorization.authorized_by ?? "").trim(),
        reference: (cfg.authorization.reference ?? "").trim(),
        contact: (cfg.authorization.contact ?? "").trim(),
      },
      window: {
        not_before: toLocalInputValue(cfg.window.not_before),
        not_after: toLocalInputValue(cfg.window.not_after),
      },
      egress: {
        adapter: (cfg.egress.adapter ?? "").trim() || null,
        chain: (cfg.egress.chain ?? []).map((h) => ({
          name: h.name.trim(),
          type: h.type,
          config: h.config.trim(),
          adapter: h.adapter.trim(),
          auth: h.type === "openvpn" && h.auth?.trim() ? h.auth.trim() : null,
        })),
      },
      in_scope: { cidrs: cfg.in_scope.cidrs, domains: cfg.in_scope.domains },
      excluded: { cidrs: cfg.excluded.cidrs, domains: cfg.excluded.domains },
      auth_dependency: { domains: cfg.auth_dependency.domains },
      third_party_infra: { domains: cfg.third_party_infra.domains },
    });

  const buildPayload = (overrideEgress?: ScopeConfigData["egress"]): ScopeConfigData => ({
    engagement: name.trim(),
    kind,
    authorization: {
      purpose: purpose.trim(),
      authorized_by: authorizedBy.trim(),
      reference: reference.trim(),
      contact: contact.trim(),
    },
    window: {
      not_before: notBefore ? new Date(notBefore).toISOString() : null,
      not_after: notAfter ? new Date(notAfter).toISOString() : null,
    },
    egress:
      overrideEgress ??
      (egressMode === "chain"
        ? {
            adapter: hops.length > 0 ? hops[hops.length - 1].adapter : null,
            chain: hops.map((h) => ({
              name: h.name.trim(),
              type: h.type,
              config: h.config.trim(),
              adapter: h.adapter.trim(),
              auth: h.type === "openvpn" && h.auth?.trim() ? h.auth.trim() : null,
            })),
          }
        : {
            adapter: adapter.trim() || null,
            chain: [],
          }),
    in_scope: { cidrs: splitLines(inScopeCidrs), domains: splitLines(inScopeDomains) },
    excluded: { cidrs: splitLines(excludedCidrs), domains: splitLines(excludedDomains) },
    auth_dependency: {
      cidrs: creating ? [] : [...(data.detail.config.auth_dependency.cidrs ?? [])],
      domains: splitLines(authDepDomains),
    },
    third_party_infra: {
      cidrs: creating ? [] : [...(data.detail.config.third_party_infra.cidrs ?? [])],
      domains: splitLines(thirdPartyDomains),
    },
  });

  const save = (activate: boolean, overrideEgress?: ScopeConfigData["egress"], customOk?: string) =>
    act(async () => {
      setBusy(true);
      setBannerOk(null);
      try {
        const payload = buildPayload(overrideEgress);
        const res = await api<EngagementsPayload>("/engagements", {
          config: payload,
          create: creating,
          activate: creating ? true : activate,
        });
        setCreating(false);
        setSelectedName(res.detail.config.engagement);
        loadedKey.current = "";
        await engPoll.refresh();
        await netPoll.refresh();
        onChanged();
        setBannerOk(
          customOk ??
            (creating
              ? `Created and activated "${res.detail.config.engagement}".`
              : activate
                ? `Saved and activated "${res.detail.config.engagement}". Egress gate reloaded.`
                : `Saved "${res.detail.config.engagement}". Egress gate reloaded.`),
        );
      } finally {
        setBusy(false);
      }
    });

  const selectEngagement = (target: string) =>
    act(async () => {
      setBusy(true);
      setBannerOk(null);
      try {
        await api<EngagementsPayload>(`/engagements/${encodeURIComponent(target)}/select`, {});
        setCreating(false);
        setSelectedName(target);
        loadedKey.current = "";
        await engPoll.refresh();
        await netPoll.refresh();
        onChanged();
        setBannerOk(`Switched active engagement to "${target}".`);
      } finally {
        setBusy(false);
      }
    });

  const nextHopsForFile = (filePath?: string): ScopeHop[] => {
    if (filePath && hops.some((h) => h.config === filePath)) {
      return hops;
    }
    const idx = hops.length;
    const isWg = !filePath || filePath.toLowerCase().endsWith(".conf");
    const type: "wireguard" | "openvpn" = isWg ? "wireguard" : "openvpn";
    const prefix = isWg ? "wg" : "tun";
    const used = new Set(hops.map((h) => h.adapter));
    let n = 0;
    while (used.has(`${prefix}${n}`)) n += 1;
    const stem = filePath ? filePath.replace(/^vpn\//, "").replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9_-]/g, "") : "";
    const hopName = stem || `hop${idx + 1}`;
    return [
      ...hops,
      {
        name: hopName,
        type,
        config: filePath ?? `vpn/hop${idx + 1}.${isWg ? "conf" : "ovpn"}`,
        adapter: `${prefix}${n}`,
        auth: null,
      },
    ];
  };

  const applyHopAndSave = (filePath: string) => {
    const updated = nextHopsForFile(filePath);
    setEgressMode("chain");
    setHops(updated);
    const nextEgress: ScopeConfigData["egress"] = {
      adapter: updated[updated.length - 1].adapter,
      chain: updated,
    };
    void save(data.detail.active, nextEgress, `Wired ${filePath} as ${updated[updated.length - 1].adapter} and reloaded gate.`);
  };

  const handleVpnUpload = (file: File, autoAddHop = false) =>
    act(async () => {
      setBusy(true);
      setBannerOk(null);
      try {
        const res = await upload<{ uploaded: { name: string; path: string; size: number } }>(
          `/engagements/${encodeURIComponent(name)}/vpn`,
          file,
        );
        setShowPasteVpn(false);
        setPasteVpnText("");
        if (autoAddHop && (res.uploaded.name.endsWith(".conf") || res.uploaded.name.endsWith(".ovpn"))) {
          const updated = nextHopsForFile(res.uploaded.path);
          setEgressMode("chain");
          setHops(updated);
          const payload = buildPayload({
            adapter: updated[updated.length - 1].adapter,
            chain: updated,
          });
          await api<EngagementsPayload>("/engagements", {
            config: payload,
            create: false,
            activate: data.detail.active,
          });
          loadedKey.current = "";
          await engPoll.refresh();
          await netPoll.refresh();
          onChanged();
          setBannerOk(
            `Saved ${res.uploaded.path}, wired it as ${updated[updated.length - 1].adapter}, and reloaded the egress gate.`,
          );
        } else {
          await engPoll.refresh();
          setBannerOk(`Saved ${res.uploaded.path} (${res.uploaded.size} B).`);
        }
      } finally {
        setBusy(false);
      }
    });

  const handleVpnPasteSave = (autoAddHop: boolean) => {
    const cleanName = pasteVpnName.trim() || "vpn.conf";
    const file = new File([pasteVpnText], cleanName, { type: "text/plain" });
    void handleVpnUpload(file, autoAddHop);
  };

  const handleVpnDelete = (filename: string) =>
    act(async () => {
      setBusy(true);
      setBannerOk(null);
      try {
        await api(`/engagements/${encodeURIComponent(name)}/vpn/delete`, { filename });
        await engPoll.refresh();
        setBannerOk(`Removed vpn/${filename}.`);
      } finally {
        setBusy(false);
      }
    });

  const addHopForFile = (filePath?: string) => {
    const updated = nextHopsForFile(filePath);
    setEgressMode("chain");
    setHops(updated);
  };

  const doImport = () =>
    act(async () => {
      setBusy(true);
      setBannerOk(null);
      try {
        const res = await api<EngagementsPayload>("/engagements/import", { yaml: importYaml, activate: true });
        setShowImport(false);
        setImportYaml("");
        setCreating(false);
        setSelectedName(res.detail.config.engagement);
        loadedKey.current = "";
        await engPoll.refresh();
        await netPoll.refresh();
        onChanged();
        setBannerOk(`Imported and activated "${res.detail.config.engagement}".`);
      } finally {
        setBusy(false);
      }
    });

  const doExportYaml = () => {
    const blob = new Blob([data.detail.yaml], { type: "text/yaml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${data.detail.config.engagement}-scope.yaml`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const doReset = () =>
    act(async () => {
      setBusy(true);
      setBannerOk(null);
      try {
        const res = await api<{ reset: { engagement: string; archived_as: string | null } }>(
          `/engagements/${encodeURIComponent(name)}/reset`,
          {},
        );
        setConfirmReset(false);
        await engPoll.refresh();
        onChanged();
        setBannerOk(
          res.reset.archived_as
            ? `Archived previous data as "${res.reset.archived_as}" and started fresh.`
            : `Reset "${res.reset.engagement}" cleanly.`,
        );
      } finally {
        setBusy(false);
      }
    });

  const doDelete = () =>
    act(async () => {
      setBusy(true);
      setBannerOk(null);
      try {
        const res = await api<{
          deleted: { deleted: string; data_deleted: boolean; switched_to: string | null };
          active: string;
        }>(`/engagements/${encodeURIComponent(name)}/delete`, {
          delete_data: kind !== "client" && deleteWithData,
        });
        setConfirmDelete(false);
        setSelectedName(res.active);
        loadedKey.current = "";
        await engPoll.refresh();
        await netPoll.refresh();
        onChanged();
        setBannerOk(
          `Deleted engagement "${res.deleted.deleted}"${res.deleted.data_deleted ? " and its stored data" : ""}.` +
            (res.deleted.switched_to ? ` Switched to "${res.deleted.switched_to}".` : ""),
        );
      } finally {
        setBusy(false);
      }
    });

  const egressLive = netPoll.data?.vantage.egress;

  return (
    <div className="scope-page">
      {!data.writable && (
        <div className="banner warn static" style={{ marginBottom: 12 }}>
          Read-only scope mode: {data.locked_reason || "engagement directory is mounted read-only"}.
        </div>
      )}
      {!signedIn && data.writable && (
        <div className="banner warn static" style={{ marginBottom: 12 }}>
          Log in with the operator passphrase (top right) to create or edit engagements, upload VPN profiles, or reset lab data.
        </div>
      )}
      {bannerOk && <div className="banner ok">{bannerOk}</div>}

      <div className="scope-layout">
        {/* Left: Engagements list & actions */}
        <aside className="scope-sidebar">
          <div className="card">
            <div className="card-head">
              <h3>Engagements</h3>
              {data.multi && (
                <button
                  type="button"
                  className="send-btn"
                  style={{ marginLeft: "auto", padding: "3px 10px", fontSize: 12 }}
                  disabled={!canWrite}
                  onClick={() => {
                    setCreating(true);
                    setEditorTab("basics");
                    setBannerOk(null);
                    loadIntoForm(PRESETS.blank());
                  }}
                >
                  + New
                </button>
              )}
            </div>

            <div className="eng-list">
              {data.engagements.map((eng) => {
                const isViewing = !creating && eng.name === data.detail.config.engagement;
                return (
                  <div key={eng.name} className={`eng-row${isViewing ? " selected" : ""}${eng.active ? " is-active" : ""}`}>
                    <button
                      type="button"
                      className="eng-row-main"
                      onClick={() => {
                        setCreating(false);
                        setSelectedName(eng.name);
                        setBannerOk(null);
                      }}
                    >
                      <div className="eng-row-top">
                        <strong>{eng.name}</strong>
                        <span className={`badge ${eng.kind === "client" ? "ask" : "kind"}`}>{eng.kind}</span>
                        {eng.active && <span className="badge allow">Active</span>}
                      </div>
                      <div className="muted eng-row-sub">
                        {eng.in_scope_cidrs.length > 0 ? eng.in_scope_cidrs.slice(0, 2).join(", ") : "no CIDRs"} · {eng.egress_summary}
                      </div>
                    </button>
                    {!eng.active && data.multi && (
                      <button
                        type="button"
                        className="ghost-btn eng-switch-btn"
                        disabled={!canWrite || busy}
                        onClick={() => void selectEngagement(eng.name)}
                      >
                        Switch
                      </button>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="eng-sidebar-actions">
              {data.multi && (
                <button
                  type="button"
                  className="ghost-btn"
                  disabled={!canWrite}
                  onClick={() => setShowImport((v) => !v)}
                >
                  {showImport ? "Hide YAML import" : "Import YAML"}
                </button>
              )}
              {!creating && (
                <button type="button" className="ghost-btn" onClick={doExportYaml}>
                  Export YAML
                </button>
              )}
            </div>

            {showImport && (
              <div className="import-box">
                <textarea
                  rows={7}
                  placeholder="Paste scope.yaml contents here…"
                  value={importYaml}
                  onChange={(e) => setImportYaml(e.target.value)}
                />
                <div className="import-actions">
                  <input
                    type="file"
                    accept=".yaml,.yml"
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (f) setImportYaml(await f.text());
                    }}
                  />
                  <button type="button" className="send-btn" disabled={!canWrite || !importYaml.trim() || busy} onClick={() => void doImport()}>
                    Import & Activate
                  </button>
                </div>
              </div>
            )}
          </div>
        </aside>

        {/* Right: Structured Scope & VPN Editor */}
        <div className="scope-editor tab-page">
          {creating && (
            <div className="card preset-bar">
              <span className="muted">Start from a preset:</span>
              <div className="chips">
                <button type="button" onClick={() => loadIntoForm(PRESETS.blank())}>Blank</button>
                <button type="button" onClick={() => loadIntoForm(PRESETS.docker_lab())}>Local Docker Lab (10.213.77.0/24)</button>
                <button type="button" onClick={() => loadIntoForm(PRESETS.goad_ludus())}>GOAD on Ludus (10.2.10.0/24 + WireGuard)</button>
              </div>
            </div>
          )}

          {/* Right-pane header + sub-tabs */}
          {(() => {
            const isDirty = creating || normalizeForDiff(buildPayload()) !== normalizeForDiff(data.detail.config);
            return (
              <>
                <div className="tab-subnav scope-editor-nav">
                  <div className="scope-editor-title">
                    <h3>{creating ? "New engagement" : name}</h3>
                    {!creating && data.detail.active && <span className="badge allow">Active</span>}
                    {!creating && !data.detail.active && <span className="badge">Inactive</span>}
                    {isDirty && !creating && <span className="badge ask">Unsaved changes</span>}
                  </div>
                  <div className="seg-group" role="tablist" aria-label="Engagement editor sections">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={editorTab === "scope"}
                      className={editorTab === "scope" ? "active" : ""}
                      onClick={() => setEditorTab("scope")}
                    >
                      Scope
                      <span className="tab-count">{parsedInScope.length}</span>
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={editorTab === "egress"}
                      className={editorTab === "egress" ? "active" : ""}
                      onClick={() => setEditorTab("egress")}
                    >
                      Egress &amp; VPN
                      {egressMode === "chain" && <span className="tab-count">{hops.length}</span>}
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={editorTab === "basics"}
                      className={editorTab === "basics" ? "active" : ""}
                      onClick={() => setEditorTab("basics")}
                    >
                      {creating ? "Basics" : "Basics & Reset"}
                    </button>
                  </div>
                  {creating && (
                    <button
                      type="button"
                      className="ghost-btn"
                      onClick={() => {
                        setCreating(false);
                        setEditorTab("scope");
                        loadedKey.current = "";
                      }}
                    >
                      Cancel
                    </button>
                  )}
                </div>

                {/* Target Scope */}
                <section className="card" hidden={editorTab !== "scope"}>
                  <div className="card-head">
                    <h3>Scope</h3>
                    <span className="muted">
                      {parsedInScope.length} in-scope CIDR{parsedInScope.length === 1 ? "" : "s"}
                      {ipv4Total > 0 ? ` (~${ipv4Total.toLocaleString()} IPv4 addresses)` : ""}
                    </span>
                  </div>

                  <div className="form-grid">
                    <label className="field">
                      <span>In-scope CIDRs / IPs (one per line)</span>
                      <textarea
                        rows={5}
                        value={inScopeCidrs}
                        disabled={!canWrite}
                        placeholder={"10.2.10.0/24\n10.2.20.15/32"}
                        onChange={(e) => setInScopeCidrs(e.target.value)}
                      />
                    </label>
                    <label className="field">
                      <span>Excluded CIDRs / IPs — hard deny (one per line)</span>
                      <textarea
                        rows={5}
                        value={excludedCidrs}
                        disabled={!canWrite}
                        placeholder={"10.2.10.254/32"}
                        onChange={(e) => setExcludedCidrs(e.target.value)}
                      />
                    </label>
                    <label className="field">
                      <span>In-scope domains (optional)</span>
                      <textarea
                        rows={2}
                        value={inScopeDomains}
                        disabled={!canWrite}
                        placeholder={"*.corp.example"}
                        onChange={(e) => setInScopeDomains(e.target.value)}
                      />
                    </label>
                    <label className="field">
                      <span>Excluded domains (optional)</span>
                      <textarea
                        rows={2}
                        value={excludedDomains}
                        disabled={!canWrite}
                        placeholder={"prod-pay.corp.example"}
                        onChange={(e) => setExcludedDomains(e.target.value)}
                      />
                    </label>
                  </div>

                  <details className="fold" style={{ marginTop: 10 }}>
                    <summary>Advanced tiers (auth dependencies &amp; third-party infra)</summary>
                    <div className="form-grid" style={{ marginTop: 8 }}>
                      <label className="field">
                        <span>Auth dependency domains (login allowed, scanning denied)</span>
                        <textarea rows={2} value={authDepDomains} disabled={!canWrite} placeholder="login.microsoftonline.com" onChange={(e) => setAuthDepDomains(e.target.value)} />
                      </label>
                      <label className="field">
                        <span>Third-party infra domains (passive only)</span>
                        <textarea rows={2} value={thirdPartyDomains} disabled={!canWrite} placeholder="*.cloudflare.com" onChange={(e) => setThirdPartyDomains(e.target.value)} />
                      </label>
                    </div>
                  </details>
                </section>

                {/* Egress & VPN */}
                <section className="card" hidden={editorTab !== "egress"}>
                  <div className="card-head">
                    <h3>Egress &amp; VPN</h3>
                    <div className="seg-group" style={{ marginLeft: "auto" }}>
                      <button
                        type="button"
                        className={egressMode === "adapter" ? "active" : ""}
                        disabled={!canWrite}
                        onClick={() => setEgressMode("adapter")}
                      >
                        Adapter / Network
                      </button>
                      <button
                        type="button"
                        className={egressMode === "chain" ? "active" : ""}
                        disabled={!canWrite}
                        onClick={() => setEgressMode("chain")}
                      >
                        VPN Chain ({hops.length})
                      </button>
                    </div>
                  </div>

                  {egressMode === "adapter" ? (
                    <div className="config-fields">
                      {!creating && /^(wg|tun)\d+$/.test(adapter.trim()) && vpnFiles.some((f) => f.name.endsWith(".conf") || f.name.endsWith(".ovpn")) && (
                        <div className="banner warn static">
                          <span>
                            <strong>{adapter.trim()}</strong> is configured as an existing adapter, not a VPN chain — so the gate will not start your uploaded profile automatically.
                          </span>
                          <button
                            type="button"
                            className="console-setup-btn"
                            disabled={!canWrite || busy}
                            onClick={() => {
                              const first = vpnFiles.find((f) => f.name.endsWith(".conf") || f.name.endsWith(".ovpn"));
                              if (first) applyHopAndSave(first.path);
                            }}
                          >
                            Start {vpnFiles.find((f) => f.name.endsWith(".conf") || f.name.endsWith(".ovpn"))?.name} as VPN hop →
                          </button>
                        </div>
                      )}
                      <label className="field">
                        <span>Pick a detected runner interface or type an adapter / CIDR</span>
                        <div className="adapter-pick-row">
                          <select
                            disabled={!canWrite}
                            value={
                              (netPoll.data?.vantage.interfaces ?? []).some((i) => i.name === adapter)
                                ? adapter
                                : ""
                            }
                            onChange={(e) => {
                              if (e.target.value) setAdapter(e.target.value);
                            }}
                          >
                            <option value="">Detected interfaces…</option>
                            {(netPoll.data?.vantage.interfaces ?? []).map((iface) => (
                              <option key={iface.name} value={iface.name}>
                                {iface.name} ({iface.state}){iface.addresses.length ? ` — ${iface.addresses.join(", ")}` : ""}
                              </option>
                            ))}
                          </select>
                          <input
                            value={adapter}
                            disabled={!canWrite}
                            placeholder="10.213.77.0/24 or tun0"
                            onChange={(e) => setAdapter(e.target.value)}
                          />
                        </div>
                      </label>
                    </div>
                  ) : (
                    <div className="vpn-section">
                      {/* Upload VPN profiles */}
                      <div className="vpn-upload-box">
                        <div className="vpn-upload-head">
                          <strong>VPN profiles ({vpnFiles.length})</strong>
                          {creating ? (
                            <span className="muted">Save the new engagement first, then upload or paste WireGuard (.conf) or OpenVPN (.ovpn / .auth) configs.</span>
                          ) : (
                            <div className="vpn-upload-actions">
                              <button
                                type="button"
                                className="ghost-btn"
                                disabled={!canWrite || busy}
                                onClick={() => setShowPasteVpn((v) => !v)}
                              >
                                {showPasteVpn ? "Hide paste" : "Paste config"}
                              </button>
                              <label className={`vpn-upload-btn${!canWrite ? " disabled" : ""}`}>
                                Upload file
                                <input
                                  type="file"
                                  accept=".conf,.ovpn,.auth,.crt,.key,.pem"
                                  disabled={!canWrite || busy}
                                  onChange={(e) => {
                                    const f = e.target.files?.[0];
                                    if (f) void handleVpnUpload(f);
                                    e.target.value = "";
                                  }}
                                />
                              </label>
                            </div>
                          )}
                        </div>
                        {showPasteVpn && !creating && (
                          <div className="vpn-paste-box">
                            <div className="vpn-paste-head">
                              <label className="field" style={{ flex: "1 1 180px" }}>
                                <span>Filename (.conf for WireGuard, .ovpn for OpenVPN, .auth for credentials)</span>
                                <input
                                  value={pasteVpnName}
                                  disabled={!canWrite || busy}
                                  placeholder="ludus.conf"
                                  onChange={(e) => setPasteVpnName(e.target.value)}
                                />
                              </label>
                              <div className="chips" style={{ alignSelf: "flex-end" }}>
                                <button type="button" onClick={() => setPasteVpnName("ludus.conf")}>ludus.conf</button>
                                <button type="button" onClick={() => setPasteVpnName("client.ovpn")}>client.ovpn</button>
                                <button type="button" onClick={() => setPasteVpnName("client.auth")}>client.auth</button>
                              </div>
                            </div>
                            <textarea
                              rows={7}
                              value={pasteVpnText}
                              disabled={!canWrite || busy}
                              placeholder={"[Interface]\nPrivateKey = ...\nAddress = ...\n\n[Peer]\nPublicKey = ...\nEndpoint = ...\nAllowedIPs = ..."}
                              onChange={(e) => setPasteVpnText(e.target.value)}
                            />
                            <div className="vpn-paste-actions">
                              <button
                                type="button"
                                className="send-btn"
                                disabled={!canWrite || busy || !pasteVpnText.trim() || !pasteVpnName.trim()}
                                onClick={() => handleVpnPasteSave(true)}
                              >
                                Save &amp; Use as Hop
                              </button>
                              <button
                                type="button"
                                className="ghost-btn"
                                disabled={!canWrite || busy || !pasteVpnText.trim() || !pasteVpnName.trim()}
                                onClick={() => handleVpnPasteSave(false)}
                              >
                                Save file only
                              </button>
                              <button type="button" className="ghost-btn" onClick={() => setShowPasteVpn(false)}>
                                Cancel
                              </button>
                            </div>
                          </div>
                        )}
                        {vpnFiles.length > 0 && (
                          <div className="vpn-file-list">
                            {vpnFiles.map((f) => (
                              <div key={f.path} className="vpn-file-row">
                                <code>{f.path}</code>
                                <span className="muted">{f.size} B</span>
                                <span className="spacer" />
                                {(f.name.endsWith(".conf") || f.name.endsWith(".ovpn")) && (
                                  <button
                                    type="button"
                                    className="ghost-btn"
                                    disabled={!canWrite || busy || hops.length >= 4}
                                    onClick={() => applyHopAndSave(f.path)}
                                  >
                                    Use &amp; Start
                                  </button>
                                )}
                                <button type="button" className="ghost-btn" disabled={!canWrite || busy} onClick={() => void handleVpnDelete(f.name)}>
                                  Remove
                                </button>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      {/* Hops list */}
                      <div className="hops-list">
                        {hops.map((hop, idx) => (
                          <div key={idx} className="hop-card">
                            <div className="hop-head">
                              <strong>Hop {idx + 1}</strong>
                              <button
                                type="button"
                                className="ghost-btn"
                                disabled={!canWrite}
                                onClick={() => setHops(hops.filter((_, i) => i !== idx))}
                              >
                                Remove
                              </button>
                            </div>
                            <div className="form-grid">
                              <label className="field">
                                <span>Hop name</span>
                                <input
                                  value={hop.name}
                                  disabled={!canWrite}
                                  onChange={(e) => setHops(hops.map((h, i) => (i === idx ? { ...h, name: e.target.value } : h)))}
                                />
                              </label>
                              <label className="field">
                                <span>Protocol</span>
                                <select
                                  value={hop.type}
                                  disabled={!canWrite}
                                  onChange={(e) => {
                                    const nextType = e.target.value as "wireguard" | "openvpn";
                                    const nextAdapter = nextType === "wireguard" ? `wg${idx}` : `tun${idx}`;
                                    setHops(hops.map((h, i) => (i === idx ? { ...h, type: nextType, adapter: nextAdapter, auth: nextType === "wireguard" ? null : h.auth } : h)));
                                  }}
                                >
                                  <option value="wireguard">WireGuard (.conf)</option>
                                  <option value="openvpn">OpenVPN (.ovpn)</option>
                                </select>
                              </label>
                              <label className="field">
                                <span>Tunnel adapter</span>
                                <input
                                  value={hop.adapter}
                                  disabled={!canWrite}
                                  placeholder={hop.type === "wireguard" ? "wg0" : "tun0"}
                                  onChange={(e) => setHops(hops.map((h, i) => (i === idx ? { ...h, adapter: e.target.value } : h)))}
                                />
                              </label>
                              <label className="field">
                                <span>Profile path</span>
                                <input
                                  list="vpn-files-suggest"
                                  value={hop.config}
                                  disabled={!canWrite}
                                  placeholder={hop.type === "wireguard" ? "vpn/ludus.conf" : "vpn/client.ovpn"}
                                  onChange={(e) => setHops(hops.map((h, i) => (i === idx ? { ...h, config: e.target.value } : h)))}
                                />
                              </label>
                              {hop.type === "openvpn" && (
                                <label className="field span-2">
                                  <span>OpenVPN auth file (optional)</span>
                                  <input
                                    list="vpn-files-suggest"
                                    value={hop.auth ?? ""}
                                    disabled={!canWrite}
                                    placeholder="vpn/client.auth"
                                    onChange={(e) => setHops(hops.map((h, i) => (i === idx ? { ...h, auth: e.target.value || null } : h)))}
                                  />
                                </label>
                              )}
                            </div>
                          </div>
                        ))}
                        <datalist id="vpn-files-suggest">
                          {vpnFiles.map((f) => (
                            <option key={f.path} value={f.path} />
                          ))}
                        </datalist>
                        {hops.length < 4 && (
                          <button type="button" className="ghost-btn" disabled={!canWrite} onClick={() => addHopForFile()}>
                            + Add VPN hop
                          </button>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Live gate status for the active engagement */}
                  {!creating && data.detail.active && egressLive && (
                    <div className="gate-live-wrap">
                      <div className={`gate-live-strip ${egressLive.problem ? "bad" : "ok"}`}>
                        <span className={`chip-dot ${egressLive.problem ? "deny" : "allow"}`} />
                        <span>
                          {egressLive.problem
                            ? `Gate: ${egressLive.problem}`
                            : `Gate active on ${egressLive.interface}${egressLive.addresses?.length ? ` (${egressLive.addresses.join(", ")})` : ""}`}
                        </span>
                        <button type="button" className="ghost-btn" style={{ marginLeft: "auto" }} onClick={() => void netPoll.refresh()}>
                          Refresh gate
                        </button>
                      </div>
                      {egressLive.chain && egressLive.chain.length > 0 && (
                        <div className="gate-chain-list">
                          {egressLive.chain.map((hop) => (
                            <div key={hop.name} className="gate-chain-row">
                              <span className={`badge ${hop.state === "connected" ? "allow" : hop.state === "failed" ? "failed" : "ask"}`}>
                                {hop.state}
                              </span>
                              <strong>{hop.name}</strong>
                              <span className="muted">
                                {hop.type} · {hop.adapter}
                                {hop.addresses?.length ? ` · ${hop.addresses.join(", ")}` : ""}
                                {hop.remotes?.length ? ` → ${hop.remotes.join(", ")}` : ""}
                              </span>
                              {hop.problem && <div className="error-text" style={{ width: "100%", margin: "2px 0 0" }}>{hop.problem}</div>}
                              {hop.log?.length > 0 && hop.state !== "connected" && (
                                <pre className="gate-hop-log">{hop.log.slice(-4).join("\n")}</pre>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </section>

                {/* Basics, Authorization & Danger Zone */}
                <div className="tab-section-stack" hidden={editorTab !== "basics"}>
                  <section className="card">
                    <div className="card-head">
                      <h3>Basics &amp; Authorization</h3>
                    </div>

                    <div className="form-grid">
                      <label className="field">
                        <span>Engagement name</span>
                        <input
                          value={name}
                          disabled={!canWrite || !creating}
                          placeholder="e.g. goad-lab or acme-q1"
                          onChange={(e) => setName(e.target.value)}
                        />
                      </label>
                      <label className="field">
                        <span>Kind</span>
                        <select value={kind} disabled={!canWrite} onChange={(e) => setKind(e.target.value as "client" | "lab" | "ctf")}>
                          <option value="lab">Lab (own range — supports L3 &amp; reset)</option>
                          <option value="ctf">CTF / training</option>
                          <option value="client">Client audit (strictest guardrails)</option>
                        </select>
                      </label>
                      <label className="field span-2">
                        <span>Purpose</span>
                        <input value={purpose} disabled={!canWrite} placeholder="Authorized internal security audit…" onChange={(e) => setPurpose(e.target.value)} />
                      </label>
                      <label className="field">
                        <span>Authorized by</span>
                        <input value={authorizedBy} disabled={!canWrite} placeholder="Client CISO / operator" onChange={(e) => setAuthorizedBy(e.target.value)} />
                      </label>
                      <label className="field">
                        <span>RoE / Reference</span>
                        <input value={reference} disabled={!canWrite} placeholder="SOW-2026-01 / own lab" onChange={(e) => setReference(e.target.value)} />
                      </label>
                      <label className="field">
                        <span>Window start (optional, local time)</span>
                        <input type="datetime-local" value={notBefore} disabled={!canWrite} onChange={(e) => setNotBefore(e.target.value)} />
                      </label>
                      <label className="field">
                        <span>Window end (optional, local time)</span>
                        <input type="datetime-local" value={notAfter} disabled={!canWrite} onChange={(e) => setNotAfter(e.target.value)} />
                      </label>
                    </div>
                  </section>

                  {editorTab === "basics" && !creating && data.detail.active && signedIn && (
                    <PluginTrust key={data.active} engagement={data.active} writable={data.writable} act={act} />
                  )}

                  {!creating && (kind !== "client" || (data.multi && data.engagements.length > 1)) && (
                    <section className="card scope-danger-card">
                      <div className="card-head">
                        <h3>Reset &amp; Danger Zone</h3>
                      </div>
                      <div className="reset-zone">
                        {kind !== "client" && (
                          confirmReset ? (
                            <>
                              <span className="muted">Archive old data &amp; start fresh?</span>
                              <button type="button" className="kill" disabled={!canWrite || busy} onClick={() => void doReset()}>
                                Confirm reset
                              </button>
                              <button type="button" className="ghost-btn" onClick={() => setConfirmReset(false)}>
                                Cancel
                              </button>
                            </>
                          ) : (
                            !confirmDelete && (
                              <button
                                type="button"
                                className="ghost-btn"
                                disabled={!canWrite || busy}
                                title="Moves existing progress into an archived folder and starts this lab fresh (keeps passphrase & LLM config)"
                                onClick={() => {
                                  setConfirmDelete(false);
                                  setConfirmReset(true);
                                }}
                              >
                                Archive &amp; reset progress
                              </button>
                            )
                          )
                        )}

                        {data.multi && data.engagements.length > 1 && (
                          confirmDelete ? (
                            <>
                              <label className="delete-data-check">
                                <input
                                  type="checkbox"
                                  checked={kind !== "client" && deleteWithData}
                                  disabled={kind === "client"}
                                  onChange={(e) => setDeleteWithData(e.target.checked)}
                                />
                                <span>{kind === "client" ? "Keep client data (protected)" : "Also delete progress & data"}</span>
                              </label>
                              <button type="button" className="kill" disabled={!canWrite || busy} onClick={() => void doDelete()}>
                                Confirm delete
                              </button>
                              <button type="button" className="ghost-btn" onClick={() => setConfirmDelete(false)}>
                                Cancel
                              </button>
                            </>
                          ) : (
                            !confirmReset && (
                              <button
                                type="button"
                                className="kill"
                                disabled={!canWrite || busy}
                                title="Delete this engagement configuration (and optionally its stored data)"
                                onClick={() => {
                                  setConfirmReset(false);
                                  setConfirmDelete(true);
                                }}
                              >
                                Delete engagement
                              </button>
                            )
                          )
                        )}
                      </div>
                    </section>
                  )}
                </div>

                {/* Sticky Save bar */}
                <div className={`scope-footer-bar${isDirty ? " is-dirty" : ""}`}>
                  <button
                    type="button"
                    className="send-btn"
                    disabled={!canWrite || busy || !name.trim()}
                    onClick={() => void save(true)}
                  >
                    {busy ? "Saving…" : creating ? "Create & Activate" : data.detail.active ? "Save & Reload Gate" : "Save & Activate"}
                  </button>
                  {!creating && !data.detail.active && (
                    <button type="button" className="ghost-btn" disabled={!canWrite || busy} onClick={() => void save(false)}>
                      Save without switching
                    </button>
                  )}
                  {isDirty && !creating && (
                    <button
                      type="button"
                      className="ghost-btn"
                      disabled={busy}
                      onClick={() => loadIntoForm(data.detail.config)}
                    >
                      Discard changes
                    </button>
                  )}
                  <span className="muted" style={{ marginLeft: "auto", fontSize: 12 }}>
                    {isDirty ? "Unsaved changes across Scope, Egress, and Basics" : "All changes saved"}
                  </span>
                </div>
              </>
            );
          })()}
        </div>
      </div>
    </div>
  );
}
