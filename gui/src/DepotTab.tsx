import { ChangeEvent, Fragment, useEffect, useState } from "react";
import { api, DirectorySummary, download, downloadGet, FileQuota, LootItem, LootListing, usePoll } from "./api";
import { DepotSections, partitionDepotItems } from "./depotsections";

type Act = (fn: () => Promise<unknown>) => Promise<void>;
type Secret = { value: string; context: string };

const KINDS = ["password", "hash", "key", "ticket", "certificate", "token", "file", "share", "other"];
const STATUSES = ["untested", "valid", "invalid", "expired", "locked_out"];
const PARSERS: [string, string][] = [
  ["auto", "detect automatically"],
  ["secretsdump", "secretsdump (SAM, LSA, NTDS)"],
  ["netexec", "NetExec output or log"],
  ["snaffler", "Snaffler log (plain, TSV, JSON)"],
  ["certipy", "Certipy output"],
  ["hashes", "list of hashes (Responder, Kerberoast, shadow)"],
];
const when = (value: string) => new Date(value).toLocaleString();

export const who = (item: LootItem) =>
  item.account ? `${item.realm ? `${item.realm}\\` : ""}${item.account}` : item.realm || "—";

export const what = (item: LootItem) =>
  item.kind === "hash" ? item.hash_type : item.kind === "key" ? item.hash_type || item.label : item.label;

/** Read a chosen file as text and hand it over; the input is cleared so the same file can be picked again. */
/** A size as an operator reads it. */
export const sizeText = (bytes: number): string =>
  bytes >= 1024 ** 3
    ? `${(bytes / 1024 ** 3).toFixed(2)} GiB`
    : bytes >= 1024 ** 2
      ? `${(bytes / 1024 ** 2).toFixed(1)} MiB`
      : `${bytes} B`;

/** An item whose content is a sealed file of its own: too large to be a value, and downloaded
 * whole (it is checked against the item before the first byte) rather than shown. */
function FileCell({ item, off, act }: { item: LootItem; off: boolean; act: Act }) {
  const kept = item.file;
  if (!kept) return null;
  return (
    <>
      <code>{kept.name}</code>
      <span className="muted">
        {" "}
        {sizeText(kept.size)} · sealed file · sha256 {kept.sha256.slice(0, 12)}…
        {kept.path && ` · ${kept.path}`}
      </span>
      <button
        disabled={off}
        onClick={() => void act(async () => { await downloadGet(`/loot/${item.id}/file`, kept.name); })}
      >
        Download
      </button>
    </>
  );
}

/** The engagement's quota for sealed files: what is stored against it, and the number an
 * operator can change it to. There is no maximum for one file; this is the only bound. */
function FileQuotaCard({ act, off }: { act: Act; off: boolean }) {
  const quota = usePoll<FileQuota>("/loot/files/quota", 10000);
  const [wanted, setWanted] = useState("");
  const usage = quota.data;
  return (
    <span className="muted file-quota">
      {usage
        ? `Sealed files: ${usage.files} (${sizeText(usage.stored_bytes)}) of a ${usage.quota_gb} GiB quota.`
        : "Sealed files: …"}
      <input
        aria-label="file quota in GiB"
        inputMode="numeric"
        placeholder="GiB"
        value={wanted}
        disabled={off}
        onChange={(e) => setWanted(e.target.value.replace(/[^0-9]/g, ""))}
      />
      <button
        disabled={off || !wanted}
        onClick={() =>
          void act(async () => {
            await api<FileQuota>("/loot/files/quota", { gb: Number(wanted) });
            setWanted("");
            void quota.refresh();
          })
        }
      >
        Set quota
      </button>
    </span>
  );
}

function pick(event: ChangeEvent<HTMLInputElement>, then: (text: string, name: string) => void) {
  const file = event.target.files?.[0];
  event.target.value = "";
  if (file) void file.text().then((text) => then(text, file.name));
}

function ImportCard({ act, off, done }: { act: Act; off: boolean; done: () => void }) {
  const [parser, setParser] = useState("auto");
  const [foundOn, setFoundOn] = useState("");
  const [text, setText] = useState("");
  const [result, setResult] = useState("");

  const send = (body: string, filename: string) =>
    act(async () => {
      setResult("");
      const r = await api<{ parser: string; records: number; added: number; merged: number; id: string }>(
        "/loot/import",
        { text: body, parser, filename, found_on: foundOn },
      );
      setResult(`${r.id}: read as ${r.parser}, ${r.records} records, ${r.added} new, ${r.merged} already known.`);
      setText("");
      done();
    });

  return (
    <div className="card">
      <h4>Bring tool output in</h4>
      <fieldset className="depot-form" disabled={off}>
        <div className="row">
          <label>
            Format
            <select value={parser} onChange={(e) => setParser(e.target.value)}>
              {PARSERS.map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label>
            Taken from host (optional)
            <input placeholder="10.0.0.5 or name" value={foundOn} onChange={(e) => setFoundOn(e.target.value)} />
          </label>
        </div>
        <div className="row">
          <input type="file" onChange={(e) => pick(e, send)} />
          <span className="muted">or paste:</span>
        </div>
        <textarea
          placeholder="paste tool output here"
          value={text}
          onChange={(e) => setText(e.target.value)}
          spellCheck={false}
        />
        <button disabled={!text.trim()} onClick={() => send(text, "pasted")}>
          Import pasted text
        </button>
      </fieldset>
      {result && <p className="muted">{result}</p>}
      <p className="muted">The file is kept encrypted with the depot, and every item points back to its line.</p>
    </div>
  );
}

function HashCard({ data, act, off, done }: { data: LootListing; act: Act; off: boolean; done: () => void }) {
  const [machine, setMachine] = useState(false);
  const [result, setResult] = useState("");
  const rows = data.summary.hashes;
  const left = rows.reduce((sum, row) => sum + row.to_crack + (machine ? row.machine : 0), 0);

  const cracked = (text: string, filename: string) =>
    act(async () => {
      setResult("");
      const r = await api<{ lines: number; matched: number; not_in_depot: number; hashes_cracked: number }>(
        "/loot/hashes/cracked",
        { text, filename },
      );
      setResult(
        `${r.lines} lines: ${r.matched} matched a stored hash, ${r.hashes_cracked} accounts newly cracked, ${r.not_in_depot} not in the depot.`,
      );
      done();
    });

  return (
    <div className="card">
      <h4>Hashes: out for cracking, back with passwords</h4>
      {rows.length === 0 ? (
        <p className="muted">No hashes yet.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Type</th>
              <th>hashcat -m</th>
              <th>Stored</th>
              <th>Cracked</th>
              <th>Left to crack</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.type}>
                <td title={row.name}>{row.type}</td>
                <td>{row.hashcat_mode ?? "—"}</td>
                <td>{row.total}</td>
                <td>{row.cracked}</td>
                <td>
                  {row.to_crack}
                  {(row.machine > 0 || row.blank > 0) && (
                    <span className="muted">
                      {" "}
                      ({[row.machine && `${row.machine} machine`, row.blank && `${row.blank} blank`].filter(Boolean).join(", ")}{" "}
                      left out)
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <fieldset className="depot-form" disabled={off}>
        <div className="row">
          <button
            disabled={left === 0}
            onClick={() =>
              act(async () => {
                await download("/loot/hashes/export", { include_machine: machine }, "hashes.zip");
              })
            }
          >
            Export for hashcat (.zip)
          </button>
          <label className="check">
            <input type="checkbox" checked={machine} onChange={(e) => setMachine(e.target.checked)} /> include machine
            accounts
          </label>
        </div>
        <div className="row">
          <span>Import cracked (potfile or --show output):</span>
          <input type="file" onChange={(e) => pick(e, cracked)} />
        </div>
      </fieldset>
      {result && <p className="muted">{result}</p>}
      <p className="muted">
        One file per hash type, duplicates removed, with the commands in a README. Cracked hashes drop out of the next
        export.
      </p>
    </div>
  );
}

function AddCard({ act, off, done }: { act: Act; off: boolean; done: () => void }) {
  const blank = { kind: "password", account: "", realm: "", value: "", label: "", found_on: "", note: "" };
  const [form, setForm] = useState(blank);
  const set = (key: keyof typeof blank) => (e: ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setForm({ ...form, [key]: e.target.value });

  return (
    <details className="card fold">
      <summary>Add one item by hand</summary>
      <fieldset className="depot-form" disabled={off}>
        <div className="row">
          <label>
            Kind
            <select value={form.kind} onChange={set("kind")}>
              {KINDS.map((kind) => (
                <option key={kind}>{kind}</option>
              ))}
            </select>
          </label>
          <label>
            Domain / realm
            <input value={form.realm} onChange={set("realm")} />
          </label>
          <label>
            Account
            <input value={form.account} onChange={set("account")} />
          </label>
          <label>
            Found on host
            <input value={form.found_on} onChange={set("found_on")} />
          </label>
        </div>
        <label>
          Secret value (hash types are recognised from the value)
          <input value={form.value} onChange={set("value")} spellCheck={false} autoComplete="off" />
        </label>
        <div className="row">
          <label>
            Label (path, token name)
            <input value={form.label} onChange={set("label")} />
          </label>
          <label>
            Note
            <input value={form.note} onChange={set("note")} />
          </label>
        </div>
        <button
          disabled={!form.value && form.kind !== "share" && form.kind !== "file"}
          onClick={() =>
            act(async () => {
              await api("/loot", form);
              setForm(blank);
              done();
            })
          }
        >
          Add to depot
        </button>
      </fieldset>
    </details>
  );
}

function Detail({ item, secret }: { item: LootItem; secret?: Secret }) {
  const facts: [string, string][] = [
    ["Id", item.id],
    ["Label", item.label],
    ["Hash", item.kind === "hash" ? `${item.hash_name}${item.hashcat_mode !== null ? `, hashcat -m ${item.hashcat_mode}` : ""}` : ""],
    ["Cracked as", item.cracked_as ?? ""],
    ["Cracked from", item.cracked_from.join(", ")],
    ["Same secret on", item.shared_by > 1 ? `${item.shared_by} accounts` : ""],
    ["Seen", `${item.sightings} time${item.sightings === 1 ? "" : "s"}, first ${when(item.first_seen)}, last ${when(item.last_seen)}`],
    ["Works on", item.works_on.map((w) => `${w.asset}${w.service ? ` ${w.service}` : ""}${w.privilege ? ` (${w.privilege})` : ""}`).join("; ")],
    ...Object.entries(item.meta).map(([key, value]): [string, string] => [key.replace(/_/g, " "), value]),
    ["Note", item.note],
  ];
  return (
    <div className="loot-detail">
      <table className="facts">
        <tbody>
          {facts
            .filter(([, value]) => value)
            .map(([name, value]) => (
              <tr key={name}>
                <th>{name}</th>
                <td>{value}</td>
              </tr>
            ))}
          <tr>
            <th>Came from</th>
            <td>
              {item.sources.map((source, index) => (
                <div key={index}>
                  {[source.tool, source.file].filter(Boolean).join(" · ") || source.origin}
                  {source.line ? `, line ${source.line}` : ""}{" "}
                  <span className="muted">
                    {source.origin} · {source.by} · {when(source.at)}
                  </span>
                </div>
              ))}
            </td>
          </tr>
        </tbody>
      </table>
      {secret?.context && <pre>{secret.context}</pre>}
    </div>
  );
}

function TicketsAndCertsCards({ sections }: { sections: DepotSections }) {
  return (
    <div className="two-col">
      <div className="card">
        <div className="card-head">
          <h4>Tickets</h4>
          <span className="badge">{sections.tickets.length}</span>
        </div>
        {sections.tickets.length === 0 ? (
          <p className="muted">No Kerberos tickets in the depot.</p>
        ) : (
          <div className="table-wrap">
            <table className="scope">
              <thead>
                <tr>
                  <th>Account</th>
                  <th>Realm</th>
                  <th>Added</th>
                  <th>Age</th>
                </tr>
              </thead>
              <tbody>
                {sections.tickets.map((t) => (
                  <tr key={t.id} title={t.hoverText}>
                    <td>{t.account || t.label || "—"}</td>
                    <td>{t.realm || "—"}</td>
                    <td>{t.added ? when(t.added) : "—"}</td>
                    <td>{t.ageHours} h</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="muted">A ticket is a live login until it expires; hover a row for age.</p>
      </div>

      <div className="card">
        <div className="card-head">
          <h4>Certificates</h4>
          <span className="badge">{sections.certificates.length}</span>
        </div>
        {sections.certificates.length === 0 ? (
          <p className="muted">No certificates in the depot.</p>
        ) : (
          <div className="table-wrap">
            <table className="scope">
              <thead>
                <tr>
                  <th>Account</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {sections.certificates.map((c) => (
                  <tr key={c.id}>
                    <td>{c.account || c.label || "—"}</td>
                    <td>
                      {c.waitingForLogin ? (
                        <span className="badge ask">waiting for login (cert_auth)</span>
                      ) : (
                        <span className="badge allow">account has login</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="muted">A certificate becomes a usable login after cert_auth recovers its hash or TGT.</p>
      </div>
    </div>
  );
}

function ExportOnlyHashesCard({ sections, act, off }: { sections: DepotSections; act: Act; off: boolean }) {
  return (
    <div className="card">
      <div className="card-head">
        <h4>Kept for export</h4>
        <span className="badge">{sections.exportOnly.length}</span>
      </div>
      {sections.exportOnly.length === 0 ? (
        <p className="muted">No export-only hashes stored.</p>
      ) : (
        <>
          <div className="table-wrap">
            <table className="scope">
              <thead>
                <tr>
                  <th>Account</th>
                  <th>Type</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {sections.exportOnly.map((h) => (
                  <tr key={h.id}>
                    <td>{h.account || "—"}</td>
                    <td>
                      <code>{h.hashType}</code>
                      {h.cracked && <span className="tag done">cracked</span>}
                    </td>
                    <td>{h.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <fieldset className="depot-form" disabled={off}>
            <div className="row">
              <button
                disabled={sections.exportableCount === 0}
                onClick={() =>
                  act(async () => {
                    await download(
                      "/loot/hashes/export",
                      { include_machine: sections.exportHasMachine },
                      "hashes.zip",
                    );
                  })
                }
              >
                Export hashes (.zip)
              </button>
            </div>
          </fieldset>
        </>
      )}
      <p className="muted">
        Kept to be exported and cracked elsewhere — the runner&apos;s hashcat has no mode for these hash types
        (written as <code>no-hashcat-mode-&lt;type&gt;.txt</code> in the zip).
      </p>
    </div>
  );
}

type DepotView = "loot" | "tickets" | "hashes" | "import";

export function DepotTab({ act, signedIn }: { act: Act; signedIn: boolean }) {
  const [view, setView] = useState<DepotView>("loot");
  const [kind, setKind] = useState("");
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [secrets, setSecrets] = useState<Record<string, Secret>>({});
  const [passphrase, setPassphrase] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedQuery(query), 200);
    return () => clearTimeout(t);
  }, [query]);
  useEffect(() => {
    if (!signedIn) setSecrets({});
  }, [signedIn]);
  const { data, refresh } = usePoll<LootListing>(
    `/loot?limit=300&kind=${kind}&q=${encodeURIComponent(debouncedQuery)}`,
    4000,
  );
  const allLoot = usePoll<LootListing>("/loot?limit=500", 5000);
  const directory = usePoll<DirectorySummary>("/directory", 10000);
  if (!data) return <div className="empty">Loading…</div>;
  const { summary } = data;
  const off = !signedIn || summary.locked;
  const done = () => {
    void refresh();
    void allLoot.refresh();
  };
  const sections = partitionDepotItems((allLoot.data ?? data).items, directory.data);
  const ticketCertCount = sections.tickets.length + sections.certificates.length;
  const uncrackedCount = summary.hashes.reduce((sum, row) => sum + row.to_crack, 0);

  const show = (item: LootItem) =>
    act(async () => {
      const [got] = await api<(LootItem & Secret)[]>("/loot/reveal", { ids: [item.id] });
      setSecrets((known) => ({ ...known, [item.id]: { value: got.value, context: got.context } }));
    });
  const hide = (id: string) =>
    setSecrets((known) => Object.fromEntries(Object.entries(known).filter(([key]) => key !== id)));
  const update = (id: string, body: object) =>
    act(async () => {
      await api(`/loot/${id}/update`, body);
      done();
    });

  return (
    <div className="depot tab-page">
      {summary.locked && <div className="banner warn static">Depot locked. {summary.lock_reason}</div>}

      <div className="tab-subnav">
        <div className="seg-group" role="tablist" aria-label="Depot sections">
          <button
            type="button"
            role="tab"
            aria-selected={view === "loot"}
            className={view === "loot" ? "active" : ""}
            onClick={() => setView("loot")}
          >
            Loot
            <span className="tab-count">{summary.total}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === "tickets"}
            className={view === "tickets" ? "active" : ""}
            onClick={() => setView("tickets")}
          >
            Tickets &amp; Certs
            {ticketCertCount > 0 && <span className="tab-count">{ticketCertCount}</span>}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === "hashes"}
            className={view === "hashes" ? "active" : ""}
            onClick={() => setView("hashes")}
          >
            Hashes &amp; Export
            {uncrackedCount > 0 && <span className="tab-count">{uncrackedCount}</span>}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === "import"}
            className={view === "import" ? "active" : ""}
            onClick={() => setView("import")}
          >
            Import &amp; Storage
            {summary.imports > 0 && <span className="tab-count">{summary.imports}</span>}
          </button>
        </div>

        <div className="tab-subnav-meta">
          {summary.valid > 0 && <span className="badge done">{summary.valid} shown to work</span>}
          <span className="muted" style={{ fontSize: 12 }}>
            Encrypted at rest · reveals logged to evidence
          </span>
        </div>
      </div>

      {/* LOOT TABLE (primary daily view) */}
      <div className="tab-section-stack" hidden={view !== "loot"}>
        <div className="chips">
          <button type="button" className={kind === "" ? "badge chosen" : "badge"} onClick={() => setKind("")}>
            all ({summary.total})
          </button>
          {KINDS.filter((name) => summary.kinds[name]).map((name) => (
            <button
              type="button"
              key={name}
              className={kind === name ? "badge chosen" : "badge"}
              onClick={() => setKind(kind === name ? "" : name)}
            >
              {summary.kinds[name]} {name}
            </button>
          ))}
        </div>

        <div className="card">
          <div className="card-head">
            <h3>Loot</h3>
            <select value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="">all kinds</option>
              {KINDS.map((name) => (
                <option key={name}>{name}</option>
              ))}
            </select>
            <input placeholder="search account, host, path, tag…" value={query} onChange={(e) => setQuery(e.target.value)} />
            <span className="muted">
              {data.matching} matching{data.matching > data.items.length && `, newest ${data.items.length} shown`}
            </span>
            <button
              type="button"
              className="ghost-btn"
              style={{ marginLeft: "auto" }}
              onClick={() => setView("import")}
            >
              + Import / Add
            </button>
          </div>
          {data.items.length === 0 ? (
            <div className="empty">
              {summary.total === 0 ? (
                <>
                  Nothing in the depot yet.{" "}
                  <button type="button" className="link-btn" onClick={() => setView("import")}>
                    Import secretsdump, NetExec, Snaffler, or Certipy output →
                  </button>
                </>
              ) : (
                "Nothing matches."
              )}
            </div>
          ) : (
            <table className="loot">
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Account</th>
                  <th>Type / where</th>
                  <th>Value</th>
                  <th>Found on</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.items.map((item) => {
                  const secret = secrets[item.id];
                  return (
                    <Fragment key={item.id}>
                      <tr>
                        <td>
                          <span className="badge">{item.kind}</span>
                        </td>
                        <td>
                          {who(item)}
                          {item.tags.map((tag) => (
                            <span key={tag} className={`tag ${tag}`}>
                              {tag}
                            </span>
                          ))}
                        </td>
                        <td className="wrap">
                          {what(item)}
                          {item.cracked && <span className="tag done">cracked</span>}
                          {item.shared_by > 1 && (
                            <span className="tag ask" title="Several accounts hold this same secret">
                              shared ×{item.shared_by}
                            </span>
                          )}
                        </td>
                        <td className="value">
                          {item.file ? (
                            <FileCell item={item} off={off} act={act} />
                          ) : secret && !off ? (
                            <>
                              <code>{secret.value || "(no value; see details)"}</code>
                              <button onClick={() => void navigator.clipboard.writeText(secret.value)}>Copy</button>
                              <button onClick={() => hide(item.id)}>Hide</button>
                            </>
                          ) : (
                            <>
                              <span className="muted">••••••••</span>
                              <button disabled={off} onClick={() => show(item)}>
                                Show
                              </button>
                            </>
                          )}
                        </td>
                        <td>
                          {item.found_on.join(", ") || <span className="muted">—</span>}
                          {item.works_on.length > 0 && (
                            <div className="muted">works on {item.works_on.map((w) => w.asset).join(", ")}</div>
                          )}
                        </td>
                        <td>
                          <select
                            className={`status ${item.status}`}
                            value={item.status}
                            disabled={off}
                            onChange={(e) => update(item.id, { status: e.target.value })}
                          >
                            {STATUSES.map((status) => (
                              <option key={status} value={status}>
                                {status.replace("_", " ")}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td>
                          <button onClick={() => setOpen(open === item.id ? null : item.id)}>
                            {open === item.id ? "Less" : "More"}
                          </button>
                        </td>
                      </tr>
                      {open === item.id && (
                        <tr className="loot-more">
                          <td colSpan={7}>
                            <Detail item={item} secret={secret} />
                            <button
                              disabled={off}
                              onClick={() =>
                                act(async () => {
                                  await api(`/loot/${item.id}/delete`, {});
                                  setOpen(null);
                                  done();
                                })
                              }
                            >
                              Delete this item
                            </button>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* TICKETS & CERTIFICATES */}
      <div className="tab-section-stack" hidden={view !== "tickets"}>
        <TicketsAndCertsCards sections={sections} />
      </div>

      {/* HASHES & EXPORT */}
      <div className="tab-section-stack" hidden={view !== "hashes"}>
        <div className="two-col">
          <HashCard data={data} act={act} off={off} done={done} />
          <ExportOnlyHashesCard sections={sections} act={act} off={off} />
        </div>
      </div>

      {/* IMPORT, MANUAL ADD, QUOTA & WIPE */}
      <div className="tab-section-stack" hidden={view !== "import"}>
        <ImportCard act={act} off={off} done={done} />
        <AddCard act={act} off={off} done={done} />

        <div className="card">
          <div className="card-head">
            <h4>Sealed file storage quota</h4>
          </div>
          <FileQuotaCard act={act} off={off} />
        </div>

        {data.imports.length > 0 && (
          <details className="card fold" open>
            <summary>Import history ({summary.imports})</summary>
            <table>
              <tbody>
                {data.imports
                  .slice()
                  .reverse()
                  .map((entry) => (
                    <tr key={entry.id}>
                      <td>{entry.id}</td>
                      <td>{entry.parser}</td>
                      <td>{entry.file}</td>
                      <td>
                        {entry.records} records, {entry.added} new
                      </td>
                      <td className="muted">
                        {when(entry.at)} · sha256 {entry.sha256.slice(0, 16)}…
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </details>
        )}

        <details className="card fold">
          <summary>Wipe the depot</summary>
          <p className="muted">
            Destroys every item, every kept import file and the encryption key. It cannot be undone. This is also the way
            out when the depot was sealed with a passphrase you no longer have.
          </p>
          <div className="row">
            <input
              type="password"
              placeholder="operator passphrase"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
            />{" "}
            <button
              className="kill"
              disabled={!signedIn || !passphrase}
              onClick={() =>
                act(async () => {
                  await api("/loot/wipe", { passphrase });
                  setPassphrase("");
                  setSecrets({});
                  done();
                })
              }
            >
              Wipe depot
            </button>
          </div>
        </details>
      </div>
    </div>
  );
}
