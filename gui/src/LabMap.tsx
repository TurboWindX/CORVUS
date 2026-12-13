import type { ReactNode } from "react";
import type { LabLayout, LabMachine, LabRange } from "./api";

type LiveVm = LabRange["vms"][number];

/** One machine of the picture: what the config says of it, and what Ludus says of it when it is built. */
export interface MapCard {
  key: string;
  name: string;
  hostname: string;
  template: string;
  built: boolean | null;
  os: string;
  ip: string | null;
  cpus: number | null;
  ram_gb: number | null;
  ram_min_gb: number | null;
  domain: { fqdn: string; role: string } | null;
  roles: string[];
  /** The VM as Ludus has it: present only when the picture is of a built range and this VM exists. */
  live: LiveVm | null;
  /** In the config, with no VM yet: the next deploy builds it. Only said of a built range. */
  pending: boolean;
}

export interface RangeMapModel {
  router: MapCard | null;
  groups: { title: string; cards: MapCard[] }[];
  /** VMs Ludus has that the config no longer names. */
  extras: MapCard[];
  totals: { vms: number; cpus: number; ram_gb: number };
}

function card(vm: Partial<LabMachine> & { name: string }, live: LiveVm | null, pending: boolean, key: string): MapCard {
  return {
    key, name: vm.name || live?.name || "(no name)", hostname: vm.hostname ?? "", template: vm.template ?? "",
    built: vm.built ?? null, os: vm.os ?? "", ip: live?.ip ?? vm.ip ?? null, cpus: vm.cpus ?? null,
    ram_gb: vm.ram_gb ?? null, ram_min_gb: vm.ram_min_gb ?? null, domain: vm.domain ?? null, roles: vm.roles ?? [],
    live, pending,
  };
}

/**
 * The picture of a range: its config laid out by VLAN, joined with the VMs Ludus has when `live`
 * is given. Without a config that can be drawn, the built VMs alone are shown as one group.
 */
export function rangeMap(layout: LabLayout | null, live: LiveVm[] | null): RangeMapModel {
  const vms = live ?? [];
  const taken = new Set<LiveVm>();
  const find = (name: string) => {
    const hit = vms.find(vm => !taken.has(vm) && !vm.router && vm.name === name) ?? null;
    if (hit) taken.add(hit);
    return hit;
  };
  const liveRouter = vms.find(vm => vm.router) ?? null;
  if (liveRouter) taken.add(liveRouter);
  const groups = (layout?.vlans ?? []).map(group => ({
    title: group.vlan == null ? "No VLAN set" : `VLAN ${group.vlan}`,
    cards: group.vms.map((vm, i) => {
      const hit = live ? find(vm.name) : null;
      return card(vm, hit, live != null && !hit, `${group.vlan}:${i}:${vm.name}`);
    }),
  }));
  const extras = vms.filter(vm => !taken.has(vm)).map(vm => card({ name: vm.name }, vm, false, `live:${vm.proxmoxID}`));
  const router = layout?.router || liveRouter
    ? card({ ...(layout?.router ?? {}), name: layout?.router?.name || liveRouter?.name || "Router", os: "router" },
      liveRouter, live != null && !liveRouter && !!layout?.router, "router")
    : null;
  if (!layout && extras.length) return { router, groups: [{ title: "Built VMs", cards: extras }], extras: [], totals: totals(extras) };
  return { router, groups, extras, totals: totals(groups.flatMap(g => g.cards)) };
}

function totals(cards: MapCard[]) {
  return { vms: cards.length, cpus: cards.reduce((n, c) => n + (c.cpus ?? 0), 0), ram_gb: cards.reduce((n, c) => n + (c.ram_gb ?? 0), 0) };
}

/** Whether a VM is running, in the words the card shows. */
export function powerWord(c: MapCard) {
  if (c.pending) return "Not built yet";
  if (!c.live) return "";
  return c.live.poweredOn == null ? "Power unknown" : c.live.poweredOn ? "On" : "Off";
}

const OS_LABEL: Record<string, string> = { windows: "WIN", linux: "LNX", kali: "KALI", macos: "MAC", router: "RTR" };

function Machine({ c, ticked, onTick, actions }: {
  c: MapCard; ticked?: boolean; onTick?: (on: boolean) => void; actions?: (c: MapCard) => ReactNode;
}) {
  const power = powerWord(c);
  const dot = c.pending ? "ask" : c.live?.poweredOn ? "allow" : c.live?.poweredOn === false ? "deny" : "";
  const ram = c.ram_gb == null ? "" : c.ram_min_gb != null && c.ram_min_gb !== c.ram_gb ? `${c.ram_min_gb}-${c.ram_gb} GB RAM` : `${c.ram_gb} GB RAM`;
  const facts = [c.cpus != null ? `${c.cpus} CPU${c.cpus === 1 ? "" : "s"}` : "", ram, c.ip ?? "",
    c.roles.length ? `${c.roles.length} role${c.roles.length === 1 ? "" : "s"}` : ""].filter(Boolean);
  return <div className={`lab-vm${c.pending ? " pending" : ""}${ticked ? " ticked" : ""}`}>
    {onTick && c.live && <input type="checkbox" aria-label={`Act on ${c.name}`} checked={!!ticked} onChange={e => onTick(e.target.checked)} />}
    <details>
      <summary>
        <span className={`lab-os ${c.os || "other"}`}>{OS_LABEL[c.os] ?? "VM"}</span>
        <span className="lab-vm-head">
          <strong>{c.name}</strong>
          <span className={c.built === false ? "lab-vm-template missing" : "lab-vm-template"}>
            {c.template || (c.os === "router" ? "Ludus default router" : "no template named")}{c.built === false ? " · not built on this server" : ""}
          </span>
        </span>
        {power && <span className="lab-vm-power">{dot && <span className={`chip-dot ${dot}`} />}{power}</span>}
        <span className="lab-vm-facts">{facts.join(" · ") || "Ludus defaults"}</span>
        {c.domain && <span className="lab-vm-facts lab-vm-domain">{c.domain.fqdn || "?"}{c.domain.role ? ` · ${c.domain.role}` : ""}</span>}
      </summary>
      <div className="lab-vm-more">
        {c.hostname && <p>Hostname · {c.hostname}</p>}
        {c.domain && <p>Domain · {c.domain.fqdn || "?"}{c.domain.role ? ` (${c.domain.role})` : ""}</p>}
        {c.live?.os && <p>System · {c.live.os}</p>}
        {c.roles.length > 0 && <><p>Roles</p><ul>{c.roles.map((r, i) => <li key={i}>{r}</li>)}</ul></>}
        {!c.hostname && !c.domain && !c.roles.length && !c.live?.os && <p>Nothing more is set for this machine.</p>}
        {actions?.(c)}
      </div>
    </details>
  </div>;
}

/**
 * A range as a picture: the router on top, a box for each VLAN with its machines, and the rules
 * between VLANs. Drawn from a config alone (a preview, before any deploy) or joined with the VMs
 * Ludus has. A machine opens to show its roles and domain.
 */
export function RangeMap({ model, layout, ticked, onTick, actions, empty }: {
  model: RangeMapModel; layout: LabLayout | null; ticked?: number[]; onTick?: (id: number, on: boolean) => void;
  actions?: (c: MapCard) => ReactNode; empty?: string;
}) {
  const machine = (c: MapCard) => <Machine key={c.key} c={c} actions={actions}
    ticked={c.live ? ticked?.includes(c.live.proxmoxID) : false}
    onTick={onTick && c.live ? on => onTick(c.live!.proxmoxID, on) : undefined} />;
  if (!model.router && !model.groups.length && !model.extras.length) return <p className="lab-map-empty">{empty ?? "Nothing to draw."}</p>;
  return <div className="lab-map">
    <p className="lab-map-totals">{model.totals.vms} VM{model.totals.vms === 1 ? "" : "s"} · {model.totals.cpus} CPUs · {model.totals.ram_gb} GB RAM
      {" "}<span>(the router comes on top of that)</span></p>
    <div className="lab-map-router">
      <div className="lab-vlan"><h4>Router</h4>
        {model.router ? machine(model.router) : <p className="lab-map-empty">The config leaves the router to Ludus.</p>}</div>
    </div>
    <div className="lab-map-vlans">
      {model.groups.map(g => <div className="lab-vlan" key={g.title}><h4>{g.title}<span>{g.cards.length}</span></h4>
        <div className="lab-vlan-vms">{g.cards.map(machine)}</div></div>)}
      {model.extras.length > 0 && <div className="lab-vlan extra"><h4>Built, not in the saved config<span>{model.extras.length}</span></h4>
        <div className="lab-vlan-vms">{model.extras.map(machine)}</div></div>}
    </div>
    {layout && (layout.rules.length > 0 || layout.inter_vlan || layout.external) && <details className="lab-details">
      <summary>Network rules · {layout.rules.length}{layout.inter_vlan ? ` · between VLANs ${layout.inter_vlan} by default` : ""}
        {layout.external ? ` · outbound ${layout.external} by default` : ""}</summary>
      {layout.rules.length > 0 && <table><thead><tr>{["Rule", "From", "To", "Protocol", "Ports", "Action"].map(t => <th key={t}>{t}</th>)}</tr></thead><tbody>
        {layout.rules.map((r, i) => <tr key={i}><td>{r.name || "—"}</td><td>{r.src}</td><td>{r.dst}</td><td>{r.protocol}</td><td>{r.ports}</td>
          <td><span className={`badge ${r.action === "ACCEPT" ? "allow" : "deny"}`}>{r.action || "?"}</span></td></tr>)}
      </tbody></table>}
    </details>}
  </div>;
}
