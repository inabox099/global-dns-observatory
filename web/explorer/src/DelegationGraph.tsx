import {useMemo, useState, type KeyboardEvent} from "react";
import {sameName, type Check, type Detail, type Entity} from "./api";
import {nameserverRelationshipHref} from "./relationshipLink";
import {NetworkLink} from "./NetworkLink";
import {ancestors, canon, ms, serverReport, type Level} from "./analysis";
import {Findings, Grid} from "./ui";

type Status = "secure" | "insecure" | "bogus" | "indeterminate" | "unvalidated";
type BoxKind = "root" | "zone" | "name" | "host";
interface Box {
  name: string; kind: BoxKind; parent?: string; referral: boolean; children: string[];
  parentNs: Set<string>; childNs: Set<string>; ds?: Check; noDs?: Check; dnskey?: Check; soa?: Check;
  chain: boolean; status: Status; depth: number; x: number; y: number; h: number;
}
type Selected = {type: "zone"; name: string} | {type: "ns"; host: string; zone: string};

const W = 272, GAP_X = 34, GAP_Y = 78, HEAD = 48, LINE = 23, DNSSEC_ROW = 38, MAX_LINES = 6, MARGIN = 16;
const STATUS_TEXT: Record<Status, string> = {
  secure: "secure", insecure: "insecure", bogus: "bogus", indeterminate: "indeterminate", unvalidated: "not validated",
};
const fit = (text: string, max: number) => text.length > max ? `${text.slice(0, max - 1)}…` : text;
const nsHosts = (b: Box) => [...new Set([...b.parentNs, ...b.childNs])].sort();
const linesOf = (b: Box, data: Detail) => b.kind === "root" ? 1 : b.kind === "host"
  ? Math.max(1, Math.min(serverReport(data, b.name).addresses.length, MAX_LINES))
  : b.kind === "name" ? 1 : Math.max(1, Math.min(nsHosts(b).length, MAX_LINES) + (nsHosts(b).length > MAX_LINES ? 1 : 0));
const hasDnssec = (b: Box) => !!(b.ds || b.noDs || b.dnskey || b.soa);

function layout(data: Detail) {
  const boxes = new Map<string, Box>();
  const box = (name: string, kind: BoxKind = "zone") => {
    let b = boxes.get(name);
    if (!b) boxes.set(name, b = {name, kind: name === "." ? "root" : kind, referral: false, children: [], parentNs: new Set(),
      childNs: new Set(), chain: false, status: "unvalidated", depth: 0, x: 0, y: 0, h: 0});
    return b;
  };
  box(".");
  for (const r of data.result.records) {
    if (!["parent_ns", "child_ns", "soa"].includes(r.role)) continue;
    const b = box(canon(r.zone));
    if (r.role === "child_ns") b.childNs.add(canon(r.value));
    if (r.role !== "parent_ns") continue;
    b.parentNs.add(canon(r.value));
    if (r.parent_zone && !b.referral && canon(r.parent_zone) !== b.name) {
      box(canon(r.parent_zone));
      b.parent = canon(r.parent_zone);
      b.referral = true;
    }
  }
  const target = canon(data.result.target || data.snapshot.entity.name);
  const entity = data.snapshot.entity;
  if (!boxes.has(target)) box(target, entity.kind === "nameserver" && sameName(entity.name, target) ? "host" : "name");
  for (const b of boxes.values()) {
    if (b.parent || b.kind === "root") continue;
    b.parent = ancestors(b.name).slice(0, -1).reverse().find(a => boxes.has(a)) ?? ".";
  }
  const chain = ancestors(target).filter(a => boxes.has(a));
  for (const name of chain) box(name).chain = true;

  for (const c of data.dnssec.checks ?? []) {
    const b = boxes.get(canon(c.zone));
    if (!b) continue;
    if (c.kind === "trust_anchor" || c.kind === "dnskey_rrset") b.dnskey = c;
    else if (c.kind === "ds_match") b.ds = c;
    else if (c.kind === "insecure_delegation") b.noDs = c;
    else if (c.kind === "target_rrsig") b.soa = c;
    else if (c.kind === "authenticated_denial") {
      if (c.validator_evidence?.qtype === "SOA") b.soa = c; else b.noDs = c;
    }
  }
  let inherited: Status = "unvalidated";
  for (const name of chain) {
    const b = box(name), checks = [b.ds, b.noDs, b.dnskey, b.soa].filter((c): c is Check => !!c);
    b.status = checks.some(c => c.verdict === "fail") ? "bogus"
      : b.noDs ? "insecure"
      : checks.some(c => c.verdict === "unknown") ? "indeterminate"
      : b.dnskey?.verdict === "pass" ? "secure"
      : inherited === "unvalidated" || inherited === "indeterminate" ? "unvalidated" : inherited;
    inherited = b.status;
  }

  for (const b of boxes.values()) if (b.parent) boxes.get(b.parent)!.children.push(b.name);
  const rank = (n: string) => (boxes.get(n)!.chain ? "0" : "1") + n.split(".").reverse().join(".");
  for (const b of boxes.values()) b.children.sort((a, c) => rank(a).localeCompare(rank(c)));
  const rows: number[] = [];
  const visit = (name: string, depth: number) => {
    const b = boxes.get(name)!;
    b.depth = depth;
    b.h = HEAD + (hasDnssec(b) ? DNSSEC_ROW : 0) + linesOf(b, data) * LINE + 10;
    rows[depth] = Math.max(rows[depth] ?? 0, b.h);
    b.children.forEach(c => visit(c, depth + 1));
  };
  visit(".", 0);
  let slot = 0;
  const place = (name: string) => {
    const b = boxes.get(name)!;
    b.y = MARGIN + rows.slice(0, b.depth).reduce((sum, h) => sum + h + GAP_Y, 0);
    if (!b.children.length) { b.x = MARGIN + slot++ * (W + GAP_X); return; }
    b.children.forEach(place);
    b.x = (boxes.get(b.children[0])!.x + boxes.get(b.children[b.children.length - 1])!.x) / 2;
  };
  place(".");
  const width = Math.max(slot, 1) * (W + GAP_X) - GAP_X + 2 * MARGIN;
  const height = rows.reduce((sum, h) => sum + h + GAP_Y, 0) - GAP_Y + 2 * MARGIN;
  return {boxes, target, chain, width, height};
}

function activate(handler: () => void) {
  return {
    role: "button", tabIndex: 0, onClick: handler,
    onKeyDown: (e: KeyboardEvent) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); handler(); } },
  };
}

function Crypto({label, check, cx, width, anchor, unsigned}: {label: string; check?: Check; cx: number; width: number; anchor?: boolean; unsigned?: boolean}) {
  // Below a proven unsigned delegation an unvalidated record is the expected insecure result, not an unknown.
  const verdict = check ? (check.kind === "insecure_delegation" || (check.kind === "authenticated_denial" && label !== "SOA") ? "absent"
    : unsigned && check.verdict === "unknown" ? "insecure" : check.verdict) : "none";
  const y = HEAD + DNSSEC_ROW / 2;
  return <g className={`crypto v-${verdict}`}><title>{check ? `${check.kind}: ${check.verdict} — ${check.reason}` : `${label}: not checked in this run`}</title>
    {anchor && <ellipse cx={cx} cy={y} rx={width / 2 + 4} ry={15} className="anchor-ring"/>}
    <ellipse cx={cx} cy={y} rx={width / 2} ry={11}/>
    <text x={cx} y={y + 4} textAnchor="middle">{verdict === "absent" ? `no ${label}` : label}</text></g>;
}

export function DelegationGraph({data, open}: {data: Detail; open: (e: Entity) => void}) {
  const {boxes, target, width, height} = useMemo(() => layout(data), [data]);
  const focus = data.snapshot.entity.kind === "nameserver" ? canon(data.snapshot.entity.name) : null;
  const [selected, setSelected] = useState<Selected>(() => ({type: "zone", name: target}));
  const [scaled, setScaled] = useState(false);
  const reports = useMemo(() => new Map<string, ReturnType<typeof serverReport>>(), [data]);
  const report = (host: string, zone?: string) => {
    const key = `${host}|${zone ?? ""}`;
    if (!reports.has(key)) reports.set(key, serverReport(data, host, zone));
    return reports.get(key)!;
  };
  const isSelected = (b: Box) => selected.type === "zone" && selected.name === b.name;

  return <>
    <div className="panel-title"><div><h3>Delegation from the root</h3>
      <p>Each zone cut recorded by this run, laid out from the root down to <code>{target}</code> — delegation edges and DS/DNSKEY nodes are coloured by the validator’s result.</p></div>
      <button onClick={() => setScaled(s => !s)} aria-pressed={scaled}>{scaled ? "Actual size" : "Fit to width"}</button></div>
    <div className="dag-scroll">
      <svg className="dag" viewBox={`0 0 ${width} ${height}`} width={scaled ? "100%" : width} height={scaled ? undefined : height}
        role="group" aria-label={`Delegation graph from the root to ${target}`}>
        <defs>{(["secure", "insecure", "bogus", "indeterminate", "unvalidated"] as Status[]).map(s =>
          <marker key={s} id={`arrow-${s}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0 0L10 5L0 10z" className={`arrow s-${s}`}/></marker>)}</defs>
        {[...boxes.values()].filter(b => b.parent).map(b => {
          const p = boxes.get(b.parent!)!;
          const x1 = p.x + W / 2, y1 = p.y + p.h, x2 = b.x + W / 2, y2 = b.y - 2;
          const status = b.chain ? b.status : "unvalidated";
          const label = !b.referral ? (b.kind === "zone" ? "no referral recorded" : "within zone")
            : b.chain && status !== "unvalidated" ? {secure: "DS → DNSKEY ✓", insecure: "no DS · unsigned", bogus: "chain broken ✗",
              indeterminate: "unproven"}[status] ?? "referral" : "referral";
          const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
          return <g key={`edge-${b.name}`} className={`dag-edge s-${status}${b.referral ? "" : " inferred"}${b.chain ? " chain" : ""}`}>
            <title>{`${p.name} → ${b.name}: ${b.referral ? "referral recorded" : "no referral recorded"}; DNSSEC ${STATUS_TEXT[status]}`}</title>
            <path d={`M${x1} ${y1}C${x1} ${y1 + GAP_Y / 2},${x2} ${y2 - GAP_Y / 2},${x2} ${y2}`} markerEnd={`url(#arrow-${status})`}/>
            <rect x={mx - label.length * 3.3 - 8} y={my - 10} width={label.length * 6.6 + 16} height={20} rx={10}/>
            <text x={mx} y={my + 4} textAnchor="middle">{label}</text></g>;
        })}
        {[...boxes.values()].map(b => {
          const hosts = nsHosts(b), dnssecRow = hasDnssec(b) ? DNSSEC_ROW : 0;
          const caption = b.kind === "root" ? "root zone" : b.kind === "host" ? "nameserver" : b.kind === "name" ? "name · no zone cut" : b.name === target ? "target zone" : "zone";
          const lines = b.kind === "host" ? report(b.name).addresses.slice(0, MAX_LINES).map(a => ({key: a.ip, text: a.ip,
            tag: `${a.family}${a.final?.outcome === "response" ? ` · ${ms(a.final.duration_ms)}` : ""}`, host: undefined as string | undefined}))
            : hosts.slice(0, MAX_LINES).map(h => ({key: h, text: h, host: h,
              tag: `${b.parentNs.has(h) ? "P" : ""}${b.parentNs.has(h) && b.childNs.has(h) ? "·" : ""}${b.childNs.has(h) ? "C" : ""}`}));
          return <g key={b.name} className={`dag-box k-${b.kind} s-${b.chain ? b.status : "unvalidated"}${b.chain ? " chain" : ""}${b.name === target ? " target" : ""}${isSelected(b) ? " selected" : ""}`}
            transform={`translate(${b.x},${b.y})`}>
            <rect className="frame" width={W} height={b.h} rx={10}/>
            <g className="head" {...activate(() => setSelected({type: "zone", name: b.name}))} aria-label={`${caption} ${b.name}`}>
              <title>{b.name}</title>
              <rect width={W} height={HEAD} rx={10}/>
              <text x={12} y={18} className="cap">{caption}</text>
              <text x={12} y={37} className="title">{fit(b.name, 27)}</text>
              {b.chain && <text x={W - 12} y={18} textAnchor="end" className="state">{STATUS_TEXT[b.status]}</text>}
            </g>
            {dnssecRow > 0 && <g>
              {b.kind === "root" ? <Crypto label="anchor" cx={52} width={70} check={b.dnskey?.kind === "trust_anchor" ? b.dnskey : undefined}/>
                : <Crypto label="DS" check={b.noDs ?? b.ds} cx={52} width={60}/>}
              <line x1={88} x2={104} y1={HEAD + DNSSEC_ROW / 2} y2={HEAD + DNSSEC_ROW / 2} className="crypto-link"/>
              <Crypto label="DNSKEY" check={b.dnskey} cx={146} width={78} anchor={b.kind === "root"}/>
              {b.soa && <><line x1={189} x2={201} y1={HEAD + DNSSEC_ROW / 2} y2={HEAD + DNSSEC_ROW / 2} className="crypto-link"/>
                <Crypto label="SOA" check={b.soa} cx={232} width={58} unsigned={b.status === "insecure"}/></>}
            </g>}
            {b.kind === "root" && <text x={12} y={HEAD + dnssecRow + 16} className="muted">bootstrapped from root hints</text>}
            {b.kind === "name" && <text x={12} y={HEAD + dnssecRow + 16} className="muted">no NS RRset at this name</text>}
            {b.kind === "zone" && !hosts.length && <text x={12} y={HEAD + dnssecRow + 16} className="muted">no NS listing recorded</text>}
            {b.kind === "host" && !lines.length && <text x={12} y={HEAD + dnssecRow + 16} className="muted">no address observed</text>}
            {lines.map((l, i) => {
              const health: Level | "none" = l.host && b.name === target ? report(l.host, b.name).health : "none";
              const props = l.host ? activate(() => setSelected({type: "ns", host: l.host!, zone: b.name})) : {};
              const chosen = selected.type === "ns" && l.host === selected.host && selected.zone === b.name;
              return <g key={l.key} className={`ns h-${health}${l.host && focus === l.host ? " focus" : ""}${chosen ? " selected" : ""}`}
                transform={`translate(0,${HEAD + dnssecRow + i * LINE + 3})`} {...props} aria-label={l.host ? `nameserver ${l.host} in ${b.name}` : undefined}>
                <title>{l.host ? `${l.host}: listed by ${[b.parentNs.has(l.host) && "parent", b.childNs.has(l.host) && "child"].filter(Boolean).join(" and ")}` : l.text}</title>
                <rect x={6} width={W - 12} height={LINE - 3} rx={5}/>
                <circle cx={17} cy={(LINE - 3) / 2} r={4}/>
                <text x={28} y={14} className="ns-name">{fit(l.text, 25)}</text>
                <text x={W - 14} y={14} textAnchor="end" className="ns-tag">{l.tag}</text></g>;
            })}
            {b.kind !== "host" && hosts.length > MAX_LINES && <text x={28} y={HEAD + dnssecRow + MAX_LINES * LINE + 17} className="muted">
              +{hosts.length - MAX_LINES} more — select the zone</text>}
          </g>;
        })}
      </svg>
    </div>
    <Legend/>
    <Selection data={data} boxes={boxes} selected={selected} report={report} open={open} select={setSelected}/>
  </>;
}

function Legend() {
  return <ul className="legend" aria-label="Graph legend">
    {(["secure", "insecure", "bogus", "indeterminate", "unvalidated"] as Status[]).map(s =>
      <li key={s}><svg width="30" height="10" aria-hidden="true"><line x1="0" x2="30" y1="5" y2="5" className={`legend-line s-${s}`}/></svg>{STATUS_TEXT[s]}</li>)}
    <li><svg width="30" height="10" aria-hidden="true"><line x1="0" x2="30" y1="5" y2="5" className="legend-line inferred"/></svg>no referral recorded</li>
    <li><span className="legend-dot h-ok"/>answered authoritatively</li><li><span className="legend-dot h-warn"/>warning</li>
    <li><span className="legend-dot h-error"/>failed check</li><li><span className="legend-dot h-none"/>not checked</li>
    <li><b>P</b>/<b>C</b> listed by parent / child</li>
  </ul>;
}

function Selection({data, boxes, selected, report, open, select}: {
  data: Detail; boxes: Map<string, Box>; selected: Selected; report: (host: string, zone?: string) => ReturnType<typeof serverReport>;
  open: (e: Entity) => void; select: (s: Selected) => void;
}) {
  const current = data.snapshot.entity;
  if (selected.type === "ns") {
    const r = report(selected.host, selected.zone);
    return <section className="selection" aria-label="Selected nameserver"><div className="panel-title">
      <div><div className="eyebrow">Nameserver of {selected.zone}</div><h3>{selected.host}</h3>
        <p>Listed by {[r.parent && "the parent", r.child && "the child"].filter(Boolean).join(" and ") || "neither side"}
          {r.timing && <> · median response {ms(r.timing.median)}</>}</p></div>
      <div className="actions"><NetworkLink entity={{kind: "nameserver", name: selected.host}} zone={selected.zone} label="Open in network"/>
      {!(current.kind === "nameserver" && sameName(current.name, selected.host)) &&
        <a href={nameserverRelationshipHref(selected.host, {zone: selected.zone,
          role: r.parent === r.child ? undefined : r.parent ? "parent_ns" : "child_ns"}, data.snapshot.run_id)}>Open nameserver view</a>}</div></div>
      <Findings items={r.findings}/>
      <Grid id="graph-addresses" headers={["Address", "Family", "Source", "Outcome", "Response", "RCODE", "Flags", "SOA serial"]}
        rows={r.addresses.map(a => [a.ip, a.family, a.sources.join(", "), a.final?.outcome ?? "not sampled",
          a.final?.outcome === "response" ? ms(a.final.duration_ms) : null, a.final?.rcode == null ? null : a.final.rcode,
          a.final?.flags == null ? null : `0x${a.final.flags.toString(16).padStart(4, "0")}${a.final.flags & 0x0400 ? " AA" : ""}`, a.serial])}
        empty="No addresses were observed for this nameserver in this run."/></section>;
  }
  const b = boxes.get(selected.name);
  if (!b) return null;
  const hosts = nsHosts(b);
  const checks = (data.dnssec.checks ?? []).filter(c => sameName(c.zone, b.name));
  return <section className="selection" aria-label="Selected zone"><div className="panel-title">
    <div><div className="eyebrow">{b.kind === "root" ? "Root zone" : b.kind === "host" ? "Nameserver" : b.kind === "name" ? "Name without a zone cut" : "Zone"}</div>
      <h3>{b.name}</h3>
      <p>{b.parent ? <>{b.referral ? "Delegated from" : "Below"} <strong>{b.parent}</strong>{b.referral ? "" : " (no referral recorded)"} · </> : null}
        DNSSEC: {b.chain ? STATUS_TEXT[b.status] : "not validated (outside the target chain)"}</p></div>
    <div className="actions">{b.kind !== "name" && <NetworkLink entity={{kind: b.kind === "host" ? "nameserver" : "zone", name: b.name}}
      label="Open in network"/>}
    {b.kind !== "root" && !(sameName(current.name, b.name) && current.kind === (b.kind === "host" ? "nameserver" : "zone")) &&
      (b.kind === "host" ? <a href={nameserverRelationshipHref(b.name, {}, data.snapshot.run_id)}>Open nameserver view</a> :
        <button onClick={() => open({kind: "zone", name: b.name})}>Open zone view</button>)}</div></div>
    {checks.length > 0 && <Grid id="graph-checks" headers={["Check", "Verdict", "Reason"]} rows={checks.map(c => [c.kind, c.verdict, c.reason])} empty=""/>}
    {b.kind !== "host" && b.kind !== "name" && <Grid id="graph-nameservers" headers={["Nameserver", "Listed by", "Addresses", "Direct check"]}
      rows={hosts.map(h => {
        const r = report(h, b.name);
        return [<button className="link" onClick={() => select({type: "ns", host: h, zone: b.name})}>{h}</button>,
          [b.parentNs.has(h) && "parent", b.childNs.has(h) && "child"].filter(Boolean).join(" + "),
          r.addresses.map(a => a.ip).join(", ") || r.outcome || null,
          r.health === "none" ? "not checked" : r.health === "ok" ? `ok${r.timing ? ` · ${ms(r.timing.median)}` : ""}` : r.health];
      })} empty={b.kind === "root" ? "Root servers come from the packaged root hints." : "No NS listing was recorded for this zone."}/>}
    {b.kind === "host" && <Findings items={report(b.name).findings}/>}
    {b.kind === "zone" && !b.referral &&
      <p className="hint">This run recorded no referral into {b.name}; the edge is placed by name hierarchy only.</p>}
  </section>;
}
