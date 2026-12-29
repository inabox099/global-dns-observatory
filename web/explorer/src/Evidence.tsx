import {useEffect, useRef, useState} from "react";
import {sameName, type Check, type Detail, type Entity, type Evidence, type Rrsig} from "./api";
import {canon, flagText, ms, rcodeText, samplesFor, serverReport, stats, zoneReport} from "./analysis";
import {DelegationGraph} from "./DelegationGraph";
import {Findings, Grid, matches, Nsid} from "./ui";
import {isRelationshipRole, nameserverRelationshipHref, RELATIONSHIP_ROLES, type RelationshipFocus} from "./relationshipLink";
import {NetworkLink} from "./NetworkLink";

type Open = (e: Entity) => void;
function Node({name, kind, open, href}: {name: string; kind: Entity["kind"] | "address"; open: Open; href?: string}) {
  const label = <><small>{kind}</small><strong>{name}</strong></>;
  return kind === "address" ? <span className="node address">{label}</span> :
    href ? <a className={`node ${kind}`} href={href}>{label}</a> :
    <button className={`node ${kind}`} onClick={() => open({kind, name})}>{label}</button>;
}
function Edge({label}: {label: string}) {
  return <span className="edge">{label}<span aria-hidden="true">⟶</span></span>;
}
function RecordTable({records}: {records: Evidence[]}) {
  return <Grid id="evidence-records" headers={["Zone", "Supplying parent", "Owner", "Type", "Value", "Role", "TTL (s)", "Endpoint", "Observed at", "Measurement"]}
    rows={records.map(r => [r.zone, r.parent_zone, r.owner, r.rrtype, r.value, r.role, r.ttl, r.endpoint, r.observed_at, r.measurement_id])}
    empty="No records were captured in this run."/>;
}
const flagCell = (flags?: number | null) => flags == null ? null : `${flagText(flags)} (0x${flags.toString(16).padStart(4, "0")})`;

function RelationshipList({data, open, focus}: {data: Detail; open: Open; focus?: RelationshipFocus}) {
  const [filter, setFilter] = useState("");
  const [unscoped, setUnscoped] = useState(false);
  const target = useRef<HTMLDivElement>(null);
  const scoped = focus && !unscoped;
  const host = data.snapshot.entity.name;
  useEffect(() => {
    if (!focus || !target.current) return;
    const entry = target.current.querySelector<HTMLElement>(".relationship-match") ?? target.current;
    entry.focus({preventScroll: true});
    entry.scrollIntoView({block: "nearest"});
  }, [focus]);
  const groups = new Map<string, Evidence[]>();
  const matchKeys = new Set<string>();
  for (const r of data.result.records) {
    if (!isRelationshipRole(r.role)) continue;
    const ns = r.role === "parent_ns" || r.role === "child_ns";
    const key = JSON.stringify([r.role, canon(r.zone), r.parent_zone && canon(r.parent_zone),
      canon(r.owner), ns ? canon(r.value) : r.value]);
    if (scoped) {
      if (!sameName(host, ns ? r.value : r.owner) || (focus.zone && !sameName(focus.zone, r.zone)) ||
        (focus.role && focus.role !== r.role)) continue;
      matchKeys.add(key);
    }
    if (!matches(filter, r.role, RELATIONSHIP_ROLES[r.role], r.zone, r.parent_zone, r.owner, r.value)) continue;
    const group = groups.get(key);
    if (group) group.push(r); else groups.set(key, [r]);
  }
  return <div ref={target} tabIndex={-1}><div className="panel-title"><p>Each path comes from a recorded relationship. Missing hops are not filled in.</p>
    <label>Search relationships<input type="search" value={filter} placeholder="Relationship, name or address"
      onChange={e => setFilter(e.target.value)}/></label></div>
    {scoped && <div className="panel-title"><p>Showing relationships for <strong>{host}</strong>
      {focus.zone && <> in <strong>{focus.zone}</strong></>}
      {focus.role && <> ({RELATIONSHIP_ROLES[focus.role]})</>}.</p>
      <button type="button" onClick={() => {target.current?.focus(); setUnscoped(true); setFilter("");}}>Show all relationships</button></div>}
    <p className="filter-status" role="status">Showing {groups.size} relationships.</p>
    <div className="graph">{[...groups].map(([key, records]) => {
      const r = records[0], ns = r.role === "parent_ns" || r.role === "child_ns";
      const link = (name: string) => data.snapshot.entity.kind === "nameserver" && sameName(host, name) ? undefined :
        nameserverRelationshipHref(name, {zone: r.zone, role: isRelationshipRole(r.role) ? r.role : undefined}, data.snapshot.run_id);
      return <article className={scoped ? "path relationship-match" : "path"} key={key} tabIndex={scoped ? -1 : undefined}><div className="nodes">
        {r.role === "parent_ns" && r.parent_zone && <><Node kind="zone" name={r.parent_zone} open={open}/><Edge label="refers to"/></>}
        {r.role === "glue" && r.parent_zone && <><Node kind="zone" name={r.parent_zone} open={open}/><Edge label="supplies glue for"/></>}
        <Node kind={ns ? "zone" : "nameserver"} name={ns ? r.zone : r.owner} open={open} href={ns ? undefined : link(r.owner)}/>
        <Edge label={isRelationshipRole(r.role) ? RELATIONSHIP_ROLES[r.role] : r.role}/>
        <Node kind={ns ? "nameserver" : "address"} name={r.value} open={open} href={ns ? link(r.value) : undefined}/></div>
        {ns && <NetworkLink entity={{kind: "nameserver", name: r.value}} zone={r.zone} label="Open in network"/>}
        <details><summary>{records.length} supporting {records.length === 1 ? "record" : "records"}</summary><RecordTable records={records}/></details></article>;
    })}{!groups.size && <p className="empty">{scoped && !matchKeys.size ?
      "This snapshot has no recorded relationship matching the link." : "No matching relationships were recorded."}</p>}</div></div>;
}

export function GraphTab({data, open, focus}: {data: Detail; open: Open; focus?: RelationshipFocus}) {
  const count = data.result.records.filter(r => isRelationshipRole(r.role)).length;
  return <><DelegationGraph data={data} open={open}/>
    <details className="relationships" open={focus ? true : undefined}><summary>Relationship list · {count} recorded {count === 1 ? "record" : "records"}</summary>
      <RelationshipList data={data} open={open} focus={focus}/></details></>;
}

const ALGORITHMS: Record<number, string> = {5: "RSASHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512",
  13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448"};
const digTime = (iso: string) => iso.replace(/[-:TZ]/g, "").slice(0, 14);
function duration(seconds: number) {
  const s = Math.abs(seconds), d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600);
  return d ? `${d}d ${h}h` : h ? `${h}h ${Math.floor(s % 3600 / 60)}m` : `${Math.floor(s / 60)}m`;
}
const VALIDITY_TEXT = {valid: "valid", expired: "expired", not_yet_valid: "not yet valid"};

function ValidityBar({sig}: {sig: Rrsig}) {
  const elapsed = sig.lifetime_seconds - sig.remaining_seconds;
  const pct = sig.lifetime_seconds > 0 ? Math.min(100, Math.max(0, elapsed / sig.lifetime_seconds * 100)) : 100;
  const label = sig.validity === "valid" ? `${duration(sig.remaining_seconds)} left of ${duration(sig.lifetime_seconds)}`
    : sig.validity === "expired" ? `expired ${duration(sig.remaining_seconds)} before observation`
    : `starts ${duration(elapsed)} after observation`;
  return <div className={`validity r-${sig.validity}`}>
    <div className="validity-track" role="img" aria-label={`Signature ${VALIDITY_TEXT[sig.validity]}: ${label}`}>
      <span className="validity-used" style={{width: `${pct}%`}}/><span className="validity-now" style={{left: `${pct}%`}}/></div>
    <div className="validity-ends"><span>{sig.inception}</span><span>{sig.expiration}</span></div>
    <p><strong className={`badge r-${sig.validity}`}>{VALIDITY_TEXT[sig.validity]}</strong> {label}</p></div>;
}

function digText(sig: Rrsig) {
  const sigLines = sig.signature.match(/.{1,56}/g) ?? [];
  return `${sig.owner}\t${sig.ttl} IN RRSIG ${sig.type_covered} ${sig.algorithm} ${sig.labels} ${sig.original_ttl} (\n` +
    `\t\t\t\t${digTime(sig.expiration)} ${digTime(sig.inception)} ${sig.key_tag} ${sig.signer}\n` +
    sigLines.map(l => `\t\t\t\t${l}`).join("\n") + " )";
}

/** RRSIGs received by the validator in this run, de-duplicated across its queries. */
export function Signatures({checks}: {checks: Check[]}) {
  const seen = new Map<string, {sig: Rrsig; observed?: string; qtype?: string}>();
  for (const c of checks) for (const sig of c.validator_evidence?.signatures ?? []) {
    const key = [sig.owner, sig.type_covered, sig.key_tag, sig.signature].join("|");
    if (!seen.has(key)) seen.set(key, {sig, observed: c.validator_evidence?.observed_at, qtype: c.validator_evidence?.qtype});
  }
  const sigs = [...seen.values()];
  const hasField = checks.some(c => c.validator_evidence && "signatures" in c.validator_evidence);
  const bad = sigs.filter(s => s.sig.validity !== "valid").length;
  const soonest = sigs.filter(s => s.sig.validity === "valid").sort((a, b) => a.sig.remaining_seconds - b.sig.remaining_seconds)[0];
  return <section className="signatures" aria-label="RRSIG summary"><h3>Signatures (RRSIG)</h3>
    {!hasField ? <p className="empty">RRSIG details were not recorded for this snapshot. Rediscover the zone to capture them.</p>
    : !sigs.length ? <p className="empty">The validator received no RRSIG records.</p> : <>
      <p>Signatures carried in the validator’s responses during this run. Validity is judged at the time each response was observed.</p>
      <dl className="meta"><div><dt>Signatures</dt><dd>{sigs.length}</dd></div>
        <div><dt>Outside validity window</dt><dd>{bad}</dd></div>
        {soonest && <div><dt>Earliest expiry</dt><dd>{soonest.sig.owner} {soonest.sig.type_covered} · {duration(soonest.sig.remaining_seconds)} left</dd></div>}</dl>
      <div className="graph">{sigs.map(({sig, observed, qtype}, i) => <article key={i} className={`path rrsig r-${sig.validity}`}>
        <div className="check-head"><code>{sig.owner} RRSIG {sig.type_covered}</code><span className="digest">{qtype} query · {sig.section}</span></div>
        <dl className="rrsig-fields">
          <div><dt>Type covered</dt><dd>{sig.type_covered}</dd></div>
          <div><dt>Algorithm</dt><dd>{sig.algorithm} ({ALGORITHMS[sig.algorithm] ?? "unknown"})</dd></div>
          <div><dt>Labels</dt><dd>{sig.labels}</dd></div>
          <div><dt>Original TTL</dt><dd>{sig.original_ttl}s</dd></div>
          <div><dt>TTL</dt><dd>{sig.ttl}s</dd></div>
          <div><dt>Key tag</dt><dd>{sig.key_tag}</dd></div>
          <div><dt>Signer</dt><dd>{sig.signer}</dd></div>
          <div><dt>Observed at</dt><dd>{observed ?? "—"}</dd></div></dl>
        <ValidityBar sig={sig}/>
        <details><summary>dig-style record</summary><pre className="dig">{digText(sig)}</pre></details>
      </article>)}</div></>}</section>;
}

export function Validation({data}: {data: Detail}) {
  const d = data.dnssec, checks = d.checks ?? [];
  const zones = [...new Set(checks.map(c => canon(c.zone)))];
  return <><h3>DNSSEC validation</h3><p><strong className={`badge st-${d.status}`}>{d.status}</strong> {d.reason}</p>
    {(d.validator_version || d.validated_at) && <dl className="meta">
      {d.validator_version && <div><dt>Validator</dt><dd>{d.validator_version}</dd></div>}
      {d.anchor_version && <div><dt>Trust anchor</dt><dd title={d.anchor_version}>{d.anchor_version.slice(0, 19)}…</dd></div>}
      {d.validated_at && <div><dt>Validated at</dt><dd>{d.validated_at}</dd></div>}</dl>}
    {checks.length > 0 && <Signatures checks={checks}/>}
    <h3>Chain of trust</h3>
    <p>Chain of trust as checked by an independent validating resolver from the root trust anchor, separate from the delegation evidence.</p>
    <ol className="chain">{zones.map(zone => <li key={zone}><h4>{zone}</h4>
      <div className="graph">{checks.filter(c => canon(c.zone) === zone).map((c, i) => <article key={i} className={`path v-${c.verdict}`}><div className="check-head">
        <code>{c.kind}</code><strong className={`badge v-${c.verdict}`}>{c.verdict}</strong>
      </div><p>{c.reason}</p>
        {c.validator_evidence?.packet_sha256 && <p className="digest">{c.validator_evidence.qtype} response · sha256 {c.validator_evidence.packet_sha256.slice(0, 16)}…</p>}
      </article>)}</div></li>)}</ol>
    {!checks.length && <p className="empty">No validation checks were reported.</p>}</>;
}

export function Observations({data}: {data: Detail}) {
  return <><h3>Trace records</h3><RecordTable records={data.result.records}/>
    <h3>Trace attempts</h3><Grid id="trace-attempts" headers={["Branch", "Question", "Type", "Endpoint", "Transport", "Outcome", "Duration (ms)", "RCODE", "Error", "Measurement"]}
      rows={data.attempts.map(a => [a.branch, a.qname, a.qtype, a.endpoint, a.transport, a.outcome, a.duration_ms, rcodeText(a.rcode), a.error, a.measurement_id])}
      empty="No attempts were reported."/></>;
}

/** Per-nameserver detail for a zone: listings, addresses, direct SOA checks and findings. */
export function ZoneServers({data, zone}: {data: Detail; zone: string}) {
  const report = zoneReport(data, zone);
  const addresses = report.servers.reduce((n, s) => n + s.addresses.length, 0);
  // Direct conformance SOA probe, for addresses the trace did not sample.
  const probe = (ip: string) => sameName(data.result.target, zone) ?
    data.conformance?.endpoints.find(e => e.endpoint === ip)?.tests.soa_udp : undefined;
  const probeOutcome = (ip: string) => {
    const r = probe(ip);
    return !r ? "not sampled" : r.outcome === "no_route" ? "unreachable from probe host (no route)" : `conformance probe: ${r.outcome.replace(/_/g, " ")}`;
  };
  return <><h3>Nameservers for {zone}</h3>
    <p>Each nameserver listed by the parent delegation or the zone’s own NS RRset, with every address observed and the direct SOA check sent to it.</p>
    <dl className="meta"><div><dt>Nameservers</dt><dd>{report.hosts.length}</dd></div><div><dt>Addresses</dt><dd>{addresses}</dd></div>
      <div><dt>Median response</dt><dd>{ms(report.timing?.median) ?? "—"}</dd></div>
      <div><dt>Fastest / slowest</dt><dd>{report.timing ? `${ms(report.timing.min)} / ${ms(report.timing.max)}` : "—"}</dd></div></dl>
    <Findings items={report.findings}/>
    {!report.servers.length && <p className="empty">No NS listings were observed for this zone.</p>}
    <div className="servers">{report.servers.map(s => <article key={s.host} className={`server h-${s.health}`} aria-label={`Nameserver ${s.host}`}>
      <header><a className="link server-name" href={nameserverRelationshipHref(s.host,
        {zone, role: s.parent === s.child ? undefined : s.parent ? "parent_ns" : "child_ns"}, data.snapshot.run_id)}>{s.host}</a>
        <NetworkLink entity={{kind: "nameserver", name: s.host}} zone={zone}/>
        <span className="chips">{s.parent && <span className="chip">parent</span>}{s.child && <span className="chip">child</span>}
          <span className={`chip health h-${s.health}`}>{{ok: "healthy", info: "info", warn: "warning", error: "failed", none: "not checked"}[s.health]}</span>
          {s.timing && <span className="chip">median {ms(s.timing.median)}</span>}</span></header>
      <Findings items={s.findings.filter(f => f.level !== "ok")}/>
      <Grid id="zone-server-addresses" headers={["Address", "Family", "Source", "Outcome", "Response", "RCODE", "Flags", "EDNS", "NSID", "SOA serial"]}
        rows={s.addresses.map(a => [a.ip, a.family, a.sources.join(", "), a.final?.outcome ?? probeOutcome(a.ip),
          a.final?.outcome === "response" ? ms(a.final.duration_ms) : probe(a.ip)?.outcome === "response" ? ms(probe(a.ip)!.duration_ms) : null,
          rcodeText(a.final?.rcode ?? probe(a.ip)?.rcode), flagCell(a.final?.flags),
          a.final?.edns_version ?? null, <Nsid hex={a.final?.nsid}/>, a.serial])}
        empty={`No address was observed${s.outcome ? ` (${s.outcome})` : ""}.`}/></article>)}</div></>;
}

export function ServerView({tab, data, open}: {tab: string; data: Detail; open: Open}) {
  const host = data.snapshot.entity.name;
  const target = data.result.target;
  const zone = data.result.records.some(r => ["parent_ns", "child_ns"].includes(r.role) && sameName(r.zone, target) && sameName(r.value, host))
    ? canon(target) : undefined;
  const report = serverReport(data, host, zone);
  const direct = samplesFor(data, host);
  if (tab === "Zones") return <><h3>Observed zone listings</h3><p>These observations are not an inventory of every zone this server serves.</p>
    <Grid id="server-zones" headers={["Zone", "Nameserver", "Source"]} rows={data.zones.filter(z => sameName(z.nameserver, host)).map(z => [
      <><button className="link" onClick={() => open({kind: "zone", name: z.zone})}>{z.zone}</button>
        <NetworkLink entity={{kind: "zone", name: z.zone}}/></>, z.nameserver, z.source])}
      empty="No zone listings were reported for this host."/></>;
  if (tab === "Addresses") {
    const records = data.result.records.filter(r => sameName(host, r.owner) && ["A", "AAAA"].includes(r.rrtype));
    return <><h3>Address observations</h3><p>Addresses recorded for this hostname, whether or not a zone lists it.</p>
      {report.outcome && <p>Resolution outcome: <strong>{report.outcome}</strong></p>}
      <Grid id="server-addresses" headers={["Address", "Family", "Source", "Direct check", "Response"]}
        rows={report.addresses.map(a => [a.ip, a.family, a.sources.join(", "), a.final?.outcome ?? "not sampled",
          a.final?.outcome === "response" ? ms(a.final.duration_ms) : null])}
        empty="No address records were observed for this hostname."/>
      {records.length > 0 && <details><summary>{records.length} supporting address {records.length === 1 ? "record" : "records"}</summary>
        <Grid id="server-address-records" headers={["Address", "Type", "Role", "Zone", "Supplying parent", "TTL (s)", "Endpoint", "Measurement"]}
          rows={records.map(r => [r.value, r.rrtype, r.role, r.zone, r.parent_zone, r.ttl, r.endpoint, r.measurement_id])} empty=""/></details>}</>;
  }
  const context = ["Endpoint", "Question", "Type", "Transport", "Outcome"];
  if (tab === "Timings") {
    const t = stats(direct.filter(a => a.outcome === "response").map(a => a.duration_ms ?? 0));
    return <><h3>Direct response timings</h3>
      <p>Only checks addressed to this hostname are shown. Resolution time and other hosts sharing an address are excluded.</p>
      {t && <dl className="meta"><div><dt>Responses</dt><dd>{t.count} of {direct.length}</dd></div><div><dt>Fastest</dt><dd>{ms(t.min)}</dd></div>
        <div><dt>Median</dt><dd>{ms(t.median)}</dd></div><div><dt>Slowest</dt><dd>{ms(t.max)}</dd></div></dl>}
      <Grid id="server-timings" headers={[...context, "Response", "Error", "Measurement"]}
        rows={direct.map(a => [a.endpoint, a.qname, a.qtype, a.transport, a.outcome, a.outcome === "response" ? ms(a.duration_ms) : null, a.error, a.measurement_id])}
        empty="No direct timing measurements were reported."/></>;
  }
  return <><h3>Observed configuration</h3>
    <p>Derived from direct queries to this hostname{zone ? ` and its listing for ${zone}` : ""}. Only checks addressed to this hostname are shown.</p>
    <Findings items={report.findings}/>
    <Grid id="server-configuration" headers={[...context, "RCODE", "Response flags", "EDNS", "NSID", "Measurement"]}
      rows={direct.filter(a => a.outcome === "response").map(a => [a.endpoint, a.qname, a.qtype, a.transport, a.outcome, rcodeText(a.rcode),
        flagCell(a.flags), a.edns_version ?? null, <Nsid hex={a.nsid}/>, a.measurement_id])}
      empty="No direct configuration measurements were reported."/></>;
}
