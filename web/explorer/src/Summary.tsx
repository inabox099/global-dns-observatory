import type {ReactNode} from "react";
import {sameName, type Detail} from "./api";
import {nameserverRelationshipHref} from "./relationshipLink";
import {NetworkLink} from "./NetworkLink";
import {ancestors, canon, ms, zoneReport} from "./analysis";
import {HEALTH_LABELS, SCORE_FORMULA, specification, type HealthStatus} from "./health";
import {alg} from "./healthProbes";
import {ScoreBadge, STATUSES} from "./Health";
import {Grid, Nsid} from "./ui";

const fact = (label: string, value: ReactNode) => <div key={label}><dt>{label}</dt><dd>{value ?? "—"}</dd></div>;

export function Summary({data, showTests}: {data: Detail; showTests: (query: string) => void}) {
  const zone = canon(data.snapshot.entity.name);
  const health = data.health;
  if (!health) return <p role="status">A health summary is not available for this snapshot.</p>;
  const score = health.score;
  const report = zoneReport(data, zone);
  const records = data.result.records;
  const parent = records.find(r => r.role === "parent_ns" && sameName(r.zone, zone))?.parent_zone;
  const serials = [...new Set(records.filter(r => r.role === "soa" && sameName(r.zone, zone)).map(r => r.value.trim().split(/\s+/)[2]))];
  const addresses = report.servers.flatMap(s => s.addresses);
  const profile = sameName(data.result.target, zone) ? data.dnssec.profile : undefined;
  const denial = profile?.denial.nsec3 ? `NSEC3 (${profile.denial.nsec3.iterations} iterations${profile.denial.nsec3.opt_out ? ", opt-out" : ""})` :
    profile?.denial.types.includes("NSEC") ? "NSEC" : null;
  const rdap = data.rdap?.result;
  const expires = rdap?.registry_events.find(e => e.action === "expiration")?.date;
  const issues = health.checks.filter(c => c.status === "fail" || c.status === "warning")
    .sort((a, b) => (a.status === "fail" ? 0 : 1) - (b.status === "fail" ? 0 : 1));
  const count = (s: HealthStatus) => health.counts[s];

  return <div className="summary">
    <section className={`score-card score-${score.level}`} aria-label="Zone health score">
      <div><h3>Zone health score</h3><ScoreBadge score={score} large/></div>
      <div className="score-detail">
        <p>{score.score == null ? "No test reached a pass, warning or failure verdict in this snapshot." :
          <>Scored from {score.pass + score.warning + score.fail} conclusive tests
            {score.coverage != null && <> ({score.coverage}% of the {score.pass + score.warning + score.fail + score.inconclusive} applicable tests)</>}.
            {health.bogus && <> DNSSEC validation is <strong>bogus</strong>, which caps the score at 40.</>}</>}</p>
        <p className="score-formula">Score = {SCORE_FORMULA}. Inconclusive and not-tested cases are excluded.</p>
        <div className="score-counts" role="group" aria-label="Test outcomes">
          {STATUSES.map(s => <button key={s} type="button" className={`filter-chip health-${s}`}
            onClick={() => showTests(HEALTH_LABELS[s])}>{HEALTH_LABELS[s]} <span className="filter-count">{count(s)}</span></button>)}
        </div>
      </div>
    </section>

    <div className="summary-columns">
      <section aria-label="Issues">
        <h3>Issues</h3>
        {issues.length ? <ul className="issues">{issues.slice(0, 8).map(c => <li key={c.id} className={`issue health-${c.status}`}>
          <span className={`badge health-${c.status}`}>{HEALTH_LABELS[c.status]}</span>
          <div><a href={specification(c.id)} target="_blank" rel="noreferrer">{c.id}</a> {c.title}<p>{c.reason}</p></div>
        </li>)}</ul> : <p className="empty">No failed or warning tests in this snapshot.</p>}
        {issues.length > 0 && <button type="button" onClick={() => showTests("Issues")}>
          Show all {issues.length} issue{issues.length === 1 ? "" : "s"} in Tests</button>}
      </section>
      <section aria-label="Test categories">
        <h3>Categories</h3>
        <Grid id="health-categories" headers={["Category", "Score", "Passed", "Warnings", "Failed", "Inconclusive"]} empty="No tests were evaluated."
          rows={health.groups.map(g => [
            <button type="button" className="link" onClick={() => showTests(g.group)}>{g.group}</button>,
            <span className={`score-pill score-${g.level}`} title={g.grade}>{g.score ?? "—"}</span>,
            g.pass, g.warning, g.fail, g.inconclusive])}/>
      </section>
    </div>

    <h3>Zone</h3>
    <dl className="meta summary-facts">
      {fact("Zone", zone)}
      {fact("Parent zone", parent ?? (zone === "." ? "none (root)" : null))}
      {fact("Delegation path", ancestors(zone).join(" → "))}
      {fact("Nameservers", report.hosts.length)}
      {fact("Addresses", `${addresses.filter(a => a.family === "IPv4").length} IPv4 · ${addresses.filter(a => a.family === "IPv6").length} IPv6`)}
      {fact("SOA serial", serials.join(", ") || null)}
      {fact("Median response", report.timing ? `${ms(report.timing.median)} (${ms(report.timing.min)} – ${ms(report.timing.max)})` : null)}
      {fact("DNSSEC", <span className={`badge st-${data.dnssec.status}`}>{data.dnssec.status}</span>)}
      {profile && profile.dnskey.length > 0 && fact("DNSKEY algorithms", [...new Set(profile.dnskey.map(k => alg(k.algorithm)))].join(", "))}
      {profile && fact("DS records", profile.ds.length ? `${profile.ds.length} (${profile.ds.filter(d => d.matches_dnskey).length} matching a DNSKEY)` : "none")}
      {denial && fact("Denial of existence", denial)}
      {fact("Registrar", rdap ? rdap.registrar_name ?? "not reported" : "no RDAP observation")}
      {expires && fact("Registration expires", expires)}
      {rdap && rdap.registry_status.length > 0 && fact("Registry status", rdap.registry_status.join(", "))}
      {fact("Snapshot", `${data.snapshot.completeness} · ${data.snapshot.observed_at}`)}
      {fact("Trace queries", data.result.attempt_count)}
    </dl>

    <h3>Nameservers</h3>
    <Grid id="summary-nameservers" headers={["Nameserver", "Listed by", "IPv4", "IPv6", "Median response", "NSID", "Status"]} empty="No NS listings were observed for this zone."
      rows={report.servers.map(s => [
        <><a className="link" href={nameserverRelationshipHref(s.host,
          {zone, role: s.parent === s.child ? undefined : s.parent ? "parent_ns" : "child_ns"}, data.snapshot.run_id)}>{s.host}</a>
          <NetworkLink entity={{kind: "nameserver", name: s.host}} zone={zone}/></>,
        [s.parent && "parent", s.child && "child"].filter(Boolean).join(", ") || null,
        s.addresses.filter(a => a.family === "IPv4").map(a => a.ip).join(", ") || null,
        s.addresses.filter(a => a.family === "IPv6").map(a => a.ip).join(", ") || null,
        ms(s.timing?.median),
        (ids => ids.length ? <>{ids.map(id => <div key={id}><Nsid hex={id}/></div>)}</> : null)(
          [...new Set(s.addresses.map(a => a.final?.nsid).filter((x): x is string => !!x))]),
        <span className={`chip health h-${s.health}`}>{{ok: "healthy", info: "info", warn: "warning", error: "failed", none: "not checked"}[s.health]}</span>,
      ])}/>
  </div>;
}
