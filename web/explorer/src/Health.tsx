import type {Detail} from "./api";
import {GROUPS, HEALTH_LABELS, SCORE_FORMULA, specification, type HealthCheck, type HealthScore, type HealthStatus} from "./health";
import {Grid, matches} from "./ui";

export const STATUSES: HealthStatus[] = ["fail", "warning", "inconclusive", "pass", "not_tested"];

function CheckTable({checks}: {checks: HealthCheck[]}) {
  return <Grid id="health-tests" headers={["Related test", "Observation", "Status", "Finding and evidence"]} empty=""
    rows={checks.map(c => [
      <a href={specification(c.id)} target="_blank" rel="noreferrer">{c.id}</a>,
      c.title,
      <span className={`badge health-${c.status}`}>{HEALTH_LABELS[c.status]}</span>,
      <><p>{c.reason}</p>{c.evidence.length > 0 && <details><summary>Supporting evidence ({c.evidence.length})</summary>
        <ul className="health-evidence">{c.evidence.map(e => <li key={e}>{e}</li>)}</ul></details>}</>,
    ])}/>;
}

export function ScoreBadge({score, large}: {score: HealthScore; large?: boolean}) {
  return <div className={`score score-${score.level}${large ? " score-large" : ""}`} title={`Zone health score = ${SCORE_FORMULA}`}>
    <span className="score-value">{score.score ?? "—"}</span>{score.score != null && <span className="score-max">/100</span>}
    <span className="score-grade">{score.grade}</span>
  </div>;
}

export function Tests({data, query, setQuery}: {data: Detail; query: string; setQuery: (query: string) => void}) {
  const report = data.health;
  if (!report) return <p role="status">Health checks are not available for this snapshot.</p>;
  const q = query.trim().toLowerCase();
  const status = STATUSES.find(s => HEALTH_LABELS[s].toLowerCase() === q);
  const category = GROUPS.find(g => g.toLowerCase() === q);
  const shown = report.checks.filter(c => q === "issues" ? c.status === "fail" || c.status === "warning" :
    status ? c.status === status : category ? c.group === category :
    matches(query, c.id, c.title, c.group, HEALTH_LABELS[c.status], c.reason, ...c.evidence));
  const groups = GROUPS.filter(g => shown.some(c => c.group === g));
  return <div className="zone-health"><div className="tests-head"><h3>Tests</h3><ScoreBadge score={report.score}/></div>
    <p className={`health-overview health-${report.severity}`}>
      <strong>{report.headline}</strong>
    </p>
    <p>Based on this snapshot’s stored evidence and related <a href="https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/README.md" target="_blank" rel="noreferrer">Zonemaster test cases</a>.
      This is not a Zonemaster execution or a full conformance verdict. Opening this tab sends no DNS queries.</p>
    <p>{report.sampled} of {report.endpoints} observed addresses have direct SOA samples. Snapshot: <strong>{data.snapshot.completeness}</strong>.
      {" "}DNSSEC: <strong>{data.dnssec.status}</strong>. Measurements cover only the worker’s network location.</p>
    {data.conformance ? <p className="health-probes">Direct conformance probes: <strong>{data.conformance.endpoints.length}</strong> of {data.conformance.endpoint_count} nameserver
      addresses, {data.conformance.parent_referrals.length} parent server(s); name, PTR and ASN lookups: <strong>{data.conformance.lookups?.status ?? "not run"}</strong>.
      Collected at {data.conformance.observed_at}.</p> :
      data.conformance === undefined && <p className="health-probes">This snapshot predates the direct conformance and DNSSEC profile probes; rediscover the zone to evaluate more checks.</p>}
    <p className="notice">An observed pass covers only the stated evidence, not every nameserver or every part of the linked specification.
      Inconclusive means evidence is missing or incomplete; not tested means the required test was not performed or is not applicable.
      Neither is a failure, and this overview is not an all-clear.</p>
    <label className="test-search">Search tests<input type="search" value={query} placeholder="Test, category, outcome, finding or Issues"
      onChange={e => setQuery(e.target.value)}/></label>
    <p className="filter-status" role="status">Showing {shown.length} of {report.checks.length} tests.</p>
    {groups.map(group => <section key={group} aria-label={`${group} health checks`}><h4>{group}</h4>
      <CheckTable checks={shown.filter(c => c.group === group)}/></section>)}
    {!shown.length && <p className="empty">No tests match your search.</p>}
  </div>;
}
