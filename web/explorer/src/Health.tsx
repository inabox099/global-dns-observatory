import type {Detail} from "./api";
import {GROUPS, HEALTH_LABELS, SCORE_FORMULA, specification, type HealthCheck, type HealthScore, type HealthStatus} from "./health";
import {Grid} from "./ui";

export const STATUSES: HealthStatus[] = ["fail", "warning", "inconclusive", "pass", "not_tested"];
export interface TestFilter {statuses: HealthStatus[]; group: string | null}
export const DEFAULT_FILTER: TestFilter = {statuses: ["fail", "warning", "inconclusive", "pass"], group: null};

function CheckTable({checks}: {checks: HealthCheck[]}) {
  return <Grid headers={["Related test", "Observation", "Status", "Finding and evidence"]} empty=""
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

export function Tests({data, filter, setFilter}: {data: Detail; filter: TestFilter; setFilter: (f: TestFilter) => void}) {
  const report = data.health;
  if (!report) return <p role="status">Health checks are not available for this snapshot.</p>;
  const inGroup = report.checks.filter(c => !filter.group || c.group === filter.group);
  const shown = inGroup.filter(c => filter.statuses.includes(c.status));
  const groups = GROUPS.filter(g => shown.some(c => c.group === g));
  const toggle = (s: HealthStatus) => setFilter({...filter, statuses: filter.statuses.includes(s) ?
    filter.statuses.filter(x => x !== s) : STATUSES.filter(x => x === s || filter.statuses.includes(x))});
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
    <div className="test-filters" role="group" aria-label="Filter tests">
      <div className="filter-outcomes" role="group" aria-label="Outcome">
        {STATUSES.map(s => <button key={s} type="button" className={`filter-chip health-${s}`} aria-pressed={filter.statuses.includes(s)}
          onClick={() => toggle(s)}>{HEALTH_LABELS[s]} <span className="filter-count">{inGroup.filter(c => c.status === s).length}</span></button>)}
      </div>
      <label className="filter-group">Category
        <select value={filter.group ?? ""} onChange={e => setFilter({...filter, group: e.target.value || null})}>
          <option value="">All categories ({report.checks.length})</option>
          {report.groups.map(g => <option key={g.group} value={g.group}>
            {g.group} ({report.checks.filter(c => c.group === g.group).length})</option>)}
        </select></label>
      <button type="button" onClick={() => setFilter({statuses: [...STATUSES], group: null})}>Show all</button>
    </div>
    <p className="filter-status" role="status">Showing {shown.length} of {report.checks.length} tests.</p>
    {groups.map(group => <section key={group} aria-label={`${group} health checks`}><h4>{group}</h4>
      <CheckTable checks={shown.filter(c => c.group === group)}/></section>)}
    {!shown.length && <p className="empty">No tests match the selected filters.</p>}
  </div>;
}
