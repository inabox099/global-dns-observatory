import type {RegistrationEvent, RegistrationObservation} from "./api";
import {Grid} from "./ui";

function Events({events, empty}: {events: RegistrationEvent[]; empty: string}) {
  return <Grid id="registration-events" headers={["Event","Date"]} empty={empty} rows={events.map(e => [e.action,e.date])}/>;
}

function Observation({observation}: {observation: RegistrationObservation}) {
  const result = observation.result;
  const list = (items: string[]) => items.length ? items.join(", ") : "Not reported";
  return <section className="registration-result" aria-label="Registration observation">
    <h3>Registration observation</h3>
    <p>Exact lookup: <strong>{result.lookup_subject}</strong> · {observation.source} observation</p>
    <dl className="meta">
      <div><dt>Verdict</dt><dd><span className={`badge rdap-${result.verdict}`}>{result.verdict}</span></dd></div>
      <div><dt>Completeness</dt><dd>{result.completeness}</dd></div>
      <div><dt>Reason</dt><dd>{result.reason}</dd></div>
      <div><dt>Observed at</dt><dd>{observation.observed_at}</dd></div>
      <div><dt>Finished at</dt><dd>{result.finished_at}</dd></div>
      <div><dt>Run ID</dt><dd>{observation.run_id}</dd></div>
    </dl>
    <h4>Registry</h4>
    <dl className="meta">
      <div><dt>Handle</dt><dd>{result.registry_handle ?? "Not reported"}</dd></div>
      <div><dt>Status</dt><dd>{list(result.registry_status)}</dd></div>
      <div><dt>Registered nameservers</dt><dd>{list(result.dns_nameservers)}</dd></div>
    </dl>
    <Events events={result.registry_events} empty="No registry events were reported."/>
    <h4>DNSSEC registration data</h4>
    <p>These are registry-reported values, not live DNSSEC validation or proof of a secure delegation.</p>
    {result.secure_dns ? <>
      <dl className="meta">
        <div><dt>Zone signed</dt><dd>{result.secure_dns.zone_signed === null ? "Not reported" : String(result.secure_dns.zone_signed)}</dd></div>
        <div><dt>Delegation signed</dt><dd>{result.secure_dns.delegation_signed === null ? "Not reported" : String(result.secure_dns.delegation_signed)}</dd></div>
        <div><dt>Maximum signature lifetime (seconds)</dt><dd>{result.secure_dns.max_sig_life ?? "Not reported"}</dd></div>
      </dl>
      <Grid id="registration-ds" headers={["Key tag","Algorithm","Digest type","Digest"]} empty="No DS data was reported."
        rows={result.secure_dns.ds_data.map(d => [d.key_tag,d.algorithm,d.digest_type,<span className="wrap">{d.digest}</span>])}/>
      <Grid id="registration-dnskey" headers={["Flags","Protocol","Algorithm","Public key"]} empty="No DNSKEY data was reported."
        rows={result.secure_dns.key_data.map(d => [d.flags,d.protocol,d.algorithm,<span className="wrap">{d.public_key}</span>])}/>
    </> : <p className="empty">No DNSSEC registration data was reported.</p>}
    <h4>Registrar</h4>
    <dl className="meta">
      <div><dt>Name</dt><dd>{result.registrar_name ?? "Not reported"}</dd></div>
      <div><dt>Handle</dt><dd>{result.registrar_handle ?? "Not reported"}</dd></div>
      <div><dt>IANA registrar ID</dt><dd>{result.registrar_iana_id ?? "Not reported"}</dd></div>
      <div><dt>Status</dt><dd>{list(result.registrar_status)}</dd></div>
    </dl>
    <Events events={result.registrar_events} empty="No registrar events were reported."/>
    <details><summary>HTTP and bootstrap evidence</summary>
      <p>{result.attempt_count} HTTP attempt{result.attempt_count === 1 ? "" : "s"}.
        IANA bootstrap {result.bootstrap_cached ? "reused" : "not reused"}
        {result.bootstrap_fetched_at && <> · fetched {result.bootstrap_fetched_at}</>}
        {result.bootstrap_sha256 && <> · SHA-256 {result.bootstrap_sha256}</>}.</p>
      <Grid id="registration-http" headers={["Stage","HTTP status","Retry-After"]} empty="No HTTP response was recorded."
        rows={result.http_observations.map(o => [o.stage,o.status_code,o.retry_after])}/>
    </details>
  </section>;
}

export function Registration({name,observation}: {name: string; observation?: RegistrationObservation | null}) {
  return <div className="registration">
    <h3>RDAP</h3>
    {name !== "." && <p>RDAP is collected alongside zone discovery for the exact name <strong>{name}</strong>;
      no parent name is guessed. Subdomains may not have their own registration.</p>}
    <p>This tab shows only the RDAP observation collected with the selected DNS snapshot.
      Reading it does not start a lookup.</p>
    {name === "." ? <p className="empty">The DNS root has no domain registration.</p> :
      observation ? <Observation observation={observation}/> :
      <p className="empty">This snapshot has no RDAP observation. Rediscover the zone to collect one.</p>}
  </div>;
}
