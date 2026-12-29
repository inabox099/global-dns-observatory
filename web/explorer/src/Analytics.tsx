import {useRef, useState} from "react";
import {path, useRead, type Kind} from "./api";
import {NetworkLink} from "./NetworkLink";
import {nameserverRelationshipHref} from "./relationshipLink";
import {Grid} from "./ui";
import {ZoneGraph} from "./ZoneGraph";
import {coverage, detail, dnssec, freshness as freshnessStates, health as healthStates, ipv6, nodeStatus, number,
  overlays, share, stateLabels, subtreeCounts, subtreeText, type Graph, type ListingEvidence, type Overlay, type Rank,
  type StateRank, type SummaryData, type ZoneRelationships} from "./analyticsModel";

const freshnessLine = (value: string | null) =>
  value && <p className="hint">Newest evidence: <time dateTime={value}>{new Date(value).toLocaleString()}</time></p>;

function Ranking({id, title, rows, kind, heading}: {id: string; title: string; rows: Rank[]; kind: Kind; heading: string}) {
  return <section className="snapshot analytics-ranking"><h2>{title}</h2>
    <Grid id={id} headers={[kind === "zone" ? "Zone" : "Nameserver", heading]} empty="No matching observations."
      rows={rows.map(({name, count}) => [<a href={detail(kind, name)}>{name}</a>, number(count)])}/>
  </section>;
}

function DnssecRanking({rows}: {rows: StateRank[]}) {
  return <section className="snapshot analytics-ranking"><h2>DNSSEC failures</h2>
    <Grid id="analytics-dnssec-failures" headers={["Zone", "Status", "Descendants"]} empty="No bogus or indeterminate zones."
      rows={rows.map(({name, state, count}) => [
        <a href={detail("zone", name)}>{name}</a>, dnssec[state], number(count),
      ])}/>
  </section>;
}

export function Statistics() {
  const read = useRead<SummaryData>("analytics/summary"), data = read?.data;
  const validated = data ? data.zones - data.dnssec.not_validated : 0;
  const ipv6Known = data ? data.zones - data.ipv6.unknown : 0;
  const scored = data ? data.zones - data.health.unknown : 0;
  const freshnessKnown = data ? data.zones - data.freshness.unknown : 0;
  return <><div className="eyebrow">Public observations</div><h1>Statistics</h1>
    <p className="intro">Coverage and rankings across all public DNS zones observed by this observatory, not the entire DNS.</p>
    {read?.error ? <p role="alert">Statistics unavailable: {read.error}</p> : !data ? <p role="status">Loading statistics…</p> : <>
      {freshnessLine(data.observed_at)}
      <div className="analytics-grid" aria-label="Inventory totals">
        {([["Observed zones", data.zones], ["Observed delegations", data.delegations], ["Listed nameservers", data.nameservers]] as const)
          .map(([label, count]) => <section className="snapshot" key={label}><h2>{number(count)}</h2><p>{label}</p></section>)}
      </div>
      {!data.zones && <p>No public zones have been observed yet.</p>}
      <div className="analytics-grid">
        <section className="snapshot"><h2>DNSSEC coverage</h2>
          <p>{number(validated)} / {number(data.zones)} zones have a validator result ({share(validated, data.zones)}).
            Secure among those zones: {share(data.dnssec.secure, validated)}.</p>
          <ul>{Object.entries(dnssec).map(([key, label]) =>
            <li key={key}>{label}: {number(data.dnssec[key as keyof typeof dnssec])}</li>)}</ul>
        </section>
        <section className="snapshot"><h2>IPv6 availability</h2>
          <p>{number(ipv6Known)} / {number(data.zones)} zones have conclusive evidence ({share(ipv6Known, data.zones)}).
            Terminal AAAA among those zones: {share(data.ipv6.present, ipv6Known)}.</p>
          <ul>{Object.entries(ipv6).map(([key, label]) =>
            <li key={key}>{label}: {number(data.ipv6[key as keyof typeof ipv6])}</li>)}</ul>
          <p className="hint">Counts at least one listed nameserver resolving to a final AAAA address. Glue and probe reachability do not count.</p>
        </section>
        <section className="snapshot"><h2>Health coverage</h2>
          <p>{number(scored)} / {number(data.zones)} zones have a current health score ({share(scored, data.zones)}).
            Good or fair among scored zones: {share(data.health.good + data.health.fair, scored)}.</p>
          <ul>{Object.entries(healthStates).map(([key, label]) =>
            <li key={key}>{label}: {number(data.health[key as keyof typeof healthStates])}</li>)}</ul>
          <p className="hint">Uses the latest stored score from the current checker version. Unscored zones are unknown.</p>
        </section>
        <section className="snapshot"><h2>Evidence freshness</h2>
          <p>{number(freshnessKnown)} / {number(data.zones)} zones have timestamped evidence ({share(freshnessKnown, data.zones)}).
            Under 7 days old: {share(data.freshness.fresh + data.freshness.recent, freshnessKnown)}.</p>
          <ul>{Object.entries(freshnessStates).map(([key, label]) =>
            <li key={key}>{label}: {number(data.freshness[key as keyof typeof freshnessStates])}</li>)}</ul>
        </section>
      </div>
      <div className="analytics-grid">
        <Ranking id="analytics-descendants" title="Largest subtrees" rows={data.descendants} kind="zone" heading="Descendants"/>
        <Ranking id="analytics-children" title="Most direct child zones" rows={data.children} kind="zone" heading="Direct children"/>
        <Ranking id="analytics-nameservers" title="Most-used nameservers" rows={data.nameserver_zones} kind="nameserver" heading="Zones listing it"/>
        <Ranking id="analytics-single-ns" title="Single-nameserver zones" rows={data.single_ns} kind="zone" heading="Descendants"/>
        <DnssecRanking rows={data.dnssec_failures}/>
      </div>
    </>}</>;
}

function listingText(evidence: ListingEvidence | null) {
    if (!evidence) return "Not observed";
    return <>{evidence.complete ? "Complete" : "Partial"} listing · {evidence.source === "explorer" ? "Explorer" : "Inventory"} ·{" "}
      <time dateTime={evidence.observed_at}>{new Date(evidence.observed_at).toLocaleString()}</time></>;
}

function MapRelationships({zone}: {zone: string}) {
    const [offset, setOffset] = useState(0);
    const read = useRead<ZoneRelationships>(path("analytics/relationships", {zone, offset: String(offset)}));
    const data = read?.data, root = zone === ".";
    const nextOffset = data?.next_offset ?? null;
    const listed = (present: boolean, evidence: ListingEvidence | null) =>
      present ? "Listed" : evidence?.complete ? "Not listed" : "Not observed";
    return <div className="analytics-selection">
      <h3>Recorded relationships</h3>
      <p className="hint">These are stored NS listings, not proof that a server answers authoritatively.</p>
      {read?.error ? <p role="alert">Could not load relationships: {read.error}</p> :
        !data ? <p role="status">Loading relationships…</p> : <>
          <dl className="meta">
            <div><dt>Delegating parent</dt><dd>{root ? "None (DNS root)" : data.parent_zone ?? "No referral recorded"}</dd></div>
            <div><dt>Parent NS evidence</dt><dd>{root ? "Not applicable" : listingText(data.parent)}</dd></div>
            <div><dt>Child-apex NS evidence</dt><dd>{listingText(data.child)}</dd></div>
          </dl>
          {data.total_nameservers > 0 && <p className="hint" role="status">Showing {number(offset + 1)}–{number(offset + data.nameservers.length)}
            {" of "}{number(data.total_nameservers)} listed nameservers.</p>}
          <Grid id="analytics-map-relationships" headers={["Nameserver", "Parent lists", "Child apex lists"]}
            empty="No nameserver relationships were recorded for this zone."
            rows={data.nameservers.map(row => [
              <><a href={nameserverRelationshipHref(row.name, {zone,
                role: row.parent_lists === row.child_lists ? undefined : row.parent_lists ? "parent_ns" : "child_ns"})}>{row.name}</a>
                <NetworkLink entity={{kind: "nameserver", name: row.name}} zone={zone}/></>,
              root ? "Not applicable" : listed(row.parent_lists, data.parent),
              listed(row.child_lists, data.child),
            ])}/>
        </>}
      {(offset > 0 || nextOffset !== null) && <nav className="actions" aria-label="Nameserver relationship pages">
        {offset > 0 && <button type="button" onClick={() => setOffset(0)}>First page</button>}
        {nextOffset !== null && <button type="button" onClick={() => setOffset(nextOffset)}>Next page</button>}
      </nav>}
    </div>;
}

export function ZoneMap({params}: {params: URLSearchParams}) {
  const depth = params.get("depth") ?? "3", branch = params.get("branch"), offset = params.get("child_offset") ?? "0";
  const overlayParam = params.get("overlay");
  const overlay: Overlay = overlayParam === "dnssec" || overlayParam === "ipv6" ||
    overlayParam === "health" || overlayParam === "freshness" ? overlayParam : "delegations";
  const url = path("analytics/graph", {depth, ...(branch ? {branch, child_offset: offset} : {})});
  const read = useRead<Graph>(url), graph = read?.data;
  const [picked, setPicked] = useState("");
  const [focus, setFocus] = useState("");
  const selectionPanel = useRef<HTMLElement>(null);
  const focusedBranch = graph?.branch ?? branch;
  const selected = graph?.nodes.find(node => node.name === picked) ?? graph?.nodes.find(node => node.name === (focusedBranch ?? "."));
  const href = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    Object.entries(changes).forEach(([key, value]) => value === null ? next.delete(key) : next.set(key, value));
    return `#${next}`;
  };
  const legend = stateLabels(overlay);
  return <><div className="eyebrow">Public observations</div><h1>Zone Map</h1>
    <p className="intro">Explore observed zone delegations. Thicker edges mean more descendants below the child zone;
      hidden zones still count. Select a zone to see its recorded nameserver relationships below the map.</p>
    <div className="actions analytics-actions">
      <nav className="sections" aria-label="Map overlays">{Object.entries(overlays).map(([key, title]) =>
        <a key={key} href={href({overlay: key})} aria-current={overlay === key ? "true" : undefined}>{title}</a>)}</nav>
      <label>Maximum DNS labels <select value={depth} onChange={e => {
        location.hash = href({depth: e.target.value, branch: null, child_offset: null});
      }}>{Array.from({length: 12}, (_, i) => <option key={i + 1}>{i + 1}</option>)}</select></label>
      {branch && <a href={href({branch: null, child_offset: null})}>All branches</a>}
      {selected && <button type="button" aria-controls="zone-map-selection"
        onClick={() => selectionPanel.current?.focus()}>View selected zone relationships</button>}
    </div>
    <form className="analytics-actions" onSubmit={e => {
      e.preventDefault();
      if (focus.trim()) {
        setPicked("");
        location.hash = href({branch: focus.trim(), child_offset: null});
      }
    }}>
      <label>Find a branch<input type="search" value={focus} maxLength={255} required
        onChange={e => setFocus(e.target.value)} placeholder="example.org."/></label>
      <button disabled={!focus.trim()}>Open branch</button>
    </form>
    {overlay !== "delegations" && <ul className="analytics-legend" aria-label={`${overlays[overlay]} legend`}>
      {Object.entries(legend).map(([key, label]) => <li key={key}><span data-status={key}/>{label}</li>)}
    </ul>}
    {read?.error ? <p role="alert">Zone Map unavailable: {read.error} <a href="#view=zone-map">Reset map</a></p> :
      !graph ? <p role="status">Loading Zone Map…</p> : <>
      {freshnessLine(graph.observed_at)}
      {!graph.nodes.some(node => node.observed) && <p>No observed zones at this label limit.</p>}
      <p className="hint">{number(graph.nodes.length)} shown · {number(graph.omitted_by_depth)} beyond label limit ·{" "}
        {number(graph.omitted_by_budget)} outside this view’s node budget{focusedBranch && ` · Branch ${focusedBranch}`}.
        Drag the map or focus it and use the arrow keys to pan.</p>
      {branch && (offset !== "0" || graph.next_child_offset !== null) && <nav className="actions" aria-label="Branch pages">
        {offset !== "0" && <a href={href({child_offset: null})}>First child page</a>}
        {graph.next_child_offset !== null && <a href={href({child_offset: String(graph.next_child_offset)})}>Next child page</a>}
      </nav>}
      <ZoneGraph key={url} graph={graph} overlay={overlay} selected={selected?.name ?? ""} select={setPicked}/>
      {selected && <section className="snapshot analytics-selection" id="zone-map-selection" ref={selectionPanel}
        aria-label="Selected zone" tabIndex={-1}>
        <h2>{selected.name}</h2>
        <p>{number(selected.descendants)} descendants · {number(selected.children)} direct children ·
          DNSSEC: {dnssec[selected.dnssec]} · IPv6: {ipv6[selected.ipv6]} · Health: {healthStates[selected.health]} ·
          Freshness: {freshnessStates[selected.freshness]}</p>
        <p>{number(selected.hidden_children)} direct children outside this view · {number(selected.depth_hidden_children)} beyond label limit.</p>
        {overlay !== "delegations" && <p className="hint">Subtree {overlays[overlay].toLowerCase()} counts: {subtreeText(selected, overlay)}.
          Good-state share: {share(coverage(subtreeCounts(selected, overlay), overlay).good,
            coverage(subtreeCounts(selected, overlay), overlay).known)}.</p>}
        <div className="actions">{selected.observed && <a href={detail("zone", selected.name)}>Open stored zone detail</a>}
          <NetworkLink entity={{kind: "zone", name: selected.name}} label="Open in network"/>
          {selected.children > selected.depth_hidden_children && selected.name !== focusedBranch &&
            <a href={href({branch: selected.name, child_offset: null})} onClick={() => setPicked("")}>Focus this branch</a>}</div>
        <MapRelationships key={selected.name} zone={selected.name}/>
      </section>}
      <details className="snapshot analytics-selection"><summary>Visible zones and edge weights</summary>
        <Grid id="analytics-map-nodes" headers={["Zone", "Status", "Observed parent", "Edge weight", "Direct children", "Subtree state counts"]}
          empty="No visible zones."
          rows={graph.nodes.map(node => {
            const edge = graph.edges.find(edge => edge.child === node.name);
            const status = nodeStatus(node, overlay);
            return [<button className="link" data-status={status} aria-pressed={selected?.name === node.name}
                onClick={() => setPicked(node.name)}>{node.name}</button>,
              overlay === "delegations" ? node.observed ? "Observed" : "Parent-only" : legend[status],
              edge?.parent ?? "—", edge ? number(edge.weight) : "—", number(node.children),
              overlay === "delegations" ? "—" : subtreeText(node, overlay)];
          })}/>
      </details>
    </>}</>;
}
