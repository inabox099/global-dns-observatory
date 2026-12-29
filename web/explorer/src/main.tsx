import {useEffect, useRef, useState} from "react";
import {createRoot} from "react-dom/client";
import {api, message, path, sameName, send, useRead, type Detail, type Entity, type Job, type Kind, type Me, type Snapshot} from "./api";
import {LookupView} from "./Lookup";
import {AccountMenu, InviteView, SignIn} from "./Account";
import {Statistics, ZoneMap} from "./Analytics";
import {ManagedView} from "./Managed";
import {GraphTab, Observations, ServerView, Validation, ZoneServers} from "./Evidence";
import {Tests} from "./Health";
import {Summary} from "./Summary";
import {Registration} from "./Registration";
import {RelationshipNetwork} from "./RelationshipNetwork";
import {NetworkLink, networkOverview} from "./NetworkLink";
import {Grid} from "./ui";
import {relationshipFocus, type RelationshipFocus} from "./relationshipLink";
import "./style.css";

type Selection = Entity & {run_id?: string; stored?: boolean; relationship?: RelationshipFocus};
function selection(): Selection | null {
  const p = new URLSearchParams(location.hash.slice(1)), kind = p.get("kind"), name = p.get("name");
  return (kind === "zone" || kind === "nameserver") && name ? {kind,name,run_id:p.get("run_id") || undefined,
    stored:p.get("stored") === "1", relationship:kind === "nameserver" ? relationshipFocus(p) : undefined} : null;
}
type Page = {view: "managed"; org: string | null} | {view: "invite"; token: string} |
  {view: "lookup"; id: string | null} | {view: "statistics"} |
  {view: "zone-map" | "relationship-network"; params: URLSearchParams} | null;
function page(): Page {
  const p = new URLSearchParams(location.hash.slice(1)), invite = p.get("invite"), view = p.get("view");
  return invite ? {view: "invite", token: invite} : view === "managed" ? {view: "managed", org: p.get("org")} :
    view === "lookup" ? {view: "lookup", id: p.get("id")} : view === "statistics" ? {view} :
    view === "zone-map" || view === "relationship-network" ? {view, params: p} : null;
}
/** `#q=name` opens a stored observation, or discovers the name as a zone and, below an apex, as a nameserver. */
const requested = () => new URLSearchParams(location.hash.slice(1)).get("q")?.trim() || null;
function AddToOrg({me, zone}: {me: Me; zone: string}) {
  const orgs = me.organizations;
  const [org,setOrg] = useState(orgs[0]?.id ?? ""), [state,setState] = useState<{busy?: boolean; ok?: string; error?: string}>({});
  if (!me.user || !orgs.length) return null;
  const target = orgs.find(o => o.id === org) ?? orgs[0];
  async function add() {
    setState({busy: true});
    try {
      await send(`orgs/${encodeURIComponent(target.id)}/zones`,"POST",{zone});
      setState({ok: `Managed in ${target.name}`});
    } catch (e) { setState({error: message(e)}); }
  }
  return <div className="add-to-org">{orgs.length > 1 && <select aria-label="Organization" value={target.id} onChange={e => {setOrg(e.target.value); setState({});}}>
    {orgs.map(o => <option key={o.id} value={o.id}>{o.name}</option>)}</select>}
    {state.ok ? <span role="status"><a href={`#${new URLSearchParams({view:"managed",org:target.id})}`}>{state.ok} →</a></span> :
      <button disabled={state.busy} onClick={() => void add()}>Add to {orgs.length > 1 ? "organization" : target.name}</button>}
    {state.error && <span role="alert">{state.error}</span>}</div>;
}
function go({kind,name,run_id}: Selection, replace = false) {
  const hash = new URLSearchParams({kind,name,...(run_id && {run_id})}).toString();
  if (replace) location.replace(`#${hash}`); else location.hash = hash;
}
function History({snapshot}: {snapshot: Snapshot}) {
  const {kind,name} = snapshot.entity;
  const [pages,setPages] = useState([""]);
  const cursor = pages[pages.length-1];
  const read = useRead<{items: Snapshot[]; next_cursor?: string | null}>(path("history",{kind,name,...(cursor && {cursor})}));
  const next = read?.data?.next_cursor;
  return <><h3>Snapshot history</h3><p>Select a run to inspect its evidence. Dates are as reported by the observatory.</p>
    {read?.error ? <p role="alert">{read.error}</p> : !read?.data ? <p role="status">Loading history…</p> :
      <Grid id="snapshot-history" headers={["Observed at","Completeness","Reason","Run"]} empty="No snapshots are listed."
        rows={read.data.items.map(s => [s.observed_at,s.completeness,s.reason,
          <button className="link" onClick={() => go({kind,name,run_id:s.run_id})}>{s.run_id}{s.run_id === snapshot.run_id && " · viewing"}</button>])}/>}
    {(pages.length > 1 || next) && <nav className="actions" aria-label="Snapshot pages">
      <button disabled={pages.length === 1} onClick={() => setPages(p => p.slice(0,-1))}>Previous page</button>
      <button disabled={!next} onClick={() => next && setPages(p => [...p,next])}>Next page</button></nav>}</>;
}
function SnapshotView({selected,busy,discover,me}: {selected: Selection; busy: boolean; discover: (e: Entity) => void; me?: Me}) {
  const {kind,name,run_id} = selected;
  const read = useRead<Detail>(path(kind === "zone" ? "zones" : "nameservers",{name,...(run_id && {run_id})}));
  const data = read?.data;
  const tabs = kind === "zone" ? ["Summary","Delegation graph","Tests","Nameservers","DNSSEC","RDAP","Evidence","History"] :
    ["Addresses","Timings","Configuration","Zones","Delegation graph","DNSSEC","Evidence","History"];
  const [tab,setTab] = useState(selected.relationship ? "Delegation graph" : tabs[0]);
  const [testQuery,setTestQuery] = useState("");
  const missing = read?.status === 404 && !run_id && !selected.stored && !selected.relationship, started = useRef(false);
  useEffect(() => {
    // A link to a name without stored evidence starts discovery once instead of showing an error.
    if (missing && !started.current) {started.current = true; discover({kind,name});}
  },[missing]);
  function showTests(query: string) {
    setTestQuery(query); setTab("Tests"); document.getElementById(`tab-${tabs.indexOf("Tests")}`)?.scrollIntoView?.({block: "nearest"});
  }
  function activate(i: number) {
    setTab(tabs[i]); document.getElementById(`tab-${i}`)?.focus();
  }
  return <section className="snapshot"><div className="snapshot-head"><div><div className="eyebrow">{kind} / {run_id ? "Pinned snapshot" : "Latest snapshot"}</div><h2>{data?.snapshot.entity.name ?? name}</h2></div>
    <div className="actions">{kind === "zone" && me?.user && data && <AddToOrg me={me} zone={data.snapshot.entity.name}/>}
      <NetworkLink entity={data?.snapshot.entity ?? selected} zone={selected.relationship?.zone} label="Open in network"/>
      {run_id && <button onClick={() => go({kind,name})}>View latest</button>}
      <button disabled={busy} onClick={() => discover({kind,name})}>{data ? "Rediscover" : "Discover now"}</button></div></div>
    {missing ? <p className="empty">No stored observation of {name} as a {kind} yet; discovering it from the root.</p> :
      read?.status === 404 && selected.relationship ? <p className="empty" role="status">No stored nameserver snapshot
        {run_id ? " in this run" : ""} for {name}. {run_id ? "Try View latest or Discover now." : "Use Discover now to collect one."}</p> :
      read?.error ? <p role="alert">Could not load snapshot: {read.error}</p> : !data ? <p role="status">Loading snapshot…</p> : <>
      <dl className="meta"><div><dt>Completeness</dt><dd>{data.snapshot.completeness}</dd></div><div><dt>Observed at</dt><dd>{data.snapshot.observed_at}</dd></div>
        <div><dt>DNSSEC</dt><dd>{data.dnssec.status}</dd></div><div><dt>Run ID</dt><dd>{data.snapshot.run_id}</dd></div></dl>
      <p className="reason">{data.apex && <>Apex: <strong>{data.apex}</strong> · </>}{data.snapshot.reason}</p>
      <div role="tablist" aria-label="Snapshot views">{tabs.map((t,i) => <button key={t} role="tab" id={`tab-${i}`} aria-selected={t === tab}
        tabIndex={t === tab ? 0 : -1} aria-controls="panel" onClick={() => setTab(t)} onKeyDown={e => {
          const next = ({ArrowRight:(i+1)%tabs.length,ArrowLeft:(i+tabs.length-1)%tabs.length,Home:0,End:tabs.length-1} as Record<string,number>)[e.key];
          if (next !== undefined) {e.preventDefault(); activate(next);}
        }}>{t}</button>)}</div>
      <section id="panel" role="tabpanel" aria-labelledby={`tab-${tabs.indexOf(tab)}`} tabIndex={0}>
        {tab === "Delegation graph" ? <GraphTab data={data} focus={selected.relationship} open={e => go({...e,run_id:data.snapshot.run_id})}/> : tab === "DNSSEC" ? <Validation data={data}/> :
          tab === "Summary" ? <Summary data={data} showTests={showTests}/> :
          tab === "Tests" ? <Tests data={data} query={testQuery} setQuery={setTestQuery}/> :
          tab === "RDAP" ? <Registration name={data.snapshot.entity.name} observation={data.rdap}/> :
          tab === "Nameservers" ? <ZoneServers data={data} zone={data.snapshot.entity.name}/> :
          tab === "Evidence" ? <Observations data={data}/> : tab === "History" ? <History snapshot={data.snapshot}/> : <ServerView tab={tab} data={data} open={e => go({...e,run_id:data.snapshot.run_id})}/>}
      </section></>}
  </section>;
}
function App() {
  const [selected,setSelected] = useState(selection);
  const [current,setCurrent] = useState(page), [signingIn,setSigningIn] = useState(false);
  const [meRevision,setMeRevision] = useState(0), [me,setMe] = useState<Me>();
  const meRead = useRead<Me>("auth/me",0,meRevision);
  useEffect(() => { if (meRead?.data) setMe(meRead.data); }, [meRead?.data]);
  const refreshMe = () => setMeRevision(r => r + 1);
  const [query,setQuery] = useState(""), [submitted,setSubmitted] = useState("");
  const [busy,setBusy] = useState(false), [notice,setNotice] = useState(""), [error,setError] = useState("");
  const operation = useRef<AbortController | null>(null);
  useEffect(() => {
    const change = () => {
      operation.current?.abort(); operation.current = null; setBusy(false); setError(""); setNotice("");
      const current = selection(); setSelected(current); setQuery(""); setSubmitted("");
      setCurrent(page()); setSigningIn(false);
      const q = requested();
      if (q) void open(q);
    };
    const q = requested();
    if (q) void open(q);
    window.addEventListener("hashchange",change);
    return () => {window.removeEventListener("hashchange",change); operation.current?.abort();};
  },[]);
  const name = query.trim(), searchUrl = path("search",{q:name});
  const search = useRead<{items: Entity[]}>(name ? searchUrl : null,220);
  function edit() {
    operation.current?.abort(); operation.current = null; setBusy(false); setNotice(""); setError(""); setSubmitted("");
  }
  function show(e: Selection, replace = false) {
    setQuery(""); setSubmitted(""); setNotice(""); setError(""); go(e,replace);
  }
  async function lookup(q: string) {
    if (operation.current) return;
    const controller = new AbortController(), {signal} = controller;
    operation.current = controller; setBusy(true); setError(""); setNotice("");
    try {
      const {items} = await api<{items: Entity[]}>(path("search",{q}),signal);
      const exact = items.filter(e => sameName(e.name,q));
      if (exact.length === 1) {show(exact[0]); return;}
      setSubmitted(q);
      setNotice(exact.length ? "This name is stored as both a zone and a nameserver. Choose one." :
        items.length ? "Choose a stored match, or discover the exact name." : "No stored observation. Choose how to discover it.");
    } catch (e) {
      if (!signal.aborted) setError(message(e));
    } finally {
      if (operation.current === controller) {operation.current = null; setBusy(false);}
    }
  }
  async function run(task: (signal: AbortSignal) => Promise<void>) {
    if (operation.current) return;
    const controller = new AbortController(), {signal} = controller;
    operation.current = controller; setBusy(true); setError(""); setNotice("");
    try {
      await task(signal);
    } catch (e) {
      if (!signal.aborted) {setError(message(e)); setNotice("");}
    } finally {
      if (operation.current === controller) {operation.current = null; setBusy(false);}
    }
  }
  async function track(entity: Entity, signal: AbortSignal): Promise<string> {
    setNotice(`Submitting discovery for ${entity.name}…`);
    let job = await api<Job>("discoveries",signal,entity);
    while (["queued","running"].includes(job.state)) {
      setNotice(`Discovery ${job.state} · ${entity.name} · Job ${job.id}`);
      await new Promise<void>(resolve => setTimeout(resolve,1000));
      signal.throwIfAborted();
      job = await api<Job>(`discoveries/${encodeURIComponent(job.id)}`,signal);
    }
    if (job.state === "failed") throw new Error(`Discovery failed: ${message(job.failure)}`);
    if (!["complete","partial"].includes(job.state) || !job.run_id) throw new Error(`Discovery returned ${job.state} without a published snapshot.`);
    return job.run_id;
  }
  const perform = (entity: Entity) => run(async signal => show({...entity,run_id:await track(entity,signal)}));
  const open = (q: string) => run(async signal => {
    setNotice(`Looking up stored observations of ${q}…`);
    const {items} = await api<{items: Entity[]}>(path("search",{q}),signal);
    const exact = items.filter(e => sameName(e.name,q));
    const stored = exact.find(e => e.kind === "zone") ?? exact[0];
    if (stored) {show(stored,true); return;}
    const zone = await track({kind:"zone",name:q},signal);
    const found = await api<Detail>(path("zones",{name:q,run_id:zone}),signal);
    if (found.apex !== "below_apex") {show({kind:"zone",name:q,run_id:zone},true); return;}
    setNotice(`${q} is not a zone apex; discovering it as a nameserver…`);
    show({kind:"nameserver",name:q,run_id:await track({kind:"nameserver",name:q},signal)},true);
  });
  const matches = search?.data?.items;
  const signedIn = () => {setSigningIn(false); refreshMe();};
  const lookupPage = current?.view === "lookup";
  const statisticsPage = current?.view === "statistics", mapPage = current?.view === "zone-map";
  const networkPage = current?.view === "relationship-network";
  return <><header><div className="mast"><a className="home" href="#"><span className="mark" aria-hidden="true">◎</span> DNS Observatory <span className="divider">/</span><span className="section-name">{lookupPage ? "DNS lookup" : "Explorer"}</span></a>
    <nav className="sections" aria-label="Sections"><a href="#" aria-current={!lookupPage && !current ? "page" : undefined}>Explorer</a>
      <a href="#view=statistics" aria-current={statisticsPage ? "page" : undefined}>Statistics</a>
      <a href="#view=zone-map" aria-current={mapPage ? "page" : undefined}>Zone Map</a>
      <a href={networkOverview} aria-current={networkPage ? "page" : undefined}>Relationship Network</a>
      <a href="#view=lookup" aria-current={lookupPage ? "page" : undefined}>DNS lookup</a></nav>
    <AccountMenu me={me} managed={current?.view === "managed"} signIn={() => setSigningIn(true)} signedOut={() => {refreshMe(); if (current?.view === "managed") location.hash = "";}}/></div></header>
    <main>{signingIn && !me?.user && (lookupPage || statisticsPage || mapPage || networkPage) ? <section className="snapshot"><SignIn onDone={signedIn}/><button onClick={() => setSigningIn(false)}>Cancel</button></section> :
      lookupPage ? <LookupView id={current.id}/> : statisticsPage ? <Statistics/> : mapPage ? <ZoneMap params={current.params}/> :
      networkPage ? <RelationshipNetwork params={current.params}/> :
      <><div className="eyebrow">Public observations</div><h1>DNS explorer</h1>
      <p className="intro">Follow a delegation, inspect a nameserver, or revisit an earlier observation.</p>
      <section className="searchbox"><form role="search" onSubmit={e => {e.preventDefault(); if(name) void lookup(name);}}>
        <label className="query">DNS name<input type="search" value={query} required maxLength={255} spellCheck={false} autoComplete="off" placeholder="example.org. or ns1.example.org."
          onChange={e => {edit(); setQuery(e.target.value);}}/></label><button className="primary" disabled={!name || busy}>Search</button>
      </form><p className="hint">Typing searches stored zones and nameservers. Submit an unknown name to discover it from the root as a zone or a nameserver.</p>
        {name && <div className="suggestions">{search?.error ? <p role="alert">Search unavailable: {search.error}</p> : !matches ? <p role="status">Searching…</p> : <>
          <small>{matches.length ? "Stored matches" : "No stored matches"}</small>
          {matches.map(e => <button key={`${e.kind}:${e.name}`} onClick={() => {edit(); show(e);}}>{e.name} <small>{e.kind}</small></button>)}
          {(submitted === name || !!matches.length) && (["zone","nameserver"] as Kind[]).filter(k => !matches.some(e => e.kind === k && sameName(e.name,name))).map(k =>
            <button key={k} disabled={busy} onClick={() => void perform({kind:k,name})}>Discover {name} as {k}</button>)}</>}</div>}
      </section>
      {notice && <p className="notice" role="status">{notice}</p>}{error && <p className="alert" role="alert">{error}</p>}
      {signingIn && !me?.user ? <section className="snapshot"><SignIn onDone={signedIn}/><button onClick={() => setSigningIn(false)}>Cancel</button></section> :
        current?.view === "invite" ? <InviteView token={current.token} me={me} refresh={refreshMe}/> :
        current?.view === "managed" ? (!me ? <p role="status">Loading account…</p> : me.user ? <ManagedView me={me} orgId={current.org} refreshMe={refreshMe}/> :
          <section className="snapshot"><SignIn onDone={signedIn}/></section>) :
        selected ? <SnapshotView key={JSON.stringify(selected)} selected={selected} busy={busy} discover={e => void perform(e)} me={me}/> :
        <section className="welcome"><span className="eyebrow">Observation guide</span><h2>Start with a DNS name</h2>
          <div className="guides"><div><h3>01 / Zones</h3><p>Inspect recorded referrals, parent and child NS listings, glue, and validation checks.</p></div>
          <div><h3>02 / Nameservers</h3><p>Resolve a hostname directly, even when it does not appear in a zone’s NS listings.</p></div>
          <div><h3>03 / Snapshots</h3><p>Rediscover to collect a fresh observation, or open a previous run from history.</p></div></div>
          <p className="hint">Need raw answers? Use <a href="#view=lookup">DNS lookup</a> to query resolvers or nameservers directly, in bulk.</p></section>}
    </>}</main></>;
}
createRoot(document.getElementById("root")!).render(<App/>);
