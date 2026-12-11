import {useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode} from "react";
import {api, message, send, type ImportAction, type ImportPreview, type Job, type ManagedZone, type Me, type NsDiscovery,
  type NsGroup, type OrgDetail,
  type OrgSummary, type Role} from "./api";
import {ms} from "./analysis";
import {SCORE_FORMULA} from "./health";
import {PasswordForm} from "./Account";
import {Grid, matches, SidePanel, TableFrame} from "./ui";

/** Re-reads on every revision while keeping the previous data on screen, so polling never blanks the table. */
function useLive<T>(url: string, revision: number) {
  const [state, setState] = useState<{url: string; data?: T; error?: string}>();
  useEffect(() => {
    const controller = new AbortController();
    api<T>(url, controller.signal).then(data => setState({url, data}), e => {
      if (!controller.signal.aborted) setState(s => ({url, data: s?.url === url ? s.data : undefined, error: message(e)}));
    });
    return () => controller.abort();
  }, [url, revision]);
  return state?.url === url ? state : undefined;
}

const orgPath = (org: string, rest: string) => `orgs/${encodeURIComponent(org)}/${rest}`;
const day = (iso: string | null | undefined) => iso ? iso.slice(0, 10) : null;
const when = (iso: string | null | undefined) => iso ? iso.replace("T", " ").slice(0, 16) + " UTC" : null;
const splitTags = (text: string) => text.split(/[;,]/).map(t => t.trim()).filter(Boolean);
const openZone = (zone: string) => { location.hash = new URLSearchParams({kind: "zone", name: zone}).toString(); };

function Status({ok, error}: {ok?: string; error?: string}) {
  return <>{ok && <p className="notice" role="status">{ok}</p>}{error && <p className="alert" role="alert">{error}</p>}</>;
}
function useAction() {
  const [state, setState] = useState<{busy?: boolean; ok?: string; error?: string}>({});
  const running = useRef(false);
  async function run(work: () => Promise<string | void>) {
    if (running.current) return false;
    running.current = true;
    setState({busy: true});
    try { const ok = await work(); setState({ok: ok || undefined}); return true; }
    catch (e) { setState({error: message(e)}); return false; }
    finally { running.current = false; }
  }
  return {...state, run, clear: () => setState({})};
}

export function ManagedView({me, orgId, refreshMe}: {me: Me; orgId: string | null; refreshMe: () => void}) {
  const orgs = me.organizations, org = orgs.find(o => o.id === orgId) ?? orgs[0];
  const tabs = ["Zones", "Nameserver groups", "Import CSV", "Members"];
  const [tab, setTab] = useState(tabs[0]), [notice, setNotice] = useState("");
  const select = (id: string) => { location.hash = new URLSearchParams({view: "managed", org: id}).toString(); };
  return <section className="snapshot managed">
    <div className="snapshot-head"><div><div className="eyebrow">Managed zones</div><h2>{org?.name ?? "Create an organization"}</h2></div>
      <div className="actions">{orgs.length > 1 && <label>Organization<select value={org?.id} onChange={e => select(e.target.value)}>
        {orgs.map(o => <option key={o.id} value={o.id}>{o.name} ({o.zone_count})</option>)}</select></label>}
        <NewOrg key={`${org?.id ?? "new"}-${tab}`} onCreated={id => {setNotice("Organization created."); refreshMe(); select(id);}}/></div></div>
    <Status ok={notice}/>
    {!org ? <p>Organizations group the zones you want to watch. Members of an organization share its zone list,
      nameserver groups and exports. Create one to get started, or open an invitation link from an owner.</p> : <>
      <div role="tablist" aria-label="Managed zone views">{tabs.map(t => <button key={t} role="tab" aria-selected={t === tab}
        aria-controls="managed-panel" onClick={() => setTab(t)}>{t}</button>)}</div>
      <section id="managed-panel" role="tabpanel" aria-label={tab}>
        {tab === "Zones" ? <ZonesTab key={org.id} org={org} refreshMe={refreshMe}/> :
          tab === "Nameserver groups" ? <GroupsTab key={org.id} org={org}/> :
          tab === "Import CSV" ? <ImportTab key={org.id} org={org} refreshMe={refreshMe}/> :
          <MembersTab key={org.id} org={org} me={me} refreshMe={refreshMe}/>}
      </section></>}
  </section>;
}

function NewOrg({onCreated}: {onCreated: (id: string) => void}) {
  const [open, setOpen] = useState(false), [name, setName] = useState("");
  const action = useAction();
  return <><button onClick={() => {action.clear(); setName(""); setOpen(true);}}>New organization</button>
    <Status ok={action.ok}/>{open && <SidePanel title="New organization" busy={action.busy} close={() => setOpen(false)}>
      <form aria-label="New organization" onSubmit={e => {
    e.preventDefault();
    void action.run(async () => { const o = await send<OrgSummary>("orgs", "POST", {name}); setOpen(false); onCreated(o.id); });
  }}><label>Organization name<input required maxLength={100} value={name} onChange={e => setName(e.target.value)}/></label>
    <button className="primary" disabled={action.busy}>Create organization</button>
    <button type="button" disabled={action.busy} onClick={() => setOpen(false)}>Cancel</button>
    <Status error={action.error}/></form></SidePanel>}</>;
}

type SortKey = "zone" | "score" | "issues" | "dnssec" | "ns" | "serial" | "median" | "registrar" | "expires" | "observed" | "group";
const SORTS: Record<SortKey, (z: ManagedZone) => string | number | null> = {
  zone: z => z.zone, score: z => z.health?.score ?? null, issues: z => z.health ? z.health.fail * 1000 + z.health.warning : null,
  dnssec: z => z.facts?.dnssec_status ?? null, ns: z => z.facts?.ns_count ?? null, serial: z => z.facts?.soa_serials[0] ?? null,
  median: z => z.facts?.median_ms ?? null, registrar: z => z.facts?.registrar?.toLowerCase() ?? null,
  expires: z => z.facts?.expires_at ?? null, observed: z => z.observed_at, group: z => z.conformance?.score ?? null,
};
const HEADERS: [SortKey | null, string][] = [["zone", "Zone"], ["score", "Health"], ["issues", "Failed / warnings"], ["dnssec", "DNSSEC"],
  ["ns", "NS"], ["serial", "SOA serial"], ["median", "Median response"], ["registrar", "Registrar"], ["expires", "Expires"],
  ["observed", "Last discovery"], ["group", "NS group"], [null, "Tags / notes"], [null, "Actions"]];

function ZonesTab({org, refreshMe}: {org: OrgSummary; refreshMe: () => void}) {
  const [revision, setRevision] = useState(0);
  const read = useLive<{items: ManagedZone[]; managed_interval_hours: number}>(orgPath(org.id, "zones"), revision);
  const groups = useLive<{items: NsGroup[]}>(orgPath(org.id, "ns-groups"), revision)?.data?.items ?? [];
  const zones = read?.data?.items;
  const [text, setText] = useState("");
  const [sort, setSort] = useState<{key: SortKey; dir: 1 | -1}>({key: "zone", dir: 1});
  const [editing, setEditing] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const action = useAction();
  const reload = () => setRevision(r => r + 1);
  const pending = zones?.some(z => z.pending);
  useEffect(() => {
    if (!pending) return;
    const timer = setTimeout(reload, 8000);
    return () => clearTimeout(timer);
  }, [pending, revision]);
  const shown = useMemo(() => {
    const value = SORTS[sort.key];
    return (zones ?? []).filter(z => matches(text, z.zone, ...z.tags, z.notes, z.facts?.registrar, z.ns_group?.name,
      z.health?.grade, z.health?.level, z.facts?.dnssec_status, z.conformance?.status, z.conformance?.reason,
      z.pending ? "discovering queued" : "", z.health ? "" : "not scored not observed")).sort((a, b) => {
      const x = value(a), y = value(b);
      if (x === y) return a.zone.localeCompare(b.zone);
      if (x === null) return 1;
      if (y === null) return -1;
      return (x < y ? -1 : 1) * sort.dir;
    });
  }, [zones, text, sort]);
  async function rediscover(zone: string) {
    await action.run(async () => {
      await api("discoveries", new AbortController().signal, {kind: "zone", name: zone}); reload();
      return `Discovery submitted for ${zone}.`;
    });
  }
  async function remove(zone: string) {
    if (!confirm(`Stop managing ${zone} in ${org.name}? Observations stay public.`)) return;
    await action.run(async () => { await send(orgPath(org.id, `zones/${encodeURIComponent(zone)}`), "DELETE"); reload(); refreshMe(); });
  }
  const scores = (zones ?? []).map(z => z.health?.score).filter((s): s is number => s != null);
  const drifting = (zones ?? []).filter(z => z.conformance?.status === "drift").length;
  return <>
    <dl className="meta managed-stats"><div><dt>Zones</dt><dd>{zones?.length ?? "…"}</dd></div>
      <div><dt>Average health</dt><dd>{scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : "—"}</dd></div>
      <div><dt>Unhealthy</dt><dd>{(zones ?? []).filter(z => z.health?.level === "bad").length}</dd></div>
      <div><dt>NS drift</dt><dd>{drifting}</dd></div>
      <div><dt>Discovering</dt><dd>{(zones ?? []).filter(z => z.pending).length}</dd></div>
      <div><dt>Rediscovery</dt><dd>every {read?.data?.managed_interval_hours ?? "…"} h</dd></div></dl>
    <AddZone org={org} groups={groups} added={() => {reload(); refreshMe();}}/>
    <div className="table-tools">
      <label className="query">Search zones<input type="search" value={text} placeholder="Zone, tag, note, registrar, group or status" onChange={e => setText(e.target.value)}/></label>
      <a className="button" href={`/api/v1/${orgPath(org.id, "zones.csv")}`} download>Export CSV</a>
      <button onClick={reload}>Refresh</button>
    </div>
    {!!zones?.length && <BulkDiscover org={org} zones={zones} shown={shown} groups={groups} queued={reload}/>}
    <Status ok={action.ok || notice} error={action.error ?? read?.error}/>
    {!zones ? <p role="status">Loading managed zones…</p> : !zones.length ? <p className="empty">No zones yet. Choose Add zone or import a CSV file.</p> : <>
      <p className="filter-status" role="status">Showing {shown.length} of {zones.length} zones.{pending && " Discoveries are pending; the table refreshes automatically."}</p>
      <TableFrame id="managed-zones" headers={HEADERS.map(([, label]) => label)}><table className="managed-table"><thead><tr>{HEADERS.map(([key, label]) =>
        <th key={label} scope="col" aria-sort={key && sort.key === key ? (sort.dir === 1 ? "ascending" : "descending") : undefined}>
          {key ? <button className="sort" onClick={() => setSort(s => ({key, dir: s.key === key ? (-s.dir as 1 | -1) : 1}))}>
            {label}{sort.key === key ? (sort.dir === 1 ? " ▲" : " ▼") : ""}</button> : label}</th>)}</tr></thead>
        <tbody>{shown.map(z => <ZoneRow key={z.zone} z={z} edit={() => setEditing(z.zone)} rediscover={() => void rediscover(z.zone)}
          remove={() => void remove(z.zone)} busy={!!action.busy}/>)}</tbody></table></TableFrame>
      {!shown.length && <p className="empty">No zones match your search.</p>}</>}
    {editing && zones?.find(z => z.zone === editing) && <EditZone key={editing} org={org} zone={zones.find(z => z.zone === editing)!}
      groups={groups} done={saved => {setEditing(null); if (saved) {setNotice("Zone updated."); reload();}}}/>}
    <p className="hint">Health score = {SCORE_FORMULA}, capped at 40 when DNSSEC validation is bogus. NS group scores compare the
      apex NS set, addresses, DS presence and SOA names with the assigned group (100 = exact match).</p>
  </>;
}

type BulkScope = "org" | "tag" | "group" | "zones";
interface BulkOutcome {matched: number; queued: number; pending: number; recent: number; recent_minutes: number}
/** Queues background rediscovery for a selection of the organization's zones without using the public discovery limit. */
function BulkDiscover({org, zones, shown, groups, queued}: {org: OrgSummary; zones: ManagedZone[]; shown: ManagedZone[];
  groups: NsGroup[]; queued: () => void}) {
  const [scope, setScope] = useState<BulkScope>("org"), [tag, setTag] = useState(""), [group, setGroup] = useState("");
  const action = useAction();
  const tags = useMemo(() => [...new Set(zones.flatMap(z => z.tags))].sort(), [zones]);
  const usedGroups = groups.filter(g => zones.some(z => z.ns_group?.id === g.id));
  const selectedTag = tag || tags[0] || "", selectedGroup = group || usedGroups[0]?.id || "";
  const count = scope === "org" ? zones.length : scope === "zones" ? shown.length :
    scope === "tag" ? zones.filter(z => z.tags.includes(selectedTag)).length :
    zones.filter(z => z.ns_group?.id === selectedGroup).length;
  function submit(e: FormEvent) {
    e.preventDefault();
    const body = scope === "tag" ? {scope, tag: selectedTag} : scope === "group" ? {scope, ns_group_id: selectedGroup} :
      scope === "zones" ? {scope, zones: shown.map(z => z.zone)} : {scope};
    void action.run(async () => {
      const r = await send<BulkOutcome>(orgPath(org.id, "discoveries"), "POST", body);
      queued();
      return `${r.queued} of ${r.matched} zone(s) queued for discovery` +
        (r.pending ? `; ${r.pending} already in progress` : "") +
        (r.recent ? `; ${r.recent} skipped (discovered within ${r.recent_minutes} min)` : "") + ".";
    });
  }
  return <form className="bulk-discover" aria-label="Bulk discovery" onSubmit={submit}>
    <label>Bulk discovery<select aria-label="Bulk discovery scope" value={scope} onChange={e => {setScope(e.target.value as BulkScope); action.clear();}}>
      <option value="org">All zones in {org.name}</option>
      <option value="tag" disabled={!tags.length}>By tag</option>
      <option value="group" disabled={!usedGroups.length}>By nameserver group</option>
      <option value="zones">Filtered rows</option></select></label>
    {scope === "tag" && <label>Tag<select aria-label="Bulk discovery tag" value={selectedTag} onChange={e => setTag(e.target.value)}>
      {tags.map(t => <option key={t}>{t}</option>)}</select></label>}
    {scope === "group" && <label>Group<select aria-label="Bulk discovery group" value={selectedGroup} onChange={e => setGroup(e.target.value)}>
      {usedGroups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}</select></label>}
    <button className="primary" disabled={action.busy || !count}>{action.busy ? "Queuing…" : `Discover ${count} zone${count === 1 ? "" : "s"}`}</button>
    <small>Runs in the background queue behind interactive discoveries and does not count toward the public limit. Zones
      already in progress or discovered in the last few minutes are skipped.</small>
    <Status ok={action.ok} error={action.error}/>
  </form>;
}

function ZoneRow({z, edit, rediscover, remove, busy}: {z: ManagedZone; edit: () => void; rediscover: () => void; remove: () => void; busy: boolean}) {
  const h = z.health, f = z.facts, c = z.conformance;
  const cell = (v: ReactNode) => v ?? "—";
  return <tr>
    <td><button className="link" onClick={() => openZone(z.zone)}>{z.zone}</button>
      {z.pending && <span className="badge pending" title="A discovery is queued or running">discovering</span>}</td>
    <td>{h ? <span className={`score-pill score-${h.level}`} title={h.headline}>{h.score ?? "—"} <small>{h.grade}</small></span> :
      <span className="badge">{z.pending ? "queued" : "not observed"}</span>}</td>
    <td>{h ? <><span className={h.fail ? "count-fail" : ""}>{h.fail}</span> / <span className={h.warning ? "count-warn" : ""}>{h.warning}</span></> : "—"}</td>
    <td>{f ? <span className={`badge st-${f.dnssec_status}`}>{f.dnssec_status}</span> : "—"}</td>
    <td>{cell(f?.ns_count)}</td>
    <td className={f && f.soa_serials.length > 1 ? "count-warn" : ""} title={f && f.soa_serials.length > 1 ? "Nameservers disagree on the SOA serial" : undefined}>
      {cell(f?.soa_serials.join(", ") || null)}</td>
    <td>{cell(ms(f?.median_ms))}</td>
    <td>{cell(f?.registrar)}</td>
    <td>{cell(day(f?.expires_at))}</td>
    <td>{cell(when(z.observed_at))}</td>
    <td>{z.ns_group ? <><span>{z.ns_group.name}</span>{c && <div><span className={`score-pill ns-${c.status}`} title={c.reason}>
      {c.score ?? "—"} <small>{c.status === "match" ? "match" : c.status === "drift" ? "drift" : "unknown"}</small></span>
      {c.status !== "match" && <small className="drift" title={c.reason}>{c.reason}</small>}</div>}</> : "—"}</td>
    <td>{z.tags.map(t => <span key={t} className="badge tag">{t}</span>)}{z.notes && <small className="note">{z.notes}</small>}
      {!z.tags.length && !z.notes && "—"}</td>
    <td><div className="row-actions"><button onClick={edit}>Edit</button>
      <button disabled={busy || z.pending} onClick={rediscover}>Rediscover</button>
      <button className="danger" disabled={busy} onClick={remove}>Remove</button></div></td>
  </tr>;
}

function GroupSelect({groups, value, onChange}: {groups: NsGroup[]; value: string; onChange: (v: string) => void}) {
  return <label>Nameserver group<select value={value} onChange={e => onChange(e.target.value)}><option value="">None</option>
    {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}</select></label>;
}

function AddZone({org, groups, added}: {org: OrgSummary; groups: NsGroup[]; added: () => void}) {
  const [open, setOpen] = useState(false);
  const [zone, setZone] = useState(""), [tags, setTags] = useState(""), [group, setGroup] = useState("");
  const action = useAction();
  function submit(e: FormEvent) {
    e.preventDefault();
    void action.run(async () => {
      const z = await send<ManagedZone>(orgPath(org.id, "zones"), "POST", {zone, tags: splitTags(tags), ns_group_id: group || null});
      setOpen(false); added();
      return `${z.zone} added. ${z.pending ? "Discovery is queued." : "The next scheduled discovery will score it."}`;
    });
  }
  return <><button className="primary" onClick={() => {action.clear(); setZone(""); setTags(""); setGroup(""); setOpen(true);}}>Add zone</button>
    <Status ok={action.ok}/>{open && <SidePanel title="Add zone" busy={action.busy} close={() => setOpen(false)}>
    <form className="add-zone" aria-label="Add zone" onSubmit={submit}>
    <label className="query">Zone<input required maxLength={255} spellCheck={false} placeholder="example.org." value={zone} onChange={e => setZone(e.target.value)}/></label>
    <label>Tags<input maxLength={500} placeholder="prod; customer-a" value={tags} onChange={e => setTags(e.target.value)}/></label>
    {!!groups.length && <GroupSelect groups={groups} value={group} onChange={setGroup}/>}
    <button className="primary" disabled={action.busy}>Add zone</button>
    <button type="button" disabled={action.busy} onClick={() => setOpen(false)}>Cancel</button>
    <Status error={action.error}/>
  </form></SidePanel>}</>;
}

export function EditZone({org, zone, groups, done}: {org: OrgSummary; zone: ManagedZone; groups: NsGroup[]; done: (saved?: boolean) => void}) {
  const [tags, setTags] = useState(zone.tags.join("; ")), [notes, setNotes] = useState(zone.notes);
  const [group, setGroup] = useState(zone.ns_group?.id ?? "");
  const action = useAction();
  return <SidePanel title={`Edit ${zone.zone}`} busy={action.busy} close={() => done()}>
    <form className="editor" aria-label={`Edit ${zone.zone}`} onSubmit={e => {
    e.preventDefault();
    void action.run(async () => {
      await send(orgPath(org.id, `zones/${encodeURIComponent(zone.zone)}`), "PATCH", {tags: splitTags(tags), notes, ns_group_id: group || null});
      done(true);
    });
  }}><h3>Edit {zone.zone}</h3>
    <label className="query">Tags<input maxLength={1000} value={tags} onChange={e => setTags(e.target.value)}/></label>
    <GroupSelect groups={groups} value={group} onChange={setGroup}/>
    <label className="wide">Notes<textarea maxLength={2000} rows={3} value={notes} onChange={e => setNotes(e.target.value)}/></label>
    <div className="actions"><button className="primary" disabled={action.busy}>Save</button><button type="button" disabled={action.busy} onClick={() => done()}>Cancel</button></div>
    <Status error={action.error}/></form></SidePanel>;
}

function GroupsTab({org}: {org: OrgSummary}) {
  const [revision, setRevision] = useState(0);
  const read = useLive<{items: NsGroup[]}>(orgPath(org.id, "ns-groups"), revision);
  const [editing, setEditing] = useState<NsGroup | "new" | null>(null);
  const [notice, setNotice] = useState("");
  const action = useAction();
  const groups = read?.data?.items;
  async function remove(g: NsGroup) {
    if (!confirm(`Delete nameserver group ${g.name}? ${g.zone_count} zone(s) lose their assignment.`)) return;
    await action.run(async () => { await send(orgPath(org.id, `ns-groups/${g.id}`), "DELETE"); setRevision(r => r + 1); });
  }
  return <>
    <p>A nameserver group is the expected delegation for a set of zones. Each assigned zone is scored against it: the apex NS
      set weighs 50%, expected addresses 20%, DS presence 15% and SOA MNAME/RNAME 15%; undefined parts are left out and the
      rest re-weighted. Missing and unexpected nameservers count alike.</p>
    <div className="actions"><button className="primary" onClick={() => setEditing("new")}>New group</button></div>
    <Status ok={action.ok || notice} error={action.error ?? read?.error}/>
    {editing && <GroupEditor key={editing === "new" ? "new" : editing.id} org={org} group={editing === "new" ? null : editing}
      done={saved => {setEditing(null); if (saved) {setNotice("Nameserver group saved."); setRevision(r => r + 1);}}}/>}
    {!groups ? <p role="status">Loading groups…</p> :
      <Grid id="nameserver-groups" headers={["Group", "Nameservers", "DS expected", "SOA MNAME / RNAME", "Zones", "Actions"]} empty="No nameserver groups are defined."
        rows={groups.map(g => [<strong>{g.name}</strong>,
          <ul className="plain">{g.servers.map(s => <li key={s.host}><code>{s.host}</code>{!!s.addresses.length && <small> {s.addresses.join(", ")}</small>}</li>)}</ul>,
          g.expect_ds == null ? "not checked" : g.expect_ds ? "yes" : "no",
          g.soa_mname || g.soa_rname ? <code>{g.soa_mname ?? "—"} / {g.soa_rname ?? "—"}</code> : "not checked", g.zone_count,
          <div className="row-actions"><button onClick={() => setEditing(g)}>Edit</button>
            <button className="danger" disabled={action.busy} onClick={() => void remove(g)}>Delete</button></div>])}/>}
  </>;
}

const serverLines = (g: NsGroup | null) => g ? g.servers.map(s => [s.host, ...s.addresses].join(" ")).join("\n") : "";
function GroupEditor({org, group, done}: {org: OrgSummary; group: NsGroup | null; done: (saved?: boolean) => void}) {
  const [name, setName] = useState(group?.name ?? ""), [servers, setServers] = useState(serverLines(group));
  const [ds, setDs] = useState(group?.expect_ds == null ? "" : String(group.expect_ds));
  const [mname, setMname] = useState(group?.soa_mname ?? ""), [rname, setRname] = useState(group?.soa_rname ?? "");
  const action = useAction(), lookup = useAction();
  const [from, setFrom] = useState(""), [found, setFound] = useState<NsDiscovery>();
  const controller = useRef<AbortController>(null);
  useEffect(() => () => controller.current?.abort(), []);
  function apply(r: NsDiscovery) {
    setFound(r);
    setServers(r.servers.map(s => [s.host, ...s.addresses].join(" ")).join("\n"));
    setDs(r.expect_ds == null ? "" : String(r.expect_ds));
    setMname(r.soa_mname ?? ""); setRname(r.soa_rname ?? "");
    setName(n => n || r.zone.replace(/\.$/, ""));
    return `Filled from ${r.zone} observed ${when(r.observed_at)}: ${r.servers.length} nameserver(s)` +
      `${r.state === "partial" ? " (partial discovery)" : ""}. Review and adjust before saving.`;
  }
  /** Fills the editor from the latest discovery of a zone, discovering it from the root first when needed. */
  async function discover(fresh: boolean) {
    const zone = from.trim();
    if (!zone) return;
    controller.current?.abort();
    const signal = (controller.current = new AbortController()).signal;
    const pause = async (ms: number) => { await new Promise(r => setTimeout(r, ms)); signal.throwIfAborted(); };
    const read = () => api<NsDiscovery>(orgPath(org.id, `ns-groups/discover?zone=${encodeURIComponent(zone)}`), signal)
      .catch(e => { if (message(e).startsWith("404")) return null; throw e; });
    await lookup.run(async () => {
      let r = fresh ? null : await read();
      for (let i = 0; r?.pending && i < 120; i++) { await pause(2000); r = await read(); }
      if (r && !r.pending && r.observed_at) return apply(r);
      let job = await api<Job>("discoveries", signal, {kind: "zone", name: zone});
      while (["queued", "running"].includes(job.state)) {
        await pause(1500);
        job = await api<Job>(`discoveries/${encodeURIComponent(job.id)}`, signal);
      }
      if (job.state === "failed") throw new Error(`Discovery failed: ${message(job.failure)}`);
      // The worker scores a run right after publishing it; wait briefly for the facts of this run.
      for (let i = 0; i < 10; i++) {
        r = await read();
        if (r && r.run_id === job.run_id && r.observed_at) return apply(r);
        await pause(1000);
      }
      if (r?.observed_at) return apply(r);
      throw new Error(`Discovery of ${zone} found no apex nameservers.`);
    });
  }
  function submit(e: FormEvent) {
    e.preventDefault();
    const body = {name, expect_ds: ds === "" ? null : ds === "true", soa_mname: mname.trim() || null, soa_rname: rname.trim() || null,
      servers: servers.split("\n").map(l => l.trim().split(/[\s,]+/).filter(Boolean)).filter(p => p.length)
        .map(([host, ...addresses]) => ({host, addresses}))};
    void action.run(async () => {
      await send(orgPath(org.id, group ? `ns-groups/${group.id}` : "ns-groups"), group ? "PUT" : "POST", body); done(true);
    });
  }
  return <SidePanel title={group ? `Edit ${group.name}` : "New nameserver group"} busy={action.busy} close={() => done()}>
    <form className="editor" aria-label={group ? `Edit group ${group.name}` : "New nameserver group"} onSubmit={submit}>
    <h3>{group ? `Edit ${group.name}` : "New nameserver group"}</h3>
    <div className="wide discover-from" role="group" aria-label="Prefill from discovery">
      <label className="query">Discover from zone<input spellCheck={false} maxLength={255} placeholder="example.com."
        value={from} onChange={e => setFrom(e.target.value)}
        onKeyDown={e => { if (e.key === "Enter") { e.preventDefault(); void discover(false); } }}/></label>
      <button type="button" disabled={lookup.busy || !from.trim()} onClick={() => void discover(false)}>
        {lookup.busy ? "Discovering…" : "Discover"}</button>
      {found && <button type="button" disabled={lookup.busy} onClick={() => void discover(true)}
        title="Run a new discovery from the root instead of using the latest observation">Rediscover</button>}
      <small>Uses the latest observation of the zone, or discovers it from the root (counts toward the discovery limit).
        Fills nameservers, their addresses, DS and SOA names.</small>
      <Status ok={lookup.ok} error={lookup.error}/>
    </div>
    <label className="query">Name<input required maxLength={100} value={name} onChange={e => setName(e.target.value)}/></label>
    <label>DS at parent<select value={ds} onChange={e => setDs(e.target.value)}><option value="">Don’t check</option>
      <option value="true">Expected</option><option value="false">Not expected</option></select></label>
    <label className="wide">Nameservers — one per line, optionally followed by expected addresses
      <textarea required rows={5} spellCheck={false} placeholder={"ns1.example.net. 192.0.2.53 2001:db8::53\nns2.example.net."}
        value={servers} onChange={e => setServers(e.target.value)}/></label>
    <label>SOA MNAME<input maxLength={255} spellCheck={false} placeholder="optional" value={mname} onChange={e => setMname(e.target.value)}/></label>
    <label>SOA RNAME<input maxLength={255} spellCheck={false} placeholder="optional, e.g. hostmaster.example.net." value={rname} onChange={e => setRname(e.target.value)}/></label>
    <div className="actions"><button className="primary" disabled={action.busy || lookup.busy}>Save group</button><button type="button" disabled={action.busy} onClick={() => done()}>Cancel</button></div>
    <Status error={action.error}/></form></SidePanel>;
}

const ACTION_LABEL: Record<ImportAction, string> = {create: "New", update: "Update", unchanged: "Unchanged", error: "Error"};
function ImportTab({org, refreshMe}: {org: OrgSummary; refreshMe: () => void}) {
  const [csv, setCsv] = useState(""), [file, setFile] = useState("");
  const [preview, setPreview] = useState<ImportPreview>(), [filter, setFilter] = useState("");
  const [offset, setOffset] = useState(0), [revision, setRevision] = useState(0);
  const [searchState, setSearchState] = useState<{busy?: boolean; error?: string}>({});
  const action = useAction();
  const previewId = preview?.id;
  useEffect(() => {
    if (!previewId) return;
    const controller = new AbortController();
    setSearchState({busy: true});
    const timer = setTimeout(() => {
      const params = new URLSearchParams({offset: String(offset), q: filter.trim()});
      api<ImportPreview>(orgPath(org.id, `imports/${previewId}?${params}`), controller.signal).then(result => {
        if (!controller.signal.aborted) {setPreview(result); setSearchState({});}
      }, e => { if (!controller.signal.aborted) setSearchState({error: message(e)}); });
    }, 250);
    return () => {clearTimeout(timer); controller.abort();};
  }, [org.id, previewId, offset, filter, revision]);
  function upload(e: FormEvent) {
    e.preventDefault();
    void action.run(async () => {
      const result = await send<ImportPreview>(orgPath(org.id, "imports"), "POST", undefined, csv);
      setFilter(""); setOffset(0); setPreview(result); setRevision(r => r + 1);
    });
  }
  const outcome = preview?.outcome;
  return <>
    <p>Columns: <code>zone</code> (required), <code>tags</code> (separated by <code>;</code>), <code>notes</code> and <code>nameserver_group</code> (a group
      name). Zones already in the organization are updated; blank cells keep the current value. Other columns, such as those of an export, are ignored.</p>
    <form className="import" aria-label="Import CSV" onSubmit={upload}>
      <label>CSV file<input type="file" disabled={action.busy} accept=".csv,text/csv" onChange={e => {
        const f = e.target.files?.[0]; setFile(f?.name ?? ""); setPreview(undefined);
        if (f) void f.text().then(setCsv);
      }}/></label>
      <label className="wide">…or paste CSV<textarea rows={6} disabled={action.busy} spellCheck={false} value={csv} placeholder={"zone,tags,notes,nameserver_group\nexample.org.,prod;web,Main site,Primary"}
        onChange={e => {setCsv(e.target.value); setFile(""); setPreview(undefined);}}/></label>
      <div className="actions"><button className="primary" disabled={!csv.trim() || action.busy}>Preview import{file && ` of ${file}`}</button></div>
    </form>
    <Status ok={action.ok} error={action.error}/>
    {preview && <section className="import-preview" aria-label="Import preview">
      <h3>{preview.applied_at ? "Import applied" : "Preview"}</h3>
      <p>{preview.summary.total} rows · {(Object.keys(ACTION_LABEL) as ImportAction[]).map(a => `${ACTION_LABEL[a]}: ${preview.summary[a]}`).join(" · ")}</p>
      <label>Search preview<input type="search" disabled={action.busy} maxLength={200} value={filter} placeholder="Zone, action, tag, note, group or error"
        onChange={e => {setFilter(e.target.value); setOffset(0);}}/></label>
      {searchState.busy && <p role="status">Searching preview…</p>}
      <Status error={searchState.error}/>
      {!searchState.busy && !searchState.error && <p className="filter-status" role="status">Showing {preview.rows.length} of {preview.matching} matching rows.</p>}
      {!!preview.ignored_columns.length && <p className="hint">Ignored columns: {preview.ignored_columns.join(", ")}</p>}
      {!searchState.busy && !searchState.error && <Grid id="import-preview" headers={["Line", "Zone", "Action", "Tags", "Notes", "Nameserver group"]} empty="No rows match."
        rows={preview.rows.map(r => [r.line, <code>{r.zone || "—"}</code>,
          <><span className={`badge imp-${r.action}`}>{ACTION_LABEL[r.action]}</span>{r.error && <small className="drift"> {r.error}</small>}
            {!!r.changes.length && <small> {r.changes.join(", ")}</small>}</>,
          r.tags?.join("; ") ?? <small>keep</small>, r.notes ?? <small>keep</small>, r.nameserver_group ?? <small>keep</small>])}/>}
      {(preview.offset > 0 || preview.next_offset != null) && <nav className="actions" aria-label="Preview pages">
        <span>Rows {preview.offset + 1}–{preview.offset + preview.rows.length} of {preview.matching}</span>
        <button disabled={action.busy || searchState.busy || !preview.offset} onClick={() => setOffset(Math.max(0, preview.offset - 200))}>Previous</button>
        <button disabled={action.busy || searchState.busy || preview.next_offset == null} onClick={() => setOffset(preview.next_offset!)}>Next</button></nav>}
      {outcome ? <p className="notice" role="status">Applied: {outcome.created} created, {outcome.updated} updated,
        {" "}{preview.summary.error + outcome.skipped.length} skipped{outcome.skipped.length > 0 &&
          ` (${outcome.skipped.map(r => `line ${r.line}: ${r.reason}`).join("; ")})`}. New zones are queued for discovery.</p> :
        <div className="actions"><button className="primary" disabled={action.busy || searchState.busy || !!searchState.error || !(preview.summary.create + preview.summary.update)}
          onClick={() => void action.run(async () => {
            const done = await send<ImportPreview>(orgPath(org.id, `imports/${preview.id}/apply`), "POST");
            setPreview(done); setOffset(0); setRevision(r => r + 1); refreshMe();
          })}>Apply {preview.summary.create} new and {preview.summary.update} updated zones</button>
          <span className="hint">Rows with errors are skipped. The preview expires at {when(preview.expires_at)}.</span></div>}
    </section>}
  </>;
}

function MembersTab({org, me, refreshMe}: {org: OrgSummary; me: Me; refreshMe: () => void}) {
  const [revision, setRevision] = useState(0);
  const read = useLive<OrgDetail>(`orgs/${encodeURIComponent(org.id)}`, revision);
  const [name, setName] = useState(org.name), [role, setRole] = useState<Role>("member"), [days, setDays] = useState(7);
  const [link, setLink] = useState("");
  const [inviting, setInviting] = useState(false), [copyError, setCopyError] = useState("");
  const action = useAction();
  const detail = read?.data, owner = org.role === "owner";
  const reload = () => setRevision(r => r + 1);
  const leave = () => { location.hash = "view=managed"; refreshMe(); };
  return <>
    <Status ok={action.ok} error={(!inviting ? action.error : undefined) ?? read?.error}/>
    {owner && <form aria-label="Rename organization" onSubmit={e => {
      e.preventDefault(); void action.run(async () => { await send(`orgs/${org.id}`, "PATCH", {name}); refreshMe(); return "Organization renamed."; });
    }}><label className="query">Organization name<input required maxLength={100} value={name} onChange={e => setName(e.target.value)}/></label>
      <button>Rename</button></form>}
    <h3>Members</h3>
    {!detail ? <p role="status">Loading members…</p> : <Grid id="organization-members" headers={["Email", "Role", "Joined", "Actions"]} empty="No members."
      rows={detail.members.map(m => [m.email, owner && m.user_id !== me.user?.id ?
        <select aria-label={`Role of ${m.email}`} value={m.role} onChange={e => void action.run(async () => {
          await send(`orgs/${org.id}/members/${m.user_id}`, "PATCH", {role: e.target.value}); reload();
        })}><option value="owner">owner</option><option value="member">member</option></select> : m.role, day(m.joined_at),
        m.user_id === me.user?.id ? <button className="danger" onClick={() => confirm(`Leave ${org.name}?`) && void action.run(async () => {
          await send(`orgs/${org.id}/members/${m.user_id}`, "DELETE"); leave();
        })}>Leave</button> : owner ? <button className="danger" onClick={() => confirm(`Remove ${m.email}?`) && void action.run(async () => {
          await send(`orgs/${org.id}/members/${m.user_id}`, "DELETE"); reload();
        })}>Remove</button> : null])}/>}
    {owner && detail && <>
      <h3>Invitations</h3>
      <button onClick={() => {action.clear(); setLink(""); setCopyError(""); setRole("member"); setDays(7); setInviting(true);}}>Invite member</button>
      {inviting && <SidePanel title="Invite member" busy={action.busy} close={() => setInviting(false)}>
      {!link && <form aria-label="Create invitation" onSubmit={e => {
        e.preventDefault();
        void action.run(async () => {
          const inv = await send<{token: string}>(`orgs/${org.id}/invitations`, "POST", {role, days});
          setLink(`${location.origin}${location.pathname}#${new URLSearchParams({invite: inv.token})}`); reload();
        });
      }}><label>Role<select value={role} onChange={e => setRole(e.target.value as Role)}><option value="member">member</option><option value="owner">owner</option></select></label>
        <label>Valid for (days)<input type="number" min={1} max={30} value={days} onChange={e => setDays(Number(e.target.value))}/></label>
        <button disabled={action.busy}>Create invitation link</button></form>}
      <Status error={action.error || copyError}/>
      {link && <p className="notice invite-link" role="status">Share this link once; it is not shown again: <code>{link}</code>
        <button onClick={() => {
          if (!navigator.clipboard) {setCopyError("Clipboard is unavailable. Select and copy the link manually."); return;}
          void navigator.clipboard.writeText(link).then(() => setCopyError(""), e => setCopyError(`Could not copy link: ${message(e)}`));
        }}>Copy</button></p>}
      <button type="button" disabled={action.busy} onClick={() => setInviting(false)}>Done</button></SidePanel>}
      <Grid id="organization-invitations" headers={["Role", "Created", "Expires", "Status", "Actions"]} empty="No open invitations."
        rows={detail.invitations.map(i => [i.role, day(i.created_at), day(i.expires_at), i.used_at ? `used by ${i.used_by ?? "a removed user"}` : "open",
          !i.used_at && <button onClick={() => void action.run(async () => { await send(`orgs/${org.id}/invitations/${i.id}`, "DELETE"); reload(); })}>Revoke</button>])}/>
      <details className="danger-zone"><summary>Delete organization</summary>
        <p>Deleting removes the zone list, groups and memberships. Public observations are kept.</p>
        <button className="danger" onClick={() => confirm(`Delete ${org.name} permanently?`) && void action.run(async () => {
          await send(`orgs/${org.id}`, "DELETE"); leave();
        })}>Delete {org.name}</button></details></>}
    <PasswordForm/>
  </>;
}
