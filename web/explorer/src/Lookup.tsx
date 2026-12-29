import {useEffect, useId, useRef, useState, type ChangeEvent, type FormEvent, type KeyboardEvent, type ReactNode} from "react";
import {api, HttpError, message, path, sameName, send, useRead, type LookupOptions, type LookupReceipt, type LookupRecord,
  type LookupRequest, type LookupRow, type LookupStatus, type PublicResolver, type QueryOptions, type Rejected, type ServerMode} from "./api";
import {TableFrame} from "./ui";
import {nameserverRelationshipHref} from "./relationshipLink";
import {NetworkLink} from "./NetworkLink";

const MODES: Record<ServerMode, [string, string]> = {
  resolver: ["Public resolver", "Ask the selected public resolvers."],
  all: ["All public resolvers", "Ask every listed resolver and compare their answers."],
  iterative: ["Iterative", "Walk the delegation from the root and ask every nameserver found for the name’s zone."],
  authoritative: ["Authoritative", "Walk from the root, then ask only the nameservers in the zone’s own NS records."],
  parent: ["Parent zone", "Ask the parent zone’s nameservers, which publish the delegation NS, DS and glue."],
  custom: ["Custom nameservers", "Ask nameservers you choose: public IP addresses or host names, port 53 only."],
};
const OTHER_SOURCES = ["iterative", "authoritative", "parent", "custom"] as const;
const WALKED: ServerMode[] = ["iterative", "authoritative", "parent"];
type OtherSource = typeof OTHER_SOURCES[number];
const FLAGS: [keyof QueryOptions, string, string][] = [
  ["rd", "Recursion desired (RD)", "Ask the server to recurse. Authoritative servers ignore it."],
  ["cd", "Checking disabled (CD)", "Ask a validating resolver to skip DNSSEC validation."],
  ["ad", "Authentic data (AD)", "Ask the resolver to report whether the answer was validated."],
  ["edns", "EDNS", "Send an OPT record. Needed for DNSSEC OK, NSID, cookies and client subnet."],
  ["do", "DNSSEC OK (DO)", "Request RRSIG and other DNSSEC records."],
  ["nsid", "NSID", "Ask the server to identify which instance answered."],
  ["cookie", "Cookie", "Send a DNS client cookie."],
  ["tcp", "TCP only", "Skip UDP and query over TCP."],
  ["trace", "Show trace", "With iterative, authoritative or parent servers, list every step of the walk from the root."],
  ["only_first", "First server only", "Ask only the first server from each selected source."],
  ["all_addresses", "Every address", "Ask each IPv4 and IPv6 address of a server, not just the first one."],
];
const SECTIONS = ["ANSWER", "AUTHORITY", "ADDITIONAL"];
const OUTCOMES = ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "NOTIMP", "FORMERR", "NOTAUTH", "ERROR"];
const counted = (n: number, one: string) => `${n.toLocaleString()} ${n === 1 ? one : `${one}s`}`;

function closePickerOnEscape(e: KeyboardEvent<HTMLDetailsElement>) {
  if (e.key !== "Escape" || !e.currentTarget.open) return;
  e.preventDefault();
  e.currentTarget.open = false;
  e.currentTarget.querySelector("summary")?.focus();
}

function OptionHelp({label, children}: {label: string; children: ReactNode}) {
  const id = useId();
  return <>
    <button type="button" className="lookup-option-help" aria-label={`Help: ${label}`} popoverTarget={id}>?</button>
    <div id={id} popover="auto" className="lookup-option-note" role="note" aria-labelledby={`${id}-label`}>
      <strong id={`${id}-label`}>{label}</strong>
      <p>{children}</p>
    </div>
  </>;
}

function QueryField({name, label, help, children}: {
  name: string; label: string; help: string; children: (id: string) => ReactNode;
}) {
  const id = `lookup-option-${name}`;
  return <div className="lookup-query-field">
    <div className="lookup-option-label"><label htmlFor={id}>{label}</label><OptionHelp label={label}>{help}</OptionHelp></div>
    {children(id)}
  </div>;
}

function SelectionPicker({label, selection, className, children}: {
  label: string; selection: string; className: string; children: ReactNode;
}) {
  return <div className="lookup-picker-field">
    <span className="lookup-field-label">{label}</span>
    <details className={`lookup-picker ${className}`} name="lookup-selectors" onKeyDown={closePickerOnEscape}>
      <summary aria-label={`${label}: ${selection}`}>{selection}</summary>
      <div className="lookup-picker-choices">{children}</div>
    </details>
  </div>;
}
// Positions of host names inside presentation-format RDATA that can be opened in discovery.
const TARGETS: Record<string, [number, "nameserver" | "name"]> = {
  NS: [0, "nameserver"], SOA: [0, "nameserver"], CNAME: [0, "name"], DNAME: [0, "name"], PTR: [0, "name"],
  MX: [1, "name"], SRV: [3, "name"], SVCB: [1, "name"], HTTPS: [1, "name"], NAPTR: [5, "name"],
};
const DRAFT_KEY = "explorer.lookup.draft";
const VIEW_KEY = "explorer.lookup.view";
const DEFAULT_NAMESERVER = "9.9.9.9";
const defaultResolver = (resolvers: PublicResolver[]) =>
  resolvers.find(r => r.id === "quad9" && r.addresses.includes(DEFAULT_NAMESERVER)) ??
  resolvers.find(r => r.addresses.includes(DEFAULT_NAMESERVER)) ?? resolvers[0];

type Draft = {names: string; multiline: boolean; types: string[]; qclass: "IN" | "CH"; resolverIds: string[];
  sources: OtherSource[]; custom: string; options: QueryOptions};
type Add = (name: string) => void;

/** Turns pasted text (URLs, e-mail addresses, CSV, host:port) into one bare name per line without duplicates. */
export function tidy(text: string): string[] {
  const out: string[] = [], seen = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    for (let token of line.replace(/(^|\s)#.*$/, "").split(/[\s,;]+/)) {
      token = token.replace(/^["'<([]+|["'>)\]]+$/g, "").replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
      token = token.replace(/^[^@/]*@/, "").split(/[/?#]/)[0];
      const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(token);
      if (bracketed) token = bracketed[1];
      else if ((token.match(/:/g) ?? []).length === 1) token = token.replace(/:\d*$/, "");
      token = token.replace(/^\*\./, "").toLowerCase();
      if (token && !seen.has(token)) { seen.add(token); out.push(token); }
    }
  }
  return out;
}

const lines = (text: string) => text.split(/\r?\n/).filter(l => l.trim() && !l.trim().startsWith("#")).length;
const discoverHref = (name: string) => `#${new URLSearchParams({q: name})}`;

function initialDraft(options: LookupOptions): Draft {
  const resolverDefault = defaultResolver(options.resolvers);
  const fallback: Draft = {names: "", multiline: false, types: ["A"], qclass: "IN",
    resolverIds: resolverDefault ? [resolverDefault.id] : [], sources: [], custom: "", options: {...options.defaults}};
  try {
    const saved = JSON.parse(sessionStorage.getItem(DRAFT_KEY) ?? "null") as
      (Partial<Draft> & {mode?: ServerMode; resolver?: string}) | null;
    if (!saved || typeof saved !== "object") return fallback;
    const {mode, resolver, ...rest} = saved;
    const sources = saved.sources ?? OTHER_SOURCES.filter(s => s === mode);
    const resolverIds = saved.resolverIds ?? (mode === "all" ? options.resolvers.map(r => r.id) :
      sources.length ? [] : options.resolvers.some(r => r.id === resolver) && resolver ? [resolver] : fallback.resolverIds);
    return {...fallback, ...rest, options: {...options.defaults, ...saved.options},
      multiline: saved.multiline ?? (saved.names?.includes("\n") ?? false),
      types: (saved.types ?? fallback.types).filter(t => options.types.includes(t)),
      sources: OTHER_SOURCES.filter(s => sources.includes(s) && (saved.qclass !== "CH" || s === "custom")),
      resolverIds: options.resolvers.filter(r => resolverIds.includes(r.id)).map(r => r.id)};
  } catch {
    return fallback;
  }
}

const splitLines = (text: string) => text.split(/\r?\n/);
const serverSources = (servers: LookupRequest["servers"]) => servers.mode === "selected" ? servers.sources : [servers];

export function LookupView({id}: {id: string | null}) {
  const read = useRead<LookupOptions>("lookup/options");
  const options = read?.data;
  return <>
    <div className="eyebrow">Live DNS queries</div><h1>DNS lookup</h1>
    <p className="intro">Query public resolvers, a name’s nameservers (found iteratively, from its own NS records, or at its parent), or servers you choose. Paste
      or upload any number of names for a bulk lookup, then open any name in zone or nameserver discovery.</p>
    {read?.error ? <p className="alert" role="alert">Lookup options unavailable: {read.error}</p> :
      !options ? <p role="status">Loading lookup options…</p> : <Lookup options={options} id={id}/>}
  </>;
}

function Lookup({options, id}: {options: LookupOptions; id: string | null}) {
  const [draft, setDraft] = useState(() => initialDraft(options));
  const [receipt, setReceipt] = useState<LookupReceipt>();
  const [rejected, setRejected] = useState<Rejected[]>([]);
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  const form = useRef<HTMLFormElement>(null), search = useRef<HTMLDivElement>(null);
  useEffect(() => {
    try {
      if (draft.names.length < 200_000) sessionStorage.setItem(DRAFT_KEY, JSON.stringify(draft));
      else sessionStorage.removeItem(DRAFT_KEY);
    } catch { /* Storage is optional. */ }
  }, [draft]);
  const update = (patch: Partial<Draft>) => setDraft(d => ({...d, ...patch}));
  const option = (patch: Partial<QueryOptions>) => setDraft(d => ({...d, options: {...d.options, ...patch}}));
  const newline = draft.names.search(/\r?\n/);
  const text = draft.multiline || newline < 0 ? draft.names : draft.names.slice(0, newline);
  const setNames = (value: string) => update({names: value + (!draft.multiline && newline >= 0 ? draft.names.slice(newline) : "")});
  const add: Add = name => {
    setDraft(d => {
      const current = splitLines(d.names).map(l => l.trim());
      if (current.includes(name)) return current[0] === name ? d : {...d, multiline: true};
      const hasNames = Boolean(d.names.trim());
      return {...d, multiline: d.multiline || hasNames, names: hasNames ? `${d.names.trimEnd()}\n${name}` : name};
    });
    search.current?.scrollIntoView?.({block: "nearest"});
  };
  function load(request: LookupRequest) {
    const sources = serverSources(request.servers);
    const ids = new Set(sources.flatMap(s => (s.resolvers ?? []).map(r => r.id)));
    const resolverIds = options.resolvers.filter(r => ids.has(r.id)).map(r => r.id);
    const names = (request.names ?? []).map(n => n.input);
    setDraft({names: names.join("\n"), multiline: names.length > 1, types: request.types, qclass: request.qclass,
      resolverIds, sources: OTHER_SOURCES.filter(mode => sources.some(s => s.mode === mode)),
      custom: (sources.find(s => s.mode === "custom")?.custom ?? []).join("\n"),
      options: {...options.defaults, ...request.options}});
    setReceipt(undefined); setRejected([]);
    setError(ids.size > resolverIds.length ? "Some resolvers from this lookup are no longer enabled. Review the nameserver selection." : "");
    form.current?.scrollIntoView?.({block: "start"});
  }
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!canSubmit) return;
    setBusy(true); setError(""); setRejected([]); setReceipt(undefined);
    try {
      const result = await send<LookupReceipt>("lookups", "POST", {
        names: splitLines(text), types: draft.types, qclass: draft.qclass,
        servers: {mode: "selected", resolver_ids: draft.resolverIds, iterative, authoritative, parent, custom},
        options: {...o, ecs: o.ecs?.trim() || null, trace: walked && o.trace},
      });
      setReceipt(result); setRejected(result.rejected);
      location.hash = new URLSearchParams({view: "lookup", id: result.id}).toString();
    } catch (err) {
      setError(message(err));
      const detail = err instanceof HttpError ? (err.body as {detail?: {rejected?: Rejected[]}} | undefined)?.detail : undefined;
      if (Array.isArray(detail?.rejected)) setRejected(detail.rejected);
    } finally {
      setBusy(false);
    }
  }
  function removeRejected() {
    const drop = new Set(rejected.map(r => r.line));
    setNames(splitLines(text).filter((_, i) => !drop.has(i + 1)).join("\n"));
    setRejected([]); setError("");
  }
  async function upload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      let text = await file.text();
      if (/\.csv$/i.test(file.name)) text = text.split(/\r?\n/).map(l => l.split(",")[0].replace(/^"|"$/g, "")).join("\n");
      setDraft(d => ({...d, multiline: true, names: `${d.names.trimEnd()}${d.names.trim() ? "\n" : ""}${text.trim()}`}));
    } catch (err) {
      setError(`Could not read ${file.name}: ${message(err)}`);
    }
  }
  function toggleType(type: string) {
    const types = draft.types.includes(type) ? draft.types.filter(t => t !== type) : [...draft.types, type];
    update({types});
  }
  const count = lines(text), ch = draft.qclass === "CH";
  const iterative = draft.sources.includes("iterative"), authoritative = draft.sources.includes("authoritative");
  const parent = draft.sources.includes("parent");
  const walked = iterative || authoritative || parent, customEnabled = draft.sources.includes("custom");
  const custom = customEnabled ? draft.custom.split(/[\s,]+/).filter(Boolean) : [];
  const hasServers = draft.resolverIds.length > 0 || walked || custom.length > 0;
  const allResolvers = draft.resolverIds.length === options.resolvers.length;
  const resolverDefault = defaultResolver(options.resolvers);
  const selected = [
    ...options.resolvers.filter(r => draft.resolverIds.includes(r.id)).map(r => `${r.label} (${r.addresses[0]})`),
    ...OTHER_SOURCES.filter(s => draft.sources.includes(s)).map(s => MODES[s][0]),
  ];
  const selection = selected.length > 2 ? `${selected.slice(0, 2).join(", ")} +${selected.length - 2} more` :
    selected.join(", ") || "Choose nameservers";
  const typeSelection = draft.types.length > 3 ? `${draft.types.slice(0, 3).join(", ")} +${draft.types.length - 3} more` :
    draft.types.join(", ") || "Choose types";
  const canSubmit = !busy && count > 0 && draft.types.length > 0 && hasServers && (!customEnabled || custom.length > 0);
  const o = draft.options;
  return <>
    <section className="searchbox lookup-form">
      <form ref={form} role="search" aria-label="DNS lookup" onSubmit={e => void submit(e)}
        onKeyDown={e => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); form.current?.requestSubmit(); } }}>
        <div ref={search}>
          <div className={`lookup-search${draft.multiline ? " lookup-bulk" : ""}`}>
            <div className="lookup-input">
              <label htmlFor="lookup-names">
                {draft.multiline ? "Names or IP addresses" : "Host"}</label>
              {draft.multiline ?
                <textarea id="lookup-names" rows={Math.min(12, Math.max(4, count + 1))} value={text} spellCheck={false}
                  autoComplete="off" placeholder={"example.org\nwww.example.org\n192.0.2.1"} aria-describedby="lookup-names-hint"
                  onChange={e => setNames(e.target.value)}/> :
                <input id="lookup-names" aria-label="Host (DNS name or IP address)" type="search" value={text} spellCheck={false} autoComplete="off"
                  placeholder="example.org. or ns1.example.org." aria-describedby="lookup-names-hint"
                  onChange={e => setNames(e.target.value)}/>}</div>
            <div className="lookup-search-actions">
              <button className="primary" disabled={!canSubmit}>{busy ? "Submitting…" : "Look up"}</button>
              <button className="lookup-multiline" type="button" aria-pressed={draft.multiline} onClick={() => {
                update({multiline: !draft.multiline});
                setRejected([]);
              }}>Multiline</button>
            </div>
          </div>
          <div className="lookup-controls-row">
            <SelectionPicker label="RR type" selection={typeSelection} className="lookup-type-picker">
              {([["Common record types", options.quick_types], ["Other record types",
                options.types.filter(t => !options.quick_types.includes(t))]] as const).map(([label, types]) =>
                <div key={label} role="group" aria-label={label} className="lookup-type-group">
                  <strong>{label}</strong>
                  <div className="lookup-type-choices">
                    {types.map(t => <label key={t} className="lookup-server-choice">
                      <input type="checkbox" checked={draft.types.includes(t)} disabled={ch && t !== "TXT"}
                        onChange={() => toggleType(t)}/>{t}</label>)}
                  </div>
                </div>)}
            </SelectionPicker>
            <SelectionPicker label="Nameservers" selection={selection} className="lookup-server-picker">
              <div role="group" aria-labelledby="lookup-resolver-heading">
                <div className="lookup-resolver-heading">
                  <strong id="lookup-resolver-heading">Public resolvers</strong>
                  {resolverDefault && <div>
                    <button type="button" onClick={() => update({resolverIds: [resolverDefault.id], sources: []})}>
                      Use default nameserver</button>
                    <button type="button" onClick={() => update({resolverIds: allResolvers ? [] : options.resolvers.map(r => r.id)})}>
                      {allResolvers ? "Clear public resolvers" : "Select all public resolvers"}</button>
                  </div>}
                </div>
                {options.resolvers.map(r => <label key={r.id} className="lookup-server-choice">
                  <input type="checkbox" checked={draft.resolverIds.includes(r.id)}
                    onChange={e => update({resolverIds: e.target.checked ? [...draft.resolverIds, r.id] : draft.resolverIds.filter(id => id !== r.id)})}/>
                  <span><strong>{r.label}</strong><small>{r.addresses.join(", ")}</small></span></label>)}
                {!options.resolvers.length && <p className="hint">No public resolvers are enabled.</p>}
              </div>
              <div className="lookup-other-servers" role="group" aria-labelledby="lookup-other-heading">
                <strong id="lookup-other-heading">Other nameservers</strong>
                {OTHER_SOURCES.map(m => <label key={m} className="lookup-server-choice">
                  <input type="checkbox" checked={draft.sources.includes(m)} disabled={ch && m !== "custom"}
                    onChange={e => update({sources: e.target.checked ? [...draft.sources, m] : draft.sources.filter(s => s !== m)})}/>
                  <span><strong>{MODES[m][0]}</strong><small>{MODES[m][1]}</small></span></label>)}
                {ch && <p className="hint">Class CH is available for public resolvers and custom nameservers only.</p>}
              </div>
            </SelectionPicker>
            <label className="lookup-picker-field lookup-field-label">Class
              <select value={draft.qclass} onChange={e => {
                const qclass = e.target.value as "IN" | "CH";
                update(qclass === "CH" ? {qclass, types: ["TXT"], sources: draft.sources.filter(s => s === "custom")} : {qclass});
              }}><option value="IN">IN</option><option value="CH" title="Server identity, e.g. version.bind">CH</option></select>
            </label>
          </div>
          {draft.multiline ? <div className="lookup-tools">
            <span id="lookup-names-hint">{counted(count, "line")} · one name per line · IP addresses become PTR lookups</span>
            <button type="button" disabled={!text.trim()} title="Strip URLs, ports, e-mail users and duplicates"
              onClick={() => setNames(tidy(text).join("\n"))}>Clean up list</button>
            <label className="file">Upload .txt or .csv<input type="file" accept=".txt,.csv,.list,text/plain,text/csv"
              onChange={e => void upload(e)}/></label>
            <button type="button" disabled={!text} onClick={() => setNames("")}>Clear</button>
          </div> : <p id="lookup-names-hint" className="hint">{newline >= 0 ?
            "Only the first line is sent. Switch to Multiline to show the rest of your draft." :
            "IP addresses become PTR lookups. Switch to Multiline to look up a list."}</p>}
        </div>
        {customEnabled && <label>Custom server addresses (up to {options.limits.custom_servers})
          <textarea rows={3} value={draft.custom} spellCheck={false} placeholder={"192.0.2.53\n2001:db8::53\nns1.example.net"}
            onChange={e => update({custom: e.target.value})}/></label>}
        {!hasServers && <p className="hint lookup-estimate">Choose at least one nameserver.</p>}
        {draft.types.includes("AXFR") && <p className="hint lookup-estimate">Zone transfers return every record the server releases and
          are stored in full. Most servers refuse AXFR.</p>}
        {draft.types.includes("ANY") && <p className="hint lookup-estimate">Many servers answer ANY with a minimal response (RFC 8482).</p>}
        <details className="lookup-options"><summary>Query options</summary>
          <div className="option-grid">
            {FLAGS.map(([key, label, help]) => <div key={key} className="lookup-option-label">
              <label className="check">
                <input type="checkbox" checked={Boolean(o[key])} onChange={e => option({[key]: e.target.checked})}
                  disabled={(["do", "nsid", "cookie"].includes(key) && !o.edns) || (key === "trace" && !walked)}/>{label}
              </label>
              <OptionHelp label={label}>{help}</OptionHelp>
            </div>)}
          </div>
          <div className="option-grid numbers">
            <QueryField name="bufsize" label="EDNS buffer size" help="Advertise the largest UDP DNS response you can receive, in bytes (512–65535). Requires EDNS.">
              {id => <input id={id} type="number" min={512} max={65535} value={o.bufsize} disabled={!o.edns}
                onChange={e => option({bufsize: Number(e.target.value)})}/>}
            </QueryField>
            <QueryField name="ecs" label="Client subnet (ECS)" help="Send an optional IP network prefix in CIDR notation to the server. It may tailor answers to that network. Requires EDNS.">
              {id => <input id={id} value={o.ecs ?? ""} placeholder="198.51.100.0/24" disabled={!o.edns}
                onChange={e => option({ecs: e.target.value})}/>}
            </QueryField>
            <QueryField name="timeout" label="Timeout (seconds)" help="Set how long to wait for a server response before treating the attempt as timed out (1–10 seconds).">
              {id => <input id={id} type="number" min={1} max={10} step={0.5} value={o.timeout}
                onChange={e => option({timeout: Number(e.target.value)})}/>}
            </QueryField>
            <QueryField name="retries" label="Retries" help="Set the number of additional attempts after a failed query (0–3).">
              {id => <input id={id} type="number" min={0} max={3} value={o.retries}
                onChange={e => option({retries: Number(e.target.value)})}/>}
            </QueryField>
            <QueryField name="family" label="Address family" help="Choose whether to contact nameservers over IPv4, IPv6, or either. This does not change the requested record types.">
              {id => <select id={id} value={o.family} onChange={e => option({family: e.target.value as QueryOptions["family"]})}>
                <option value="any">IPv4 and IPv6</option><option value="v4">IPv4 only</option><option value="v6">IPv6 only</option>
              </select>}
            </QueryField>
          </div>
          <button type="button" onClick={() => setDraft(d => ({...d, options: {...options.defaults}}))}>Reset options</button>
        </details>
        <p className="hint lookup-estimate">About {counted(count * draft.types.length, "question")} per server · Ctrl+Enter submits</p>
      </form>
      {error && <p className="alert" role="alert">{error}</p>}
      {receipt && <p className="notice" role="status">{receipt.joined ? "Joined an identical lookup that is already running" :
        "Lookup submitted"} · {counted(receipt.names, "name")} · {counted(receipt.total, "question")}</p>}
      {rejected.length > 0 && <RejectedLines rejected={rejected} total={receipt?.rejected_count ?? rejected.length} remove={removeRejected}/>}
    </section>
    {id && <LookupResult key={id} id={id} defaults={options.defaults} add={add} load={load}/>}
  </>;
}

function RejectedLines({rejected, total, remove}: {rejected: Rejected[]; total: number; remove: () => void}) {
  return <details className="rejected" open={rejected.length <= 10}>
    <summary>{total.toLocaleString()} {total === 1 ? "line was" : "lines were"} skipped</summary>
    <table><thead><tr><th scope="col">Line</th><th scope="col">Input</th><th scope="col">Reason</th></tr></thead>
      <tbody>{rejected.map(r => <tr key={r.line}><td>{r.line}</td><td><code>{r.input}</code></td><td>{r.reason}</td></tr>)}</tbody></table>
    {total > rejected.length && <p className="hint">The first {rejected.length.toLocaleString()} are listed.</p>}
    <button type="button" onClick={remove}>Remove listed lines from the form</button>
  </details>;
}

function optionFlags(options: QueryOptions, defaults: QueryOptions): string[] {
  return (Object.keys(options) as (keyof QueryOptions)[]).filter(k => options[k] !== defaults[k]).map(k =>
    typeof options[k] === "boolean" ? `${options[k] ? "+" : "-"}${k}` : `${k}=${options[k]}`);
}

function serversText(request: LookupRequest): string {
  return serverSources(request.servers).map(({mode, resolvers, custom}) => {
    if (mode === "resolver") return resolvers?.map(r => r.label).join(", ") ?? "Public resolver";
    if (mode === "all") return `All ${resolvers?.length ?? ""} public resolvers`;
    if (mode === "custom") return (custom ?? []).join(", ");
    return MODES[mode][0];
  }).join(" · ");
}

const active = (state?: string) => state === "queued" || state === "running";

function LookupResult({id, defaults, add, load}: {id: string; defaults: QueryOptions; add: Add; load: (r: LookupRequest) => void}) {
  const [status, setStatus] = useState<LookupStatus>();
  const [error, setError] = useState(""), [notice, setNotice] = useState("");
  const [finished, setFinished] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined, wasActive = false;
    async function poll() {
      try {
        const next = await api<LookupStatus>(`lookups/${encodeURIComponent(id)}`, controller.signal);
        setStatus(next); setError("");
        if (active(next.state)) { wasActive = true; timer = window.setTimeout(poll, 1000); }
        else if (wasActive) setFinished(f => f + 1);
      } catch (e) {
        if (controller.signal.aborted) return;
        setError(message(e));
        if (!(e instanceof HttpError && e.status === 404)) timer = window.setTimeout(poll, 3000);
      }
    }
    void poll();
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [id]);
  async function cancel() {
    try {
      await send(`lookups/${encodeURIComponent(id)}/cancel`, "POST");
      setNotice("Cancelling; results collected so far are kept.");
    } catch (e) { setNotice(message(e)); }
  }
  async function edit() {
    try {
      const full = await api<LookupStatus>(path(`lookups/${encodeURIComponent(id)}`, {names: "true"}), new AbortController().signal);
      load(full.request);
    } catch (e) { setNotice(`Could not load the request: ${message(e)}`); }
  }
  async function share() {
    try { await navigator.clipboard.writeText(location.href); setNotice("Link copied."); }
    catch { setNotice(`Copy this link: ${location.href}`); }
  }
  if (error && !status) return <section className="snapshot"><p className="alert" role="alert">Could not load lookup: {error}</p></section>;
  if (!status) return <section className="snapshot"><p role="status">Loading lookup…</p></section>;
  const {request, progress, summary} = status;
  const total = progress?.items_total ?? request.total, done = progress?.items_done ?? 0;
  const flags = optionFlags(request.options, defaults);
  return <section className="snapshot lookup-result" aria-label="Lookup result">
    <div className="snapshot-head"><div><div className="eyebrow">Lookup · {status.created_at}</div>
      <h2>{status.name_count.toLocaleString()} {status.name_count === 1 ? "name" : "names"} · {request.types.join(", ")}
        {request.qclass !== "IN" && ` · ${request.qclass}`}</h2></div>
      <div className="actions">
        {active(status.state) && <button disabled={status.cancel_requested} onClick={() => void cancel()}>
          {status.cancel_requested ? "Cancelling…" : "Cancel"}</button>}
        <button onClick={() => void edit()}>Edit as new lookup</button>
        <button onClick={() => void share()}>Copy link</button>
        <a className="button" href={`/api/v1/lookups/${encodeURIComponent(id)}/export?format=csv`} download>CSV</a>
        <a className="button" href={`/api/v1/lookups/${encodeURIComponent(id)}/export?format=json`} download>JSON</a>
      </div></div>
    <dl className="meta">
      <div><dt>State</dt><dd><span className={`badge lookup-${status.state}`}>{status.state}</span>
        {summary?.reason === "cancelled" && " · cancelled"}{summary?.reason === "failed" && " · worker error"}</dd></div>
      <div><dt>Servers</dt><dd>{serversText(request)}</dd></div>
      <div><dt>Questions</dt><dd>{done.toLocaleString()} / {total.toLocaleString()}</dd></div>
      <div><dt>Queries sent</dt><dd>{(summary?.queries ?? progress?.queries ?? 0).toLocaleString()}</dd></div>
      {summary?.records !== undefined && <div><dt>Records</dt><dd>{summary.records.toLocaleString()}</dd></div>}
    </dl>
    {active(status.state) && <progress max={Math.max(total, 1)} value={done} aria-label="Lookup progress"/>}
    {flags.length > 0 && <p className="hint">Options: <code>{flags.join(" ")}</code></p>}
    {notice && <p className="notice" role="status">{notice}</p>}
    {error && <p className="alert" role="alert">{error}</p>}
    <p className="hint">Results are kept for 30 days. Anyone with the link can view them.</p>
    <Results id={id} status={status} finished={finished} add={add}/>
  </section>;
}

type Filters = {q: string; rcode: string; differs: boolean; trace: boolean};

function Results({id, status, finished, add}: {id: string; status: LookupStatus; finished: number; add: Add}) {
  const [filters, setFilters] = useState<Filters>({q: "", rcode: "", differs: false, trace: true});
  const [query, setQuery] = useState("");
  const [view, setView] = useState<"dig" | "table">(() => localStorage.getItem(VIEW_KEY) === "table" ? "table" : "dig");
  const [rows, setRows] = useState<LookupRow[]>([]), [next, setNext] = useState<string | null>(null);
  const [loading, setLoading] = useState(false), [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => {
    const timer = window.setTimeout(() => setFilters(f => f.q === query.trim() ? f : {...f, q: query.trim()}), 300);
    return () => window.clearTimeout(timer);
  }, [query]);
  const params = (cursor?: string | null): Record<string, string> => ({limit: "100", ...(cursor && {cursor}),
    ...(filters.q && {q: filters.q}), ...(filters.rcode && {rcode: filters.rcode}),
    ...(filters.differs && {differs: "true"}), ...(!filters.trace && {step: "query"})});
  async function fetchPage(cursor: string | null) {
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    setLoading(true); setError("");
    try {
      const page = await api<{items: LookupRow[]; next_cursor: string | null}>(
        path(`lookups/${encodeURIComponent(id)}/results`, params(cursor)), current.signal);
      setRows(r => cursor ? [...r, ...page.items] : page.items); setNext(page.next_cursor);
    } catch (e) {
      if (!current.signal.aborted) setError(message(e));
    } finally {
      if (controller.current === current) { controller.current = null; setLoading(false); }
    }
  }
  useEffect(() => {
    void fetchPage(null);
    return () => controller.current?.abort();
  }, [id, filters, finished, refresh]);
  function choose(v: "dig" | "table") {
    setView(v);
    try { localStorage.setItem(VIEW_KEY, v); } catch { /* optional */ }
  }
  const outcomes = status.summary?.outcomes ?? {};
  const sources = serverSources(status.request.servers), mixed = sources.length > 1;
  const multi = mixed || sources.some(s => s.mode !== "resolver" || (s.resolvers?.length ?? 0) > 1)
    || status.request.options.all_addresses;
  const walked = sources.some(s => WALKED.includes(s.mode));
  return <section className="lookup-results" aria-label="Lookup answers">
    {status.summary?.discovery_queued?.length ? <p className="hint">Zone discovery queued for{" "}
      {status.summary.discovery_queued.join(", ")}. Explorer publishes the zone only if a separate trace confirms it.</p> : null}
    <div className="result-tools">
      <label className="query">Filter<input type="search" value={query} placeholder="name, server, address or record data"
        onChange={e => setQuery(e.target.value)}/></label>
      <label>Outcome<select value={filters.rcode} onChange={e => setFilters(f => ({...f, rcode: e.target.value}))}>
        <option value="">Any</option>{OUTCOMES.map(r => <option key={r} value={r}>{r === "ERROR" ? "No answer / error" : r}
          {outcomes[r] !== undefined ? ` (${outcomes[r].toLocaleString()})` : ""}</option>)}</select></label>
      {multi && <label className="check"><input type="checkbox" checked={filters.differs}
        onChange={e => setFilters(f => ({...f, differs: e.target.checked}))}/>Only answers that differ between servers
        {status.summary?.differing_items !== undefined && ` (${status.summary.differing_items.toLocaleString()})`}</label>}
      {walked && status.request.options.trace && <label className="check"><input type="checkbox" checked={filters.trace}
        onChange={e => setFilters(f => ({...f, trace: e.target.checked}))}/>Trace steps</label>}
      <div className="view-toggle" role="group" aria-label="Result layout">
        <button type="button" aria-pressed={view === "dig"} onClick={() => choose("dig")}>Messages</button>
        <button type="button" aria-pressed={view === "table"} onClick={() => choose("table")}>Table</button>
      </div>
      {active(status.state) && <button type="button" onClick={() => setRefresh(r => r + 1)}>Refresh results</button>}
    </div>
    {Object.keys(outcomes).length > 0 && <p className="outcomes">{Object.entries(outcomes).map(([k, n]) =>
      <button type="button" key={k} className={`badge outcome-${k === "NOERROR" ? "ok" : k === "ERROR" ? "error" : "warn"}`}
        aria-pressed={filters.rcode === k} onClick={() => setFilters(f => ({...f, rcode: f.rcode === k ? "" : k}))}>
        {k === "ERROR" ? "no answer" : k} {n.toLocaleString()}</button>)}</p>}
    {error && <p className="alert" role="alert">Could not load results: {error}</p>}
    {!rows.length ? (loading ? <p role="status">Loading results…</p> :
      <p className="empty">{active(status.state) ? "No answers yet." : "No results match."}</p>) :
      view === "dig" ? <Messages id={id} rows={rows} add={add} mixed={mixed}/> : <ResultTable rows={rows} add={add} mixed={mixed}/>}
    {next && <button type="button" disabled={loading} onClick={() => void fetchPage(next)}>{loading ? "Loading…" : "Load more results"}</button>}
  </section>;
}

function NameLink({name, kind = "name", add, zone, network}: {
  name: string; kind?: "name" | "nameserver"; add?: Add; zone?: string; network?: "zone" | "nameserver";
}) {
  if (!name) return <>.</>;
  return <span className="name-link">{name === "." ? name :
    <a href={kind === "nameserver" ? nameserverRelationshipHref(name, {zone}) : discoverHref(name)}
      title={kind === "nameserver" ? `Open recorded relationships for ${name}` : `Open ${name} in zone or nameserver discovery`}>{name}</a>}
    {network && (name !== "." || network === "zone") && <NetworkLink entity={{kind: network, name}} zone={zone}/>}
    {add && name !== "." && <button type="button" className="add-name" aria-label={`Add ${name} to the lookup`} title="Add to the lookup form"
      onClick={() => add(name)}>+</button>}</span>;
}

const isDnsNs = (record: LookupRecord) => record.type === "NS" && record.class === "IN";

function Rdata({record, add}: {record: LookupRecord; add: Add}) {
  const target = TARGETS[record.type];
  if (!target) return <>{record.rdata}</>;
  const parts = record.rdata.split(" ");
  const [index, kind] = target;
  if (index >= parts.length || !parts[index].endsWith(".")) return <>{record.rdata}</>;
  return <>{parts.slice(0, index).map(p => `${p} `).join("")}<NameLink name={parts[index]} kind={kind} add={add}
    zone={isDnsNs(record) ? record.owner : undefined} network={isDnsNs(record) ? "nameserver" : undefined}/>
    {parts.length > index + 1 && ` ${parts.slice(index + 1).join(" ")}`}</>;
}

function Records({id, row, add}: {id: string; row: LookupRow; add: Add}) {
  const [extra, setExtra] = useState<LookupRecord[]>([]), [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false), [error, setError] = useState("");
  const records = [...row.records, ...extra];
  const more = row.records_truncated && (cursor !== null || !extra.length) && records.length < row.record_count;
  async function loadMore() {
    setLoading(true); setError("");
    try {
      const last = records[records.length - 1];
      const start = cursor ?? (last ? `${last.section}.${last.idx}` : null);
      const page = await api<{items: LookupRecord[]; next_cursor: string | null}>(path(
        `lookups/${encodeURIComponent(id)}/results/${row.item}/${row.ord}/records`, {limit: "5000", ...(start && {cursor: start})}),
        new AbortController().signal);
      setExtra(e => [...e, ...page.items]); setCursor(page.next_cursor);
    } catch (e) { setError(message(e)); } finally { setLoading(false); }
  }
  let section = -1;
  return <>{records.map((r, i) => {
    const heading = r.section !== section ? <div className="dig-comment">;; {SECTIONS[r.section]} SECTION:</div> : null;
    section = r.section;
    return <div key={i}>{heading}<div className="rr"><NameLink name={r.owner} add={add} network={isDnsNs(r) ? "zone" : undefined}/>{`\t${r.ttl}\t${r.class}\t${r.type}\t`}
      <Rdata record={r} add={add}/></div></div>;
  })}
    {more && <div className="dig-comment">;; {counted(row.record_count - records.length, "more record")} ·{" "}
      <button type="button" className="link" disabled={loading} onClick={() => void loadMore()}>
        {loading ? "loading…" : "load the next 5,000"}</button></div>}
    {error && <p role="alert">{error}</p>}</>;
}

function serverLabel(row: LookupRow, mixed: boolean): ReactNode {
  return <>{mixed && <><small className="badge">{MODES[row.server_mode][0]}</small>{" "}</>}
    {row.server_host ? <NameLink name={row.server_host} kind="nameserver" zone={row.zone ?? undefined}
      network={WALKED.includes(row.server_mode) ? "nameserver" : undefined}/> : row.server_label}
    {row.server_host && row.server_label && row.server_label !== row.server_host && ` (${row.server_label})`}
    {row.address && ` ${row.address}`}</>;
}

function Header({row, mixed}: {row: LookupRow; mixed: boolean}) {
  const edns = row.edns;
  return <>
    <div className="dig-comment">;; {row.step === "trace" ? "trace " : ""}{row.name} {row.qclass} {row.qtype} @ {serverLabel(row, mixed)}
      {row.zone && <> · zone <NameLink name={row.zone} network="zone"/></>}</div>
    {row.error ? <div className="dig-comment dig-error">;; {row.rcode ? `status: ${row.rcode} · ` : ""}error: {row.error}
      {row.elapsed_ms != null && ` · ${Math.round(row.elapsed_ms)} ms`}</div> :
      <div className="dig-comment">;; status: <strong>{row.rcode}</strong>{row.flags && `, flags: ${row.flags}`}
        {row.transport && ` · ${row.transport}`}{row.truncated_retry && " (truncated over UDP, retried over TCP)"}
        {row.elapsed_ms != null && ` · ${Math.round(row.elapsed_ms)} ms`}{row.size != null && ` · ${row.size} bytes`}
        {row.messages != null && row.messages > 1 && ` · ${row.messages} messages`}</div>}
    {edns && <div className="dig-comment">;; EDNS: version {edns.version}, udp {edns.udp}{edns.flags.length > 0 && `, flags: ${edns.flags.join(" ")}`}
      {edns.options.map(opt => `; ${opt.name}: ${opt.value}`).join("")}</div>}
  </>;
}

function Messages({id, rows, add, mixed}: {id: string; rows: LookupRow[]; add: Add; mixed: boolean}) {
  const groups: LookupRow[][] = [];
  for (const row of rows) {
    const last = groups[groups.length - 1];
    if (last && last[0].item === row.item) last.push(row); else groups.push([row]);
  }
  return <div className="messages">{groups.map(group => {
    const queries = group.filter(r => r.step === "query");
    const digests = new Set(queries.map(r => r.answer_digest ?? r.error));
    return <article key={`${group[0].item}.${group[0].ord}`} className="lookup-item" aria-label={`${group[0].name} ${group[0].qtype}`}>
      <header><h3><NameLink name={group[0].name} add={add}/> <span className="badge">{group[0].qtype}</span></h3>
        {queries.length > 1 && <span className={`badge ${digests.size > 1 ? "outcome-warn" : "outcome-ok"}`}>
          {digests.size > 1 ? `${digests.size} different answers` : `same answer from ${queries.length} servers`}</span>}</header>
      {group.map(row => <div key={row.ord} className={`lookup-msg${row.step === "trace" ? " lookup-msg-trace" : ""}`}>
        <Header row={row} mixed={mixed}/><Records id={id} row={row} add={add}/></div>)}
    </article>;
  })}</div>;
}

function ResultTable({rows, add, mixed}: {rows: LookupRow[]; add: Add; mixed: boolean}) {
  const headers = ["Name", "Type", "Server", "Status", "Answer", "Flags", "Transport", "Time", "Size", "Records", "NSID"];
  return <TableFrame id="lookup-results" headers={headers}><table><thead><tr>{headers.map(h => <th key={h} scope="col">{h}</th>)}</tr></thead>
    <tbody>{rows.map(row => {
      const answers = row.records.filter(r => r.section === 0);
      return <tr key={`${row.item}.${row.ord}`} className={row.step === "trace" ? "trace-row" : undefined}>
        <td><NameLink name={row.name} add={add} network={answers.some(r => isDnsNs(r) && sameName(r.owner, row.name)) ? "zone" : undefined}/>
          {row.step === "trace" && <small> trace</small>}</td><td>{row.qtype}</td>
        <td>{serverLabel(row, mixed)}</td>
        <td><span className={`badge outcome-${row.error ? "error" : row.rcode === "NOERROR" ? "ok" : "warn"}`}>
          {row.error ? row.error : row.rcode}</span></td>
        <td className="answer">{answers.slice(0, 4).map((r, i) => <div key={i}>{r.type !== row.qtype && `${r.type} `}
          <Rdata record={r} add={add}/></div>)}
          {(answers.length > 4 || row.records_truncated) && <small>more in Messages view or export</small>}</td>
        <td>{row.flags}</td><td>{row.transport}{row.truncated_retry && " (TC)"}</td>
        <td>{row.elapsed_ms != null ? `${Math.round(row.elapsed_ms)} ms` : "—"}</td><td>{row.size ?? "—"}</td>
        <td>{row.record_count}</td><td>{row.nsid ?? "—"}</td></tr>;
    })}</tbody></table></TableFrame>;
}
