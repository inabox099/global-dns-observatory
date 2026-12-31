import React,{useEffect,useState} from 'react'
import {api,url} from './api'

type Category='core'|'discovery'|'lookup'
interface QueryRate { total_qps:number; server_qps:number }
interface ApiGroup { id:string; name:string; user_rpm:number|null; group_rpm:number; users:number }
interface Limits { revision:number; queries:Record<Category,QueryRate>; api:{anonymous_rpm:number; user_rpm:number}; groups:ApiGroup[] }
interface ApiKey { id:string; label:string; prefix:string; created_at:string; revoked_at:string|null }
interface Account { id:string; email:string; group_id:string|null; user_rpm:number|null; effective_rpm:number; keys:ApiKey[] }
interface Accounts { revision:number; users:Account[]; total:number }
type Run=(path:string,method:string,body:object|undefined,done:string)=>Promise<unknown>

const categories:[Category,string,string][]=[
  ['core','Core trace workers','Shared by all running core workers; each gets an equal share.'],
  ['discovery','Explorer discovery worker','Discovery traces and nameserver checks.'],
  ['lookup','Explorer lookup worker','Bulk DNS lookups, including the walks that find their servers.'],
]
const limit=(n:number,unit:string)=>n?`${n} ${unit}`:'unlimited'
const optional=(v:string)=>v.trim()===''?null:Number(v)
const pageSize=50

function QueryRates({limits,run}:{limits:Limits;run:Run}) {
  const [rates,edit]=useState(limits.queries)
  const set=(k:Category,patch:Partial<QueryRate>)=>edit(r=>({...r,[k]:{...r[k],...patch}}))
  return <form onSubmit={e=>{e.preventDefault();void run('/rate-limits/queries','PUT',{revision:limits.revision,...rates},'DNS query rates saved.')}}>
    <h3>DNS query rates</h3>
    <p>Queries per second each worker category may send. 0 is unlimited. Workers pick up changes within about a minute.</p>
    <div className="table-scroll"><table><thead><tr><th>Worker</th><th>Total queries/s</th><th>Per nameserver IP queries/s</th></tr></thead>
      <tbody>{categories.map(([k,label,help])=><tr key={k}><td>{label}<br/><small>{help}</small></td>
        <td><input type="number" min={0} step="any" required value={rates[k].total_qps} aria-label={`${label} total queries per second`}
          onChange={e=>set(k,{total_qps:Number(e.target.value)})}/></td>
        <td><input type="number" min={0} step="any" required value={rates[k].server_qps} aria-label={`${label} queries per second per nameserver`}
          onChange={e=>set(k,{server_qps:Number(e.target.value)})}/></td></tr>)}</tbody></table></div>
    <button>Save query rates</button></form>
}

function ApiLimits({limits,run}:{limits:Limits;run:Run}) {
  const [anonymous,setAnonymous]=useState(String(limits.api.anonymous_rpm)),[user,setUser]=useState(String(limits.api.user_rpm))
  return <form onSubmit={e=>{e.preventDefault();void run('/rate-limits/api','PUT',
    {revision:limits.revision,anonymous_rpm:Number(anonymous),user_rpm:Number(user)},'Explorer API limits saved.')}}>
    <h3>Explorer API requests</h3>
    <p>Requests per minute. 0 is unlimited. Changes apply within 30 seconds.</p>
    <label>Unauthenticated, per client IP <input type="number" min={0} step={1} required value={anonymous} onChange={e=>setAnonymous(e.target.value)}/></label>
    <label>Signed-in users, default per user <input type="number" min={0} step={1} required value={user} onChange={e=>setUser(e.target.value)}/></label>
    <button>Save API limits</button></form>
}

function GroupRow({g,limits,run}:{g:ApiGroup;limits:Limits;run:Run}) {
  const [name,setName]=useState(g.name),[user,setUser]=useState(g.user_rpm===null?'':String(g.user_rpm)),[pool,setPool]=useState(String(g.group_rpm))
  return <tr><td><input required maxLength={100} value={name} aria-label="Group name" onChange={e=>setName(e.target.value)}/></td>
    <td><input type="number" min={0} step={1} value={user} placeholder={`default (${limit(limits.api.user_rpm,'/min')})`} aria-label="Per-user requests per minute" onChange={e=>setUser(e.target.value)}/></td>
    <td><input type="number" min={0} step={1} required value={pool} aria-label="Group requests per minute" onChange={e=>setPool(e.target.value)}/></td>
    <td>{g.users}</td>
    <td><button type="button" onClick={()=>void run(`/api-groups/${url(g.id)}`,'PUT',
        {revision:limits.revision,name,user_rpm:optional(user),group_rpm:Number(pool)},`Group ${name} saved.`)}>Save</button> <button type="button" onClick={()=>{
      if(window.confirm(`Delete group ${g.name}? Its users fall back to the default limit.`))
        void run(`/api-groups/${url(g.id)}?revision=${limits.revision}`,'DELETE',undefined,`Group ${g.name} deleted.`)}}>Delete</button></td></tr>
}

function Groups({limits,run}:{limits:Limits;run:Run}) {
  const [name,setName]=useState(''),[user,setUser]=useState(''),[pool,setPool]=useState('0')
  return <div><h3>User groups</h3>
    <p>A group's per-user limit applies to each member (blank uses the default). Its group limit is one pool shared by all members; 0 is unlimited.</p>
    <div className="table-scroll"><table><thead><tr><th>Name</th><th>Per user /min</th><th>Whole group /min</th><th>Users</th><th/></tr></thead>
      <tbody>{limits.groups.map(g=><GroupRow key={g.id+':'+limits.revision} g={g} limits={limits} run={run}/>)}</tbody></table></div>
    <details><summary>Add group</summary><form onSubmit={e=>{e.preventDefault()
      void run('/api-groups','POST',{revision:limits.revision,name,user_rpm:optional(user),group_rpm:Number(pool)},`Group ${name} added.`).then(()=>{setName('');setUser('');setPool('0')})}}>
      <label>Name <input required maxLength={100} value={name} onChange={e=>setName(e.target.value)}/></label>
      <label>Per user /min <input type="number" min={0} step={1} value={user} placeholder="default" onChange={e=>setUser(e.target.value)}/></label>
      <label>Whole group /min <input type="number" min={0} step={1} required value={pool} onChange={e=>setPool(e.target.value)}/></label>
      <button>Add group</button></form></details></div>
}

function AccountRow({a,groups,revision,run,onKey}:{a:Account;groups:ApiGroup[];revision:number;run:Run;onKey:(email:string,key:string)=>void}) {
  const [group,setGroup]=useState(a.group_id??''),[user,setUser]=useState(a.user_rpm===null?'':String(a.user_rpm)),[label,setLabel]=useState('')
  return <tr><td>{a.email}</td>
    <td><select value={group} aria-label={`Group of ${a.email}`} onChange={e=>setGroup(e.target.value)}><option value="">No group</option>
      {groups.map(g=><option key={g.id} value={g.id}>{g.name}</option>)}</select></td>
    <td><input type="number" min={0} step={1} value={user} placeholder="inherit" aria-label={`Override for ${a.email}`} onChange={e=>setUser(e.target.value)}/>
      <br/><small>now {limit(a.effective_rpm,'/min')}</small></td>
    <td><button type="button" onClick={()=>void run(`/api-users/${url(a.id)}`,'PUT',
      {revision,group_id:group||null,user_rpm:optional(user)},`Limits for ${a.email} saved.`)}>Save</button></td>
    <td>{a.keys.map(k=><div key={k.id}><code>{k.prefix}&hellip;</code> {k.label} {k.revoked_at?<small>(revoked)</small>:
      <button type="button" onClick={()=>{if(window.confirm(`Revoke key ${k.label}?`))
        void run(`/api-keys/${url(k.id)}?revision=${revision}`,'DELETE',undefined,`Key ${k.label} revoked.`)}}>Revoke</button>}</div>)}
      <form onSubmit={e=>{e.preventDefault();void run(`/api-users/${url(a.id)}/keys`,'POST',{revision,label},'').then(r=>{
        const created=r as {key?:string}|undefined;if(created?.key){onKey(a.email,created.key);setLabel('')}})}}>
        <input required maxLength={100} value={label} placeholder="Key label" aria-label={`New key label for ${a.email}`} onChange={e=>setLabel(e.target.value)}/>
        <button>Create key</button></form></td></tr>
}

function Users({groups,csrf,serial,run}:{groups:ApiGroup[];csrf:string;serial:number;run:Run}) {
  const [list,load]=useState<Accounts|null>(null),[search,query]=useState(''),[offset,page]=useState(0),[shown,show]=useState<{email:string;key:string}|null>(null)
  const [failed,fail]=useState('')
  useEffect(()=>{let active=true
    api<Accounts>(`/api-users?search=${url(search)}&offset=${offset}&limit=${pageSize}`).then(v=>{if(active){load(v);fail('')}})
      .catch(e=>{if(active)fail(e instanceof Error?e.message:'Request failed')})
    return ()=>{active=false}},[search,offset,serial,csrf])
  return <div><h3>Explorer users and API keys</h3>
    <p>Users are Explorer accounts. They authenticate API calls with their session or an API key sent as <code>Authorization: Bearer &lt;key&gt;</code>.
      The user override wins over the group's per-user limit, which wins over the default.</p>
    {shown && <p role="status" className="notice">New API key for {shown.email} (shown once): <code>{shown.key}</code> <button type="button" onClick={()=>show(null)}>Dismiss</button></p>}
    <label>Search email <input value={search} onChange={e=>{query(e.target.value);page(0)}}/></label>
    {failed && <p role="alert">{failed}</p>}
    {!list?<p>Loading users&hellip;</p>:<><div className="table-scroll"><table><thead><tr><th>Email</th><th>Group</th><th>Override /min</th><th/><th>API keys</th></tr></thead>
      <tbody>{list.users.map(a=><AccountRow key={a.id+':'+list.revision} a={a} groups={groups} revision={list.revision} run={run}
        onKey={(email,key)=>show({email,key})}/>)}</tbody></table></div>
      <p>{list.total} user(s). {offset>0 && <button type="button" onClick={()=>page(Math.max(0,offset-pageSize))}>Previous</button>} {offset+pageSize<list.total &&
        <button type="button" onClick={()=>page(offset+pageSize)}>Next</button>}</p></>}</div>
}

export function RateLimitManager({csrf,onError}:{csrf:string;onError:(e:unknown)=>void}) {
  const [limits,load]=useState<Limits|null>(null),[serial,refresh]=useState(0),[busy,lock]=useState(false),[note,notify]=useState('')
  useEffect(()=>{let active=true
    api<Limits>('/rate-limits').then(v=>{if(active)load(v)}).catch(e=>{if(active)onError(e)})
    return ()=>{active=false}},[serial])
  const run:Run=async(path,method,body,done)=>{
    lock(true)
    try {const result=await api(path,method,body,csrf);notify(done);return result}catch(e){onError(e)}finally{lock(false);refresh(n=>n+1)}
  }
  if(!limits) return <section><h2>Rate limits</h2><p>Loading rate limits&hellip;</p></section>
  return <section><h2>Rate limits</h2>
    {note && <p role="status">{note}</p>}
    <fieldset disabled={busy} className="rate-limits">
      <QueryRates key={'q:'+limits.revision} limits={limits} run={run}/>
      <ApiLimits key={'a:'+limits.revision} limits={limits} run={run}/>
      <Groups limits={limits} run={run}/>
      <Users groups={limits.groups} csrf={csrf} serial={serial} run={run}/>
    </fieldset></section>
}
