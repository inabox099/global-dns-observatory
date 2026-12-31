import React,{useEffect,useState} from 'react'
import {createRoot} from 'react-dom/client'
import {api,ApiError,url,type AuthorizeRequest,type Config,type Detail,type Preview,type PreviewMembership,type PreviewResult,type RunInitial,type RunNow,type RunNowResult,type Save,type Source} from './api'
import {GroupEditor,InitialDiscovery,InventoryEditor,ReferralCacheEditor,ZoneEditor} from './editors'
import {CsvImport,pageSize,ZoneTable} from './ZoneInventory'
import {PolicyManager} from './Policy'
import {ResolverManager} from './Resolvers'
import {RateLimitManager} from './RateLimits'
import './style.css'

function Console() {
  const [csrf,token]=useState(''),[password,pass]=useState(''),[msg,message]=useState('')
  const [cfg,config]=useState<Config|null>(null),[detail,show]=useState<Detail|null>(null)
  const [zone,select]=useState(''),[source,switchSource]=useState('admin'),[group,groupName]=useState('')
  const [search,query]=useState(''),[offset,page]=useState(0),[serial,refresh]=useState(0),[busy,lock]=useState(false)
  const [authorizeRequest,requestAuthorization]=useState<AuthorizeRequest|null>(null)
  const report=(e:unknown)=>{if(e instanceof ApiError && e.status===401){token('');config(null);show(null)}
    message(e instanceof Error?e.message:'Request failed')}
  useEffect(()=>{api<{csrf_token:string}>('/session').then(v=>token(v.csrf_token)).catch(e=>{
    if(!(e instanceof ApiError && e.status===401)) report(e)
  })},[])
  useEffect(()=>{if(!csrf)return
    let active=true; config(null);show(null)
    Promise.all([api<Config>(`/config?search=${url(search)}&offset=${offset}&limit=${pageSize}`),zone?api<Detail>('/zones/'+url(zone)):Promise.resolve(null)])
      .then(([c,d])=>{if(active){
        if(offset && offset>=c.total){page(Math.floor(Math.max(0,c.total-1)/pageSize)*pageSize);return}
        config(c);show(d)
      }}).catch(e=>{if(active){report(e);if(zone)select('')}})
    return ()=>{active=false}
  },[csrf,zone,serial,search,offset])
  const save:Save=async(path,method,body,nextZone)=>{
    if(busy)return;lock(true)
    try {await api(path,method,body,csrf);message('Configuration saved.');if(nextZone!==undefined)select(nextZone);refresh(n=>n+1)}
    catch(e){report(e)}finally{lock(false)}
  }
  const preview:Preview=async(group,body)=>api<PreviewResult>(`/groups/${url(group)}/preview`,'POST',body,csrf)
  const previewMembership:PreviewMembership=async(zone,body)=>api(`/zones/${url(zone)}/group/preview`,'POST',body,csrf)
  const importCsv=async(source:Source,file:File)=>{
    if(busy)return
    lock(true)
    try {
      const path=`/inventory/${url(source.source)}/import`+(source.head?`?head=${url(source.head)}`:'')
      const result=await api<{added:number;skipped:number}>(path,'POST',file,csrf)
      message(`CSV import into ${source.source}: ${result.added} added, ${result.skipped} already in this source.`)
      refresh(n=>n+1)
    } catch(e) { report(e) } finally { lock(false) }
  }
  const runNow:RunNow=async(zone,probe,scope)=>{
    lock(true)
    try {
      const result=await api<RunNowResult>(
        `/zones/${url(zone)}/probes/${url(probe)}/run-now`,'POST',{scope},csrf)
      if(result.task_ids.length>1)
        return `${probe} for ${zone}: queued ${result.queued} check(s), ${result.active} already queued or running. Run IDs: ${result.task_ids.join(', ')}`
      return `${result.already_active?'Already queued or running':'Queued'}: ${probe} for ${zone} Run ID: ${result.task_id}`
    } catch(e) {
      if(e instanceof ApiError && e.status===401) report(e)
      throw e
    } finally { lock(false) }
  }
  const runInitial:RunInitial=async(zone,probe,body)=>{
    if(busy)return
    lock(true)
    try {
      const result=await api<{task_id:string}>(`/zones/${url(zone)}/initial-probes/${url(probe)}`,'POST',body,csrf)
      message(`Initial ${probe} request accepted. Run ID: ${result.task_id}`)
    } catch(e) { report(e) } finally { lock(false) }
  }
  return <main><header><small>GLOBAL DNS OBSERVATORY</small><h1>Configuration console</h1></header>
    {msg && <p role="status" className="notice">{msg}</p>}
    {!csrf?<section><h2>Operator login</h2><form onSubmit={async e=>{e.preventDefault()
      try {const v=await api<{csrf_token:string}>('/login','POST',{password});pass('');message('');token(v.csrf_token)}catch(err){report(err)}
    }}><label>Password <input type="password" autoComplete="current-password" required value={password} onChange={e=>pass(e.target.value)}/></label><button>Log in</button></form></section>:
    <><nav><button onClick={()=>refresh(n=>n+1)}>Reload configuration</button> <button onClick={async()=>{
      try{await api('/logout','POST',{},csrf);token('');config(null);show(null);message('Logged out.')}catch(e){report(e)}
    }}>Log out</button></nav>
    {!cfg?<p>Loading configuration&hellip;</p>:<fieldset disabled={busy}><legend>Operator controls</legend>
    <section><h2>Recurring scheduler</h2><p>{cfg.paused?'Paused':'Enabled'} &middot; CLI and whole-IANA sweep are independent.</p>
      <button onClick={()=>void save('/recurrence','PUT',{revision:cfg.revision,paused:!cfg.paused})}>{cfg.paused?'Resume recurrence':'Pause recurrence'}</button></section>
    <ReferralCacheEditor key={'cache:'+cfg.revision} cfg={cfg} save={save}/>
    <section><h2>Scheduling groups</h2><form onSubmit={e=>{e.preventDefault();void save('/groups','POST',{revision:cfg.revision,name:group})}}>
      <label>New group name <input required maxLength={100} value={group} onChange={e=>groupName(e.target.value)}/></label><button>Create group</button></form>
      {cfg.groups.map(g=><GroupEditor key={g.id+':'+cfg.revision} g={g} cfg={cfg} save={save} preview={preview}/>)}</section>
    <section><h2>Zone inventory</h2>
    <ZoneTable cfg={cfg} search={search} offset={offset} onSearch={term=>{query(term);page(0)}} onPage={page} onSelect={select}/>
    <CsvImport sources={cfg.sources.filter(s=>s.kind==='manual')} onImport={importCsv}/>
    <details><summary>Add inventory entry</summary><label>Manual source <select value={source} onChange={e=>switchSource(e.target.value)}>
      {cfg.sources.filter(s=>s.kind==='manual').map(s=><option key={s.source}>{s.source}</option>)}</select></label>
      {cfg.sources.filter(s=>s.kind==='manual' && s.source===source).map(s=><InventoryEditor key={s.source+':'+s.head} source={s} save={save}/>)}</details></section>
    {detail && <><ZoneEditor key={detail.zone+':'+serial} detail={detail} cfg={cfg} save={save} previewMembership={previewMembership} runNow={runNow}
      authorize={(zone,probe_type)=>requestAuthorization(r=>({zone,probe_type,nonce:(r?.nonce??0)+1}))}/>
      <InitialDiscovery detail={detail} run={runInitial}
        authorize={(zone,probe_type)=>requestAuthorization(r=>({zone,probe_type,nonce:(r?.nonce??0)+1}))}/></>}</fieldset>}
    <PolicyManager csrf={csrf} request={authorizeRequest} onSaved={()=>refresh(n=>n+1)} onError={report}/>
    <ResolverManager csrf={csrf} onError={report}/>
    <RateLimitManager csrf={csrf} onError={report}/></>}
  </main>
}
createRoot(document.getElementById('root')!).render(<React.StrictMode><Console/></React.StrictMode>)
