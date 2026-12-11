import {useEffect,useRef,useState} from 'react'
import {api,ApiError,url,type AuthorizeRequest,type Grant,type PolicyDoc,type PolicyOverview,type PolicyPreview,type PolicyVersion} from './api'

interface ClassRow { id:string; qname:string; qtype:string; expected_rcode:string; rates:string }
interface Draft {
  authorized:Grant[]
  fixture:{enabled:boolean; zone:string; answer_ip:string; observation_dir:string}
  rate:{enabled:boolean; stage_ms:string; timeout_ms:string; classes:ClassRow[]}
}
type FixtureField = 'zone'|'answer_ip'|'observation_dir'

const defaultClasses:ClassRow[]=[
  {id:'apex_soa',qname:'@',qtype:'SOA',expected_rcode:'0',rates:'4, 12, 20, 40'},
  {id:'absent_a',qname:'_rrl-absent',qtype:'A',expected_rcode:'3',rates:'2, 4, 8, 16, 32'},
]
const statusLabel={not_configured:'Not configured',missing:'File missing',invalid:'Invalid file',loaded:'Loaded'}
const key=(g:Grant)=>JSON.stringify([g.zone,g.probe_type,g.endpoint,Object.entries(g.parameters).sort()])
const num=(s:string)=>s.trim()===''?NaN:Number(s)
const zoneName=(s:string)=>{const z=s.trim().toLowerCase();return z.endsWith('.')?z:z+'.'}
const describe=(g:Grant)=>`${g.probe_type} for ${g.zone} → ${g.endpoint}${g.parameters.selector?` (selector ${g.parameters.selector})`:''}`

function toDraft(doc:PolicyDoc|null):Draft {
  const fixture=doc?.recursion_fixture, rate=doc?.rate_limit
  return {
    authorized:doc?.authorized.map(g=>({...g,parameters:{...g.parameters}}))??[],
    fixture:{enabled:!!fixture,zone:fixture?.zone??'',answer_ip:fixture?.answer_ip??'',
      observation_dir:fixture?.observation_dir??'recursion-observations'},
    rate:{enabled:!!rate,stage_ms:String(rate?.stage_ms??1500),timeout_ms:String(rate?.timeout_ms??400),
      classes:rate?Object.entries(rate.classes).map(([id,c])=>({id,qname:c.qname,qtype:c.qtype,
        expected_rcode:String(c.expected_rcode),rates:c.rates.join(', ')})):defaultClasses},
  }
}

function fromDraft(d:Draft):PolicyDoc {
  return {
    authorized:d.authorized,
    recursion_fixture:d.fixture.enabled?{zone:d.fixture.zone.trim(),answer_ip:d.fixture.answer_ip.trim(),
      observation_dir:d.fixture.observation_dir.trim()}:null,
    rate_limit:d.rate.enabled?{stage_ms:num(d.rate.stage_ms),timeout_ms:num(d.rate.timeout_ms),
      classes:Object.fromEntries(d.rate.classes.map(c=>[c.id.trim(),{qname:c.qname.trim(),qtype:c.qtype.trim().toUpperCase(),
        expected_rcode:num(c.expected_rcode),rates:c.rates.split(',').map(r=>r.trim()).filter(Boolean).map(Number)}]))}:null,
  }
}

export function PolicyManager({csrf,request,onSaved,onError}:{
  csrf:string; request:AuthorizeRequest|null; onSaved:()=>void; onError:(e:unknown)=>void
}) {
  const [overview,setOverview]=useState<PolicyOverview|null>(null),[draft,setDraft]=useState<Draft>(()=>toDraft(null))
  const [preview,setPreview]=useState<PolicyPreview|null>(null),[open,setOpen]=useState(false)
  const [notice,setNotice]=useState(''),[problem,setProblem]=useState(''),[working,setWorking]=useState(false)
  const [filter,setFilter]=useState(''),[add,setAdd]=useState({zone:'',probe_type:'mx_lookup',endpoint:'',selector:''})
  const [password,setPassword]=useState(''),[attested,setAttested]=useState(false)
  const section=useRef<HTMLElement>(null),endpointInput=useRef<HTMLInputElement>(null)
  const fail=(e:unknown)=>{if(e instanceof ApiError && e.status===401)onError(e);else setProblem(e instanceof Error?e.message:'Request failed')}
  const load=async()=>{
    try {const next=await api<PolicyOverview>('/policy');setOverview(next);setDraft(toDraft(next.document));setPreview(null)}
    catch(e){fail(e)}
  }
  useEffect(()=>{void load()},[csrf])
  useEffect(()=>{setPreview(null)},[draft])
  useEffect(()=>{if(!request)return
    setOpen(true);setProblem('')
    setAdd(a=>({...a,zone:request.zone,probe_type:request.probe_type,endpoint:'',selector:''}))
    setNotice(overview?.editable && overview.status!=='not_configured'
      ?`Enter the endpoint to authorize for ${request.probe_type} on ${request.zone}, add it, then review and save.`
      :`${request.probe_type} on ${request.zone} needs an authorization, but this console cannot edit the policy. Ask the operator who manages the policy file.`)
    const timer=setTimeout(()=>{section.current?.scrollIntoView({block:'start'});endpointInput.current?.focus()},50)
    return ()=>clearTimeout(timer)
  },[request?.nonce])

  if(!overview) return <section ref={section}><h2>Authorization policy</h2><p>{problem||'Loading policy…'}</p></section>
  const editable=overview.editable && overview.status!=='not_configured'
  const dirty=JSON.stringify(fromDraft(draft))!==JSON.stringify(fromDraft(toDraft(overview.document)))
  const active=new Set(overview.active_probe_types)
  const protocol=new Set(overview.protocol_probe_types)
  const savedKeys=new Set(overview.document?.authorized.map(key)??[])
  const issues=new Map(overview.document?.authorized.map((g,i)=>[key(g),overview.issues[i]])??[])
  const term=filter.trim().toLowerCase()
  const rows=draft.authorized.map((g,i)=>({g,i})).filter(({g})=>!term ||
    `${g.zone} ${g.probe_type} ${g.endpoint} ${g.parameters.selector??''}`.toLowerCase().includes(term))
  const status={
    not_configured:'No policy file is configured for the admin service (GDO_POLICY_CONFIG is unset). Record and rate-limit checks stay unavailable; zone transfer and recursion checks need no policy.',
    missing:`The policy file ${overview.path} does not exist yet.${editable?' Saving creates it.':''}`,
    invalid:`The policy file ${overview.path} is invalid: ${overview.error}. Workers deny every policy check until it is fixed.`,
    loaded:`${overview.document?.authorized.length??0} authorization(s) in ${overview.path}.`,
  }[overview.status]
  const setFixture=(field:FixtureField,value:string)=>setDraft(d=>({...d,fixture:{...d.fixture,[field]:value}}))
  const setClass=(i:number,field:keyof ClassRow,value:string)=>setDraft(d=>({...d,rate:{...d.rate,
    classes:d.rate.classes.map((c,j)=>j===i?{...c,[field]:value}:c)}}))

  const review=async()=>{
    const ids=draft.rate.classes.map(c=>c.id.trim())
    if(draft.rate.enabled && new Set(ids).size!==ids.length){setProblem('Query class IDs must be unique.');return}
    setWorking(true);setProblem('');setNotice('')
    try {
      const result=await api<PolicyPreview>('/policy/preview','POST',{revision:overview.revision,document:fromDraft(draft)},csrf)
      setPreview(result);setPassword('');setAttested(false)
    } catch(e){fail(e)} finally {setWorking(false)}
  }
  const save=async()=>{
    setWorking(true);setProblem('')
    try {
      const result=await api<{revision:string;version:string}>('/policy','PUT',
        {revision:overview.revision,document:fromDraft(draft),password,confirm:true},csrf)
      setPassword('');setAttested(false)
      await load()
      setNotice(`Policy saved as version ${result.version}. Workers and the scheduler apply it to the next check they start.`)
      onSaved()
    } catch(e){fail(e)} finally {setWorking(false)}
  }
  const restore=async(version:PolicyVersion)=>{
    setProblem('')
    try {
      const {document}=await api<{document:PolicyDoc}>(`/policy/history/${url(version.id)}`)
      setDraft(toDraft(document))
      setNotice(`Loaded the version from ${version.saved_at} into the editor. Review and save to restore it.`)
    } catch(e){fail(e)}
  }

  return <section ref={section} aria-labelledby="policy-heading">
    <h2 id="policy-heading">Authorization policy</h2>
    <p>{statusLabel[overview.status]} · {editable?'Editable':'Read-only'} · Grants which zone, check and endpoint
      combinations workers may probe. Inventory, groups and logins never grant authorization.</p>
    <p className={overview.status==='loaded'?'':'notice'}>{status}</p>
    {overview.status!=='not_configured' && !overview.editable && <p className="notice">This admin service shows the
      policy read-only. To edit it here, start the service with <code>compose.admin-policy-edit.yaml</code> (see docs/admin.md).</p>}
    {notice && <p role="status" className="notice">{notice}</p>}
    {problem && <p role="alert" className="notice error">{problem}</p>}
    <details open={open} onToggle={e=>setOpen(e.currentTarget.open)}><summary>{editable?'Manage authorizations':'View authorizations'}
      {dirty && <span> · unsaved changes</span>}</summary>
    <h3>Authorized endpoints</h3>
    <label>Filter <input type="search" value={filter} onChange={e=>setFilter(e.target.value)} placeholder="zone, check or endpoint"/></label>
    <fieldset disabled={!editable || working}>
      <legend>Policy draft</legend>
      <div className="table-scroll"><table aria-label="Authorized endpoints"><thead><tr>
        <th scope="col">Zone</th><th scope="col">Check</th><th scope="col">Endpoint</th><th scope="col">DKIM selector</th>
        <th scope="col">State</th>{editable && <th scope="col">Action</th>}
      </tr></thead><tbody>
        {rows.map(({g,i})=>{const k=key(g),issue=issues.get(k)
          return <tr key={k+':'+i}><td>{g.zone}</td>
            <td>{g.probe_type}{active.has(g.probe_type) && <span className="badge">active test</span>}</td>
            <td>{g.endpoint}</td><td>{g.parameters.selector??''}</td>
            <td>{protocol.has(g.probe_type)?'Not needed: DNS protocol check, runs without authorization. Remove this entry.':
              !savedKeys.has(k)?'Not saved yet':issue?`Denied: ${issue}`:'In effect'}</td>
            {editable && <td><button type="button" className="secondary" onClick={()=>setDraft(d=>({...d,
              authorized:d.authorized.filter((_,j)=>j!==i)}))}>Remove</button></td>}</tr>})}
        {!rows.length && <tr><td colSpan={editable?6:5}>{term?'No authorizations match the filter.':'No endpoints are authorized.'}</td></tr>}
      </tbody></table></div>
      {editable && <form onSubmit={e=>{e.preventDefault()
        const grant:Grant={zone:zoneName(add.zone),probe_type:add.probe_type,endpoint:add.endpoint.trim(),
          parameters:add.probe_type==='dkim_key'?{selector:add.selector.trim()}:{}}
        if(draft.authorized.some(g=>key(g)===key(grant))){setProblem('That authorization is already listed.');return}
        setDraft(d=>({...d,authorized:[...d.authorized,grant]}));setAdd(a=>({...a,endpoint:'',selector:''}));setProblem('')
      }}><h4>Add an authorization</h4><div className="grid">
        <label>Zone <input required value={add.zone} placeholder="example.com." onChange={e=>setAdd({...add,zone:e.target.value})}/></label>
        <label>Check <select value={add.probe_type} onChange={e=>setAdd({...add,probe_type:e.target.value})}>
          {overview.probe_types.map(p=><option key={p}>{p}</option>)}</select></label>
        <label>Endpoint IP <input ref={endpointInput} required value={add.endpoint} placeholder="public IPv4 or IPv6"
          onChange={e=>setAdd({...add,endpoint:e.target.value})}/></label>
        {add.probe_type==='dkim_key' && <label>DKIM selector <input required pattern="[A-Za-z0-9_\-]{1,63}" value={add.selector}
          onChange={e=>setAdd({...add,selector:e.target.value})}/></label>}
      </div>
        {active.has(add.probe_type) && <p className="notice">{add.probe_type} actively tests the endpoint. Only authorize
          servers you operate or have written permission to test.</p>}
        <button>Add to draft</button></form>}

      <h3>Controlled recursion fixture</h3>
      <p>Optional for resolver_behavior: corroborates recursion through a zone you operate, outside every tested zone. Its
        authoritative server writes query observations into the directory below, relative to the policy file. Without a
        fixture the check queries random names under iis.se., icann.org. and ripe.net.</p>
      <label className="check"><input type="checkbox" checked={draft.fixture.enabled}
        onChange={e=>setDraft(d=>({...d,fixture:{...d.fixture,enabled:e.target.checked}}))}/> Configure a fixture</label>
      {draft.fixture.enabled && <div className="grid">
        <label>Fixture zone <input required value={draft.fixture.zone} onChange={e=>setFixture('zone',e.target.value)}/></label>
        <label>Answer IPv4 <input required value={draft.fixture.answer_ip} onChange={e=>setFixture('answer_ip',e.target.value)}/></label>
        <label>Observation directory <input required value={draft.fixture.observation_dir}
          onChange={e=>setFixture('observation_dir',e.target.value)}/></label></div>}

      <h3>Rate-limit plan</h3>
      <p>Required for ns_rate_limit. Query names without a trailing dot, and <code>@</code> for the apex, are placed inside
        each authorized zone, so one plan can serve several zones.</p>
      <label className="check"><input type="checkbox" checked={draft.rate.enabled}
        onChange={e=>setDraft(d=>({...d,rate:{...d.rate,enabled:e.target.checked}}))}/> Configure a rate-limit plan</label>
      {draft.rate.enabled && <>
        <div className="grid">
          <label>Stage duration (ms) <input type="number" min={500} max={50000} required value={draft.rate.stage_ms}
            onChange={e=>setDraft(d=>({...d,rate:{...d.rate,stage_ms:e.target.value}}))}/></label>
          <label>Query timeout (ms) <input type="number" min={100} max={2000} required value={draft.rate.timeout_ms}
            onChange={e=>setDraft(d=>({...d,rate:{...d.rate,timeout_ms:e.target.value}}))}/></label></div>
        <div className="table-scroll"><table className="cells" aria-label="Rate-limit query classes"><thead><tr>
          <th scope="col">Class ID</th><th scope="col">Query name</th><th scope="col">Type</th>
          <th scope="col">Expected RCODE</th><th scope="col">Rates (qps, increasing)</th><th scope="col">Action</th>
        </tr></thead><tbody>{draft.rate.classes.map((c,i)=><tr key={i}>
          <td><input aria-label="Class ID" value={c.id} onChange={e=>setClass(i,'id',e.target.value)}/></td>
          <td><input aria-label="Query name" value={c.qname} onChange={e=>setClass(i,'qname',e.target.value)}/></td>
          <td><input aria-label="Query type" value={c.qtype} onChange={e=>setClass(i,'qtype',e.target.value)}/></td>
          <td><input aria-label="Expected RCODE" type="number" min={0} max={4095} value={c.expected_rcode}
            onChange={e=>setClass(i,'expected_rcode',e.target.value)}/></td>
          <td><input aria-label="Rates" value={c.rates} onChange={e=>setClass(i,'rates',e.target.value)}/></td>
          <td><button type="button" className="secondary" disabled={draft.rate.classes.length<=1} onClick={()=>setDraft(d=>({...d,
            rate:{...d.rate,classes:d.rate.classes.filter((_,j)=>j!==i)}}))}>Remove</button></td></tr>)}</tbody></table></div>
        <button type="button" className="secondary" disabled={draft.rate.classes.length>=16} onClick={()=>setDraft(d=>({...d,
          rate:{...d.rate,classes:[...d.rate.classes,{id:'',qname:'@',qtype:'SOA',expected_rcode:'0',rates:'4, 12'}]}}))}>Add query class</button>
        {overview.budgets.length>0 && <ul>{overview.budgets.map(b=><li key={b.zone+b.endpoint}>Saved plan for {b.zone} → {b.endpoint}:
          up to {b.max_sends.toLocaleString()} sends over {Math.ceil(b.max_seconds)} s per run.</li>)}</ul>}
      </>}

      <p className="actions"><button type="button" disabled={!dirty && overview.status==='loaded'} onClick={()=>void review()}>
        Review changes</button> <button type="button" className="secondary" disabled={!dirty} onClick={()=>{
          setDraft(toDraft(overview.document));setProblem('');setNotice('')}}>Discard changes</button></p>

      {preview && <div className="review" aria-live="polite"><h3>Review policy change</h3>
        <ul>
          {preview.changes.added.map(g=><li key={'+'+key(g)}>Add {describe(g)}{active.has(g.probe_type)?' (active test)':''}</li>)}
          {preview.changes.removed.map(g=><li key={'-'+key(g)}>Remove {describe(g)}</li>)}
          {preview.changes.fixture_changed && <li>The recursion fixture changes.</li>}
          {preview.changes.rate_limit_changed && <li>The rate-limit plan changes.</li>}
          {preview.unchanged && <li>No change to the file.</li>}
          {!preview.unchanged && !preview.changes.added.length && !preview.changes.removed.length &&
            !preview.changes.fixture_changed && !preview.changes.rate_limit_changed && <li>Formatting only; the file is rewritten
            in the console layout and comments are not kept (the current version stays in history).</li>}
        </ul>
        {(preview.impact.schedules>0 || preview.impact.live_tasks>0) && <p className="notice">
          {preview.impact.schedules} recurring schedule(s) use removed authorizations and will stop submitting.{' '}
          {preview.impact.live_tasks} queued or running task(s) use them; workers deny tasks that have not started.</p>}
        {preview.budgets.length>0 && <ul>{preview.budgets.map(b=><li key={b.zone+b.endpoint}>Rate limiting {b.zone} →
          {' '}{b.endpoint}: up to {b.max_sends.toLocaleString()} sends over {Math.ceil(b.max_seconds)} s per run.</li>)}</ul>}
        {!preview.unchanged && <form onSubmit={e=>{e.preventDefault();void save()}}>
          <label>Confirm with your admin password <input type="password" autoComplete="current-password" required
            value={password} onChange={e=>setPassword(e.target.value)}/></label>
          <label className="check"><input type="checkbox" required checked={attested} onChange={e=>setAttested(e.target.checked)}/>
            {' '}I operate the authorized endpoints or have written permission to test them.</label>
          <button disabled={!password || !attested}>Save policy</button></form>}
      </div>}
    </fieldset>

    <details><summary>Version history ({overview.history.length})</summary>
        {overview.history.length?<ul>{overview.history.map(v=><li key={v.id}>
          <strong>{v.saved_at.slice(0,19).replace('T',' ')} UTC</strong> · {v.kind==='captured'?'Found on disk':'Saved'} ·
          {' '}{v.summary} · <code>{v.sha256.slice(0,12)}</code>{v.sha256===overview.revision && ' (current)'}
          {editable && v.sha256!==overview.revision && <> <button type="button" className="secondary" disabled={working}
            onClick={()=>void restore(v)}>Load into editor</button></>}</li>)}</ul>
          :<p>No versions have been saved from the console yet.</p>}
    </details></details>
    <p><button type="button" className="secondary" onClick={()=>{
      if(!dirty || confirm('Discard unsaved policy changes and reload?')){setNotice('');setProblem('');void load()}
    }}>Reload policy</button></p>
  </section>
}
