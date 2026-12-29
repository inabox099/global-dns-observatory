import {useState} from 'react'
import {url, type Authorize, type Config, type Detail, type Entry, type Group, type InitialProbe, type Mode, type Preview, type PreviewMembership, type Rule, type RunInitial, type RunNow, type Save, type Source} from './api'

const minutes = {min:1,max:525600,step:1,type:'number'} as const
const split = (s:string) => s.split(',').map(x=>x.trim()).filter(Boolean)

export function InventoryEditor({source,entry,save}:{source:Source; entry?:Entry; save:Save}) {
  const [zone,setZone]=useState(entry?.zone??''), [tags,setTags]=useState(entry?.tags.join(', ')??'')
  const [ns,setNS]=useState(entry?.expected_ns?.join(', ')??'')
  const path='/inventory/'+url(source.source)
  if(source.kind!=='manual') return <p>{source.source}: read-only inventory.</p>
  return <form onSubmit={e=>{e.preventDefault();void save(path,'PUT',{head:source.head,entry:{zone,tags:split(tags),expected_ns:ns?split(ns):null}},zone)}}>
    <h4>{entry?'Edit':'Add to'} source: {source.source}</h4>
    <label>Zone name <input required value={zone} readOnly={!!entry} placeholder="example.com." onChange={e=>setZone(e.target.value)}/></label>
    <label>Tags (comma-separated) <input value={tags} onChange={e=>setTags(e.target.value)}/></label>
    <label>Expected nameservers (comma-separated) <input value={ns} onChange={e=>setNS(e.target.value)}/></label>
    <button>Save inventory entry</button> {entry && <button className="secondary" type="button" onClick={()=>{
      if(confirm(`Withdraw ${zone} from ${source.source}? Other sources and history are retained.`))
        void save(path+'/withdraw','POST',{head:source.head,zone},'')
    }}>Withdraw from this source</button>}
  </form>
}

export function GroupEditor({g,cfg,save,preview}:{g:Group;cfg:Config;save:Save;preview:Preview}) {
  const [name,setName]=useState(g.name),[values,setValues]=useState<Record<string,number>>(g.defaults)
  const path='/groups/'+g.id
  return <details><summary>{g.name} ({g.members} members)</summary><form onSubmit={async e=>{
    e.preventDefault()
    try {
      const impact=await preview(g.id,{revision:cfg.revision,name,defaults:values})
      const sample=impact.zones.map(z=>`${z.zone}: ${z.changes.map(c=>`${c.probe_type} ${c.from_minutes??'off'} → ${c.to_minutes??'off'}`).join(', ')}`).join('\n')
      if(confirm(`Save ${name}? ${impact.affected} zone(s) change effective intervals. Explicit overrides are kept.\n${sample}${impact.truncated?'\n…':''}`))
        void save(path,'PUT',{revision:cfg.revision,name,defaults:values})
    } catch (e) { alert(e instanceof Error?e.message:'Could not preview group change') }
  }}><label>Group name <input required maxLength={100} value={name} onChange={e=>setName(e.target.value)}/></label>
    <p>Default minutes per probe. Blank means off. Applies to inheriting current and future members.</p>
    <div className="grid">{cfg.probes.filter(p=>p.recurring).map(({probe_type:p})=><label key={p}>{p}
      <input {...minutes} value={values[p]??''} onChange={e=>{
        const next={...values}; if(e.target.value) next[p]=Number(e.target.value); else delete next[p];setValues(next)
      }}/></label>)}</div><button>Save group defaults</button> <button type="button" className="secondary" onClick={async()=>{
        try {
          const impact=await preview(g.id,{revision:cfg.revision,name:g.name,defaults:{}})
          const sample=impact.zones.map(z=>`${z.zone}: ${z.changes.map(c=>`${c.probe_type} ${c.from_minutes??'off'} → ${c.to_minutes??'off'}`).join(', ')}`).join('\n')
          if(confirm(`Delete ${g.name}? ${impact.affected} zone(s) change effective intervals; explicit overrides stay.\n${sample}${impact.truncated?'\n…':''}`))
            void save(`${path}?revision=${cfg.revision}`,'DELETE')
        } catch(e) { alert(e instanceof Error?e.message:'Could not preview group deletion') }
      }}>Delete group</button>
  </form></details>
}

function ScheduleEditor({r,detail,save,runNow,requiresEndpoint,protocol,authorize}:{r:Rule;detail:Detail;save:Save;runNow:RunNow;requiresEndpoint:boolean;protocol:boolean;authorize:Authorize}) {
  const [mode,setMode]=useState<Mode>(r.mode),[period,setPeriod]=useState(String(r.interval_minutes??60))
  const [feedback,setFeedback]=useState('')
  const encodeScope = (s:Rule['scope'])=>s ? JSON.stringify([s.endpoint,Object.entries(s.parameters).sort()]):''
  const [choice,setChoice]=useState(encodeScope(r.scope))
  const found=r.choices.find(s=>encodeScope(s)===choice)
  const selected=found?{endpoint:found.endpoint,parameters:found.parameters}:null
  const disabledReason=!detail.entries.some(e=>e.kind==='manual')?'Add this zone to a manual source to run a check now.':
    protocol?(r.choices.length?'':'Run dns_trace first to discover nameserver addresses.'):
    requiresEndpoint && !selected?(r.choices.length?'Select an authorized scope to run now.':'No scope is authorized for this check.'):''
  return <details><summary>{r.probe_type} <span>{r.effective_minutes===null?'Off':`${r.effective_minutes} min`} / {r.mode}</span></summary>
    {r.blocked && <p className="notice">{r.blocked}</p>}
    {protocol && <p>DNS protocol check: needs no policy authorization and queries only the nameserver addresses this zone publishes.</p>}
    {r.blocked!=='Manual only' && <form onSubmit={e=>{
      e.preventDefault();void save(`/zones/${url(detail.zone)}/schedules/${url(r.probe_type)}`,'PUT',{
        revision:detail.revision,mode,interval_minutes:mode==='interval'?Number(period):null,scope:mode==='off'?null:selected})
    }}>
      <label>Schedule mode <select value={mode} onChange={e=>setMode(e.target.value as Mode)}>
        <option value="inherit">Use group default</option><option value="interval">Override interval</option><option value="off">Explicitly off</option></select></label>
      {mode==='interval' && <label>Interval in minutes <input {...minutes} required value={period} onChange={e=>setPeriod(e.target.value)}/></label>}
      {protocol ? r.choices.length>0 && <label>Nameserver address <select value={found?choice:''} onChange={e=>{setChoice(e.target.value);setFeedback('')}}>
        <option value="">All published nameservers ({r.choices.length})</option>{r.choices.map(s=><option key={encodeScope(s)} value={encodeScope(s)}>
          {s.endpoint}{s.hosts?.length?` (${s.hosts.join(', ')})`:''}</option>)}</select></label>
      : (r.choices.length>0 || r.scope) && <label>Authorized scope <select value={found?choice:''} onChange={e=>{setChoice(e.target.value);setFeedback('')}}>
        <option value="">Not bound</option>{r.choices.map(s=><option key={encodeScope(s)} value={encodeScope(s)}>{s.endpoint} {s.parameters.selector||''}</option>)}</select></label>}
      <p>Next due (UTC): {r.next_due_at?new Date(r.next_due_at).toISOString():'Not scheduled'}</p><button>Save probe schedule</button>{' '}
      <button type="button" className="secondary" disabled={!!disabledReason} onClick={async()=>{
        setFeedback('Submitting request…')
        try {setFeedback(await runNow(detail.zone,r.probe_type,selected))}
        catch(e) {setFeedback(e instanceof Error?e.message:'Could not queue the check')}
      }}>Run now</button>
      {disabledReason && <p>{disabledReason}</p>}
      {requiresEndpoint && !protocol && !r.choices.length && detail.policy_status!=='not_configured' && <button type="button" className="secondary"
        onClick={()=>authorize(detail.zone,r.probe_type)}>Add authorization…</button>}
      {feedback && <p role="status" className="notice">{feedback}</p>}
    </form>}</details>
}

export function ZoneEditor({detail,cfg,save,previewMembership,runNow,authorize}:{detail:Detail;cfg:Config;save:Save;previewMembership:PreviewMembership;runNow:RunNow;authorize:Authorize}) {
  const [group,setGroup]=useState(detail.group_id??'')
  return <section><h2>{detail.zone}</h2><h3>Inventory sources</h3>{detail.entries.map(e=>
    <InventoryEditor key={e.source} source={e} entry={e.entry} save={save}/>)}
    <h3>Scheduling group</h3><form onSubmit={async e=>{e.preventDefault()
      try {
        const body={revision:detail.revision,group_id:group||null}
        const impact=await previewMembership(detail.zone,body)
        const changes=impact.changes.map(c=>`${c.probe_type}: ${c.from_minutes??'off'} → ${c.to_minutes??'off'}`).join(', ')
        if(confirm(`Change group for ${detail.zone} to ${impact.group_name??'none'}? ${impact.changes.length} effective interval(s) change. Zone overrides are kept.\n${changes}`))
          void save(`/zones/${url(detail.zone)}/group`,'PUT',body)
      } catch(e) { alert(e instanceof Error?e.message:'Could not preview membership change') }
    }}><label>Membership <select value={group} onChange={e=>setGroup(e.target.value)}><option value="">No group</option>
      {cfg.groups.map(g=><option key={g.id} value={g.id}>{g.name}</option>)}</select></label><button>Save membership</button></form>
    <h3>Probe intervals</h3><p>Run now queues one check without changing its schedule.</p>
    {detail.schedules.map(r=>{const probe=cfg.probes.find(p=>p.probe_type===r.probe_type)
      return <ScheduleEditor key={r.probe_type} r={r} detail={detail} save={save} runNow={runNow} authorize={authorize}
        requiresEndpoint={probe?.requires_endpoint??true} protocol={probe?.protocol??false}/>})}</section>
}

function InitialProbeEditor({probe,detail,run,authorize}:{probe:InitialProbe;detail:Detail;run:RunInitial;authorize:Authorize}) {
  const encode = (scope:InitialProbe['choices'][number])=>JSON.stringify([scope.endpoint,Object.entries(scope.parameters).sort()])
  const [choice,setChoice]=useState(probe.choices[0]?encode(probe.choices[0]):'')
  const selected=probe.choices.find(scope=>encode(scope)===choice)
  const isRateLimit=probe.probe_type==='ns_rate_limit'
  const limit=probe.rate_limit
  return <details><summary>{probe.probe_type}</summary>
    <p>One-time operator-triggered check; it does not run automatically or recur.</p>
    {isRateLimit && limit && <p>Configured rate-limit plan: at most {limit.max_sends.toLocaleString()} sends over up to {Math.ceil(limit.max_seconds)} seconds.</p>}
    {probe.blocked && <p className="notice">{probe.blocked}</p>}
    {!probe.choices.length && detail.policy_status!=='not_configured' && <p><button type="button" className="secondary"
      onClick={()=>authorize(detail.zone,probe.probe_type)}>Add authorization…</button></p>}
    {selected && !probe.blocked && <form onSubmit={e=>{
      e.preventDefault()
      const impact=isRateLimit && limit?` The configured plan may send up to ${limit.max_sends.toLocaleString()} queries over ${Math.ceil(limit.max_seconds)} seconds.`:''
      if(confirm(`Submit one ${probe.probe_type} check for ${detail.zone} to ${selected.endpoint}?${impact}`))
        void run(detail.zone,probe.probe_type,{revision:detail.revision,scope:selected})
    }}><label>Authorized endpoint <select value={choice} onChange={e=>setChoice(e.target.value)}>
      {probe.choices.map(scope=><option key={encode(scope)} value={encode(scope)}>{scope.endpoint}</option>)}
    </select></label><button>Run once</button></form>}
  </details>
}

export function InitialDiscovery({detail,run,authorize}:{detail:Detail;run:RunInitial;authorize:Authorize}) {
  return <section><h3>One-time initial checks</h3>
    <p>These are submitted only when an operator selects Run once. Exact policy authorization is required.
      Zone transfer and recursion checks need no authorization; schedule or run them from Probe schedules above.</p>
    {detail.initial_probes.map(probe=><InitialProbeEditor key={probe.probe_type} probe={probe} detail={detail} run={run} authorize={authorize}/>)}
  </section>
}

export function ReferralCacheEditor({cfg,save}:{cfg:Config;save:Save}) {
  const [seconds,setSeconds]=useState(String(cfg.referral_cache_seconds))
  const current=cfg.referral_cache_seconds
  return <section><h2>Root and TLD referral cache</h2>
    <p>Trace walks reuse root referrals, and TLD referrals while resolving nameserver addresses, instead of re-querying them.
      The traced zone's own delegation is always queried live. Currently: {current===-1?'never expires':current===0?'off':`up to ${current} s (or the record TTL, if shorter)`}.</p>
    <form onSubmit={e=>{e.preventDefault();void save('/referral-cache','PUT',{revision:cfg.revision,seconds:Number(seconds)})}}>
      <label>Cache lifetime in seconds (-1 = never expires, 0 = no caching) <input type="number" required min={-1} max={31536000} step={1}
        value={seconds} onChange={e=>setSeconds(e.target.value)}/></label><button>Save cache lifetime</button></form></section>
}
