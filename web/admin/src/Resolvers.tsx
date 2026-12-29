import React,{useEffect,useState} from 'react'
import {api,url} from './api'

export interface PublicResolver { id:string; label:string; addresses:string[]; enabled:boolean; position:number; updated_at:string }
interface ResolverList { revision:number; resolvers:PublicResolver[] }
type Draft = { id:string; label:string; addresses:string; enabled:boolean; position:number }

const blank:Draft = {id:'',label:'',addresses:'',enabled:true,position:100}
const split=(text:string)=>text.split(/[\s,]+/).map(a=>a.trim()).filter(Boolean)

function ResolverForm({initial,create,busy,onSubmit,onCancel}:{initial:Draft;create:boolean;busy:boolean
  onSubmit:(draft:Draft)=>void;onCancel?:()=>void}) {
  const [draft,edit]=useState(initial)
  const set=(patch:Partial<Draft>)=>edit(d=>({...d,...patch}))
  return <form className="resolver-form" onSubmit={e=>{e.preventDefault();onSubmit(draft)}}>
    {create && <label>Id <input required pattern="[a-z0-9][a-z0-9\-]{0,31}" maxLength={32} value={draft.id}
      title="Lowercase letters, digits and hyphens" onChange={e=>set({id:e.target.value})}/></label>}
    <label>Label <input required maxLength={80} value={draft.label} onChange={e=>set({label:e.target.value})}/></label>
    <label>Addresses <input required value={draft.addresses} placeholder="9.9.9.9, 2620:fe::fe"
      onChange={e=>set({addresses:e.target.value})}/></label>
    <label>Order <input type="number" min={0} max={100000} value={draft.position}
      onChange={e=>set({position:Number(e.target.value)})}/></label>
    <label className="check"><input type="checkbox" checked={draft.enabled} onChange={e=>set({enabled:e.target.checked})}/> Enabled</label>
    <button disabled={busy}>{create?'Add resolver':'Save'}</button>
    {onCancel && <button type="button" onClick={onCancel}>Cancel</button>}
  </form>
}

export function ResolverManager({csrf,onError}:{csrf:string;onError:(e:unknown)=>void}) {
  const [list,load]=useState<ResolverList|null>(null),[editing,editRow]=useState(''),[busy,lock]=useState(false)
  const [serial,refresh]=useState(0),[note,notify]=useState('')
  useEffect(()=>{let active=true
    api<ResolverList>('/resolvers').then(v=>{if(active)load(v)}).catch(e=>{if(active)onError(e)})
    return ()=>{active=false}},[serial])
  const run=async(path:string,method:string,body:object|undefined,done:string)=>{
    lock(true)
    try {await api(path,method,body,csrf);notify(done);editRow('')}catch(e){onError(e)}finally{lock(false);refresh(n=>n+1)}
  }
  if(!list) return <section><h2>Public resolvers</h2><p>Loading resolvers&hellip;</p></section>
  const body=(d:Draft)=>({revision:list.revision,label:d.label,addresses:split(d.addresses),enabled:d.enabled,position:d.position})
  return <section><h2>Public resolvers</h2>
    <p>Recursive resolvers offered by the Explorer DNS lookup page. Any unicast address is accepted, private ranges included;
      lookups always use port 53. Disabled resolvers are hidden from the Explorer.</p>
    {note && <p role="status">{note}</p>}
    <div className="table-scroll"><table className="resolvers"><thead><tr><th>Order</th><th>Id</th><th>Label</th><th>Addresses</th><th>Status</th><th/></tr></thead>
      <tbody>{list.resolvers.map(r=>editing===r.id?
        <tr key={r.id}><td colSpan={6}><ResolverForm create={false} busy={busy}
          initial={{id:r.id,label:r.label,addresses:r.addresses.join(', '),enabled:r.enabled,position:r.position}}
          onCancel={()=>editRow('')}
          onSubmit={d=>void run(`/resolvers/${url(r.id)}`,'PUT',body(d),`Resolver ${r.id} saved.`)}/></td></tr>:
        <tr key={r.id}><td>{r.position}</td><td><code>{r.id}</code></td><td>{r.label}</td>
          <td>{r.addresses.map(a=><code key={a}>{a} </code>)}</td><td>{r.enabled?'Enabled':'Disabled'}</td>
          <td><button disabled={busy} onClick={()=>editRow(r.id)}>Edit</button> <button disabled={busy} onClick={()=>{
            if(window.confirm(`Delete resolver ${r.label}?`))
              void run(`/resolvers/${url(r.id)}?revision=${list.revision}`,'DELETE',undefined,`Resolver ${r.id} deleted.`)
          }}>Delete</button></td></tr>)}</tbody></table></div>
    <details><summary>Add resolver</summary>
      <ResolverForm key={serial} initial={blank} create busy={busy}
        onSubmit={d=>void run('/resolvers','POST',{...body(d),id:d.id},`Resolver ${d.id} added.`)}/></details>
  </section>
}
