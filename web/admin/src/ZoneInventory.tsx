import {useState} from 'react'
import {type Config, type Source} from './api'

export const pageSize = 50

export function ZoneTable({cfg,search,offset,onSearch,onPage,onSelect}:{
  cfg:Config; search:string; offset:number; onSearch:(value:string)=>void;
  onPage:(offset:number)=>void; onSelect:(zone:string)=>void
}) {
  const [term,setTerm]=useState(search)
  const groups=new Map(cfg.groups.map(g=>[g.id,g.name]))
  return <>
    <form role="search" onSubmit={e=>{e.preventDefault();onSearch(term.trim())}}>
      <label>Search zones <input type="search" maxLength={255} value={term} onChange={e=>setTerm(e.target.value)}/></label>
      <button>Search</button>{(term || search) && <> <button type="button" className="secondary"
        onClick={()=>{setTerm('');onSearch('')}}>Clear search</button></>}
    </form>
    <div className="table-scroll"><table aria-label="Defined zones"><thead><tr>
      <th scope="col">Zone name</th><th scope="col">Inventory sources</th><th scope="col">Scheduling group</th>
    </tr></thead><tbody>
      {cfg.zones.map(z=><tr key={z.zone}><th scope="row"><button className="link" onClick={()=>onSelect(z.zone)}>{z.zone}</button></th>
        <td>{z.sources.join(', ')}</td><td>{z.group_id?groups.get(z.group_id):'No group'}</td></tr>)}
      {!cfg.zones.length && <tr><td colSpan={3}>{search?'No zones match your search.':'No zones defined.'}</td></tr>}
    </tbody></table></div>
    <p>{cfg.total>0?`${offset+1}–${offset+cfg.zones.length} of ${cfg.total} zones`:'0 zones'}.{' '}
      <button disabled={offset===0} onClick={()=>onPage(Math.max(0,offset-pageSize))}>Previous</button>{' '}
      <button disabled={offset+pageSize>=cfg.total} onClick={()=>onPage(offset+pageSize)}>Next</button></p>
  </>
}

export function CsvImport({sources,onImport}:{sources:Source[];onImport:(source:Source,file:File)=>Promise<void>}) {
  const [name,setName]=useState('admin'),[file,setFile]=useState<File|null>(null)
  const source=sources.find(s=>s.source===name)
  return <details><summary>Import zones from CSV</summary>
    <form onSubmit={e=>{e.preventDefault();if(source && file) void onImport(source,file)}}>
      <p>Use a UTF-8 CSV up to 64 KiB with a <code>zone</code> header. Optional columns: <code>tags</code> and{' '}
        <code>expected_ns</code>. Separate items within a cell with semicolons.</p>
      <p>Only new entries in this source are added. Existing entries keep their settings. If any row is invalid,
        nothing is imported.</p>
      <label>Import into source <select value={name} onChange={e=>setName(e.target.value)}>
        {sources.map(s=><option key={s.source}>{s.source}</option>)}</select></label>
      <label>Zones CSV file <input type="file" accept=".csv,text/csv" required onChange={e=>setFile(e.target.files?.[0]??null)}/></label>
      {file && file.size>65536 && <p role="alert">File exceeds 64 KiB. Split it into smaller CSV files, each with a header.</p>}
      <button disabled={!source || !file || file.size>65536}>Import zones</button>
    </form>
  </details>
}
