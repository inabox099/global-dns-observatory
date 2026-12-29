export type Mode = 'inherit' | 'interval' | 'off'
export interface Scope { endpoint: string; parameters: Record<string,string>; hosts?: string[] }
export interface Rule {
  probe_type: string; mode: Mode; interval_minutes: number|null; effective_minutes: number|null;
  next_due_at: string|null; scope: Scope|null; choices: Scope[]; blocked: string|null
}
export interface Entry { zone: string; tags: string[]; expected_ns: string[]|null }
export interface Source { source: string; kind: string; head: string|null }
export interface Group { id: string; name: string; defaults: Record<string,number>; members: number }
export interface Zone { zone: string; group_id: string|null; sources: string[] }
export interface Detail {
  zone: string; revision: number; group_id: string|null; entries: (Source & {entry:Entry})[]; schedules: Rule[];
  initial_probes: InitialProbe[]; policy_status: PolicyStatus
}
export interface InitialProbe {
  probe_type:string; choices:Scope[]; blocked:string|null; rate_limit:{max_sends:number;max_seconds:number}|null
}
export interface Config {
  revision:number; paused:boolean; referral_cache_seconds:number; total:number; zones:Zone[]; groups:Group[]; sources:Source[];
  probes:{probe_type:string; recurring:boolean; requires_endpoint:boolean; protocol:boolean}[]
}
export interface RunNowResult { task_id:string; already_active:boolean; task_ids:string[]; queued:number; active:number }
export type Save = (path:string, method:string, body?:object, nextZone?:string) => Promise<void>
export type RunInitial = (zone:string, probe:string, body:object) => Promise<void>
export type RunNow = (zone:string, probe:string, scope:Scope|null) => Promise<string>
export interface PreviewResult {affected:number;truncated:boolean;zones:{zone:string;changes:{probe_type:string;from_minutes:number|null;to_minutes:number|null}[]}[]}
export type Preview = (group:string, body:object) => Promise<PreviewResult>
export interface MembershipPreview {group_name:string|null;changes:{probe_type:string;from_minutes:number|null;to_minutes:number|null}[]}
export type PreviewMembership = (zone:string, body:object) => Promise<MembershipPreview>
export type PolicyStatus = 'not_configured'|'missing'|'invalid'|'loaded'
export interface Grant { zone:string; probe_type:string; endpoint:string; parameters:Record<string,string> }
export interface RateClass { qname:string; qtype:string; expected_rcode:number; rates:number[] }
export interface PolicyDoc {
  authorized:Grant[]
  recursion_fixture:{zone:string; answer_ip:string; observation_dir:string}|null
  rate_limit:{classes:Record<string,RateClass>; stage_ms:number; timeout_ms:number}|null
}
export interface Budget { zone:string; endpoint:string; max_sends:number; max_seconds:number }
export interface PolicyVersion { id:string; kind:'saved'|'captured'; saved_at:string; sha256:string; summary:string }
export interface PolicyOverview {
  status:PolicyStatus; editable:boolean; path:string|null; revision:string|null; error:string|null
  document:PolicyDoc|null; issues:(string|null)[]; budgets:Budget[]; history:PolicyVersion[]
  probe_types:string[]; active_probe_types:string[]; protocol_probe_types:string[]
}
export interface PolicyPreview {
  changes:{added:Grant[]; removed:Grant[]; fixture_changed:boolean; rate_limit_changed:boolean}
  impact:{schedules:number; live_tasks:number}; budgets:Budget[]; unchanged:boolean
}
export interface AuthorizeRequest { zone:string; probe_type:string; nonce:number }
export type Authorize = (zone:string, probe:string) => void
export class ApiError extends Error {
  constructor(readonly status:number, detail:string) { super(detail) }
}
export async function api<T>(path:string, method='GET', body?:object, csrf?:string):Promise<T> {
  const headers:Record<string,string> = {}
  if (body !== undefined) headers['Content-Type']=body instanceof File?'text/csv':'application/json'
  if (csrf) headers['X-CSRF-Token']=csrf
  const response = await fetch('/api/v1'+path,{method,headers,credentials:'same-origin',body:body instanceof File?body:JSON.stringify(body)})
  if (!response.ok) {
    const data = await response.json().catch(()=>({}))
    const message = typeof data.detail === 'string' ? data.detail :
      Array.isArray(data.detail) ? data.detail.map((e:{msg:string})=>e.msg).join('; ') : `HTTP ${response.status}`
    throw new ApiError(response.status,message)
  }
  return response.json()
}
export const url = encodeURIComponent
