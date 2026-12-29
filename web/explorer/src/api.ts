import {useEffect, useState} from "react";
import type {HealthScore, ZoneHealth} from "./health";

export type Kind = "zone" | "nameserver";
export interface Entity {kind: Kind; name: string}
export interface Snapshot {
  run_id: string; entity: Entity; observed_at: string; completeness: string; reason: string;
}
export interface Evidence {
  measurement_id: string; zone: string; parent_zone: string | null; owner: string;
  rrtype: string; value: string; role: string; ttl: number; endpoint: string; observed_at: string;
}
export interface Attempt {
  measurement_id?: string; branch: string; qname: string; qtype: string;
  endpoint: string; transport: string; outcome: string; duration_ms?: number;
  rcode?: number | null; flags?: number | null; nsid?: string | null; error?: string | null;
  edns_version?: number; region?: string;
}
export interface Check {
  zone: string; kind: string; verdict: string; reason: string;
  validator_evidence?: {qtype?: string; observed_at?: string; packet_sha256?: string | null; signatures?: Rrsig[]};
}
export interface Rrsig {
  section: string; owner: string; ttl: number; type_covered: string; algorithm: number; labels: number;
  original_ttl: number; inception: string; expiration: string; key_tag: number; signer: string; signature: string;
  validity: "valid" | "expired" | "not_yet_valid"; lifetime_seconds: number; remaining_seconds: number;
}
export interface Detail {
  snapshot: Snapshot;
  apex?: string;
  result: {target: string; records: Evidence[]; address_outcomes?: Record<string, string>; attempt_count: number;
    scope_complete?: string[]; ip_versions?: ("v4" | "v6")[]};
  attempts: Attempt[];
  dnssec: {status: string; reason: string; checks?: Check[]; validator_version?: string; anchor_version?: string;
    validated_at?: string; profile?: DnssecProfile | null};
  zones: {zone: string; nameserver: string; source: string}[];
  rdap?: RegistrationObservation | null;
  conformance?: Conformance | null;
  health?: ZoneHealth | null;
}
export interface RRsetSummary {owner: string; type: string; count: number}
export interface ProbeResult {
  outcome: string; duration_ms?: number; rcode?: number; aa?: boolean; tc?: boolean; ra?: boolean;
  size?: number | null; edns_version?: number | null; edns_z?: number | null; edns_options?: number[];
  answer?: RRsetSummary[]; authority?: RRsetSummary[]; question_case_preserved?: boolean;
  banner?: string | null; transfer_allowed?: boolean | null; error?: string;
}
export interface ConformanceEndpoint {endpoint: string; family: "v4" | "v6"; hosts: string[]; tests: Record<string, ProbeResult>}
export interface Lookups {
  status: "complete" | "partial" | "timeout" | "unavailable"; looked_up_at?: string; asn_source?: string;
  hosts: Record<string, {cname: string | null; A: string[]; AAAA: string[]; rcode: {A: number | null; AAAA: number | null}}>;
  ptr: Record<string, {rcode: number | null; names: string[]}>;
  asn: Record<string, {rcode?: number | null; asns: number[]; prefix: string | null}>;
}
export interface Conformance {
  observed_at: string; finished_at: string; zone: string; endpoints: ConformanceEndpoint[];
  endpoint_count: number; endpoint_limit: number; parent_referrals: ({endpoint: string} & ProbeResult)[];
  lookups?: Lookups | null;
}
export interface Signer {algorithm: number; key_tag: number}
export interface DnssecProfile {
  zone: string;
  dnskey: {flags: number; protocol: number; algorithm: number; key_tag: number; sep: boolean; revoked: boolean;
    zone_key: boolean; key_bits: number | null}[];
  ds: {key_tag: number; algorithm: number; digest_type: number; matches_dnskey: boolean}[];
  cds: {key_tag: number; algorithm: number; digest_type: number; delete: boolean; matches_dnskey: boolean}[];
  cdnskey: {flags: number; algorithm: number; key_tag: number; delete: boolean; matches_dnskey: boolean}[];
  nsec3param: {algorithm: number; flags: number; iterations: number; salt_length: number}[];
  rrsets: Record<string, {present: boolean; secure: boolean; bogus: boolean; signers: Signer[]}>;
  denial: {qname: string; rcode: number | null; secure: boolean; bogus: boolean; types: string[];
    nsec3: {iterations: number; salt_length: number; opt_out: boolean} | null};
}
export interface Job {id: string; state: string; run_id: string | null; failure: unknown}
export interface RegistrationEvent {action: string | null; date: string | null}
export interface RegistrationResult {
  lookup_subject: string;
  completeness: "complete" | "partial";
  verdict: "found" | "not_found" | "rate_limited" | "unsupported_bootstrap" | "partial" | "error" | "not_run";
  reason: string; started_at: string; finished_at: string;
  registry_handle: string | null; registry_status: string[]; registry_events: RegistrationEvent[];
  dns_nameservers: string[]; registrar_name: string | null; registrar_handle: string | null;
  secure_dns?: {
    zone_signed: boolean | null; delegation_signed: boolean | null; max_sig_life: number | null;
    ds_data: {key_tag: number; algorithm: number; digest_type: number; digest: string}[];
    key_data: {flags: number; protocol: number; algorithm: number; public_key: string}[];
  } | null;
  registrar_iana_id: string | null; registrar_status: string[]; registrar_events: RegistrationEvent[];
  bootstrap_cached: boolean; bootstrap_fetched_at: string | null; bootstrap_sha256: string | null;
  attempt_count: number;
  http_observations: {stage: string; status_code: number; retry_after: string | null}[];
}
export interface RegistrationObservation {
  run_id: string; name: string; observed_at: string; state: "complete" | "partial";
  source: "explorer" | "operator"; result: RegistrationResult;
}
export interface RegistrationJob {
  id: string; name: string; state: "queued" | "running" | "complete" | "partial" | "failed";
  submitted_at: string; observation: RegistrationObservation | null; failure: unknown;
}

export const nameKey = (name: string) => name.trim().replace(/\.$/, "").toLowerCase();
export const sameName = (a: string, b: string) => nameKey(a) === nameKey(b);
export const path = (resource: string, params: Record<string, string>) =>
  `${resource}?${new URLSearchParams(params)}`;
export function message(value: unknown): string {
  if (typeof value === "string") return value;
  if (value instanceof Error) return value.message;
  if (value && typeof value === "object") {
    for (const key of ["detail", "message", "reason", "title", "code"]) {
      const field = (value as Record<string, unknown>)[key];
      if (typeof field === "string") return field;
      if (key === "detail" && field && typeof field === "object" && !Array.isArray(field)) return message(field);
    }
  }
  return "No further details were provided.";
}
export async function api<T>(url: string, signal: AbortSignal, body?: Entity | {name: string}): Promise<T> {
  const res = await fetch(`/api/v1/${url}`, {
    signal, cache: "no-store",
    ...(body && {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)})
  });
  if (!res.ok) {
    const retry = res.headers.get("Retry-After");
    throw new HttpError(res.status, `${res.status} · ${message(await res.json().catch(() => res.statusText))}${retry ? ` · Retry-After: ${retry}` : ""}`);
  }
  return res.json();
}
export class HttpError extends Error {
  constructor(readonly status: number, text: string, readonly body?: unknown) { super(text); }
}

type Read<T> = {url: string; data?: T; error?: string; status?: number};
export function useRead<T>(url: string | null, delay = 0, revision = 0) {
  const [read, setRead] = useState<Read<T>>();
  useEffect(() => {
    if (!url) { setRead(undefined); return; }
    const controller = new AbortController();
    setRead({url});
    const timer = setTimeout(() => {
      api<T>(url, controller.signal).then(data => {
        if (!controller.signal.aborted) setRead({url, data});
      }).catch(e => {
        if (!controller.signal.aborted) setRead({url, error: message(e), status: e instanceof HttpError ? e.status : undefined});
      });
    }, delay);
    return () => { clearTimeout(timer); controller.abort(); };
  }, [url, delay, revision]);
  return read?.url === url ? read : undefined;
}

export interface User {id: string; email: string}
export type Role = "owner" | "member";
export interface OrgSummary {id: string; name: string; role: Role; zone_count: number}
export interface Me {user: User | null; organizations: OrgSummary[]}
export interface Member {user_id: string; email: string; role: Role; joined_at: string}
export interface Invitation {id: string; role: Role; created_at: string; expires_at: string; used_at: string | null;
  used_by: string | null; token?: string}
export interface OrgDetail {id: string; name: string; created_at: string; role: Role; members: Member[]; invitations: Invitation[]}
export interface HealthSummary extends HealthScore {headline: string; severity: "fail" | "warning" | "neutral"; bogus: boolean}
export interface ZoneFacts {
  ns_count: number; child_ns: string[]; ns_addresses: Record<string, string[]>; soa_serials: string[];
  soa_mname: string | null; soa_rname: string | null; median_ms: number | null; dnssec_status: string;
  ds_present: boolean | null; registrar: string | null; expires_at: string | null;
}
export interface NsConformance {
  score: number | null; status: "match" | "drift" | "unknown"; reason: string;
  components: Record<string, {score: number; weight?: number}>;
}
export interface ManagedZone {
  zone: string; tags: string[]; notes: string; added_at: string; updated_at: string; pending: boolean;
  ns_group: {id: string; name: string} | null; run_id: string | null; observed_at: string | null; state: string | null;
  health: HealthSummary | null; facts: ZoneFacts | null; conformance: NsConformance | null;
}
export interface NsGroupServer {host: string; addresses: string[]}
export interface NsGroup {
  id: string; name: string; servers: NsGroupServer[]; expect_ds: boolean | null;
  soa_mname: string | null; soa_rname: string | null; updated_at: string; zone_count: number;
}
export interface NsDiscovery {
  zone: string; pending: boolean; observed_at: string | null; run_id: string | null; state: string | null;
  servers: NsGroupServer[]; expect_ds: boolean | null; soa_mname: string | null; soa_rname: string | null;
}
export type ImportAction = "create" | "update" | "unchanged" | "error";
export interface ImportRow {
  line: number; zone: string; action: ImportAction; changes: string[]; tags: string[] | null;
  notes: string | null; nameserver_group: string | null; error: string | null;
}
export interface ImportPreview {
  id: string; created_at: string; expires_at: string; applied_at: string | null;
  outcome: {created: number; updated: number; skipped: {line: number; zone: string; reason: string}[]} | null; ignored_columns: string[];
  summary: Record<ImportAction | "total", number>; rows: ImportRow[]; offset: number; matching: number;
  next_offset: number | null;
}

/** State-changing calls to the account API; the CSRF header is required by the server on every unsafe method. */
export async function send<T>(url: string, method: string, body?: unknown, csv?: string): Promise<T> {
  const headers: Record<string, string> = {"X-GDO-CSRF": "1"};
  if (csv !== undefined) headers["Content-Type"] = "text/csv";
  else if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`/api/v1/${url}`, {method, headers, credentials: "same-origin", cache: "no-store",
    body: csv ?? (body === undefined ? undefined : JSON.stringify(body))});
  if (!res.ok) {
    const detail = await res.json().catch(() => res.statusText);
    const text = Array.isArray((detail as {detail?: unknown})?.detail) ?
      (detail as {detail: {msg?: string}[]}).detail.map(d => d.msg).join("; ") : message(detail);
    throw new HttpError(res.status, `${res.status} · ${text}`, detail);
  }
  return res.status === 204 ? (undefined as T) : res.json();
}

export interface QueryOptions {
  rd: boolean; cd: boolean; ad: boolean; do: boolean; edns: boolean; bufsize: number; nsid: boolean; cookie: boolean;
  ecs: string | null; tcp: boolean; timeout: number; retries: number; family: "any" | "v4" | "v6"; trace: boolean;
  only_first: boolean; all_addresses: boolean;
}
export type ServerMode = "resolver" | "all" | "iterative" | "authoritative" | "parent" | "custom";
export interface PublicResolver {id: string; label: string; addresses: string[]}
export type LookupServerSource = {mode: ServerMode; resolvers?: PublicResolver[]; custom?: string[]};
export interface LookupOptions {
  types: string[]; quick_types: string[]; modes: (ServerMode | "selected")[]; defaults: QueryOptions;
  limits: {custom_servers: number; line_length: number}; resolvers: PublicResolver[];
}
export interface LookupRequest {
  types: string[]; qclass: "IN" | "CH"; total: number; options: QueryOptions;
  servers: LookupServerSource | {mode: "selected"; sources: LookupServerSource[]};
  names?: {name: string; input: string; ptr: boolean}[];
}
export interface LookupStatus {
  id: string; state: "queued" | "running" | "complete" | "partial" | "failed"; created_at: string; updated_at: string;
  cancel_requested: boolean; request: LookupRequest; name_count: number;
  progress: {items_done: number; items_total: number; queries: number} | null;
  summary: {outcomes?: Record<string, number>; queries?: number; records?: number; differing_items?: number;
    reason: string; finished_at?: string; discovery_queued?: string[]} | null;
}
export interface Rejected {line: number; input: string; reason: string}
export interface LookupReceipt {id: string; state: string; total: number; names: number; rejected: Rejected[];
  rejected_count: number; joined: boolean}
export interface LookupRecord {section: number; idx: number; owner: string; ttl: number; class: string; type: string; rdata: string}
export interface LookupRow {
  item: number; ord: number; step: "query" | "trace"; name: string; qtype: string; qclass: string; server_mode: ServerMode;
  server_label: string | null; server_host: string | null; zone: string | null; address: string | null;
  transport: "udp" | "tcp" | null; rcode: string | null; flags: string | null; nsid: string | null;
  edns: {version: number; udp: number; flags: string[]; options: {code: number; name: string; value: string}[]} | null;
  size: number | null; messages: number | null; elapsed_ms: number | null; truncated_retry: boolean; error: string | null;
  record_count: number; answer_digest: string | null; observed_at: string; records: LookupRecord[]; records_truncated: boolean;
}
