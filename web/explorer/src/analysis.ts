import {nameKey, sameName, type Attempt, type Detail, type Evidence} from "./api";

export const SAMPLE = "server-check:";
export const canon = (name: string) => nameKey(name) ? `${nameKey(name)}.` : ".";
export const isBelow = (name: string, zone: string) =>
  canon(zone) === "." ? canon(name) !== "." : nameKey(name).endsWith(`.${nameKey(zone)}`);
/** Ancestors of a name from the root down to and including the name itself. */
export function ancestors(name: string): string[] {
  const labels = nameKey(name).split(".").filter(Boolean);
  return [".", ...labels.map((_, i) => `${labels.slice(labels.length - 1 - i).join(".")}.`)];
}

const FLAGS: [number, string][] = [[0x0400, "AA"], [0x0200, "TC"], [0x0100, "RD"], [0x0080, "RA"], [0x0020, "AD"], [0x0010, "CD"]];
export function flagText(flags?: number | null) {
  if (flags == null) return null;
  const names = FLAGS.filter(([bit]) => flags & bit).map(([, n]) => n);
  return names.length ? names.join(" ") : "none";
}
const RCODES = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE"];
export const rcodeText = (rcode?: number | null) => rcode == null ? null : RCODES[rcode] ?? `RCODE ${rcode}`;
/** NSID option payload (stored as hex): the decoded text when it is printable UTF-8, otherwise 0x-prefixed hex. */
export function nsidText(hex?: string | null) {
  if (!hex) return null;
  const bytes = Uint8Array.from((hex.match(/../g) ?? []).map(b => parseInt(b, 16)));
  try {
    const text = new TextDecoder("utf-8", {fatal: true}).decode(bytes);
    if (text.trim() && !/[\u0000-\u001f\u007f-\u009f]/.test(text)) return text;
  } catch { /* not UTF-8 */ }
  return `0x${hex}`;
}
export function stats(values: number[]) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b), mid = sorted.length >> 1;
  const median = sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  return {min: sorted[0], median, max: sorted[sorted.length - 1], count: sorted.length};
}
export const ms = (value?: number | null) => value == null ? null : `${value < 10 ? value.toFixed(1) : Math.round(value)} ms`;

export type Level = "ok" | "info" | "warn" | "error";
export interface Finding {level: Level; text: string}
export interface AddressReport {
  ip: string; family: "IPv4" | "IPv6"; sources: string[]; samples: Attempt[]; serial?: string;
  /** Final answer at this address: the TCP retry when UDP was truncated. */
  final?: Attempt;
}
export interface ServerReport {
  host: string; parent: boolean; child: boolean; outcome?: string;
  addresses: AddressReport[]; findings: Finding[]; timing: ReturnType<typeof stats>; health: Level | "none";
}

const family = (ip: string) => ip.includes(":") ? "IPv6" : "IPv4";
export const samplesFor = (data: Detail, host: string) =>
  data.attempts.filter(a => a.branch.startsWith(SAMPLE) && sameName(a.branch.slice(SAMPLE.length), host));
export const listedIn = (records: Evidence[], zone: string, role: "parent_ns" | "child_ns") =>
  records.some(r => r.role === role && sameName(r.zone, zone));
const serialOf = (soa: string) => soa.trim().split(/\s+/)[2];

/**
 * Summarise one nameserver from a run. With a zone, listings and authority are
 * judged for that zone; without one, only the host's own address checks apply.
 */
export function serverReport(data: Detail, host: string, zone?: string): ServerReport {
  const records = data.result.records;
  const listing = zone ? records.filter(r => sameName(r.zone, zone) && sameName(r.value, host)) : [];
  const parent = listing.some(r => r.role === "parent_ns"), child = listing.some(r => r.role === "child_ns");
  const addresses = new Map<string, AddressReport>();
  const address = (ip: string, source: string) => {
    const a = addresses.get(ip) ?? {ip, family: family(ip), sources: [], samples: []};
    if (!a.sources.includes(source)) a.sources.push(source);
    addresses.set(ip, a);
    return a;
  };
  for (const r of records) {
    if (!sameName(r.owner, host) || !["A", "AAAA"].includes(r.rrtype)) continue;
    if (r.role === "glue") address(r.value, `glue from ${r.parent_zone ?? "parent"}`);
    else if (r.role === "resolved") address(r.value, "resolved");
  }
  for (const s of samplesFor(data, host)) {
    const a = addresses.get(s.endpoint) ?? address(s.endpoint, "sampled");
    a.samples.push(s);
  }
  if (zone) for (const r of records) {
    if (r.role === "soa" && sameName(r.zone, zone) && addresses.has(r.endpoint)) addresses.get(r.endpoint)!.serial = serialOf(r.value);
  }
  const list = [...addresses.values()].sort((a, b) => a.family.localeCompare(b.family) || a.ip.localeCompare(b.ip));
  for (const a of list) a.final = a.samples.find(s => s.transport === "tcp") ?? a.samples[a.samples.length - 1];

  const findings: Finding[] = [];
  const outcome = Object.entries(data.result.address_outcomes ?? {}).find(([name]) => sameName(name, host))?.[1];
  if (zone && parent && !child && listedIn(records, zone, "child_ns"))
    findings.push({level: "warn", text: `Listed by the parent delegation but missing from the ${zone} NS RRset.`});
  if (zone && child && !parent && listedIn(records, zone, "parent_ns"))
    findings.push({level: "warn", text: `Listed in the ${zone} NS RRset but not in the parent delegation.`});
  if (zone && parent && isBelow(host, zone) && !list.some(a => a.sources.some(s => s.startsWith("glue"))))
    findings.push({level: "warn", text: "In-bailiwick nameserver, but the parent supplied no glue."});
  if (!list.length) findings.push({level: "error", text: `No address was observed${outcome ? ` (${outcome})` : ""}.`});
  else {
    if (!list.some(a => a.family === "IPv6")) findings.push({level: "info", text: "No IPv6 address observed."});
    if (!list.some(a => a.family === "IPv4")) findings.push({level: "info", text: "No IPv4 address observed."});
  }
  for (const a of list) {
    const f = a.final;
    if (!f) { findings.push({level: "info", text: `${a.ip} was not sampled in this run.`}); continue; }
    if (a.samples.some(s => s.transport === "udp" && s.flags != null && s.flags & 0x0200))
      findings.push({level: "info", text: `${a.ip} truncated the UDP answer; the TCP retry is reported.`});
    if (f.outcome !== "response") findings.push({level: "error", text: `${a.ip} did not answer (${f.outcome}${f.error ? `: ${f.error}` : ""}).`});
    else if (f.rcode) findings.push({level: "error", text: `${a.ip} answered ${rcodeText(f.rcode)}.`});
    else if (zone && f.flags != null && !(f.flags & 0x0400))
      findings.push({level: "error", text: `${a.ip} answered without the AA flag (lame for ${zone}).`});
  }
  const serials = new Set(list.map(a => a.serial).filter(Boolean));
  if (serials.size > 1) findings.push({level: "warn", text: `Addresses returned different SOA serials: ${[...serials].join(", ")}.`});
  const sampled = list.filter(a => a.final);
  if (sampled.length && !findings.some(f => f.level === "error"))
    findings.unshift({level: "ok", text: zone ? `Answered authoritatively for ${zone} at every sampled address.` : "Responded at every sampled address."});
  const timing = stats(list.flatMap(a => a.samples.filter(s => s.outcome === "response").map(s => s.duration_ms ?? 0)));
  const health: Level | "none" = findings.some(f => f.level === "error") ? "error" : findings.some(f => f.level === "warn") ? "warn"
    : sampled.length ? "ok" : "none";
  return {host, parent, child, outcome, addresses: list, findings, timing, health};
}

/** Zone-wide checks across every nameserver of the zone in this run. */
export function zoneReport(data: Detail, zone: string) {
  const records = data.result.records;
  const hosts = [...new Set(records.filter(r => sameName(r.zone, zone) && (r.role === "parent_ns" || r.role === "child_ns"))
    .map(r => canon(r.value)))].sort();
  const servers = hosts.map(h => serverReport(data, h, zone));
  const findings: Finding[] = [];
  const parentSet = servers.filter(s => s.parent), childSet = servers.filter(s => s.child);
  if (parentSet.length && childSet.length) {
    findings.push(parentSet.length === childSet.length && servers.every(s => s.parent === s.child)
      ? {level: "ok", text: `Parent and child NS RRsets match (${hosts.length} nameservers).`}
      : {level: "warn", text: `Parent lists ${parentSet.length} and child lists ${childSet.length} nameservers; the sets differ.`});
  } else if (hosts.length) findings.push({level: "info", text: `Only the ${parentSet.length ? "parent" : "child"} NS RRset was observed.`});
  if (hosts.length === 1) findings.push({level: "warn", text: "Only one nameserver is listed; RFC 1034 requires at least two."});
  const serials = new Set(records.filter(r => r.role === "soa" && sameName(r.zone, zone)).map(r => serialOf(r.value)));
  if (serials.size === 1) findings.push({level: "ok", text: `All sampled SOA answers carry serial ${[...serials][0]}.`});
  else if (serials.size > 1) findings.push({level: "warn", text: `SOA serials differ between servers: ${[...serials].join(", ")}.`});
  const lame = servers.filter(s => s.findings.some(f => f.level === "error"));
  if (lame.length) findings.push({level: "error", text: `${lame.length} of ${servers.length} nameservers failed a direct check.`});
  else if (servers.some(s => s.health === "ok")) findings.push({level: "ok", text: "Every sampled nameserver answered authoritatively."});
  const v6 = servers.filter(s => s.addresses.some(a => a.family === "IPv6")).length;
  if (servers.length) findings.push({level: v6 ? "ok" : "info", text: `${v6} of ${servers.length} nameservers have an IPv6 address.`});
  const timing = stats(servers.flatMap(s => s.addresses.flatMap(a => a.samples.filter(x => x.outcome === "response").map(x => x.duration_ms ?? 0))));
  return {hosts, servers, findings, timing};
}
