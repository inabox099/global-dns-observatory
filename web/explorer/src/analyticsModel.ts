export const dnssec = {
  secure: "Secure", insecure: "Insecure", bogus: "Bogus", indeterminate: "Indeterminate",
  not_validated: "Not validated",
} as const;
export const ipv6 = {present: "Terminal AAAA observed", absent: "No terminal AAAA", unknown: "Unknown"} as const;
export const health = {good: "Good", fair: "Fair", poor: "Poor", bad: "Bad", unknown: "Unknown"} as const;
export const freshness = {fresh: "Under 1 day", recent: "Under 7 days", aging: "Under 30 days", stale: "30+ days", unknown: "Unknown"} as const;
export type Dnssec = keyof typeof dnssec;
export type IPv6 = keyof typeof ipv6;
export type Health = keyof typeof health;
export type Freshness = keyof typeof freshness;
export type Overlay = "delegations" | "dnssec" | "ipv6" | "health" | "freshness";
export const overlays: Record<Overlay, string> = {
  delegations: "Delegations", dnssec: "DNSSEC", ipv6: "IPv6", health: "Health", freshness: "Freshness",
};
export type Rank = {name: string; count: number};
export type StateRank = Rank & {state: Dnssec};
export type SummaryData = {
  observed_at: string | null;
  zones: number;
  delegations: number;
  nameservers: number;
  dnssec: Record<Dnssec, number>;
  ipv6: Record<IPv6, number>;
  health: Record<Health, number>;
  freshness: Record<Freshness, number>;
  descendants: Rank[];
  children: Rank[];
  nameserver_zones: Rank[];
  single_ns: Rank[];
  dnssec_failures: StateRank[];
};
export type Node = {
  name: string;
  observed: boolean;
  dnssec: Dnssec;
  ipv6: IPv6;
  health: Health;
  freshness: Freshness;
  subtree: Record<"dnssec" | "ipv6" | "health" | "freshness", Record<string, number>>;
  descendants: number;
  children: number;
  hidden_children: number;
  depth_hidden_children: number;
};
export type Edge = {parent: string; child: string; weight: number};
export type Graph = {
  observed_at: string | null;
  nodes: Node[];
  edges: Edge[];
  omitted_by_depth: number;
  omitted_by_budget: number;
  branch: string | null;
  next_child_offset: number | null;
};
export type ListingEvidence = {
  observed_at: string;
  source: "explorer" | "inventory";
  complete: boolean;
};
export type ZoneRelationships = {
  parent_zone: string | null;
  parent: ListingEvidence | null;
  child: ListingEvidence | null;
  nameservers: {name: string; parent_lists: boolean; child_lists: boolean}[];
  total_nameservers: number;
  next_offset: number | null;
};

export const number = (n: number) => n.toLocaleString();
export const share = (n: number, total: number) =>
  total ? `${(100 * n / total).toLocaleString(undefined, {maximumFractionDigits: 1})}%` : "—";
export const detail = (kind: "zone" | "nameserver", name: string) =>
  `#${new URLSearchParams({kind, name, stored: "1"})}`;

const stateColors: Record<string, string> = {
  neutral: "#276886",
  secure: "#087459", present: "#087459", good: "#087459", fresh: "#087459",
  recent: "#52854d", fair: "#52854d",
  bogus: "#aa3c37", bad: "#aa3c37", stale: "#aa3c37",
  indeterminate: "#946410", poor: "#946410", aging: "#946410",
  insecure: "#38527e", absent: "#38527e",
  not_validated: "#667776", unknown: "#667776",
};

export function statusColor(status: string) {
  return stateColors[status] ?? stateColors.unknown;
}

export function stateLabels(overlay: Overlay): Record<string, string> {
  if (overlay === "dnssec") return dnssec;
  if (overlay === "ipv6") return ipv6;
  if (overlay === "health") return health;
  if (overlay === "freshness") return freshness;
  return {};
}

export function nodeStatus(node: Node, overlay: Overlay) {
  return overlay === "delegations" ? "neutral" : node[overlay];
}

export function subtreeCounts(node: Node, overlay: Overlay) {
  return overlay === "delegations" ? {} : node.subtree[overlay];
}

export function coverage(subtree: Node["subtree"][keyof Node["subtree"]], overlay: Overlay) {
  const states = overlay === "dnssec" ? ["secure", "insecure", "bogus", "indeterminate"] :
    overlay === "ipv6" ? ["present", "absent"] :
    overlay === "health" ? ["good", "fair", "poor", "bad"] :
    overlay === "freshness" ? ["fresh", "recent", "aging", "stale"] : [];
  const known = states.reduce((sum, state) => sum + (subtree[state] ?? 0), 0);
  const good = overlay === "dnssec" ? (subtree.secure ?? 0) :
    overlay === "ipv6" ? (subtree.present ?? 0) :
    overlay === "health" ? (subtree.good ?? 0) + (subtree.fair ?? 0) :
    overlay === "freshness" ? (subtree.fresh ?? 0) + (subtree.recent ?? 0) : 0;
  return {good, known, ratio: known ? good / known : null};
}

export function subtreeText(node: Node, overlay: Overlay) {
  const counts = subtreeCounts(node, overlay);
  const labels = stateLabels(overlay);
  return Object.entries(labels).map(([state, label]) => `${label}: ${number(counts[state] ?? 0)}`).join(" · ");
}
