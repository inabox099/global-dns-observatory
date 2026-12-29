"""Inventory-wide Explorer analytics, based only on retained observations."""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cache, cached_property
from threading import Lock
from time import monotonic
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from global_dns_observatory.discovery.scope import public_name

from . import store
from .health import SCORER_VERSION
from .relationship_network import GroupSource, NetworkIndex, NetworkPage, NodeKind, build_network, node

router = APIRouter(prefix="/api/v1/analytics", tags=["analytics"])
DNSSEC = Literal["secure", "insecure", "bogus", "indeterminate", "not_validated"]
IPv6 = Literal["present", "absent", "unknown"]
DNSSEC_STATES = ("secure", "insecure", "bogus", "indeterminate", "not_validated")
HEALTH_STATES = ("good", "fair", "poor", "bad", "unknown")
FRESHNESS_STATES = ("fresh", "recent", "aging", "stale", "unknown")
HEALTH = Literal["good", "fair", "poor", "bad", "unknown"]
Freshness = Literal["fresh", "recent", "aging", "stale", "unknown"]
ListingSource = Literal["explorer", "inventory"]


class Rank(BaseModel):
    name: str
    count: int


class StateRank(Rank):
    state: DNSSEC


class Summary(BaseModel):
    observed_at: datetime | None
    zones: int
    delegations: int
    nameservers: int
    dnssec: dict[DNSSEC, int]
    ipv6: dict[IPv6, int]
    health: dict[HEALTH, int]
    freshness: dict[Freshness, int]
    descendants: list[Rank]
    children: list[Rank]
    nameserver_zones: list[Rank]
    single_ns: list[Rank]
    dnssec_failures: list[StateRank]


class Node(BaseModel):
    name: str
    observed: bool
    dnssec: DNSSEC
    ipv6: IPv6
    health: HEALTH
    freshness: Freshness
    subtree: dict[str, dict[str, int]]
    descendants: int
    children: int
    hidden_children: int
    depth_hidden_children: int


class Edge(BaseModel):
    parent: str
    child: str
    weight: int


class Graph(BaseModel):
    observed_at: datetime | None
    nodes: list[Node]
    edges: list[Edge]
    omitted_by_depth: int
    omitted_by_budget: int
    branch: str | None
    child_offset: int
    next_child_offset: int | None


class ListingEvidence(BaseModel):
    observed_at: datetime
    source: ListingSource
    complete: bool


class NameserverRelationship(BaseModel):
    name: str
    parent_lists: bool
    child_lists: bool


class ZoneRelationships(BaseModel):
    parent_zone: str | None
    parent: ListingEvidence | None
    child: ListingEvidence | None
    nameservers: list[NameserverRelationship]
    total_nameservers: int
    next_offset: int | None


def labels(name: str) -> int:
    return 0 if name == "." else name.count(".")


def public(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return public_name(value)
    except ValueError:
        return None


def ancestor(parent: str, child: str) -> bool:
    return parent != child and (parent == "." or child.endswith("." + parent))


def newest(current: datetime | None, candidate: datetime) -> datetime:
    return candidate if current is None or candidate > current else current


@dataclass
class Listing:
    parent: str | None
    at: datetime
    id: str
    source: ListingSource
    names: set[str] = field(default_factory=set)
    complete: bool = False
    invalid_name: bool = False

    def priority(self):
        return self.complete, self.at, self.source == "explorer", self.id, self.parent or ""


@dataclass
class Inventory:
    observed: set[str]
    parents: dict[str, str]
    children: dict[str, list[str]]
    descendants: dict[str, int]
    dnssec: dict[str, DNSSEC]
    ipv6: dict[str, IPv6]
    health: dict[str, HEALTH]
    evidence_at: dict[str, datetime]
    ns_count: dict[str, int]
    single_ns_eligible: set[str]
    hosts: Counter[str]
    listings: dict[tuple[str, str], Listing]
    at: datetime | None

    @cached_property
    def network(self) -> NetworkIndex:
        return build_network(self)

    @cached_property
    def grouped_network(self) -> NetworkIndex:
        return build_network(self, grouped=True)

    @cached_property
    def grouped_referral_network(self) -> NetworkIndex:
        return build_network(self, grouped=True, group_source="referral")

    @cached_property
    def grouped_fallback_network(self) -> NetworkIndex:
        return build_network(self, grouped=True, group_source="fallback")

    def grouped_network_for(self, source: GroupSource) -> NetworkIndex:
        if source == "referral":
            return self.grouped_referral_network
        if source == "fallback":
            return self.grouped_fallback_network
        return self.grouped_network


def project(rows, aaaa, health_rows=()) -> Inventory:
    canonical = cache(public)
    observed: set[str] = set()
    batches: dict[tuple, Listing] = {}
    addresses: dict[str, tuple[datetime, str, str]] = {}
    validation: dict[str, DNSSEC] = {}
    evidence_at: dict[str, datetime] = {}
    health_candidates: dict[str, tuple[datetime, datetime, str, HEALTH]] = {}
    at = None

    def address(host, row, value):
        candidate = (row["observed_at"], str(row["id"]), value)
        if host and (host not in addresses or addresses[host] < candidate):
            addresses[host] = candidate

    for row in rows:
        name = canonical(row["name"])
        if name is None:
            continue
        role, when = row["role"], row["observed_at"]
        if role in ("parent_ns", "child_ns", "soa", "dnssec"):
            evidence_at[name] = newest(evidence_at.get(name), when)
        if role == "resolved":
            address(name, row, "present")
        elif role == "dnssec":
            if row["value"] in DNSSEC_STATES:
                validation[name] = row["value"]
        elif role == "soa":
            observed.add(name)
        elif role in ("parent_ns", "child_ns"):
            parent = canonical(row["parent"])
            if role == "parent_ns" and (parent is None or not ancestor(parent, name)):
                continue
            key = name, role, row["source"], row["id"], parent
            batch = batches.setdefault(key, Listing(parent, when, str(row["id"]), row["source"]))
            batch.at = max(batch.at, when)
            batch.complete |= row["complete"]
            if row["value"] is not None:
                host = canonical(row["value"])
                if host and host != ".":
                    batch.names.add(host)
                else:
                    batch.invalid_name = True
        at = max(at, when) if at is not None else when

    for row in aaaa:
        address(canonical(row["name"]), row, row["value"])

    for row in health_rows:
        if row.get("scorer_version", SCORER_VERSION) != SCORER_VERSION:
            continue
        zone = canonical(row["zone"])
        if zone is None:
            continue
        observed_at = row["observed_at"]
        computed_at = row.get("computed_at") or observed_at
        level = row["level"] if row["level"] in HEALTH_STATES else "unknown"
        candidate = (observed_at, computed_at, str(row.get("run_id", "")), level)
        if zone not in health_candidates or health_candidates[zone] < candidate:
            health_candidates[zone] = candidate
        evidence_at[zone] = newest(evidence_at.get(zone), observed_at)
        at = max(at, observed_at) if at is not None else observed_at

    listings: dict[tuple[str, str], Listing] = {}
    for (zone, role, *_), batch in batches.items():
        key = zone, role
        if key not in listings or listings[key].priority() < batch.priority():
            listings[key] = batch

    parents: dict[str, str] = {}
    for (zone, role), batch in listings.items():
        if batch.names or batch.invalid_name:
            observed.add(zone)
            if role == "parent_ns" and batch.parent is not None:
                parents[zone] = batch.parent
                observed.add(batch.parent)

    children: dict[str, list[str]] = defaultdict(list)
    descendants = dict.fromkeys(observed | {"."}, 0)
    for zone in sorted(observed, key=lambda name: (-labels(name), name)):
        if (parent := parents.get(zone)) is not None:
            children[parent].append(zone)
            descendants[parent] += descendants[zone] + 1
    for direct in children.values():
        direct.sort()

    hosts: Counter[str] = Counter()
    ipv6: dict[str, IPv6] = {}
    ns_count: dict[str, int] = {}
    single_ns_eligible: set[str] = set()
    for zone in observed:
        child, parent = (listings.get((zone, role)) for role in ("child_ns", "parent_ns"))
        listings_for_zone = [item for item in (child, parent) if item is not None]
        names = {host for item in listings_for_zone for host in item.names}
        ns_count[zone] = len(names)
        if any(item.complete and not item.invalid_name for item in listings_for_zone):
            single_ns_eligible.add(zone)
        hosts.update(names)
        for host in names & addresses.keys():
            when = addresses[host][0]
            at = max(at, when) if at is not None else when
            evidence_at[zone] = newest(evidence_at.get(zone), when)
        states = {addresses[host][2] if host in addresses else "unknown" for host in names}
        if "present" in states:
            ipv6[zone] = "present"
        elif states == {"absent"} and len(listings_for_zone) == (1 if zone == "." else 2) and all(
                item.complete and not item.invalid_name for item in listings_for_zone):
            ipv6[zone] = "absent"
    health: dict[str, HEALTH] = {zone: candidate[3] for zone, candidate in health_candidates.items()}
    return Inventory(observed, parents, children, descendants, validation, ipv6, health, evidence_at,
                     ns_count, single_ns_eligible, hosts, listings, at)


_lock = Lock()
_cache: tuple[float, Inventory] | None = None


def inventory() -> Inventory:
    global _cache
    with _lock:
        if _cache is None or monotonic() >= _cache[0]:
            with store.connection() as conn:
                conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                rows = conn.execute("SELECT * FROM gdo_explorer.analytics_evidence")
                aaaa = conn.execute("SELECT id, observed_at, name, value FROM gdo_explorer.analytics_aaaa")
                health = conn.execute(
                    "SELECT DISTINCT ON (zone) zone,observed_at,computed_at,run_id,level,scorer_version "
                    "FROM gdo_explorer.run_health WHERE scorer_version=%s "
                    "ORDER BY zone,observed_at DESC,computed_at DESC,run_id DESC", (SCORER_VERSION,))
                _cache = monotonic() + 30, project(rows, aaaa, health)
        return _cache[1]


def ranked(counts, limit, *, include_zero=False) -> list[Rank]:
    return [Rank(name=name, count=count) for name, count in
            sorted(counts, key=lambda item: (-item[1], item[0]))[:limit]
            if count or include_zero]


def freshness_state(observed_at: datetime | None, now: datetime) -> Freshness:
    if observed_at is None:
        return "unknown"
    age = now - observed_at
    if age < timedelta(days=1):
        return "fresh"
    if age < timedelta(days=7):
        return "recent"
    if age < timedelta(days=30):
        return "aging"
    return "stale"


def subtree_states(data: Inventory, now: datetime, targets: set[str]) -> dict[str, dict[str, dict[str, int]]]:
    result: dict[str, dict[str, dict[str, int]]] = {}
    relevant = set(targets)
    for zone in targets:
        while (parent := data.parents.get(zone)) is not None and parent not in relevant:
            relevant.add(parent)
            zone = parent

    def empty():
        return {overlay: Counter() for overlay in ("dnssec", "ipv6", "health", "freshness")}

    def own(zone: str):
        if zone not in data.observed:
            return empty()
        return {
            "dnssec": Counter({data.dnssec.get(zone, "not_validated"): 1}),
            "ipv6": Counter({data.ipv6.get(zone, "unknown"): 1}),
            "health": Counter({data.health.get(zone, "unknown"): 1}),
            "freshness": Counter({freshness_state(data.evidence_at.get(zone), now): 1}),
        }

    def visit(zone: str, within_target: bool):
        target = zone in targets
        include = within_target or target
        if not include and zone not in relevant:
            return empty()
        counts = own(zone) if include else empty()
        for child in data.children.get(zone, ()):
            if include or child in relevant:
                child_counts = visit(child, include)
                if include:
                    for overlay, states in counts.items():
                        states.update(child_counts[overlay])
        if target:
            result[zone] = {overlay: dict(states) for overlay, states in counts.items()}
        return counts if within_target else empty()

    roots = sorted(zone for zone in data.descendants if zone not in data.parents)
    for root in roots:
        if root in relevant:
            visit(root, False)
    return result


def summarize(data: Inventory, limit: int, now: datetime | None = None) -> Summary:
    now = now or datetime.now(UTC)
    dnssec = Counter(data.dnssec.get(zone, "not_validated") for zone in data.observed)
    ipv6 = Counter(data.ipv6.get(zone, "unknown") for zone in data.observed)
    health = Counter(data.health.get(zone, "unknown") for zone in data.observed)
    freshness = Counter(freshness_state(data.evidence_at.get(zone), now) for zone in data.observed)
    single_ns = ((zone, data.descendants[zone]) for zone in data.observed
                 if data.ns_count.get(zone) == 1 and zone in data.single_ns_eligible)
    dnssec_failures = (StateRank(name=zone, state=state, count=data.descendants[zone])
                       for zone in data.observed
                       if (state := data.dnssec.get(zone, "not_validated")) in ("bogus", "indeterminate"))
    return Summary(observed_at=data.at, zones=len(data.observed), delegations=len(data.parents),
                   nameservers=len(data.hosts), dnssec={state: dnssec[state] for state in DNSSEC_STATES},
                   ipv6={state: ipv6[state] for state in ("present", "absent", "unknown")},
                   health={state: health[state] for state in HEALTH_STATES},
                   freshness={state: freshness[state] for state in FRESHNESS_STATES},
                   descendants=ranked(data.descendants.items(), limit),
                   children=ranked(((zone, len(child)) for zone, child in data.children.items()), limit),
                   nameserver_zones=ranked(data.hosts.items(), limit),
                   single_ns=ranked(single_ns, limit, include_zero=True),
                   dnssec_failures=sorted(dnssec_failures, key=lambda item: (-item.count, item.name))[:limit])


def graph_slice(data: Inventory, depth: int, limit: int, branch: str | None, offset: int,
                now: datetime | None = None) -> Graph:
    now = now or datetime.now(UTC)
    eligible = {zone for zone in data.descendants if labels(zone) <= depth}
    if branch is not None and branch not in eligible:
        raise HTTPException(404, "No observed branch within this label limit")

    def children(name):
        return [zone for zone in data.children.get(name, ()) if zone in eligible]

    def low_fanout(name):
        return len(data.children.get(name, ())), name

    shown = {"."}
    frontier: deque[str] = deque()
    next_offset = None
    scope = eligible
    roots: list[str] = []
    detached: list[str] = []
    if branch is not None:
        shown.add(branch)
        cursor = branch
        while cursor in data.parents:
            cursor = data.parents[cursor]
            shown.add(cursor)
        branch_children = children(branch)
        page = branch_children[offset:offset + limit - len(shown)]
        shown.update(page)
        frontier.extend(sorted(page, key=low_fanout))
        if offset + len(page) < len(branch_children):
            next_offset = offset + len(page)
        scope = shown | {zone for zone in eligible if ancestor(branch, zone) and _below(data, zone, branch)}
    else:
        roots = sorted(eligible - set(data.parents) - {"."}, key=lambda zone: (labels(zone), zone))
        frontier.append(".")
        # Reserve room for detached observations even when the root has many children.
        detached = roots[:min(len(roots), max(1, limit // 8))]
        shown.update(detached)
        frontier.extend(detached)
    while frontier and len(shown) < limit:
        parent = frontier.popleft()
        added = sorted(children(parent), key=low_fanout)[:limit - len(shown)]
        shown.update(added)
        frontier.extend(added)
    if branch is None and len(shown) < limit:
        shown.update(roots[len(detached):len(detached) + limit - len(shown)])

    subtree = subtree_states(data, now, shown)
    nodes = []
    edges = []
    for name in sorted(shown, key=lambda zone: (labels(zone), zone)):
        direct = data.children.get(name, ())
        in_depth = children(name)
        nodes.append(Node(name=name, observed=name in data.observed,
                          dnssec=data.dnssec.get(name, "not_validated"), ipv6=data.ipv6.get(name, "unknown"),
                          health=data.health.get(name, "unknown"),
                          freshness=freshness_state(data.evidence_at.get(name), now),
                          subtree=subtree[name],
                          descendants=data.descendants[name], children=len(direct),
                          hidden_children=sum(child not in shown for child in in_depth),
                          depth_hidden_children=len(direct) - len(in_depth)))
        if data.parents.get(name) in shown:
            edges.append(Edge(parent=data.parents[name], child=name, weight=data.descendants[name]))
    return Graph(observed_at=data.at, nodes=nodes, edges=edges, omitted_by_depth=len(data.descendants) - len(eligible),
                 omitted_by_budget=len(scope - shown), branch=branch, child_offset=offset, next_child_offset=next_offset)


def _below(data: Inventory, zone: str, branch: str) -> bool:
    while zone in data.parents:
        zone = data.parents[zone]
        if zone == branch:
            return True
    return False


def zone_relationships(data: Inventory, zone: str, offset: int, limit: int) -> ZoneRelationships:
    if zone not in data.descendants:
        raise HTTPException(404, "No observed zone on the map")
    parent, child = (data.listings.get((zone, role)) for role in ("parent_ns", "child_ns"))
    parent_names = parent.names if parent else set()
    child_names = child.names if child else set()
    names = sorted(parent_names | child_names)
    if offset and offset >= len(names):
        raise HTTPException(404, "No nameserver relationships at this offset")
    end = offset + limit

    def evidence(listing: Listing | None) -> ListingEvidence | None:
        return ListingEvidence(observed_at=listing.at, source=listing.source,
                               complete=listing.complete and not listing.invalid_name) if listing else None

    return ZoneRelationships(
        parent_zone=data.parents.get(zone), parent=evidence(parent), child=evidence(child),
        nameservers=[NameserverRelationship(name=name, parent_lists=name in parent_names, child_lists=name in child_names)
                     for name in names[offset:end]],
        total_nameservers=len(names), next_offset=end if end < len(names) else None)


@router.get("/summary")
def summary(limit: Annotated[int, Query(ge=1, le=50)] = 10) -> Summary:
    return summarize(inventory(), limit)


@router.get("/graph")
def graph(depth: Annotated[int, Query(ge=1, le=12)] = 3,
          limit: Annotated[int, Query(ge=32, le=400)] = 180,
          branch: Annotated[str | None, Query(max_length=255)] = None,
          child_offset: Annotated[int, Query(ge=0)] = 0) -> Graph:
    if branch is not None and (branch := public(branch)) is None:
        raise HTTPException(422, "Invalid public branch name")
    if branch is None and child_offset:
        raise HTTPException(422, "Child pagination requires a branch")
    return graph_slice(inventory(), depth, limit, branch, child_offset)


@router.get("/relationships")
def relationships(zone: Annotated[str, Query(max_length=255)],
                  offset: Annotated[int, Query(ge=0)] = 0,
                  limit: Annotated[int, Query(ge=1, le=100)] = 50) -> ZoneRelationships:
    name = public(zone)
    if name is None:
        raise HTTPException(422, "Invalid public zone name")
    return zone_relationships(inventory(), name, offset, limit)


@router.get("/relationship-network")
def relationship_network(kind: NodeKind | None = None,
                         name: Annotated[str | None, Query(max_length=255)] = None,
                         zone: Annotated[str | None, Query(max_length=255)] = None,
                         offset: Annotated[int, Query(ge=0)] = 0,
                         limit: Annotated[int | None, Query(ge=1, le=500)] = None,
                         depth: Annotated[int | None, Query(ge=1, le=6)] = None,
                         grouped: bool = False, group_source: GroupSource = "child") -> NetworkPage:
    if (kind is None) != (name is None):
        raise HTTPException(422, "A network focus requires both kind and name")
    if name is not None and ((name := public(name)) is None or (kind == "nameserver" and name == ".")):
        raise HTTPException(422, "Invalid public DNS name for the network focus")
    if zone is not None and (kind != "nameserver" or (zone := public(zone)) is None):
        raise HTTPException(422, "A related public zone requires a nameserver focus")
    if grouped and kind == "nameserver":
        raise HTTPException(422, "Individual nameserver focus requires an ungrouped network")
    focus = node(kind, name) if kind is not None and name is not None else node("zone", ".") if depth else None
    if limit is None:
        limit = 150 if focus else 500
    data = inventory()
    index = data.grouped_network_for(group_source) if grouped else data.network
    return index.page(focus, zone, offset, limit, depth or 1)
