"""Root-first overview and one-hop views over the retained DNS listing projection."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from typing import TYPE_CHECKING, Literal

from fastapi import HTTPException
from pydantic import BaseModel

if TYPE_CHECKING:
    from .analytics import Inventory, Listing

NodeKind = Literal["zone", "nameserver"]
EdgeKind = Literal["delegation", "parent_ns", "child_ns", "extends"]
GroupSource = Literal["child", "referral", "fallback"]


class NetworkNode(BaseModel):
    id: str
    kind: NodeKind | Literal["nameserver_group"]
    name: str
    members: tuple[str, ...] = ()


class NetworkEdge(BaseModel):
    id: str
    kind: EdgeKind
    source: str
    target: str
    zone: str | None
    parent_zone: str | None
    observed_at: datetime | None
    evidence_source: Literal["explorer", "inventory"] | None
    complete: bool | None
    weight: int | None


class NetworkPage(BaseModel):
    focus: NetworkNode | None
    nodes: list[NetworkNode]
    edges: list[NetworkEdge]
    total_nodes: int
    total_edges: int
    previous_offset: int | None
    next_offset: int | None


def node(kind: NodeKind, name: str) -> NetworkNode:
    return NetworkNode(id=f"{kind}:{name}", kind=kind, name=name)


@dataclass
class NetworkIndex:
    nodes: dict[str, NetworkNode]
    edges: list[NetworkEdge]
    incident: dict[str, list[NetworkEdge]]
    isolated: list[str]

    def neighborhood(self, focus: str, depth: int) -> list[NetworkEdge]:
        frontier, visited = [focus], {focus}
        edges: dict[str, NetworkEdge] = {}
        for _ in range(depth):
            following = []
            for current in frontier:
                for edge in self.incident.get(current, ()):
                    edges.setdefault(edge.id, edge)
                    other = edge.target if edge.source == current else edge.source
                    if other not in visited:
                        visited.add(other)
                        following.append(other)
            if not following:
                break
            frontier = following
        return list(edges.values())

    def page(self, focus: NetworkNode | None, context: str | None, offset: int, limit: int,
             depth: int = 1) -> NetworkPage:
        edges = self.neighborhood(focus.id, depth) if focus else self.edges
        isolated = [] if focus else self.isolated
        total_items = len(edges) + len(isolated)
        if offset and offset >= total_items:
            raise HTTPException(404, "No relationship network page at this offset")
        # Keep the originating zone's relationship on the first page of a shared server's neighborhood.
        if focus and context:
            edges = sorted(edges, key=lambda edge: edge.zone != context or focus.id not in (edge.source, edge.target))

        end = offset + limit
        page_edges = edges[offset:end]
        nodes = {index: self.nodes[index] for edge in page_edges for index in (edge.source, edge.target)}
        if focus:
            nodes[focus.id] = focus
            total_nodes = len({focus.id} | {index for edge in edges for index in (edge.source, edge.target)})
        else:
            nodes.update((index, self.nodes[index])
                         for index in isolated[max(0, offset - len(edges)):max(0, end - len(edges))])
            total_nodes = len(self.nodes)
        return NetworkPage(focus=focus, nodes=sorted(nodes.values(), key=node_order), edges=page_edges,
                           total_nodes=total_nodes, total_edges=len(edges),
                           previous_offset=max(0, offset - limit) if offset else None,
                           next_offset=end if end < total_items else None)


def node_order(item: NetworkNode) -> tuple[int, int, str, str]:
    return ({"zone": 0, "nameserver_group": 1, "nameserver": 2}[item.kind],
            len(item.members) if item.members else 0 if item.name == "." else item.name.count("."),
            item.name, item.id)


def nameserver_groups(data: Inventory, source: GroupSource) -> dict[frozenset[str], NetworkNode]:
    sets = set()
    for zone in data.observed:
        child = data.listings.get((zone, "child_ns"))
        referral = data.listings.get((zone, "parent_ns"))
        listing = (child if child and child.names else None) if source == "child" else (
            referral if referral and referral.names else None) if source == "referral" else (
            child if child and child.names else referral)
        if listing and listing.names:
            sets.add(frozenset(listing.names))
    groups = {}
    for members in sorted(sets, key=lambda group: (len(group), sorted(group))):
        names = tuple(sorted(members))
        digest = sha256("\0".join(names).encode()).hexdigest()
        groups[members] = NetworkNode(id=f"nameserver_group:{digest}", kind="nameserver_group",
                                      name=f"NS set {digest[:6]} ({len(names)})", members=names)
    return groups


def build_network(data: Inventory, grouped: bool = False, group_source: GroupSource = "child") -> NetworkIndex:
    zones = sorted((node("zone", name) for name in data.observed), key=node_order)
    nodes = {item.id: item for item in zones}
    groups = nameserver_groups(data, group_source) if grouped else {}
    nodes.update((group.id, group) for group in groups.values())
    edges = []
    incident: dict[str, list[NetworkEdge]] = defaultdict(list)

    def connect(kind: EdgeKind, source: str, target: str, zone: str | None = None,
                listing: Listing | None = None, weight: int | None = None):
        edge = NetworkEdge(id=f"{kind}:{source}:{target}", kind=kind, source=source, target=target,
                           zone=zone, parent_zone=listing.parent if listing and kind != "child_ns" else None,
                           observed_at=listing.at if listing else None, evidence_source=listing.source if listing else None,
                           complete=(listing.complete and not listing.invalid_name) if listing else None, weight=weight)
        edges.append(edge)
        incident[source].append(edge)
        incident[target].append(edge)

    for zone in zones:
        parent = data.listings.get((zone.name, "parent_ns"))
        if parent is not None:
            if (referrer := data.parents.get(zone.name)) is not None:
                connect("delegation", node("zone", referrer).id, zone.id, zone.name, parent, data.descendants[zone.name])
            if group := groups.get(frozenset(parent.names)):
                connect("parent_ns", zone.id, group.id, zone.name, parent)
            else:
                for name in sorted(parent.names):
                    host = node("nameserver", name)
                    nodes.setdefault(host.id, host)
                    connect("parent_ns", zone.id, host.id, zone.name, parent)
        if (child := data.listings.get((zone.name, "child_ns"))) is not None:
            if group := groups.get(frozenset(child.names)):
                connect("child_ns", group.id, zone.id, zone.name, child)
            else:
                for name in sorted(child.names):
                    host = node("nameserver", name)
                    nodes.setdefault(host.id, host)
                    connect("child_ns", host.id, zone.id, zone.name, child)

    by_host: dict[str, list[frozenset[str]]] = defaultdict(list)
    for members, group in groups.items():
        for host in group.members:
            by_host[host].append(members)
    for members, group in groups.items():
        candidates = min((by_host[host] for host in group.members), key=len)
        immediate: list[frozenset[str]] = []
        # Candidates are size-ordered; omit links implied by an intermediate set.
        for larger in candidates:
            if members < larger and not any(previous < larger for previous in immediate):
                immediate.append(larger)
                connect("extends", group.id, groups[larger].id)

    return NetworkIndex(nodes=nodes, edges=edges, incident=dict(incident),
                        isolated=[item.id for item in zones if item.id not in incident])
