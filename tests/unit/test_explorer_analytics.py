import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import dns.message
import dns.rcode
import dns.rrset
from fastapi.testclient import TestClient

from apps.explorer_api import analytics, main
from apps.explorer_api._lookup import _terminal_aaaa

STAMP = datetime(2026, 1, 2, tzinfo=UTC)
NS = "ns.dns.net."


def evidence(name, role="parent_ns", *, parent: str | None = ".", value: str | None = NS,
             days=0, source="explorer", complete=True):
    return dict(id=f"{source}-{days}", source=source, observed_at=STAMP + timedelta(days=days), name=name,
                role=role, parent=parent, value=value, complete=complete)


class AnalyticsProjection(unittest.TestCase):
    def test_health_freshness_subtrees_and_exposure(self):
        now = STAMP + timedelta(days=35)
        rows = [
            evidence("net.", value="ns.net.", days=35),
            evidence("secure.net.", parent="net.", value="ns.secure.net.", days=34),
            evidence("bogus.net.", parent="net.", value="ns.bogus.net.", days=28),
            evidence("old.net.", parent="net.", value="ns.old.net.", days=5),
            evidence("indeterminate.net.", parent="net.", value="ns.indeterminate.net.", days=35),
            evidence("partial.net.", parent="net.", value="ns.partial.net.", days=35, complete=False),
            evidence("partial-only.net.", parent="net.", value="ns.partial.net.", days=35, complete=False),
            evidence("secure.net.", "dnssec", value="secure", days=34),
            evidence("bogus.net.", "dnssec", value="bogus", days=28),
            evidence("indeterminate.net.", "dnssec", value="indeterminate", days=35),
        ]
        health_rows = [
            dict(zone="secure.net.", level="bad", scorer_version=analytics.SCORER_VERSION,
                 observed_at=STAMP + timedelta(days=20), computed_at=STAMP + timedelta(days=21), run_id="old"),
            dict(zone="secure.net.", level="good", scorer_version=analytics.SCORER_VERSION,
                 observed_at=STAMP + timedelta(days=34), computed_at=STAMP + timedelta(days=34), run_id="new"),
            dict(zone="bogus.net.", level="bad", scorer_version=analytics.SCORER_VERSION - 1,
                 observed_at=now, computed_at=now, run_id="outdated"),
        ]
        data = analytics.project(rows, [], health_rows)
        self.assertEqual(data.health["secure.net."], "good")
        self.assertNotIn("bogus.net.", data.health)

        summary = analytics.summarize(data, 20, now)
        self.assertEqual(summary.freshness["fresh"], 4)
        self.assertEqual(summary.freshness["recent"], 1)
        self.assertEqual(summary.freshness["aging"], 1)
        self.assertEqual(summary.freshness["stale"], 1)
        self.assertEqual(summary.freshness["unknown"], 1)
        self.assertEqual(summary.health["good"], 1)
        self.assertEqual(summary.health["unknown"], 7)
        self.assertEqual([(item.name, item.state, item.count) for item in summary.dnssec_failures],
                         [("bogus.net.", "bogus", 0), ("indeterminate.net.", "indeterminate", 0)])
        self.assertIn(("secure.net.", 0), [(item.name, item.count) for item in summary.single_ns])
        self.assertNotIn("partial-only.net.", [item.name for item in summary.single_ns])

        graph = analytics.graph_slice(data, 3, 32, None, 0, now)
        secure = next(node for node in graph.nodes if node.name == "secure.net.")
        self.assertEqual((secure.health, secure.freshness), ("good", "recent"))
        root = next(node for node in graph.nodes if node.name == ".")
        self.assertEqual(root.subtree["dnssec"]["secure"], 1)
        self.assertEqual(root.subtree["dnssec"]["bogus"], 1)
        self.assertEqual(root.subtree["health"]["good"], 1)
        self.assertEqual(root.subtree["freshness"]["unknown"], 1)

    def test_freshness_age_boundaries(self):
        now = STAMP + timedelta(days=40)
        rows = [
            evidence("fresh.net.", "soa", days=40),
            evidence("recent.net.", "soa", days=39),
            evidence("aging.net.", "soa", days=33),
            evidence("stale.net.", "soa", days=10),
        ]
        data = analytics.project(rows, [])
        counts = analytics.summarize(data, 10, now).freshness
        self.assertEqual(counts, {"fresh": 1, "recent": 1, "aging": 1, "stale": 1, "unknown": 0})

    def test_transitive_weights_visibility_and_disconnected_zones(self):
        data = analytics.project([
            evidence("uk."), evidence("CO.UK.", parent="uk."),
            evidence("example.co.uk.", parent="co.uk."),
            evidence("child.example.co.uk.", parent="example.co.uk."),
            evidence("unattached.net.", "soa", parent=None),
            evidence("other.unattached.net.", parent="unattached.net."),
            evidence("loop.net.", parent="notloop.net."),
            evidence("private.local.", "soa", parent=None),
            evidence("bad..name.", "soa", parent=None),
            evidence("not-an-apex.net.", "dnssec", value="secure"),
        ], [])
        self.assertEqual(len(data.observed), 8)
        self.assertEqual(data.descendants["."], 4)
        self.assertEqual(data.descendants["unattached.net."], 1)
        self.assertNotIn("unattached.net.", data.parents)
        graph = analytics.graph_slice(data, 3, 32, None, 0)
        self.assertEqual(graph.omitted_by_depth, 1)
        weights = {edge.child: edge.weight for edge in graph.edges}
        self.assertEqual(weights["example.co.uk."], 1)
        self.assertEqual(weights["other.unattached.net."], 0)
        self.assertEqual(next(n for n in graph.nodes if n.name == "example.co.uk.").depth_hidden_children, 1)
        self.assertEqual(analytics.summarize(data, 1).descendants[0].model_dump(), {"name": ".", "count": 4})

    def test_coverages_use_latest_conclusive_evidence_and_deduplicate_listings(self):
        data = analytics.project([
            evidence("net.", source="inventory"),
            evidence("net.", value="ns.new.net.", days=2, complete=False),
            evidence("net.", "child_ns", parent=None),
            evidence("net.", "dnssec", value="secure"),
            evidence("org.", value="ns.org."),
            evidence("org.", "child_ns", parent=None, value="ns.org."),
            evidence("uk.", value="ns.uk."),
            evidence("uk.", "child_ns", parent=None, value="ns.uk."),
            evidence(NS, "resolved", value=None),
        ], [evidence(NS, value="absent", days=1), evidence("ns.org.", value="present")])
        self.assertEqual(data.hosts[NS], 1)
        self.assertNotIn("ns.new.net.", data.hosts)
        summary = analytics.summarize(data, 10)
        self.assertEqual(summary.ipv6, {"present": 1, "absent": 1, "unknown": 2})
        self.assertEqual(summary.dnssec["secure"], 1)
        self.assertEqual(summary.dnssec["not_validated"], 3)
        self.assertEqual([rank.name for rank in summary.nameserver_zones], [NS, "ns.org.", "ns.uk."])

    def test_graph_budget_keeps_full_weights_and_paginates_branches(self):
        rows = [evidence("net.")] + [evidence(f"z{i:02}.net.", parent="net.") for i in range(75)]
        data = analytics.project(rows, [])
        graph = analytics.graph_slice(data, 3, 32, None, 0)
        self.assertEqual(len(graph.nodes), 32)
        self.assertEqual(graph.omitted_by_budget, 45)
        self.assertEqual(next(e for e in graph.edges if e.child == "net.").weight, 75)
        focused = analytics.graph_slice(data, 3, 32, "net.", 0)
        next_offset = focused.next_child_offset
        assert next_offset is not None
        self.assertEqual(next_offset, 30)
        second = analytics.graph_slice(data, 3, 32, "net.", next_offset)
        self.assertEqual({node.name for node in focused.nodes} & {node.name for node in second.nodes}, {".", "net."})
        self.assertEqual(analytics.graph_slice(analytics.project(rows[::-1], []), 3, 32, None, 0), graph)

    def test_bounded_public_endpoints_and_empty_inventory(self):
        client = TestClient(main.app)
        with patch.object(analytics, "inventory", return_value=analytics.project([], [])):
            summary = client.get("/api/v1/analytics/summary").json()
            self.assertEqual(summary["zones"], 0)
            self.assertEqual(summary["health"], dict(good=0, fair=0, poor=0, bad=0, unknown=0))
            self.assertEqual(summary["freshness"], dict(fresh=0, recent=0, aging=0, stale=0, unknown=0))
            node = client.get("/api/v1/analytics/graph").json()["nodes"][0]
            self.assertFalse(node["observed"])
            self.assertEqual((node["health"], node["freshness"]), ("unknown", "unknown"))
            self.assertIn("freshness", node["subtree"])
            self.assertEqual(client.get("/api/v1/analytics/graph?depth=13").status_code, 422)
            self.assertEqual(client.get("/api/v1/analytics/graph?branch=bad..local").status_code, 422)
            self.assertEqual(client.get("/api/v1/analytics/graph?branch=net").status_code, 404)

    def test_map_relationships_keep_listing_sides_and_paginate_distinct_hosts(self):
        data = analytics.project([
            evidence("net.", value="NS.DNS.NET", source="inventory"),
            evidence("net.", value="parent.net.", source="inventory"),
            evidence("net.", value="not-selected.net.", complete=False, days=1),
            evidence("net.", "child_ns", parent=None, complete=False, days=1),
            evidence("net.", "child_ns", parent=None, value="child.net.", complete=False, days=1),
            evidence(".", "child_ns", parent=None, value="a.root-servers.net."),
            evidence("detached.net.", "soa", parent=None),
        ], [])
        client = TestClient(main.app)
        url = "/api/v1/analytics/relationships"
        with patch.object(analytics, "inventory", return_value=data):
            page = client.get(url, params={"zone": "NET", "limit": 2})
            self.assertEqual(page.status_code, 200, page.text)
            self.assertEqual(page.json(), {
                "parent_zone": ".",
                "parent": {"observed_at": "2026-01-02T00:00:00Z", "source": "inventory", "complete": True},
                "child": {"observed_at": "2026-01-03T00:00:00Z", "source": "explorer", "complete": False},
                "nameservers": [
                    {"name": "child.net.", "parent_lists": False, "child_lists": True},
                    {"name": NS, "parent_lists": True, "child_lists": True},
                ],
                "total_nameservers": 3,
                "next_offset": 2,
            })
            second = client.get(url, params={"zone": "net.", "offset": 2}).json()
            self.assertEqual(second["nameservers"], [
                {"name": "parent.net.", "parent_lists": True, "child_lists": False},
            ])
            self.assertIsNone(second["next_offset"])
            root = client.get(url, params={"zone": "."}).json()
            self.assertIsNone(root["parent"])
            self.assertIsNone(root["parent_zone"])
            self.assertEqual(root["nameservers"], [
                {"name": "a.root-servers.net.", "parent_lists": False, "child_lists": True},
            ])
            detached = client.get(url, params={"zone": "detached.net."}).json()
            self.assertEqual(detached, dict(parent_zone=None, parent=None, child=None, nameservers=[],
                                            total_nameservers=0, next_offset=None))
            self.assertEqual(client.get(url, params={"zone": "absent.net."}).status_code, 404)
            self.assertEqual(client.get(url, params={"zone": "bad..local"}).status_code, 422)
            self.assertEqual(client.get(url, params={"zone": "net.", "limit": 101}).status_code, 422)
            self.assertEqual(client.get(url, params={"zone": "net.", "offset": -1}).status_code, 422)
            self.assertEqual(client.get(url, params={"zone": "net.", "offset": 3}).status_code, 404)

    def test_grouped_network_shares_exact_sets_and_links_immediate_supersets(self):
        names = [f"ns{i}.net." for i in range(1, 5)]
        listings = {"base.net.": names[:1], "middle.net.": names[:2], "match.net.": names[:2],
                    "large.net.": names[:3], "different.net.": names[1:]}
        rows = [evidence(zone, "child_ns", parent=None, value=host)
                for zone, hosts in listings.items() for host in hosts]
        rows += [evidence("middle.net.", value=host) for host in names[:2]]
        client = TestClient(main.app)
        url = "/api/v1/analytics/relationship-network"
        with patch.object(analytics, "inventory", return_value=analytics.project(rows, [])):
            overview = client.get(url, params={"grouped": True}).json()
            sets = {n["id"]: tuple(n["members"]) for n in overview["nodes"] if n["kind"] == "nameserver_group"}
            self.assertEqual(len(sets), 4)
            self.assertEqual({(sets[e["source"]], sets[e["target"]]) for e in overview["edges"] if e["kind"] == "extends"},
                             {(tuple(names[:1]), tuple(names[:2])), (tuple(names[:2]), tuple(names[:3]))})
            zones = {e["zone"]: e["source"] for e in overview["edges"] if e["kind"] == "child_ns"}
            self.assertEqual(zones["middle.net."], zones["match.net."])
            self.assertTrue(any(e["kind"] == "parent_ns" and e["target"] == zones["middle.net."]
                                for e in overview["edges"]))
            query = {"kind": "zone", "name": "base.net.", "grouped": True}
            one = client.get(url, params=query).json()
            two = client.get(url, params={**query, "depth": 2}).json()
            three = client.get(url, params={**query, "depth": 3}).json()
            self.assertEqual({n["id"] for n in one["nodes"]}, {"zone:base.net.", zones["base.net."]})
            self.assertIn(zones["middle.net."], {n["id"] for n in two["nodes"]})
            self.assertNotIn("zone:middle.net.", {n["id"] for n in two["nodes"]})
            self.assertIn("zone:middle.net.", {n["id"] for n in three["nodes"]})
            self.assertEqual(client.get(url, params={"depth": 2}).json()["focus"]["name"], ".")
            self.assertEqual(client.get(url, params={"depth": 7}).status_code, 422)

    def test_grouped_network_selects_child_referral_or_fallback_source(self):
        names = ["ns1.net.", "ns2.net."]
        rows = [
            evidence("child.net.", "child_ns", parent=None, value=host)
            for host in names
        ] + [
            evidence("referral.net.", value=host)
            for host in ("ref1.net.", "ref2.net.")
        ]
        client = TestClient(main.app)
        url = "/api/v1/analytics/relationship-network"
        with patch.object(analytics, "inventory", return_value=analytics.project(rows, [])):
            grouped = lambda source: client.get(url, params={
                "grouped": True, "group_source": source,
            }).json()
            sets = lambda result: {
                tuple(node["members"]) for node in result["nodes"] if node["kind"] == "nameserver_group"
            }
            self.assertEqual(sets(grouped("child")), {tuple(names)})
            self.assertEqual(sets(grouped("referral")), {("ref1.net.", "ref2.net.")})
            self.assertEqual(sets(grouped("fallback")), {
                tuple(names), ("ref1.net.", "ref2.net."),
            })
            referral = grouped("referral")
            referral_group = next(node for node in referral["nodes"] if node["kind"] == "nameserver_group")
            self.assertTrue(any(edge["kind"] == "parent_ns" and edge["target"] == referral_group["id"]
                                for edge in referral["edges"]))
            self.assertEqual(client.get(url, params={
                "grouped": True, "group_source": "invalid",
            }).status_code, 422)

    def test_network_projects_typed_direct_relationships_without_inference(self):
        rows = [
            evidence("net.", value=NS),
            evidence("a.net.", parent="net.", value=NS),
            evidence("a.net.", "child_ns", parent=None, value=NS),
            evidence("a.net.", "child_ns", parent=None, value="child.net."),
            evidence("a.net.", "child_ns", parent=None, value="removed.net.", complete=False, days=1),
            evidence("b.a.net.", parent="a.net.", value="a.net."),
            evidence("unlinked.net.", "soa", parent=None),
            evidence("a.net.", "resolved", parent=None, value=None),
            evidence(".", "child_ns", parent=None, value="root.servers.net."),
        ]
        data = analytics.project(rows, [])
        client = TestClient(main.app)
        url = "/api/v1/analytics/relationship-network"
        with patch.object(analytics, "inventory", return_value=data):
            overview = client.get(url).json()
            self.assertIsNone(overview["focus"])
            self.assertEqual(overview["nodes"][0]["id"], "zone:.")
            self.assertEqual(overview["total_edges"], 9)
            self.assertIn("zone:unlinked.net.", {n["id"] for n in overview["nodes"]})
            self.assertNotIn("nameserver:removed.net.", {n["id"] for n in overview["nodes"]})
            node_ids = {item["id"] for item in overview["nodes"]}
            self.assertIn("zone:a.net.", node_ids)
            self.assertIn("nameserver:a.net.", node_ids)
            self.assertEqual(len({edge["id"] for edge in overview["edges"]}), overview["total_edges"])
            leaf = client.get(url, params={"kind": "zone", "name": "A.NET"}).json()
            self.assertEqual(leaf["focus"]["id"], "zone:a.net.")
            self.assertEqual({n["id"] for n in leaf["nodes"]},
                             {"zone:a.net.", "zone:net.", "zone:b.a.net.", f"nameserver:{NS}", "nameserver:child.net."})
            self.assertEqual({(e["kind"], e["source"], e["target"]) for e in leaf["edges"]}, {
                ("delegation", "zone:net.", "zone:a.net."),
                ("delegation", "zone:a.net.", "zone:b.a.net."),
                ("parent_ns", "zone:a.net.", f"nameserver:{NS}"),
                ("child_ns", f"nameserver:{NS}", "zone:a.net."),
                ("child_ns", "nameserver:child.net.", "zone:a.net."),
            })
            parent = next(e for e in leaf["edges"] if e["kind"] == "parent_ns")
            self.assertEqual((parent["zone"], parent["parent_zone"]), ("a.net.", "net."))
            server = client.get(url, params={"kind": "nameserver", "name": NS, "zone": "A.NET.", "limit": 1}).json()
            self.assertEqual((server["total_nodes"], server["total_edges"], server["next_offset"]), (3, 3, 1))
            self.assertEqual(server["edges"][0]["zone"], "a.net.")
            missing = client.get(url, params={"kind": "nameserver", "name": "missing.net."}).json()
            self.assertEqual(missing["nodes"], [missing["focus"]])
            self.assertEqual(missing["edges"], [])
            self.assertEqual(client.get(url, params={"kind": "zone"}).status_code, 422)
            self.assertEqual(client.get(url, params={"kind": "nameserver", "name": "."}).status_code, 422)
            self.assertEqual(client.get(url, params={"limit": 501}).status_code, 422)
            self.assertEqual(client.get(url, params={"offset": 500}).status_code, 404)

        index = analytics.project(rows[::-1], []).network
        self.assertEqual(index.page(None, None, 0, 100).model_dump(mode="json"), overview)
        pages = [index.page(None, None, offset, 3) for offset in range(0, 10, 3)]
        self.assertEqual([edge.id for page in pages for edge in page.edges],
                         [edge["id"] for edge in overview["edges"]])
        self.assertEqual([n.id for n in pages[-1].nodes], ["zone:unlinked.net."])
        self.assertEqual(pages[-1].previous_offset, 6)
        self.assertIsNone(pages[-1].next_offset)

    def test_requires_chain_attribution_or_conclusive_negative(self):
        query = dns.message.make_query(NS, "AAAA")
        response = dns.message.make_response(query)
        response.answer.append(dns.rrset.from_text(NS, 30, "IN", "CNAME", "canonical.dns.net."))
        response.answer.append(dns.rrset.from_text("unrelated.dns.net.", 30, "IN", "AAAA", "2001:db8::1"))
        owner = query.question[0].name
        self.assertEqual(_terminal_aaaa(response, owner), "unknown")
        response.answer.append(dns.rrset.from_text("canonical.dns.net.", 30, "IN", "AAAA", "2001:db8::2"))
        self.assertEqual(_terminal_aaaa(response, owner), "present")
        response.answer.pop()
        response.authority.append(dns.rrset.from_text(
            "dns.net.", 30, "IN", "SOA", "ns.dns.net. hostmaster.dns.net. 1 2 3 4 5"))
        self.assertEqual(_terminal_aaaa(response, owner), "absent")
        response.set_rcode(dns.rcode.SERVFAIL)
        self.assertEqual(_terminal_aaaa(response, owner), "unknown")
