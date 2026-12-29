"""Build first with npm run build; run with Python Playwright and Chromium installed."""

import os
import re
import shutil
import sys
import threading
import unittest
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from apps.explorer_api.health import zone_health  # noqa: E402  (the API attaches health to zone details)


DIST = Path(__file__).resolve().parents[1] / "dist"
ZONE, HOST = "deep.example.", "unlisted.example."
STAMP = "2026-01-02T03:04:05Z"
expect.set_options(timeout=15000)


def snapshot(kind, name, run):
    return dict(entity=dict(kind=kind, name=name), run_id=run, observed_at=STAMP,
                completeness="partial" if run == "new" else "complete", reason=f"reason-{run}")


NS = "ns.deep.example."
SOA = f"{NS} hostmaster.deep.example. 2026010201 7200 3600 1209600 300"


def detail(kind, name, run):
    common = dict(zone=ZONE, ttl=30, observed_at=STAMP, endpoint="192.0.2.1", parent_zone=None)
    records = ([dict(measurement_id="delegation", owner=ZONE, rrtype="NS", role="parent_ns", value=NS, parent_zone="."),
                dict(measurement_id="glue", owner=NS, rrtype="A", role="glue", value="192.0.2.53", parent_zone="."),
                dict(measurement_id="apex", owner=ZONE, rrtype="NS", role="child_ns", value=NS),
                dict(measurement_id="apex", owner=ZONE, rrtype="NS", role="child_ns", value="ns.elsewhere.example."),
                dict(measurement_id="soa", owner=ZONE, rrtype="SOA", role="soa", value=SOA, endpoint="192.0.2.53")]
               if kind == "zone" or name == NS else
               [dict(measurement_id="address", owner=HOST, rrtype="AAAA", role="resolved", value="2001:db8::1")])
    sample = dict(qname=ZONE, qtype="SOA", endpoint="192.0.2.42", outcome="response",
                  transport="udp", flags=1024, rcode=0)
    attempts = [dict(sample, branch=f"server-check:{HOST}", duration_ms=13, nsid="beef"),
                dict(sample, branch="server-check:another.example.", duration_ms=999, nsid="dead"),
                dict(sample, branch="address-resolution", duration_ms=888),
                dict(sample, branch=f"server-check:{HOST}", duration_ms=777, outcome="timeout", flags=None),
                dict(sample, branch=f"server-check:{NS}", endpoint="192.0.2.53", duration_ms=21,
                     flags=0x8400, nsid="6e7331", edns_version=0)]
    return dict(snapshot=snapshot(kind, name, run),
                result=dict(target=name, records=[{**common, **r} for r in records], attempt_count=len(attempts),
                            address_outcomes={HOST: "resolved"},
                            scope_complete=[scope({**common, **r}) for r in records]),
                attempts=attempts, zones=[],
                dnssec=dict(status="bogus", reason="validator finding",
                            checks=[dict(zone=ZONE, kind="ds_match", verdict="fail", reason="digest mismatch")])
                if kind == "zone" else dict(status="not_validated", reason="address lookup", checks=[]))


def scope(record):
    import json
    return json.dumps([record["role"], record["zone"], record["parent_zone"], record["endpoint"]], separators=(",", ":"))


def network_fixture(params):
    root = dict(id="zone:.", kind="zone", name=".")
    zone = dict(id=f"zone:{ZONE}", kind="zone", name=ZONE)
    ns = dict(id=f"nameserver:{NS}", kind="nameserver", name=NS)
    nodes = root, zone, ns
    observation = dict(zone=ZONE, observed_at=STAMP, evidence_source="explorer", complete=True)
    edges = [dict(observation, id="delegation", kind="delegation", source=root["id"], target=zone["id"],
                  parent_zone=".", weight=0),
             dict(observation, id="parent_ns", kind="parent_ns", source=zone["id"], target=ns["id"],
                  parent_zone=".", weight=None),
             dict(observation, id="child_ns", kind="child_ns", source=ns["id"], target=zone["id"],
                  parent_zone=None, weight=None)]
    focus = None
    if "kind" in params:
        focus = next((n for n in nodes if n["name"] == params["name"] and n["kind"] == params["kind"]), None)
        if focus is None:
            focus = dict(id=f"{params['kind']}:{params['name']}", kind=params["kind"], name=params["name"])
        edges = [e for e in edges if focus["id"] in (e["source"], e["target"])]
        incident = {v for e in edges for v in (e["source"], e["target"])} - {focus["id"]}
        nodes = (focus, *(n for n in nodes if n["id"] in incident))
    return dict(focus=focus, nodes=list(nodes), edges=edges, total_nodes=len(nodes), total_edges=len(edges),
                previous_offset=None, next_offset=None)


def health_detail():
    data = detail("zone", ZONE, "latest")
    records = []
    for i, host in enumerate((NS, "ns2.deep.example.")):
        ip = f"192.0.2.{53+i}"
        common = dict(zone=ZONE, ttl=30, observed_at=STAMP, parent_zone=None)
        records.extend([
            dict(common, owner=ZONE, rrtype="NS", role="parent_ns", value=host,
                 endpoint="192.0.2.1", parent_zone=".", measurement_id="parent"),
            dict(common, owner=host, rrtype="A", role="glue", value=ip,
                 endpoint="192.0.2.1", parent_zone=".", measurement_id="parent"),
            dict(common, owner=ZONE, rrtype="SOA", role="soa", value=SOA,
                 endpoint=ip, measurement_id=f"soa-{i}"),
        ])
        for endpoint in ("192.0.2.53", "192.0.2.54"):
            records.append(dict(common, owner=ZONE, rrtype="NS", role="child_ns", value=host,
                                endpoint=endpoint, measurement_id=f"child-{endpoint}"))
    data["result"].update(records=records, scope_complete=[scope(r) for r in records])
    data["attempts"] = [dict(measurement_id=f"soa-{i}", branch=f"server-check:{host}", qname=ZONE,
                             qtype="SOA", endpoint=f"192.0.2.{53+i}", outcome="response", transport="udp",
                             flags=0x8400, rcode=0, edns_version=0, duration_ms=20+i)
                        for i, host in enumerate((NS, "ns2.deep.example."))]
    data["dnssec"] = dict(status="secure", reason="Validated apex SOA", checks=[
        dict(zone=ZONE, kind=kind, verdict="pass", reason=f"validated {kind}")
        for kind in ("ds_match", "dnskey_rrset", "target_rrsig")])
    return data


def _reply(rcode=0, aa=True, edns=0, **extra):
    return {**dict(outcome="response", duration_ms=12.5, rcode=rcode, aa=aa, tc=False, ra=False, size=120,
                   edns_version=edns, edns_z=0 if edns is not None else None, edns_options=[],
                   answer=[], authority=[], question_case_preserved=True), **extra}


def probe_detail():
    """health_detail() plus direct conformance probes, lookups and a DNSSEC profile that all conform."""
    data = health_detail()
    hosts = (NS, "ns2.deep.example.")
    soa = dict(answer=[dict(owner=ZONE, type="SOA", count=1)])
    endpoints = []
    for i, host in enumerate(hosts):
        tests = dict(
            soa_udp=_reply(**soa), soa_udp_noedns=_reply(edns=None, **soa), ns_udp=_reply(), soa_tcp=_reply(**soa),
            ns_tcp=_reply(), aaaa_udp=_reply(), edns_version1=_reply(rcode=16, aa=False),
            edns_unknown_option=_reply(**soa), edns_unknown_flag=_reply(**soa),
            edns_512_do=_reply(answer=[dict(owner=ZONE, type="DNSKEY", count=2), dict(owner=ZONE, type="RRSIG", count=1)]),
            version_bind=_reply(rcode=5, aa=False, banner=None), recursion=_reply(rcode=5, aa=False),
            upward_referral=_reply(rcode=5, aa=False), mixed_case_soa=_reply(**soa),
            axfr=dict(outcome="response", duration_ms=30, rcode=5, aa=False, transfer_allowed=False))
        endpoints.append(dict(endpoint=f"192.0.2.{53+i}", family="v4", hosts=[host], tests=tests))
    lookups = dict(status="complete", asn_source="Team Cymru IP-to-ASN DNS service",
                   hosts={h: dict(cname=None, A=[f"192.0.2.{53+i}"], AAAA=[], rcode=dict(A=0, AAAA=0)) for i, h in enumerate(hosts)},
                   ptr={f"192.0.2.{53+i}": dict(rcode=0, names=[h]) for i, h in enumerate(hosts)},
                   asn={"192.0.2.53": dict(rcode=0, asns=[64500], prefix="192.0.2.0/25"),
                        "192.0.2.54": dict(rcode=0, asns=[64501], prefix="192.0.2.128/25")})
    data["conformance"] = dict(observed_at=STAMP, finished_at=STAMP, zone=ZONE, endpoints=endpoints, endpoint_count=2,
                               endpoint_limit=32, lookups=lookups,
                               parent_referrals=[dict(endpoint="192.0.2.1", **_reply(aa=False, edns=None))])
    signers = lambda tag: [dict(algorithm=13, key_tag=tag)]
    data["dnssec"]["profile"] = dict(
        zone=ZONE,
        dnskey=[dict(flags=257, protocol=3, algorithm=13, key_tag=2371, sep=True, revoked=False, zone_key=True, key_bits=None),
                dict(flags=256, protocol=3, algorithm=13, key_tag=34505, sep=False, revoked=False, zone_key=True, key_bits=None)],
        ds=[dict(key_tag=2371, algorithm=13, digest_type=2, matches_dnskey=True)],
        cds=[dict(key_tag=2371, algorithm=13, digest_type=2, delete=False, matches_dnskey=True)],
        cdnskey=[dict(flags=257, algorithm=13, key_tag=2371, delete=False, matches_dnskey=True)],
        nsec3param=[dict(algorithm=1, flags=0, iterations=0, salt_length=0)],
        rrsets={t: dict(present=True, secure=True, bogus=False, signers=signers(2371 if t in ("DNSKEY", "CDS", "CDNSKEY") else 34505))
                for t in ("DNSKEY", "SOA", "NS", "CDS", "CDNSKEY")},
        denial=dict(qname="zz-1." + ZONE, rcode=3, secure=True, bogus=False, types=["NSEC3", "RRSIG"],
                    nsec3=dict(iterations=0, salt_length=0, opt_out=False)))
    data["dnssec"]["checks"][2]["validator_evidence"] = dict(signatures=[dict(
        section="answer", owner=ZONE, ttl=300, type_covered="SOA", algorithm=13, labels=2, original_ttl=300,
        inception="2026-01-01T00:00:00Z", expiration="2026-01-20T00:00:00Z", key_tag=34505, signer=ZONE,
        signature="AAAA", validity="valid", lifetime_seconds=19 * 86400, remaining_seconds=10 * 86400)])
    return data


def registration(name, *, verdict="found", completeness="partial", reason="registrar_related_link_unavailable"):
    return dict(run_id="rdap-run", name=name, observed_at=STAMP, state=completeness, source="explorer",
                result=dict(lookup_subject=name, verdict=verdict, completeness=completeness, reason=reason,
                            started_at=STAMP, finished_at=STAMP, registry_handle="DOMAIN-1",
                            registry_status=["active"], registry_events=[dict(action="registration", date=STAMP)],
                            dns_nameservers=["ns.registered.example."], registrar_name="Example Registrar",
                            registrar_handle="REG-1", registrar_iana_id="42", registrar_status=[],
                            registrar_events=[], bootstrap_cached=False, bootstrap_fetched_at=STAMP,
                            bootstrap_sha256="a" * 64, attempt_count=1,
                            http_observations=[dict(stage="registry", status_code=200, retry_after=None)]))


class Static(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class Explorer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert (DIST / "index.html").is_file(), "Build the explorer before running browser tests"
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Static, directory=DIST))
        cls.addClassCleanup(cls.server.server_close)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.server.shutdown)
        cls.pw = sync_playwright().start()
        cls.addClassCleanup(cls.pw.stop)
        cls.browser = cls.pw.chromium.launch(executable_path=os.getenv("CHROMIUM") or shutil.which("chromium"))
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.posts, self.reads, self.errors = [], [], []
        self.failed = False
        self.observation = None
        self.polls = 0
        self.rdap_results, self.rdap_reads, self.rdap_posts = {}, [], []
        self.page.on("pageerror", lambda exc: self.errors.append(str(exc)))
        self.page.route("**/api/v1/**", self.route)
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}")

    def tearDown(self):
        self.assertEqual(self.errors, [])
        self.assertEqual(self.rdap_reads, [])
        self.assertEqual(self.rdap_posts, [])

    def test_inventory_views_and_stable_map_overlays(self):
        calls = []

        def analytics(route):
            url = urlsplit(route.request.url)
            params = parse_qs(url.query)
            if url.path.endswith("/relationships"):
                evidence = dict(observed_at=STAMP, source="explorer", complete=True)
                root = params["zone"] == ["."]
                nameservers = [] if root else [
                    dict(name=NS, parent_lists=True, child_lists=True),
                    dict(name="ns.elsewhere.example.", parent_lists=False, child_lists=True),
                    dict(name="missing.example.", parent_lists=True, child_lists=False),
                ]
                return route.fulfill(json=dict(
                    parent_zone=None if root else ".", parent=None if root else dict(
                        evidence, source="inventory", complete=False),
                    child=None if root else evidence, nameservers=nameservers,
                    total_nameservers=len(nameservers), next_offset=None))
            calls.append((route.request.method, params))
            if url.path.endswith("/summary"):
                return route.fulfill(json=dict(
                    observed_at=STAMP, zones=2, delegations=1, nameservers=1,
                    dnssec=dict(secure=1, insecure=0, bogus=0, indeterminate=0, not_validated=1),
                    ipv6=dict(present=1, absent=0, unknown=1),
                    health=dict(good=1, fair=0, poor=0, bad=0, unknown=1),
                    freshness=dict(fresh=1, recent=0, aging=0, stale=0, unknown=1),
                    descendants=[dict(name=".", count=1)], children=[dict(name=".", count=1)],
                    nameserver_zones=[dict(name=NS, count=1)], single_ns=[dict(name="net.", count=0)],
                    dnssec_failures=[]))
            root = dict(name=".", observed=True, descendants=1, children=1, hidden_children=0,
                        depth_hidden_children=0, dnssec="not_validated", ipv6="unknown", health="unknown",
                        freshness="unknown", subtree=dict(
                            dnssec=dict(secure=1, not_validated=1), ipv6=dict(present=1, unknown=1),
                            health=dict(good=1, unknown=1), freshness=dict(fresh=1, unknown=1)))
            child = dict(root, name="net.", descendants=0, children=0, dnssec="secure", ipv6="present",
                         health="good", freshness="fresh", subtree=dict(
                             dnssec=dict(secure=1), ipv6=dict(present=1), health=dict(good=1),
                             freshness=dict(fresh=1)))
            return route.fulfill(json=dict(
                observed_at=STAMP, nodes=[root, child], edges=[dict(parent=".", child="net.", weight=0)],
                omitted_by_depth=1, omitted_by_budget=0, next_child_offset=None))

        self.page.route("**/api/v1/analytics/**", analytics)
        self.page.get_by_role("link", name="Statistics", exact=True).click()
        expect(self.page.get_by_role("heading", name="Most-used nameservers")).to_be_visible()
        expect(self.page.get_by_role("heading", name="Health coverage")).to_be_visible()
        expect(self.page.get_by_role("heading", name="Evidence freshness")).to_be_visible()
        expect(self.page.get_by_role("heading", name="Single-nameserver zones")).to_be_visible()
        expect(self.page.get_by_text("Terminal AAAA observed: 1")).to_be_visible()
        self.page.get_by_role("link", name="Zone Map", exact=True).click()
        self.page.wait_for_function("() => document.querySelector('.analytics-map')?.cytoscape !== undefined")
        canvas = self.page.locator(".analytics-map")
        selection = self.page.get_by_role("region", name="Selected zone")
        self.page.get_by_role("button", name="View selected zone relationships").press("Enter")
        expect(selection).to_be_focused()
        expect(selection).to_contain_text("None (DNS root)")
        expect(selection).to_contain_text("No nameserver relationships were recorded")
        def state():
            return canvas.evaluate("""el => {
              const cy = el.cytoscape, node = cy.getElementById("net."), edge = cy.getElementById("edge:net.");
              return {status: node.data("status"), position: node.position(), share: edge.data("share"),
                color: edge.data("color"), zoom: cy.zoom(), pan: cy.pan()};
            }""")
        initial = state()
        self.page.get_by_role("link", name="DNSSEC", exact=True).click()
        self.assertEqual(state()["status"], "secure")
        self.assertEqual(state()["share"], 1)
        self.assertEqual(state()["color"], "rgb(20,133,93)")
        self.page.get_by_role("link", name="IPv6", exact=True).click()
        self.assertEqual(state()["status"], "present")
        self.assertEqual(state()["share"], 1)
        self.page.get_by_role("link", name="Health", exact=True).click()
        self.assertEqual(state()["status"], "good")
        self.page.get_by_role("link", name="Freshness", exact=True).click()
        self.assertEqual(state()["status"], "fresh")
        self.assertEqual(state()["position"], initial["position"])
        self.assertEqual(len(calls), 2, "Overlay changes must not reload or reposition nodes")
        canvas.scroll_into_view_if_needed()
        midpoint = canvas.evaluate("""el => {
          const cy = el.cytoscape, p = cy.getElementById("edge:net.").renderedMidpoint();
          const r = el.getBoundingClientRect();
          return {x: r.left + p.x, y: r.top + p.y};
        }""")
        self.page.mouse.move(midpoint["x"], midpoint["y"])
        expect(self.page.locator(".analytics-tooltip")).to_contain_text("Under 1 day: 1")
        self.page.get_by_role("button", name="Zoom in").click()
        self.assertAlmostEqual(state()["zoom"], min(5, initial["zoom"] * 1.25), places=2)
        self.page.get_by_role("img", name=re.compile("Delegation network")).press("ArrowRight")
        self.assertAlmostEqual(state()["pan"]["x"], initial["pan"]["x"] - 50, places=0)
        self.page.get_by_role("button", name="Fit map").click()
        self.assertAlmostEqual(state()["zoom"], initial["zoom"], places=2)
        self.page.get_by_text("Visible zones and edge weights").click()
        node = self.page.get_by_role("button", name="net.", exact=True)
        expect(node).to_have_attribute("data-status", "fresh")
        node.press("Enter")
        expect(selection.get_by_role("heading", name="net.")).to_be_visible()
        expect(selection.get_by_role("heading", name="Recorded relationships")).to_be_visible()
        expect(selection).to_contain_text("Partial listing · Inventory")
        expect(selection).to_contain_text("Complete listing · Explorer")
        expect(selection.get_by_role("row", name=re.compile(re.escape("ns.elsewhere.example.")))).to_contain_text("Not observed")
        expect(selection.get_by_role("row", name=re.compile(re.escape("missing.example.")))).to_contain_text("Not listed")
        expect(selection.get_by_role("link", name=NS, exact=True)).to_have_attribute(
            "href", f"#kind=nameserver&name={NS}&section=relationships&zone=net.")
        expect(selection.get_by_role("link", name="ns.elsewhere.example.", exact=True)).to_have_attribute(
            "href", "#kind=nameserver&name=ns.elsewhere.example.&section=relationships&zone=net.&role=child_ns")
        expect(self.page.get_by_role("columnheader", name="Edge weight")).to_be_visible()
        self.page.get_by_role("searchbox", name="Find a branch").fill("net.")
        self.page.get_by_role("button", name="Open branch").click()
        expect(self.page.get_by_role("link", name="All branches")).to_be_visible()
        expect(self.page).to_have_url(re.compile(r"branch=net\."))
        expect(self.page.locator(".analytics-map")).to_be_visible()
        self.assertEqual(calls[-1], ("GET", {"depth": ["3"], "branch": ["net."], "child_offset": ["0"]}))
        selection.get_by_role("link", name="missing.example.", exact=True).click()
        expect(self.page.get_by_role("status")).to_contain_text("No stored nameserver snapshot")
        self.assertEqual(self.posts, [])

    def test_relationship_network_depth_and_nameserver_set_hover(self):
        requests = []
        group = dict(id="nameserver_group:base", kind="nameserver_group", name="Base set", members=[NS])
        larger = dict(id="nameserver_group:larger", kind="nameserver_group", name="Larger set",
                      members=[NS, "extra.net."])

        def network(route):
            params = {k: v[0] for k, v in parse_qs(urlsplit(route.request.url).query).items()}
            requests.append(params)
            data = network_fixture(params)
            if params.get("name") != ZONE:
                return route.fulfill(json=data)
            data["nodes"] = [data["focus"], group]
            apex = next(edge for edge in data["edges"] if edge["kind"] == "child_ns")
            data["edges"] = [dict(apex, source=group["id"])]
            if params.get("depth") == "2":
                data["nodes"].append(larger)
                data["edges"].append(dict(id="extends", kind="extends", source=group["id"], target=larger["id"],
                                          zone=None, parent_zone=None, observed_at=None, evidence_source=None,
                                          complete=None, weight=None))
            return route.fulfill(json=dict(data, total_nodes=len(data["nodes"]), total_edges=len(data["edges"])))

        self.page.route("**/api/v1/analytics/relationship-network?*", network)
        expect(self.page.get_by_role("heading", name="DNS explorer", exact=True)).to_be_visible()
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/#view=relationship-network&kind=zone&name={ZONE}")
        self.page.reload()
        expect(self.page.get_by_role("img", name="DNS relationship network: 2 nodes, 1 edges")).to_be_visible()
        hops = self.page.get_by_label("Number of hops")
        expect(hops).to_have_value("1")
        hops.select_option("2")
        canvas = self.page.get_by_role("img", name="DNS relationship network: 3 nodes, 2 edges")
        expect(canvas).to_be_visible()
        self.page.wait_for_function("() => document.querySelector('.relationship-network')?.cytoscape !== undefined")
        self.assertEqual((requests[-1]["depth"], requests[-1]["grouped"]), ("2", "true"))
        canvas.scroll_into_view_if_needed()
        point = canvas.evaluate("""el => {
          const point = el.cytoscape.getElementById('nameserver_group:larger').renderedPosition();
          const rect = el.getBoundingClientRect();
          return [rect.left + point.x, rect.top + point.y];
        }""")
        self.page.mouse.move(*point)
        expect(self.page.get_by_role("tooltip")).to_contain_text("extra.net.")
        self.page.get_by_text("Visible relationships", exact=True).click()
        self.page.get_by_role("button", name="Extends set", exact=True).click()
        expect(self.page.get_by_role("region", name="Network selection")).to_contain_text(
            "Additional nameservers: extra.net.")
        self.page.get_by_label("Grouping source").select_option("referral")
        expect(self.page).to_have_url(re.compile(r"group_source=referral"))
        self.assertEqual((requests[-1]["depth"], requests[-1]["grouped"], requests[-1]["group_source"]),
                         ("2", "true", "referral"))
        self.page.get_by_label("Node type").select_option("nameserver")
        self.page.get_by_role("searchbox", name="Node name").fill(NS)
        self.page.get_by_role("button", name="Explore 2 hops").click()
        expect(self.page.get_by_role("heading", name=f"Nameserver: {NS}")).to_be_visible()
        expect(hops).to_have_value("2")
        self.assertEqual(requests[-1]["depth"], "2")
        self.assertNotIn("grouped", requests[-1])
        self.page.get_by_role("link", name="DNS root (2 hops)").click()
        expect(self.page.get_by_role("heading", name="Zone: .", exact=True)).to_be_visible()
        expect(hops).to_have_value("2")
        self.assertEqual(requests[-1]["group_source"], "referral")

    def test_relationship_network_opens_one_hop_from_explorer_and_can_follow_neighbors(self):
        self.page.get_by_role("link", name="Relationship Network", exact=True).click()
        canvas = self.page.get_by_role("img", name="DNS relationship network: 3 nodes, 3 edges")
        expect(canvas).to_be_visible()
        self.page.wait_for_function("() => document.querySelector('.relationship-network')?.cytoscape !== undefined")
        self.assertEqual(canvas.evaluate("""el => el.cytoscape.edges().map(e => e.style("line-style"))"""),
                         ["solid", "dashed", "dotted"])
        self.page.get_by_text("Visible relationships", exact=True).click()
        self.page.get_by_role("button", name="Parent NS listing", exact=True).press("Enter")
        selection = self.page.get_by_role("region", name="Network selection")
        expect(selection).to_contain_text("Referring zone: .")
        expect(selection).to_contain_text("Complete listing · Explorer")

        def layout_state():
            return canvas.evaluate("""el => {
              const cy = el.cytoscape, root = cy.getElementById("zone:.");
              const {x, y} = root.renderedPosition();
              return {
                centerError: Math.hypot(x - cy.width() / 2, y - cy.height() / 2),
                rootLocked: root.locked(),
                positions: cy.nodes().map(node => node.position()),
                zoneLabelsVisible: cy.nodes(".zone").every(node => node.style("label") === node.data("name")),
              };
            }""")

        algorithm = self.page.get_by_label("Layout algorithm")
        expect(algorithm).to_have_value("force")
        scattered = layout_state()
        self.assertLess(scattered["centerError"], 1)
        self.assertFalse(scattered["rootLocked"])
        self.assertTrue(scattered["zoneLabelsVisible"])
        algorithm.select_option("orbit")
        expect(self.page).to_have_url(re.compile(r"layout=orbit$"))
        self.page.wait_for_function(
            """positions => document.querySelector('.relationship-network').cytoscape.nodes()
               .some((node, i) => node.position().x !== positions[i].x || node.position().y !== positions[i].y)""",
            arg=scattered["positions"])
        self.assertLess(layout_state()["centerError"], 1)
        expect(selection).to_contain_text("Referring zone: .")
        self.page.reload()
        expect(algorithm).to_have_value("orbit")

        base_url = f"http://127.0.0.1:{self.server.server_port}"
        self.page.goto(f"{base_url}/#kind=zone&name={ZONE}")
        link = self.page.get_by_role("link", name=f"Network: {NS} in Relationship Network")
        expect(link).to_have_attribute("href", f"#view=relationship-network&kind=nameserver&name={NS}&zone={ZONE}")
        link.click()
        expect(self.page.get_by_role("heading", name=f"Nameserver: {NS}", exact=True)).to_be_visible()
        expect(self.page.get_by_role("status").filter(has_text="One hop")).to_contain_text("2 of 2 relationships")
        self.page.wait_for_function("() => document.querySelector('.relationship-network')?.cytoscape !== undefined")
        canvas = self.page.get_by_role("img", name="DNS relationship network: 2 nodes, 2 edges")
        self.assertEqual(canvas.evaluate("el => el.cytoscape.edges('.network-context').length"), 2)
        self.assertEqual(canvas.evaluate("el => el.cytoscape.nodes('.network-focus').first().id()"), f"nameserver:{NS}")
        self.page.reload()
        expect(canvas).to_be_visible()
        self.page.get_by_text("Visible nodes", exact=True).click()
        self.page.get_by_role("link", name=f"{ZONE} (Zone)", exact=True).click()
        expect(self.page.get_by_role("heading", name=f"Zone: {ZONE}", exact=True)).to_be_visible()
        expect(self.page.get_by_role("img", name="DNS relationship network: 3 nodes, 3 edges")).to_be_visible()
        self.page.get_by_role("link", name="DNS root (one hop)").click()
        expect(self.page.get_by_role("img", name="DNS relationship network: 2 nodes, 1 edges")).to_be_visible()
        self.page.get_by_role("searchbox", name="Node name").fill("missing.net.")
        self.page.get_by_role("button", name="Explore one hop").click()
        expect(self.page.get_by_text("No stored relationships for this node.")).to_be_visible()
        self.assertEqual(self.posts, [])

    def route(self, route):
        url = urlsplit(route.request.url)
        params = {k: v[0] for k, v in parse_qs(url.query).items()}
        resource = url.path.rsplit("/", 1)[-1]
        if resource == "relationship-network":
            return route.fulfill(json=network_fixture(params))
        if url.path.startswith("/api/v1/rdap"):
            if route.request.method == "POST":
                self.rdap_posts.append(route.request.post_data_json)
            else:
                self.rdap_reads.append(url.path)
            return route.fulfill(status=500, json=dict(detail="Registration tab must not send RDAP requests"))
        if resource == "search":
            self.assertNotIn("kind", params)
            items = [dict(kind="zone", name=ZONE)] if params["q"] in ZONE else []
            return route.fulfill(json=dict(items=items))
        if resource in ("zones", "nameservers"):
            kind = "zone" if resource == "zones" else "nameserver"
            run = params.get("run_id", "latest")
            self.reads.append((kind, params["name"], run))
            if params["name"] == "missing.example.":
                return route.fulfill(status=404, json=dict(detail="No stored observation for this selector"))
            data = self.observation or detail(kind, params["name"], run)
            if kind == "zone" and not self.observation:
                data["rdap"] = self.rdap_results.get(run)
            if kind == "zone" and "health" not in data:
                data = {**data, "health": zone_health(data)}
            return route.fulfill(json=data)
        if resource == "history":
            return route.fulfill(json=dict(items=[snapshot(**params, run=r) for r in ("latest", "older")]))
        if resource == "discoveries" and route.request.method == "POST":
            self.posts.append(route.request.post_data_json)
            return route.fulfill(json=dict(id="job", state="queued", run_id=None, failure=None))
        if resource == "job":
            self.polls += 1
            if self.failed:
                return route.fulfill(json=dict(id="job", state="failed", failure={"detail": "quota reached"}, run_id=None))
            if self.polls == 1:
                return route.fulfill(json=dict(id="job", state="running", run_id=None, failure=None))
            return route.fulfill(json=dict(id="job", state="partial", run_id="new", failure=None))
        return route.fulfill(status=404)

    def tab(self, name):
        self.page.get_by_role("tab", name=name, exact=True).click()
        return self.page.get_by_role("tabpanel")

    def open_zone(self):
        self.page.get_by_label("DNS name").fill("deep")
        self.page.get_by_role("button", name=f"{ZONE} zone").click()
        expect(self.page.get_by_role("tabpanel")).to_contain_text("Zone health score")

    def test_graph_validation_history_and_pinned_drilldown(self):
        self.open_zone()
        panel = self.tab("Delegation graph")
        graph = panel.get_by_role("group", name=f"Delegation graph from the root to {ZONE}")
        expect(graph.get_by_role("button", name="root zone .")).to_be_visible()
        expect(graph.locator(".dag-box.target")).to_have_class(re.compile(r"\bs-bogus\b"))
        expect(graph.locator(".dag-edge.chain")).to_contain_text("chain broken")
        expect(graph.locator(".dag-box.target")).to_contain_text("P·C")
        expect(graph.locator(".dag-box.target")).to_contain_text("ns.elsewhere.example.")
        panel.get_by_text("Relationship list").click()
        panel.get_by_text("1 supporting record").first.click()
        expect(panel.locator(".relationships table").first).to_contain_text("delegation")
        expect(self.tab("DNSSEC")).to_contain_text("digest mismatch")
        self.tab("History").get_by_role("button", name="older").click()
        expect(self.page.locator(".reason")).to_contain_text("reason-older")
        panel = self.tab("Delegation graph")
        panel.get_by_role("button", name=f"nameserver {NS} in {ZONE}").click()
        selection = panel.get_by_role("region", name="Selected nameserver")
        expect(selection).to_contain_text("192.0.2.53")
        expect(selection).to_contain_text("Answered authoritatively")
        selection.get_by_role("link", name="Open nameserver view").click()
        expect(self.page.get_by_role("tab", name="Delegation graph")).to_have_attribute("aria-selected", "true")
        expect(self.page.locator(".relationship-match").first).to_be_focused()
        self.assertEqual(self.reads[-1], ("nameserver", NS, "older"))
        self.page.go_back()
        expect(self.page.locator(".reason")).to_contain_text("reason-older")
        self.assertFalse(self.posts)

    def test_nameserver_relationship_deep_links(self):
        self.open_zone()
        self.tab("Nameservers").get_by_role("link", name=NS, exact=True).press("Enter")
        links = self.page.locator(".relationships")
        expect(links).to_have_attribute("open", "")
        expect(links.locator(".relationship-match")).to_have_count(3)
        expect(links.locator(".relationship-match").first).to_be_focused()
        self.assertEqual(self.reads[-1], ("nameserver", NS, "latest"))
        base = f"http://127.0.0.1:{self.server.server_port}/#kind=nameserver"
        self.page.goto(f"{base}&name={NS}&section=relationships&zone={ZONE.upper().rstrip('.')}&role=child_ns")
        self.page.reload()
        expect(links.locator(".relationship-match")).to_have_count(1)
        expect(links.locator(".relationship-match")).to_contain_text("child lists")
        self.page.goto(f"{base}&name={NS}&section=relationships&zone=unrecorded.example.")
        expect(links).to_contain_text("no recorded relationship matching the link")
        links.get_by_role("button", name="Show all relationships").click()
        expect(links.locator("article.path")).to_have_count(4)
        self.page.goto(f"{base}&name=missing.example.&section=relationships")
        expect(self.page.get_by_text("No stored nameserver snapshot", exact=False)).to_be_visible()
        expect(self.page.get_by_role("button", name="Discover now")).to_be_enabled()
        self.assertFalse(self.posts)
        self.page.goto(f"{base}&name={NS}")
        expect(self.page.get_by_role("tab", name="Addresses")).to_have_attribute("aria-selected", "true")

    def test_discover_unlisted_nameserver_and_isolate_samples(self):
        expect(self.page.get_by_role("combobox")).to_have_count(0)
        self.page.get_by_label("DNS name").fill(HOST)
        expect(self.page.get_by_text("No stored matches")).to_be_visible()
        self.page.get_by_role("button", name="Search", exact=True).click()
        expect(self.page.get_by_role("status")).to_contain_text("Choose how to discover it")
        self.assertFalse(self.posts)
        self.page.get_by_role("button", name=f"Discover {HOST} as nameserver").click()
        expect(self.page.get_by_role("status")).to_contain_text("queued")
        expect(self.page.get_by_role("status")).to_contain_text("running")
        expect(self.page.get_by_role("tabpanel")).to_contain_text("2001:db8::1")
        expect(self.page.locator(".meta")).to_contain_text("partial")
        self.assertEqual(self.reads[-1], ("nameserver", HOST, "new"))
        timings = self.tab("Timings")
        expect(timings).to_contain_text("13")
        expect(timings).to_contain_text("timeout")
        for duration in ["999", "888", "777"]:
            expect(timings).not_to_contain_text(duration)
        expect(timings).to_contain_text("Median")
        config = self.tab("Configuration")
        expect(config).to_contain_text("did not answer (timeout)")
        expect(config).to_contain_text("2001:db8::1 was not sampled")
        expect(config).to_contain_text("beef")
        expect(config).not_to_contain_text("dead")
        expect(self.tab("Zones")).to_contain_text("No zone listings")
        expect(self.tab("DNSSEC")).to_contain_text("No validation checks")
        self.assertEqual(self.posts, [dict(kind="nameserver", name=HOST)])

    def test_zone_nameserver_details(self):
        self.open_zone()
        servers = self.tab("Nameservers")
        card = servers.get_by_role("article", name=f"Nameserver {NS}")
        for text in ("parent", "child", "healthy", "192.0.2.53", "glue from .", "21 ms", "AA", "ns1", "2026010201"):
            expect(card).to_contain_text(text)
        other = servers.get_by_role("article", name="Nameserver ns.elsewhere.example.")
        expect(other).to_contain_text("not in the parent delegation")
        expect(servers.locator(".findings").first).to_contain_text("the sets differ")
        expect(servers).to_contain_text("serial 2026010201")
        nsid = card.locator("code.nsid").first
        expect(nsid).to_have_text("ns1")
        expect(nsid).to_have_attribute("title", re.compile("6e7331"))
        expect(card).not_to_contain_text("6e7331")
        summary = self.tab("Summary")
        expect(summary.get_by_role("table").last.locator("code.nsid").first).to_have_text("ns1")

    def health_status(self, panel, case, status):
        panel.get_by_label("Search tests").fill("")
        row = panel.get_by_role("row").filter(has=self.page.get_by_role("link", name=case, exact=True))
        expect(row.locator(".badge"), case).to_have_text(status)
        return row

    def test_health_complete_observation_and_unmeasured_tests(self):
        self.observation = health_detail()
        self.open_zone()
        panel = self.tab("Tests")
        expect(panel).to_contain_text("No issues in evaluated checks")
        for case in ("BASIC01", "BASIC02", "DELEGATION01", "DELEGATION04", "DELEGATION06",
                     "DELEGATION07", "CONNECTIVITY01", "CONSISTENCY01", "CONSISTENCY02",
                     "CONSISTENCY03", "CONSISTENCY04", "CONSISTENCY06", "NAMESERVER02",
                     "DNSSEC02", "DNSSEC08", "DNSSEC09"):
            self.health_status(panel, case, "Observed pass")
        expect(panel).to_contain_text("2 of 2 observed addresses")
        expect(panel).to_contain_text("not an all-clear")
        for case in ("CONNECTIVITY02", "NAMESERVER01", "NAMESERVER03", "ADDRESS02", "DNSSEC16"):
            self.health_status(panel, case, "Not tested")
        expect(panel.get_by_role("link", name="DNSSEC02", exact=True)).to_have_attribute(
            "href", re.compile(r"/DNSSEC-TP/dnssec02\.md$"))
        self.assertFalse(self.posts)

    def test_health_missing_scopes_and_wrong_question_are_not_failures(self):
        self.observation = health_detail()
        self.observation["snapshot"]["completeness"] = "partial"
        self.observation["result"].pop("scope_complete")
        self.observation["result"]["records"] = []
        self.observation["attempts"][0].update(qname="another.example.", flags=0, rcode=5)
        self.observation["dnssec"] = dict(status="not_validated", reason="No validation evidence")
        self.open_zone()
        panel = self.tab("Tests")
        expect(panel).to_contain_text("Insufficient evidence")
        for case in ("BASIC01", "BASIC02", "DELEGATION01", "DELEGATION04", "CONSISTENCY01"):
            self.health_status(panel, case, "Inconclusive")
        for outcome in ("Failed", "Observed pass"):
            panel.get_by_label("Search tests").fill(outcome)
            expect(panel.get_by_role("status")).to_contain_text("Showing 0 of")
        self.assertFalse(self.posts)

    def test_health_partial_samples_and_missing_soa_remain_inconclusive(self):
        self.observation = health_detail()
        self.observation["snapshot"]["completeness"] = "partial"
        self.observation["result"]["ip_versions"] = ["v4"]
        self.observation["attempts"] = self.observation["attempts"][:1]
        self.open_zone()
        panel = self.tab("Tests")
        self.health_status(panel, "BASIC02", "Observed pass")
        self.health_status(panel, "DELEGATION04", "Inconclusive")
        self.health_status(panel, "CONNECTIVITY01", "Inconclusive")
        expect(panel).to_contain_text("1 of 2 observed addresses")
        self.observation["result"]["records"] = [r for r in self.observation["result"]["records"] if r["role"] != "soa"]
        self.page.reload()
        panel = self.tab("Tests")
        self.health_status(panel, "BASIC02", "Inconclusive")
        self.health_status(panel, "DELEGATION06", "Inconclusive")

    def test_health_legacy_scopes_and_unrelated_validation(self):
        self.observation = health_detail()
        self.observation["result"].pop("scope_complete")
        self.observation["result"]["target"] = "another.example."
        self.open_zone()
        panel = self.tab("Tests")
        self.health_status(panel, "BASIC01", "Observed pass")
        self.health_status(panel, "DELEGATION01", "Inconclusive")
        self.health_status(panel, "DELEGATION07", "Inconclusive")
        for case in ("DNSSEC02", "DNSSEC08", "DNSSEC09"):
            self.health_status(panel, case, "Not tested")

    def test_health_keyboard_navigation_and_mobile_layout(self):
        self.observation = health_detail()
        self.page.set_viewport_size(dict(width=390, height=844))
        self.open_zone()
        graph_tab = self.page.get_by_role("tab", name="Delegation graph", exact=True)
        graph_tab.focus()
        graph_tab.press("ArrowRight")
        health_tab = self.page.get_by_role("tab", name="Tests", exact=True)
        expect(health_tab).to_be_focused()
        expect(health_tab).to_have_attribute("aria-selected", "true")
        expect(self.page.get_by_role("tabpanel")).to_have_attribute("aria-labelledby", health_tab.get_attribute("id"))
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))
        health_tab.press("ArrowRight")
        expect(self.page.get_by_role("tab", name="Nameservers", exact=True)).to_be_focused()
        self.assertFalse(self.posts)

    def test_test_search_and_shared_column_preferences(self):
        self.observation = health_detail()
        self.open_zone()
        panel = self.tab("Tests")
        frames = panel.get_by_role("region", name="health-tests table", exact=True)
        first = frames.first
        first.get_by_text("Columns", exact=True).click()
        first.get_by_label("Observation", exact=True).uncheck()
        expect(panel.get_by_role("columnheader", name="Observation", exact=True)).to_have_count(0)
        panel.get_by_label("Search tests").fill("  DNSSEC02 ")
        expect(panel.get_by_role("row").filter(has=self.page.get_by_role("link", name="DNSSEC02", exact=True))).to_have_count(1)
        expect(panel.get_by_role("status")).to_contain_text("Showing 1 of")
        panel.get_by_label("Search tests").fill("does-not-exist")
        expect(panel).to_contain_text("No tests match your search")
        panel.get_by_label("Search tests").fill("")
        expect(panel.get_by_role("columnheader", name="Observation", exact=True)).to_have_count(0)
        self.page.reload()
        panel = self.tab("Tests")
        expect(panel.get_by_role("columnheader", name="Observation", exact=True)).to_have_count(0)
        panel.get_by_text("Columns", exact=True).first.click()
        panel.get_by_role("button", name="Reset columns").first.click()
        self.assertGreater(panel.get_by_role("columnheader", name="Observation", exact=True).count(), 1)

    def test_relationship_text_search(self):
        self.open_zone()
        panel = self.tab("Delegation graph")
        panel.get_by_text("Relationship list").click()
        relationships = panel.locator(".relationships")
        search = relationships.get_by_label("Search relationships")
        search.fill("glue")
        expect(relationships.locator("article.path")).to_have_count(1)
        search.fill("192.0.2.53")
        expect(relationships.locator("article.path")).to_have_count(1)
        search.fill("nothing-matches")
        expect(relationships).to_contain_text("No matching relationships")
        search.fill("")
        expect(relationships.locator("article.path")).to_have_count(4)
        expect(relationships.get_by_role("combobox")).to_have_count(0)

    def test_health_failures_and_soa_disagreement(self):
        self.observation = health_detail()
        self.observation["attempts"][0].update(outcome="timeout", flags=None, rcode=None)
        self.observation["attempts"][1].update(flags=0x8000)
        for r in self.observation["result"]["records"]:
            if r["role"] == "soa" and r["endpoint"] == "192.0.2.54":
                r["value"] = r["value"].replace("2026010201", "2026010202")
            if r["role"] == "child_ns" and r["value"] == NS:
                r["value"] = "different.deep.example."
        self.observation["dnssec"]["checks"][0].update(verdict="fail", reason="DS mismatch")
        self.observation["dnssec"]["status"] = "bogus"
        self.open_zone()
        panel = self.tab("Tests")
        expect(panel).to_contain_text("Zone health issues detected")
        for case in ("BASIC02", "DELEGATION04", "DELEGATION07", "CONNECTIVITY01", "DNSSEC02"):
            self.health_status(panel, case, "Failed")
        row = self.health_status(panel, "CONSISTENCY01", "Warning")
        expect(row).to_contain_text("2026010202")
        row.get_by_text("Supporting evidence").click()
        expect(row).to_contain_text("measurement soa-1")

    def test_health_tcp_fallback_and_single_endpoint_consistency(self):
        self.observation = health_detail()
        udp = self.observation["attempts"][0]
        udp["flags"] |= 0x0200
        self.observation["attempts"].append(dict(udp, transport="tcp", flags=0x8400, measurement_id="tcp-retry"))
        self.observation["result"]["records"] = [r for r in self.observation["result"]["records"]
                                                if r["role"] != "soa" or r["endpoint"] == "192.0.2.53"]
        self.open_zone()
        panel = self.tab("Tests")
        self.health_status(panel, "BASIC02", "Observed pass")
        self.health_status(panel, "CONSISTENCY01", "Inconclusive")
        self.health_status(panel, "CONNECTIVITY02", "Inconclusive")
        row = self.health_status(panel, "DELEGATION04", "Inconclusive")
        row.get_by_text("Supporting evidence").click()
        expect(row).to_contain_text("udp response")
        expect(row).to_contain_text("tcp response")

    def test_health_malformed_soa_is_explicit_and_does_not_crash(self):
        self.observation = health_detail()
        next(r for r in self.observation["result"]["records"] if r["role"] == "soa")["value"] = "malformed"
        self.open_zone()
        panel = self.tab("Tests")
        row = self.health_status(panel, "CONSISTENCY06", "Inconclusive")
        expect(row).to_contain_text("could not be parsed")

    def test_health_root_has_no_parent_requirement(self):
        self.observation = health_detail()
        self.observation["snapshot"]["entity"]["name"] = "."
        self.observation["result"]["target"] = "."
        self.observation["result"]["records"] = [r for r in self.observation["result"]["records"] if r["role"] != "parent_ns"]
        for r in self.observation["result"]["records"]:
            r["zone"] = "."
            if r["rrtype"] in ("SOA", "NS"):
                r["owner"] = "."
        self.observation["result"]["scope_complete"] = [scope(r) for r in self.observation["result"]["records"]]
        for a in self.observation["attempts"]:
            a["qname"] = "."
        self.observation["dnssec"]["checks"] = [
            dict(zone=".", kind=kind, verdict="pass", reason="Root validated")
            for kind in ("trust_anchor", "target_rrsig")]
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/#kind=zone&name=.")
        panel = self.tab("Tests")
        self.health_status(panel, "DELEGATION01", "Observed pass")
        self.health_status(panel, "DNSSEC08", "Observed pass")
        self.health_status(panel, "DELEGATION07", "Not tested")
        self.health_status(panel, "DNSSEC02", "Not tested")

    def test_health_conformance_and_dnssec_profile(self):
        self.observation = probe_detail()
        self.open_zone()
        panel = self.tab("Tests")
        expect(panel).to_contain_text("Direct conformance probes: 2 of 2")
        for case in ("CONNECTIVITY01", "CONNECTIVITY02", "CONNECTIVITY03", "CONNECTIVITY04", "ADDRESS02", "ADDRESS03",
                     "DELEGATION02", "DELEGATION03", "DELEGATION05", "CONSISTENCY05", "NAMESERVER01", "NAMESERVER02",
                     "NAMESERVER03", "NAMESERVER04", "NAMESERVER05", "NAMESERVER06", "NAMESERVER07", "NAMESERVER08",
                     "NAMESERVER09", "NAMESERVER10", "NAMESERVER11", "NAMESERVER12", "NAMESERVER13", "NAMESERVER15",
                     "DNSSEC01", "DNSSEC03", "DNSSEC04", "DNSSEC05", "DNSSEC06", "DNSSEC07", "DNSSEC10", "DNSSEC11",
                     "DNSSEC12", "DNSSEC13", "DNSSEC15", "DNSSEC16", "DNSSEC17", "DNSSEC18"):
            self.health_status(panel, case, "Observed pass")
        # Fixture addresses are RFC 5737 documentation space, which is not globally routable.
        row = self.health_status(panel, "ADDRESS01", "Failed")
        expect(row).to_contain_text("192.0.2.53")
        self.health_status(panel, "DNSSEC14", "Not tested")
        self.assertFalse(self.posts)

    def test_health_conformance_failures_and_warnings(self):
        data = probe_detail()
        first = data["conformance"]["endpoints"][0]
        first["tests"].update(
            recursion=_reply(rcode=3, aa=False, ra=True), axfr=dict(outcome="response", rcode=0, aa=True, transfer_allowed=True),
            edns_version1=_reply(rcode=0), version_bind=_reply(rcode=0, aa=False, banner="BIND 9.18.1"),
            mixed_case_soa=_reply(question_case_preserved=False, answer=[dict(owner=ZONE, type="SOA", count=1)]))
        first["tests"]["mixed_case_soa"]["question_case_preserved"] = False
        first["hosts"].append("ns2.deep.example.")
        data["conformance"]["lookups"]["hosts"][NS]["cname"] = "alias.example."
        data["conformance"]["lookups"]["hosts"][NS]["A"] = ["192.0.2.99"]
        data["conformance"]["lookups"]["asn"]["192.0.2.54"] = dict(rcode=0, asns=[64500], prefix="192.0.2.0/25")
        data["conformance"]["parent_referrals"][0]["tc"] = True
        profile = data["dnssec"]["profile"]
        profile["ds"][0]["digest_type"] = 1
        profile["nsec3param"][0].update(iterations=10, salt_length=8)
        profile["dnskey"].append(dict(flags=256, protocol=3, algorithm=8, key_tag=7, sep=False, revoked=False,
                                      zone_key=True, key_bits=1024))
        profile["cdnskey"] = []
        self.observation = data
        self.open_zone()
        panel = self.tab("Tests")
        expect(panel).to_contain_text("Zone health issues detected")
        for case in ("NAMESERVER01", "NAMESERVER10", "DELEGATION02", "DELEGATION03", "DELEGATION05",
                     "CONSISTENCY05", "DNSSEC13"):
            self.health_status(panel, case, "Failed")
        for case in ("NAMESERVER03", "NAMESERVER09", "NAMESERVER15", "CONNECTIVITY03", "CONNECTIVITY04",
                     "DNSSEC01", "DNSSEC03", "DNSSEC14", "DNSSEC15"):
            self.health_status(panel, case, "Warning")
        expect(self.health_status(panel, "NAMESERVER15", "Warning")).to_contain_text("BIND 9.18.1")
        expect(self.health_status(panel, "DELEGATION05", "Failed")).to_contain_text("alias.example.")

    def test_health_partial_lookups_are_inconclusive(self):
        data = probe_detail()
        lookups = data["conformance"]["lookups"]
        lookups["status"] = "partial"
        lookups["ptr"]["192.0.2.54"] = dict(rcode=None, names=[])
        lookups["asn"]["192.0.2.54"] = dict(rcode=None, asns=[], prefix=None)
        lookups["hosts"][NS]["rcode"]["AAAA"] = None
        data["conformance"]["endpoints"][1]["tests"]["edns_version1"] = dict(outcome="timeout")
        data["conformance"]["endpoints"][1]["tests"]["soa_udp"] = dict(outcome="timeout")
        self.observation = data
        self.open_zone()
        panel = self.tab("Tests")
        expect(panel).to_contain_text("lookups: partial")
        for case in ("ADDRESS02", "CONNECTIVITY03", "NAMESERVER06", "NAMESERVER10"):
            self.health_status(panel, case, "Inconclusive")
        self.health_status(panel, "CONNECTIVITY01", "Failed")

    def test_health_unroutable_addresses_are_not_evaluated(self):
        data = probe_detail()
        tests = {t: dict(outcome="no_route") for t in data["conformance"]["endpoints"][0]["tests"]}
        data["conformance"]["endpoints"].append(dict(endpoint="2001:db8::53", family="v6", hosts=[NS], tests=tests))
        data["conformance"]["endpoint_count"] = 3
        # The trace sampled only the first address; the direct SOA probe covers the second.
        data["attempts"] = [a for a in data["attempts"] if a["endpoint"] != "192.0.2.54"]
        self.observation = data
        self.open_zone()
        panel = self.tab("Tests")
        for case in ("CONNECTIVITY01", "CONNECTIVITY02", "NAMESERVER10", "DNSSEC06"):
            expect(self.health_status(panel, case, "Observed pass")).to_contain_text("no IPv6 route")
        expect(self.health_status(panel, "DELEGATION04", "Observed pass")).to_contain_text("authoritative apex SOA")
        all_v6 = probe_detail()
        for e in all_v6["conformance"]["endpoints"]:
            e["family"], e["tests"] = "v6", {t: dict(outcome="no_route") for t in e["tests"]}
        self.observation = all_v6
        self.page.reload()
        panel = self.tab("Tests")
        for case in ("CONNECTIVITY01", "NAMESERVER10"):
            self.health_status(panel, case, "Inconclusive")

    def test_summary_score_issues_and_filtered_tests(self):
        data = probe_detail()
        data["conformance"]["endpoints"][0]["tests"]["recursion"] = _reply(rcode=0, aa=False, ra=True,
                                                                           answer=[dict(owner="x.", type="A", count=1)])
        self.observation = data
        self.open_zone()
        summary = self.page.get_by_role("tabpanel")
        card = summary.get_by_role("region", name="Zone health score")
        expect(card.locator(".score-value")).to_have_text(re.compile(r"^\d+$"))
        expect(card).not_to_contain_text("Healthy")
        issues = summary.get_by_role("region", name="Issues")
        expect(issues.locator(".issue").first).to_contain_text("NAMESERVER01")
        expect(issues.locator(".issue").first.locator(".badge")).to_have_text("Failed")
        expect(summary.get_by_role("table").last).to_contain_text(NS)
        expect(summary).to_contain_text("Delegation path")
        summary.get_by_role("region", name="Test categories").get_by_role("button", name="Nameserver", exact=True).click()
        tests = self.page.get_by_role("tabpanel")
        expect(self.page.get_by_role("tab", name="Tests", exact=True)).to_have_attribute("aria-selected", "true")
        expect(tests.get_by_label("Search tests")).to_have_value("Nameserver")
        expect(tests.locator("section h4")).to_have_text(["Nameserver"])
        tests.get_by_label("Search tests").fill("NAMESERVER01")
        expect(tests.get_by_role("row").filter(has=self.page.get_by_role("link"))).to_have_count(1)
        expect(tests.get_by_role("status")).to_contain_text("Showing 1 of")
        tests.get_by_label("Search tests").fill("")
        expect(tests.locator("section h4").filter(has_text="DNSSEC")).to_have_count(1)
        outcomes = self.tab("Summary").get_by_role("group", name="Test outcomes")
        failed = outcomes.get_by_role("button", name=re.compile("^Failed "))
        count = int(failed.locator(".filter-count").inner_text())
        failed.click()
        tests = self.page.get_by_role("tabpanel")
        expect(tests.get_by_label("Search tests")).to_have_value("Failed")
        expect(tests.get_by_role("row").filter(has=self.page.get_by_role("link"))).to_have_count(count)
        self.tab("Summary").get_by_role("button", name=re.compile("^Show all .* in Tests$")).click()
        expect(tests.get_by_label("Search tests")).to_have_value("Issues")
        self.assertTrue(all(s in ("Failed", "Warning") for s in tests.locator("td .badge").all_text_contents()))

    def test_summary_bogus_dnssec_caps_score(self):
        data = probe_detail()
        data["dnssec"]["status"] = "bogus"
        self.observation = data
        self.open_zone()
        card = self.page.get_by_role("region", name="Zone health score")
        expect(card.locator(".score-grade")).to_have_text("Unhealthy")
        self.assertLessEqual(int(card.locator(".score-value").inner_text()), 40)
        expect(card).to_contain_text("caps the score at 40")

    def test_health_pinned_history_and_zone_only_tab(self):
        self.open_zone()
        self.tab("History").get_by_role("button", name="older").click()
        expect(self.page.locator(".reason")).to_contain_text("reason-older")
        panel = self.tab("Tests")
        self.health_status(panel, "DELEGATION01", "Failed")
        # Extra child NS names do not violate the parent-subset requirement.
        self.health_status(panel, "DELEGATION07", "Observed pass")
        self.health_status(panel, "DNSSEC02", "Failed")
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/#kind=nameserver&name={HOST}")
        expect(self.page.get_by_role("tab", name="Addresses", exact=True)).to_be_visible()
        expect(self.page.get_by_role("tab", name="Tests", exact=True)).to_have_count(0)
        self.assertFalse(self.posts)

    def test_rediscovery_and_failure_preserve_previous_run(self):
        self.open_zone()
        self.page.get_by_role("button", name="Rediscover").click()
        expect(self.page.locator(".reason")).to_contain_text("reason-new")
        self.failed = True
        self.page.get_by_role("button", name="Rediscover").click()
        expect(self.page.get_by_role("alert")).to_contain_text("quota reached")
        expect(self.page.locator(".reason")).to_contain_text("reason-new")
        self.assertEqual(self.posts, [dict(kind="zone", name=ZONE)] * 2)

    def test_registration_reads_same_snapshot_without_probing_and_pins_history(self):
        self.rdap_results["latest"] = registration(ZONE)
        self.rdap_results["latest"]["result"]["registrar_name"] = "Latest Registrar"
        self.rdap_results["older"] = registration(ZONE)
        self.rdap_results["older"]["run_id"] = "older"
        self.rdap_results["older"]["result"]["registry_events"].append(dict(action="transfer", date=None))
        self.open_zone()
        expect(self.tab("RDAP")).to_contain_text("Latest Registrar")
        self.tab("History").get_by_role("button", name="older").click()
        expect(self.page.locator(".reason")).to_contain_text("reason-older")
        panel = self.tab("RDAP")
        expect(panel).to_contain_text("collected with the selected DNS snapshot")
        expect(panel).not_to_contain_text("Latest Registrar")
        expect(panel).to_contain_text("Exact lookup: deep.example.")
        for value in ("found", "partial", "registrar_related_link_unavailable", "DOMAIN-1",
                      "active", "ns.registered.example.", "Example Registrar", "42", STAMP, "transfer"):
            expect(panel).to_contain_text(value)
        expect(panel.get_by_role("row").filter(has_text="transfer")).to_contain_text("—")
        panel.get_by_text("HTTP and bootstrap evidence").click()
        expect(panel).to_contain_text("registry")
        expect(panel).to_contain_text("200")
        expect(panel.get_by_role("button")).to_have_count(0)
        self.assertFalse(self.posts)

    def test_registration_legacy_snapshot_has_no_lookup_controls(self):
        self.open_zone()
        panel = self.tab("RDAP")
        expect(panel).to_contain_text("This snapshot has no RDAP observation")
        expect(panel).to_contain_text("Rediscover the zone to collect one")
        expect(panel.get_by_role("button")).to_have_count(0)
        expect(panel.get_by_role("textbox")).to_have_count(0)
        self.assertFalse(self.posts)

    def test_registration_rediscovery_updates_bundled_result_and_failure_preserves_it(self):
        self.rdap_results["latest"] = registration(ZONE, verdict="not_found", completeness="complete",
                                                    reason="registry_not_found")
        self.rdap_results["new"] = registration(ZONE)
        self.rdap_results["new"]["run_id"] = "new"
        self.open_zone()
        panel = self.tab("RDAP")
        expect(panel).to_contain_text("registry_not_found")
        self.page.get_by_role("button", name="Rediscover").click()
        expect(self.page.locator(".reason")).to_contain_text("reason-new")
        expect(self.tab("RDAP")).to_contain_text("registrar_related_link_unavailable")
        self.failed = True
        self.page.get_by_role("button", name="Rediscover").click()
        expect(self.page.get_by_role("alert")).to_contain_text("quota reached")
        expect(panel).to_contain_text("registrar_related_link_unavailable")
        self.assertEqual(self.posts, [dict(kind="zone", name=ZONE)] * 2)

    def test_registration_exact_subdomain_and_explicit_rdap_failures(self):
        subdomain = "www.deep.example."
        for verdict, completeness, reason in (
            ("not_found", "complete", "registry_not_found"),
            ("rate_limited", "partial", "registry_rate_limited"),
            ("error", "partial", "host_resolution_failed"),
        ):
            with self.subTest(verdict=verdict):
                self.rdap_results["latest"] = registration(subdomain, verdict=verdict,
                                                           completeness=completeness, reason=reason)
                self.page.goto(f"http://127.0.0.1:{self.server.server_port}/#kind=zone&name={subdomain}")
                panel = self.tab("RDAP")
                expect(panel).to_contain_text(f"Exact lookup: {subdomain}")
                expect(panel).to_contain_text(reason)
                expect(panel.locator(".badge")).to_have_text(verdict)
                expect(panel).to_contain_text("No DNSSEC registration data was reported")
                self.page.goto(f"http://127.0.0.1:{self.server.server_port}")
        self.assertFalse(self.posts)

    def test_dnssec_rrsig_summary_validity_windows_and_mobile(self):
        sig = dict(section="answer", owner=ZONE, ttl=300, type_covered="SOA", algorithm=13, labels=2,
                   original_ttl=3600, inception="2026-01-01T00:00:00Z", expiration="2026-01-31T00:00:00Z",
                   key_tag=29962, signer=ZONE, signature="QUJD" * 40, validity="valid",
                   lifetime_seconds=2592000, remaining_seconds=864000)
        old = dict(sig, type_covered="DNSKEY", key_tag=4711, validity="expired", remaining_seconds=-7200,
                   signature="WFla" * 20)
        data = detail("zone", ZONE, "latest")
        data["dnssec"]["checks"] = [
            dict(zone=ZONE, kind="dnskey_rrset", verdict="fail", reason="expired key signature",
                 validator_evidence=dict(qtype="DNSKEY", observed_at=STAMP, signatures=[old])),
            dict(zone=ZONE, kind="target_rrsig", verdict="pass", reason="soa signed",
                 validator_evidence=dict(qtype="SOA", observed_at=STAMP, signatures=[sig, sig]))]
        self.observation = data
        self.page.set_viewport_size(dict(width=390, height=844))
        self.open_zone()
        summary = self.tab("DNSSEC").get_by_role("region", name="RRSIG summary")
        expect(summary.locator(".rrsig")).to_have_count(2)
        expect(summary.locator(".meta div").filter(has_text="Outside validity window")).to_contain_text("1")
        expect(summary.locator(".meta div").filter(has_text="Earliest expiry")).to_contain_text("10d 0h left")
        soa = summary.locator(".rrsig").filter(has_text="RRSIG SOA")
        expect(soa).to_contain_text("13 (ECDSAP256SHA256)")
        expect(soa).to_contain_text("29962")
        expect(soa.get_by_role("img")).to_have_attribute("aria-label", re.compile("valid: 10d 0h left of 30d 0h"))
        soa.get_by_text("dig-style record").click()
        expect(soa.locator("pre")).to_contain_text("RRSIG SOA 13 2 3600 (")
        expect(soa.locator("pre")).to_contain_text("20260131000000 20260101000000 29962")
        expect(summary.locator(".rrsig").filter(has_text="RRSIG DNSKEY")).to_contain_text("expired 2h 0m before observation")
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))

    def test_dnssec_legacy_snapshot_has_no_rrsig_details(self):
        self.open_zone()
        expect(self.tab("DNSSEC").get_by_role("region", name="RRSIG summary")).to_contain_text("not recorded for this snapshot")

    def test_registration_dnssec_metadata_is_not_live_validation_and_scrolls_on_mobile(self):
        self.rdap_results["latest"] = registration(ZONE)
        self.rdap_results["latest"]["result"]["secure_dns"] = dict(
            zone_signed=None, delegation_signed=False, max_sig_life=0,
            ds_data=[dict(key_tag=12345, algorithm=13, digest_type=2, digest="ABCD" * 16)],
            key_data=[dict(flags=257, protocol=3, algorithm=13, public_key="AQID" * 128)])
        self.page.set_viewport_size(dict(width=390, height=844))
        self.open_zone()
        panel = self.tab("RDAP")
        expect(panel).to_contain_text("not live DNSSEC validation")
        expect(panel.locator(".meta div").filter(has_text="Zone signed")).to_contain_text("Not reported")
        expect(panel.locator(".meta div").filter(has_text="Delegation signed")).to_contain_text("false")
        expect(panel.locator(".meta div").filter(has_text="Maximum signature lifetime")).to_contain_text("0")
        expect(panel.get_by_role("row").filter(has_text="12345")).to_contain_text("ABCD" * 16)
        expect(panel.get_by_role("row").filter(has_text="257")).to_contain_text("AQID" * 128)
        scroller = panel.get_by_role("region", name="registration-dnskey table", exact=True).locator(".scroll")
        self.assertTrue(scroller.evaluate("el => el.scrollWidth > el.clientWidth"))
        self.assertEqual(panel.locator("td .wrap").last.evaluate("el => getComputedStyle(el).whiteSpace"), "nowrap")
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))

    def test_registration_root_and_nameserver_scope_keyboard_and_mobile(self):
        self.observation = health_detail()
        self.observation["snapshot"]["entity"]["name"] = "."
        self.page.set_viewport_size(dict(width=390, height=844))
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/#kind=zone&name=.")
        dnssec = self.page.get_by_role("tab", name="DNSSEC", exact=True)
        dnssec.focus()
        dnssec.press("ArrowRight")
        registration_tab = self.page.get_by_role("tab", name="RDAP", exact=True)
        expect(registration_tab).to_be_focused()
        panel = self.page.get_by_role("tabpanel")
        expect(panel).to_contain_text("DNS root has no domain registration")
        self.assertFalse(self.rdap_reads)
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/#kind=nameserver&name={HOST}")
        expect(self.page.get_by_role("tab", name="Addresses", exact=True)).to_be_visible()
        expect(self.page.get_by_role("tab", name="RDAP", exact=True)).to_have_count(0)
