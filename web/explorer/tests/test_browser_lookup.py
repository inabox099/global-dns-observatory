"""DNS lookup page against a mocked API that applies the real request contract. Build first with npm run build."""

import json
import re
import unittest
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect

import test_browser as base
from test_browser import NS, STAMP, ZONE, detail, snapshot

from apps.explorer_api.health import zone_health
from apps.explorer_api.lookup_contract import (CUSTOM_LIMIT, LINE_LIMIT, MODES, QUICK_TYPES, TYPES, ContractError,
                                               LookupBody, NoNames, Options, normalize)

LOOKUP = "00000000-0000-4000-8000-00000000100a"
RESOLVERS = [dict(id="quad9", label="Quad9", addresses=["9.9.9.9", "2620:fe::fe"]),
             dict(id="cloudflare", label="Cloudflare", addresses=["1.1.1.1"])]


def record(section, idx, owner, rtype, rdata, ttl=300):
    return {"section": section, "idx": idx, "owner": owner, "ttl": ttl, "class": "IN", "type": rtype, "rdata": rdata}


def row(item, ord_, name, qtype, resolver, rcode="NOERROR", records=(), digest="d1", **extra):
    return dict(dict(item=item, ord=ord_, step="query", name=name, qtype=qtype, qclass="IN", server_mode="all",
                     server_label=resolver["label"], server_host=None, zone=None, address=resolver["addresses"][0],
                     transport="udp", rcode=rcode, flags="qr rd ra", nsid=None,
                     edns=dict(version=0, udp=1232, flags=["do"], options=[]), size=120, messages=1, elapsed_ms=12.4,
                     truncated_retry=False, error=None, record_count=len(records), answer_digest=digest,
                     observed_at=STAMP, records=list(records), records_truncated=False), **extra)


class Lookup(unittest.TestCase):
    setUpClass = classmethod(base.Explorer.setUpClass.__func__)

    def setUp(self):
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.errors, self.calls, self.result_params = [], [], []
        self.request = None
        self.resolvers = RESOLVERS[::-1]  # Put Cloudflare first to exercise the Quad9 preference.
        self.polls, self.finish_after = 0, 1
        self.cancelled = False
        self.page.on("pageerror", lambda exc: self.errors.append(str(exc)))
        self.page.route("**/api/v1/**", self.route)

    def tearDown(self):
        self.assertEqual(self.errors, [])
        unsafe = [c for c in self.calls if c[0] not in ("GET", "HEAD") and c[1] != "discoveries"]
        self.assertTrue(all(c[3] == "1" for c in unsafe), unsafe)

    def status(self, names=False):
        request = dict(self.request) if names else {k: v for k, v in self.request.items() if k != "names"}
        done = self.polls > self.finish_after and not self.cancelled
        total = self.request["total"]
        return dict(id=LOOKUP, state="complete" if done else "running", created_at=STAMP, updated_at=STAMP,
                    cancel_requested=self.cancelled, request=request, name_count=len(self.request["names"]),
                    progress=None if done else dict(items_done=1, items_total=total, queries=2),
                    summary=dict(outcomes={"NOERROR": 3, "NXDOMAIN": 1}, queries=4 * total, records=4,
                                 differing_items=1, reason="complete", finished_at=STAMP) if done else None)

    def rows(self, params):
        quad9, cloudflare = RESOLVERS
        www = [record(0, 0, "www.example.org.", "CNAME", ZONE), record(0, 1, ZONE, "A", "192.0.2.80")]
        rows = [row(0, 0, "www.example.org.", "A", quad9, records=www),
                row(0, 1, "www.example.org.", "A", cloudflare, records=www[:1], digest="d2"),
                row(1, 0, ZONE, "NS", quad9, records=[record(0, 0, ZONE, "NS", NS)], digest="d3"),
                row(1, 1, ZONE, "NS", cloudflare, records=[record(0, 0, ZONE, "NS", NS)], digest="d3"),
                row(2, 0, "missing.example.org.", "A", quad9, rcode="NXDOMAIN", digest="d4",
                    records=[record(1, 0, "example.org.", "SOA", f"{NS} hostmaster.example.org. 1 7200 3600 1209600 300")])]
        if params.get("rcode"):
            rows = [r for r in rows if r["rcode"] == params["rcode"]]
        return rows

    def route(self, route):
        req = route.request
        url = urlsplit(req.url)
        rest = url.path.removeprefix("/api/v1/")
        params = {k: v[0] for k, v in parse_qs(url.query).items()}
        self.calls.append((req.method, rest, req.post_data or "", req.headers.get("x-gdo-csrf"), url.query))
        if rest == "lookup/options":
            return route.fulfill(json=dict(types=TYPES, quick_types=QUICK_TYPES, modes=MODES,
                                           defaults=Options().model_dump(), resolvers=self.resolvers,
                                           limits=dict(custom_servers=CUSTOM_LIMIT, line_length=LINE_LIMIT)))
        if rest == "lookups" and req.method == "POST":
            try:
                request, rejected = normalize(LookupBody.model_validate_json(req.post_data or ""), self.resolvers)
            except NoNames as exc:
                return route.fulfill(status=422, json=dict(detail=dict(message=str(exc), rejected=exc.rejected)))
            except ContractError as exc:
                return route.fulfill(status=422, json=dict(detail=dict(message=str(exc), rejected=[])))
            self.request, self.polls = request, 0
            return route.fulfill(status=202, json=dict(id=LOOKUP, state="queued", total=request["total"],
                                                       names=len(request["names"]), rejected=rejected,
                                                       rejected_count=len(rejected), joined=False))
        if rest == f"lookups/{LOOKUP}" and self.request:
            self.polls += 1
            return route.fulfill(json=self.status(params.get("names") == "true"))
        if rest == f"lookups/{LOOKUP}/results" and self.request:
            self.result_params.append(params)
            return route.fulfill(json=dict(items=self.rows(params), next_cursor=None))
        if rest == f"lookups/{LOOKUP}/cancel" and req.method == "POST":
            self.cancelled = True
            return route.fulfill(json=dict(id=LOOKUP, state="running", cancel_requested=True))
        if rest.startswith("lookups/"):
            return route.fulfill(status=404, json=dict(detail="Lookup not found; results are kept for 30 days"))
        if rest == "search":
            return route.fulfill(json=dict(items=[dict(kind="zone", name=ZONE)] if params["q"] == ZONE else []))
        if rest == "analytics/relationship-network":
            return route.fulfill(json=base.network_fixture(params))
        if rest in ("zones", "nameservers"):
            kind = "zone" if rest == "zones" else "nameserver"
            data = detail(kind, params["name"], params.get("run_id", "latest"))
            return route.fulfill(json={**data, "health": zone_health(data)} if kind == "zone" else data)
        if rest == "history":
            return route.fulfill(json=dict(items=[snapshot(**params, run="latest")]))
        return route.fulfill(status=404, json=dict(detail="not mocked"))

    def open(self, fragment="view=lookup"):
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/#{fragment}")
        expect(self.page.get_by_role("heading", name="DNS lookup", exact=True)).to_be_visible()

    def names(self):
        return self.page.get_by_label(re.compile(r"^(Host \(DNS name or IP address\)|Names or IP addresses)$"))

    def multiline(self):
        return self.page.get_by_role("button", name="Multiline", exact=True)

    def option(self, label):
        return self.page.get_by_role("checkbox", name=re.compile(f"^{re.escape(label)}"))

    def server_picker(self):
        return self.page.locator(".lookup-server-picker > summary")

    def submit(self, text):
        self.names().fill(text)
        self.page.get_by_role("button", name="Look up", exact=True).click()

    def posted(self):
        return [json.loads(c[2]) for c in self.calls if c[:2] == ("POST", "lookups")]

    def test_navigation_between_explorer_and_lookup(self):
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/")
        sections = self.page.get_by_role("navigation", name="Sections")
        expect(sections.get_by_role("link", name="Explorer")).to_have_attribute("aria-current", "page")
        sections.get_by_role("link", name="DNS lookup").click()
        expect(self.page.get_by_role("heading", name="DNS lookup")).to_be_visible()
        expect(sections.get_by_role("link", name="DNS lookup")).to_have_attribute("aria-current", "page")
        expect(self.page.get_by_role("searchbox", name="Host (DNS name or IP address)")).to_be_visible()
        expect(self.multiline()).to_have_attribute("aria-pressed", "false")
        expect(self.server_picker()).to_have_text("Quad9 (9.9.9.9)")
        expect(self.option("Quad9")).not_to_be_visible()
        self.server_picker().press("Enter")
        expect(self.option("Quad9")).to_be_checked()
        expect(self.option("Cloudflare")).not_to_be_checked()
        self.option("Cloudflare").press("Escape")
        expect(self.option("Cloudflare")).not_to_be_visible()
        expect(self.server_picker()).to_be_focused()
        sections.get_by_role("link", name="Explorer").click()
        expect(self.page.get_by_label("DNS name")).to_be_visible()

    def test_nameserver_dropdown_remembers_selection_and_resets_to_quad9(self):
        self.open()
        self.server_picker().click()
        self.option("Cloudflare").check()
        self.option("Quad9").uncheck()
        self.page.reload()
        expect(self.server_picker()).to_have_text("Cloudflare (1.1.1.1)")
        self.server_picker().click()
        self.option("Authoritative").check()
        self.page.get_by_role("button", name="Use default nameserver").click()
        expect(self.option("Quad9")).to_be_checked()
        expect(self.option("Cloudflare")).not_to_be_checked()
        expect(self.option("Authoritative")).not_to_be_checked()
        self.server_picker().click()
        self.submit("example.org")
        self.assertEqual(self.posted()[-1]["servers"]["resolver_ids"], ["quad9"])

    def test_nameserver_dropdown_falls_back_when_quad9_is_not_enabled(self):
        self.resolvers = [RESOLVERS[1]]
        self.open()
        expect(self.server_picker()).to_have_text("Cloudflare (1.1.1.1)")
        self.submit("example.org")
        self.assertEqual(self.posted()[-1]["servers"]["resolver_ids"], ["cloudflare"])

    def test_lookup_row_and_record_type_multiselect(self):
        self.page.set_viewport_size({"width": 847, "height": 800})
        self.open()
        picker = self.page.locator(".lookup-type-picker > summary")
        qclass = self.page.get_by_role("combobox", name="Class", exact=True)
        expect(picker).to_have_text("A")
        expect(qclass).to_have_value("IN")
        for width in (847, 390):
            with self.subTest(width=width):
                self.page.set_viewport_size({"width": width, "height": 800})
                host, rrtype, server, record_class = [
                    field.bounding_box() for field in (self.names(), picker, self.server_picker(), qclass)]
                self.assertGreaterEqual(rrtype["y"], host["y"] + host["height"])
                self.assertAlmostEqual(rrtype["y"], server["y"], delta=1)
                self.assertAlmostEqual(rrtype["y"], record_class["y"], delta=1)
                self.assertLess(rrtype["x"] + rrtype["width"], server["x"])
                self.assertLess(server["x"] + server["width"], record_class["x"])
                self.assertLessEqual(record_class["x"] + record_class["width"], width)
        picker.press("Enter")
        cert = self.option("CERT")
        cert.check()
        expect(self.page.get_by_role("checkbox", name="A", exact=True)).to_be_checked()
        expect(picker).to_have_text("A, CERT")
        cert.press("Escape")
        expect(cert).not_to_be_visible()
        expect(picker).to_be_focused()
        self.submit("example.org")
        self.assertEqual(self.posted()[-1]["types"], ["A", "CERT"])

    def test_query_option_help(self):
        self.page.set_viewport_size({"width": 390, "height": 800})
        self.open()
        self.names().fill("example.org")
        self.page.get_by_text("Query options", exact=True).click()
        buttons = self.page.get_by_role("button", name=re.compile(r"^Help: "))
        expect(buttons).to_have_count(16)
        for button in buttons.all():
            label = button.get_attribute("aria-label").removeprefix("Help: ")
            with self.subTest(option=label):
                button.click()
                note = self.page.get_by_role("note", name=label, exact=True)
                expect(note.locator("p")).to_have_text(re.compile(r"\S"))
                box = note.bounding_box()
                self.assertGreaterEqual(box["x"], 0)
                self.assertLessEqual(box["x"] + box["width"], 390)
                self.page.keyboard.press("Escape")
                expect(note).not_to_be_visible()
        tcp = self.page.get_by_role("checkbox", name="TCP only", exact=True)
        expect(tcp).not_to_be_checked()
        expect(self.page.get_by_role("checkbox", name="Show trace", exact=True)).to_be_disabled()
        help_button = self.page.get_by_role("button", name="Help: Show trace", exact=True)
        help_button.press("Enter")
        note = self.page.get_by_role("note", name="Show trace", exact=True)
        expect(note).to_contain_text("walk from the root")
        self.names().click()
        expect(note).not_to_be_visible()
        self.assertFalse(self.posted())

    def test_bulk_lookup_views_filters_and_discovery_links(self):
        self.open()
        self.multiline().click()
        self.names().fill("https://www.example.org/login\nWWW.example.org:443\nops@mail.example.org\n"
                          "# comment\nmissing.example.org")
        self.page.get_by_role("button", name="Clean up list").click()
        expect(self.names()).to_have_value("www.example.org\nmail.example.org\nmissing.example.org")
        expect(self.page.locator("#lookup-names-hint")).to_contain_text("3 lines")
        self.page.locator(".lookup-type-picker > summary").click()
        types = self.page.get_by_role("group", name="Common record types")
        types.get_by_role("checkbox", name="NS", exact=True).check()
        expect(types.get_by_role("checkbox", name="A", exact=True)).to_be_checked()
        self.server_picker().click()
        self.page.get_by_role("button", name="Select all public resolvers").click()
        expect(self.option("Quad9")).to_be_checked()
        expect(self.option("Cloudflare")).to_be_checked()
        self.server_picker().click()
        self.page.get_by_text("Query options").click()
        self.page.get_by_role("checkbox", name="DNSSEC OK (DO)").check()
        expect(self.page.get_by_role("checkbox", name="Show trace")).to_be_disabled()
        expect(self.page.get_by_text("About 6 questions per server")).to_be_visible()
        self.page.get_by_role("button", name="Look up", exact=True).click()

        body = self.posted()[-1]
        self.assertEqual(body["types"], ["A", "NS"])
        self.assertEqual(body["servers"]["resolver_ids"], ["cloudflare", "quad9"])
        self.assertTrue(body["options"]["do"])
        expect(self.page).to_have_url(re.compile(f"#view=lookup&id={LOOKUP}$"))
        result = self.page.get_by_role("region", name="Lookup result")
        expect(result.get_by_role("heading", level=2)).to_contain_text("3 names · A, NS")
        expect(result.get_by_text("Cloudflare, Quad9", exact=True)).to_be_visible()
        expect(result.get_by_text("+do")).to_be_visible()
        expect(result.locator(".badge.lookup-complete")).to_be_visible()
        expect(result.get_by_role("link", name="CSV")).to_have_attribute("href", f"/api/v1/lookups/{LOOKUP}/export?format=csv")

        answers = self.page.get_by_role("region", name="Lookup answers")
        www = answers.get_by_role("article", name="www.example.org. A")
        expect(www).to_contain_text("2 different answers")
        expect(answers.get_by_role("article", name=f"{ZONE} NS")).to_contain_text("same answer from 2 servers")
        expect(www.get_by_role("link", name=ZONE).first).to_have_attribute("href", f"#q={ZONE}")
        ns = answers.get_by_role("article", name=f"{ZONE} NS").get_by_role("link", name=NS).first
        target = f"#kind=nameserver&name={NS}&section=relationships&zone={ZONE}"
        expect(ns).to_have_attribute("href", target)
        graph_target = f"#view=relationship-network&kind=nameserver&name={NS}&zone={ZONE}"
        graph_link = answers.get_by_role("article", name=f"{ZONE} NS").get_by_role(
            "link", name=f"Network: {NS} in Relationship Network").first
        expect(graph_link).to_have_attribute("href", graph_target)
        graph_link.click()
        expect(self.page.get_by_role("heading", name=f"Nameserver: {NS}", exact=True)).to_be_visible()
        expect(self.page.get_by_role("img", name="DNS relationship network: 2 nodes, 2 edges")).to_be_visible()
        self.page.go_back()
        expect(answers.get_by_role("article", name=f"{ZONE} NS")).to_be_visible()
        ns.click()
        expect(self.page.locator(".relationship-match")).to_have_count(3)
        self.page.go_back()
        expect(answers.get_by_role("article", name=f"{ZONE} NS")).to_be_visible()

        answers.get_by_role("button", name="NXDOMAIN 1").click()
        expect(answers.get_by_role("article")).to_have_count(1)
        self.assertEqual(self.result_params[-1].get("rcode"), "NXDOMAIN")
        answers.get_by_role("button", name="NXDOMAIN 1").click()
        expect(answers.get_by_role("article")).to_have_count(3)

        answers.get_by_role("button", name="Table").click()
        table = answers.get_by_role("table")
        expect(table.get_by_role("row")).to_have_count(6)
        expect(table).to_contain_text("NXDOMAIN")
        self.assertEqual(self.page.evaluate("localStorage.getItem('explorer.lookup.view')"), "table")
        answers.get_by_role("button", name=f"Add {NS} to the lookup").first.click()
        expect(self.names()).to_have_value(f"www.example.org\nmail.example.org\nmissing.example.org\n{NS}")

        ns_table = table.get_by_role("row").filter(has_text=ZONE).get_by_role("link", name=NS).first
        expect(ns_table).to_have_attribute("href", target)
        expect(table.get_by_role("link", name=f"Network: {NS} in Relationship Network").first).to_have_attribute("href", graph_target)
        ns_table.click()
        expect(self.page.get_by_role("tab", name="Delegation graph")).to_have_attribute("aria-selected", "true")
        expect(self.page.locator(".relationship-match").first).to_be_focused()
        self.page.go_back()
        expect(self.page.get_by_role("region", name="Lookup answers").get_by_role("table")).to_be_visible()
        self.page.get_by_role("region", name="Lookup answers").get_by_role("link", name=ZONE).first.click()
        expect(self.page.get_by_role("tabpanel")).to_contain_text("Zone health score")
        expect(self.page.locator(".snapshot-head h2")).to_have_text(ZONE)

    def test_rejected_lines_are_listed_and_removable(self):
        self.open()
        self.multiline().click()
        self.submit("10.0.0.1\nbad..name")
        expect(self.page.locator(".lookup-form").get_by_role("alert")).to_contain_text("422 · No valid names to look up")
        skipped = self.page.locator("details.rejected")
        expect(skipped).to_contain_text("2 lines were skipped")
        expect(skipped.get_by_role("row")).to_have_count(3)
        skipped.get_by_role("button", name="Remove listed lines from the form").click()
        expect(self.names()).to_have_value("")
        expect(self.page.locator("details.rejected")).to_have_count(0)

        self.submit("www.example.org\nbad..name")
        expect(self.page.get_by_role("status").filter(has_text="Lookup submitted")).to_contain_text("1 name · 1 question")
        expect(self.page.locator("details.rejected")).to_contain_text("1 line was skipped")
        expect(self.page.locator("details.rejected")).to_contain_text("bad..name")
        self.assertEqual(self.posted()[-1]["servers"]["resolver_ids"], ["quad9"])

    def test_cancel_and_edit_as_new_lookup(self):
        self.finish_after = 1000
        self.open()
        self.server_picker().click()
        self.option("Quad9").uncheck()
        self.option("Custom nameservers").check()
        custom = self.page.get_by_label(re.compile("^Custom server addresses"))
        custom.fill("8.8.4.4\nns1.example.net")
        self.submit("www.example.org")
        self.assertEqual(self.posted()[-1]["servers"]["custom"], ["8.8.4.4", "ns1.example.net"])
        result = self.page.get_by_role("region", name="Lookup result")
        expect(result.get_by_role("progressbar", name="Lookup progress")).to_be_visible()
        expect(result).to_contain_text("8.8.4.4, ns1.example.net.")
        result.get_by_role("button", name="Cancel", exact=True).click()
        expect(result.get_by_role("status").filter(has_text="Cancelling;")).to_contain_text("results collected so far are kept.")
        expect(result.get_by_role("button", name="Cancelling…")).to_be_disabled()
        self.assertIn(("POST", f"lookups/{LOOKUP}/cancel", "", "1", ""), self.calls)

        self.names().fill("")
        self.option("Quad9").check()
        self.option("Custom nameservers").uncheck()
        result.get_by_role("button", name="Edit as new lookup").click()
        expect(self.names()).to_have_value("www.example.org")
        expect(self.option("Custom nameservers")).to_be_checked()
        expect(self.option("Quad9")).not_to_be_checked()
        expect(custom).to_have_value("8.8.4.4\nns1.example.net.")
        self.assertIn(("GET", f"lookups/{LOOKUP}", "", None, "names=true"), self.calls)

    def test_single_line_enter_only_submits_visible_name_and_preserves_bulk_draft(self):
        self.open()
        expect(self.page.get_by_role("button", name="Clean up list")).to_have_count(0)
        single = self.page.get_by_role("searchbox", name="Host (DNS name or IP address)")
        single.fill("www.example.org")
        self.multiline().click()
        expect(self.multiline()).to_have_attribute("aria-pressed", "true")
        expect(self.names()).to_have_value("www.example.org")
        self.names().fill("www.example.org\nexample.net")
        self.multiline().click()
        expect(single).to_have_value("www.example.org")
        single.fill("example.org")
        single.press("Enter")
        expect(self.page.get_by_role("region", name="Lookup result")).to_be_visible()
        self.assertEqual(self.posted()[-1]["names"], ["example.org"])
        self.page.reload()
        expect(self.multiline()).to_have_attribute("aria-pressed", "false")
        self.multiline().click()
        expect(self.names()).to_have_value("example.org\nexample.net")

    def test_individual_resolver_and_mixed_sources_submit_and_restore(self):
        self.open()
        self.names().fill("example.org")
        button = self.page.get_by_role("button", name="Look up", exact=True)
        self.server_picker().click()
        self.page.get_by_role("button", name="Select all public resolvers").click()
        self.page.get_by_role("button", name="Clear public resolvers").click()
        expect(button).to_be_disabled()
        self.option("Cloudflare").check()
        self.option("Authoritative").check()
        self.option("Parent zone").check()
        self.option("Custom nameservers").check()
        expect(button).to_be_disabled()
        custom = self.page.get_by_label(re.compile("^Custom server addresses"))
        custom.fill("ns1.example.net")
        self.page.get_by_text("Query options").click()
        self.option("Show trace").check()
        button.click()
        result = self.page.get_by_role("region", name="Lookup result")
        expect(result.get_by_text("Cloudflare · Authoritative · Parent zone · ns1.example.net.", exact=True)).to_be_visible()
        self.assertEqual(self.posted()[-1]["servers"], {"mode": "selected", "resolver_ids": ["cloudflare"],
                                                        "authoritative": True, "parent": True, "custom": ["ns1.example.net"]})
        self.assertTrue(self.posted()[-1]["options"]["trace"])
        expect(result.get_by_role("checkbox", name="Trace steps")).to_be_checked()
        self.option("Quad9").check()
        self.option("Parent zone").uncheck()
        result.get_by_role("button", name="Edit as new lookup").click()
        expect(self.option("Quad9")).not_to_be_checked()
        expect(self.option("Cloudflare")).to_be_checked()
        expect(self.option("Parent zone")).to_be_checked()
        expect(custom).to_have_value("ns1.example.net.")
        self.page.get_by_role("combobox", name="Class", exact=True).select_option("CH")
        expect(self.option("Authoritative")).to_be_disabled()
        expect(self.option("Authoritative")).not_to_be_checked()
        expect(self.option("Parent zone")).to_be_disabled()
        expect(self.option("Show trace")).to_be_disabled()

    def test_unknown_lookup_reports_expiry_without_polling(self):
        self.open(f"view=lookup&id={LOOKUP}")
        expect(self.page.get_by_role("alert")).to_contain_text("Lookup not found; results are kept for 30 days")
        self.page.wait_for_timeout(3500)
        reads = [c for c in self.calls if c[1] == f"lookups/{LOOKUP}"]
        self.assertEqual(len(reads), 1)


if __name__ == "__main__":
    unittest.main()
