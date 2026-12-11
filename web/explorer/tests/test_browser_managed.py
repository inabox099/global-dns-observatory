"""Managed-zone views against a mocked account API. Build first with npm run build."""

import json
import re
import unittest
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect

import test_browser as base
from test_browser import STAMP, ZONE, detail

ORG = "00000000-0000-4000-8000-000000000001"
GROUP = "00000000-0000-4000-8000-0000000000aa"


def health(score, grade, level, fail=0, warning=0):
    return dict({"pass": 0}, score=score, grade=grade, level=level, warning=warning, fail=fail, inconclusive=0, notTested=0,
                coverage=100, headline="", severity="neutral", bogus=False)


def facts(**extra):
    return dict(dict(ns_count=2, child_ns=["ns1.example.net.", "ns2.example.net."], ns_addresses={},
                     soa_serials=["2026010201"], soa_mname="ns1.example.net.", soa_rname="hostmaster.example.net.",
                     median_ms=12.5, dnssec_status="secure", ds_present=True, registrar="Example Registrar",
                     expires_at="2027-05-01T00:00:00Z"), **extra)


def zone(name, **extra):
    return dict(dict(zone=name, tags=[], notes="", added_at=STAMP, updated_at=STAMP, pending=False, ns_group=None,
                     run_id=None, observed_at=None, state=None, health=None, facts=None, conformance=None), **extra)


class ManagedZones(unittest.TestCase):
    setUpClass = classmethod(base.Explorer.setUpClass.__func__)

    def setUp(self):
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.errors, self.calls = [], []
        self.user = None
        self.lookups = 0
        self.zones = [
            zone("alpha.example.", tags=["prod"], notes="Main site", run_id="r1", observed_at=STAMP, state="complete",
                 health=health(95, "Healthy", "good"), facts=facts(), ns_group=dict(id=GROUP, name="Primary"),
                 conformance=dict(score=50, status="drift", reason="missing ns2.example.net; unexpected ns3.example.net",
                                  components={})),
            zone("bravo.example.", run_id="r2", observed_at=STAMP, state="partial",
                 health=health(30, "Unhealthy", "bad", fail=4, warning=2),
                 facts=facts(dnssec_status="bogus", soa_serials=["1", "2"], registrar="Zeta Names")),
            zone("charlie.example.", pending=True),
        ]
        self.groups = [dict(id=GROUP, name="Primary", servers=[dict(host="ns1.example.net.", addresses=["192.0.2.1"])],
                            expect_ds=True, soa_mname=None, soa_rname=None, updated_at=STAMP, zone_count=1)]
        self.page.on("pageerror", lambda exc: self.errors.append(str(exc)))
        self.page.route("**/api/v1/**", self.route)

    def tearDown(self):
        self.assertEqual(self.errors, [])
        # Public discovery submission is not cookie-authenticated and needs no CSRF header.
        unsafe = [c for c in self.calls if c[0] not in ("GET", "HEAD") and c[1] != "discoveries"]
        self.assertTrue(all(c[3] == "1" for c in unsafe), unsafe)

    def me(self):
        if not self.user:
            return dict(user=None, organizations=[])
        return dict(user=dict(id="u1", email=self.user),
                    organizations=[dict(id=ORG, name="Ops", role="owner", zone_count=len(self.zones))])

    def route(self, route):
        req = route.request
        url = urlsplit(req.url)
        rest = url.path.removeprefix("/api/v1/")
        body = req.post_data or ""
        self.calls.append((req.method, rest, body, req.headers.get("x-gdo-csrf")))
        org = f"orgs/{ORG}/"
        if rest == "auth/me":
            return route.fulfill(json=self.me())
        if rest == "auth/login":
            self.user = json.loads(body)["email"]
            return route.fulfill(json=self.me())
        if rest == f"{org}zones" and req.method == "GET":
            return route.fulfill(json=dict(items=self.zones, managed_interval_hours=24))
        if rest == f"{org}zones" and req.method == "POST":
            name = json.loads(body)["zone"].rstrip(".") + "."
            added = zone(name, pending=True)
            self.zones.append(added)
            return route.fulfill(status=201, json=added)
        if rest.startswith(f"{org}zones/") and req.method == "PATCH":
            return route.fulfill(json=self.zones[0])
        if rest == f"{org}discoveries":
            sent = json.loads(body)
            matched = len(sent.get("zones") or []) or 2
            return route.fulfill(status=202, json=dict(matched=matched, queued=matched - 1, pending=1, recent=0,
                                                       recent_minutes=10, queued_zones=[]))
        if rest == f"{org}ns-groups/discover":
            self.lookups += 1
            if self.lookups == 1:
                return route.fulfill(status=404, json=dict(detail="This zone has no discovery with apex nameservers yet"))
            return route.fulfill(json=dict(
                zone="found.example.", pending=False, observed_at=STAMP, run_id="run-1", state="complete",
                servers=[dict(host="ns1.found.example.", addresses=["192.0.2.1", "2001:db8::1"]),
                         dict(host="ns2.found.example.", addresses=[])],
                expect_ds=True, soa_mname="ns1.found.example.", soa_rname="hostmaster.found.example."))
        if rest == "discoveries" and req.method == "POST":
            return route.fulfill(status=202, json=dict(id="run-1", state="queued", run_id=None, failure=None))
        if rest == "discoveries/run-1":
            return route.fulfill(json=dict(id="run-1", state="complete", run_id="run-1", failure=None))
        if rest == f"{org}ns-groups" and req.method == "GET":
            return route.fulfill(json=dict(items=self.groups))
        if rest == f"{org}ns-groups" and req.method == "POST":
            return route.fulfill(status=201, json=dict(self.groups[0], **json.loads(body), id="new"))
        if rest == f"{org}imports" and req.method == "POST":
            return route.fulfill(json=self.preview(applied=False))
        if rest.startswith(f"{org}imports/") and rest.endswith("/apply"):
            return route.fulfill(json=self.preview(applied=True))
        if rest.startswith(f"{org}imports/"):
            action = parse_qs(url.query).get("action", [None])[0]
            return route.fulfill(json=self.preview(applied=False, action=action))
        if rest == "search":
            return route.fulfill(json=dict(items=[dict(kind="zone", name=ZONE)]))
        if rest == "zones":
            data = detail("zone", ZONE, "latest")
            return route.fulfill(json=dict(data, health=None))
        return route.fulfill(status=404, json=dict(detail="not mocked"))

    def preview(self, applied, action=None):
        rows = [dict(line=2, zone="delta.example.", action="create", changes=[], tags=["new"], notes=None,
                     nameserver_group="Primary", error=None),
                dict(line=3, zone="alpha.example.", action="update", changes=["notes"], tags=None, notes="Changed",
                     nameserver_group=None, error=None),
                dict(line=4, zone="localhost", action="error", changes=[], tags=None, notes=None,
                     nameserver_group=None, error="Only public DNS names can be discovered")]
        shown = [r for r in rows if not action or r["action"] == action]
        return dict(id="imp", created_at=STAMP, expires_at="2026-01-02T04:04:05Z",
                    applied_at=STAMP if applied else None,
                    outcome=dict(created=1, updated=1, skipped=[]) if applied else None,
                    ignored_columns=["health_score"], summary=dict(create=1, update=1, unchanged=0, error=1, total=3),
                    rows=shown, offset=0, matching=len(shown), next_offset=None)

    def sign_in(self):
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/#view=managed")
        form = self.page.get_by_role("region", name="Sign in to manage zones")
        form.get_by_label("Email").fill("ops@example.org")
        form.get_by_label("Password").fill("correct horse battery")
        form.get_by_role("button", name="Sign in", exact=True).last.click()
        expect(self.page.get_by_role("navigation", name="Account")).to_contain_text("ops@example.org")
        expect(self.page.get_by_role("heading", name="Ops")).to_be_visible()

    def test_sign_in_table_sort_filter_and_export(self):
        self.sign_in()
        table = self.page.locator("table.managed-table")
        expect(table.locator("tbody tr")).to_have_count(3)
        first = table.locator("tbody tr").first
        expect(first).to_contain_text("alpha.example.")
        expect(first).to_contain_text("95")
        expect(first).to_contain_text("drift")
        expect(first).to_contain_text("missing ns2.example.net")
        expect(table.locator("tbody tr").nth(2)).to_contain_text("discovering")
        stats = self.page.locator(".managed-stats")
        expect(stats).to_contain_text("NS drift1")
        table.get_by_role("button", name="Health").click()
        table.get_by_role("button", name="Health ▲").click()
        expect(table.locator("tbody tr").first).to_contain_text("alpha.example.")
        table.get_by_role("button", name="Health ▼").click()
        expect(table.locator("tbody tr").first).to_contain_text("bravo.example.")
        self.page.get_by_role("combobox", name=re.compile("^Health")).select_option("bad")
        expect(table.locator("tbody tr")).to_have_count(1)
        self.page.get_by_role("combobox", name=re.compile("^Health")).select_option("")
        self.page.get_by_label("NS drift only").check()
        expect(table.locator("tbody tr")).to_have_count(1)
        expect(table).to_contain_text("alpha.example.")
        self.page.get_by_label("NS drift only").uncheck()
        self.page.get_by_label("Filter").fill("zeta")
        expect(table.locator("tbody tr")).to_have_count(1)
        expect(table).to_contain_text("bravo.example.")
        export = self.page.get_by_role("link", name="Export CSV")
        expect(export).to_have_attribute("href", f"/api/v1/orgs/{ORG}/zones.csv")

    def test_add_edit_and_group(self):
        self.sign_in()
        add = self.page.get_by_role("form", name="Add zone")
        add.get_by_label("Zone").fill("echo.example")
        add.get_by_label("Tags").fill("a; b")
        add.get_by_label("Nameserver group").select_option("Primary")
        add.get_by_role("button", name="Add zone").click()
        expect(add).to_contain_text("echo.example. added")
        post = next(c for c in self.calls if c[0] == "POST" and c[1].endswith("/zones"))
        self.assertEqual(json.loads(post[2]), dict(zone="echo.example", tags=["a", "b"], ns_group_id=GROUP))
        self.page.locator("table.managed-table tbody tr").first.get_by_role("button", name="Edit").click()
        editor = self.page.get_by_role("form", name="Edit alpha.example.")
        editor.get_by_label("Notes").fill("Changed")
        editor.get_by_label("Nameserver group").select_option("")
        editor.get_by_role("button", name="Save").click()
        expect(editor).to_have_count(0)
        patch = next(c for c in self.calls if c[0] == "PATCH")
        self.assertEqual(json.loads(patch[2]), dict(tags=["prod"], notes="Changed", ns_group_id=None))
        self.page.get_by_role("tab", name="Nameserver groups").click()
        panel = self.page.get_by_role("tabpanel")
        expect(panel).to_contain_text("ns1.example.net.")
        panel.get_by_role("button", name="New group").click()
        form = self.page.get_by_role("form", name="New nameserver group")
        form.get_by_label("Name", exact=True).fill("Secondary")
        form.get_by_label("DS at parent").select_option("false")
        form.get_by_label("Nameservers").fill("ns-a.example.net. 192.0.2.7, 2001:db8::7\n\nns-b.example.net.")
        form.get_by_role("button", name="Save group").click()
        expect(form).to_have_count(0)
        created = next(c for c in self.calls if c[0] == "POST" and c[1].endswith("/ns-groups"))
        self.assertEqual(json.loads(created[2]), dict(
            name="Secondary", expect_ds=False, soa_mname=None, soa_rname=None,
            servers=[dict(host="ns-a.example.net.", addresses=["192.0.2.7", "2001:db8::7"]),
                     dict(host="ns-b.example.net.", addresses=[])]))

    def test_bulk_discovery_by_org_tag_group_and_filter(self):
        self.sign_in()
        bulk = self.page.get_by_role("form", name="Bulk discovery")
        bulk.get_by_role("button", name="Discover 3 zones").click()
        expect(bulk.get_by_role("status")).to_contain_text("1 of 2 zone(s) queued for discovery; 1 already in progress.")
        bulk.get_by_label("Bulk discovery scope").select_option("tag")
        bulk.get_by_label("Bulk discovery tag").select_option("prod")
        bulk.get_by_role("button", name="Discover 1 zone").click()
        expect(bulk.get_by_role("status")).to_be_visible()
        bulk.get_by_label("Bulk discovery scope").select_option("group")
        bulk.get_by_role("button", name="Discover 1 zone").click()
        expect(bulk.get_by_role("status")).to_be_visible()
        self.page.get_by_label("Filter").fill("bravo")
        bulk.get_by_label("Bulk discovery scope").select_option("zones")
        bulk.get_by_role("button", name="Discover 1 zone").click()
        expect(bulk.get_by_role("status")).to_contain_text("0 of 1 zone(s) queued")
        sent = [json.loads(c[2]) for c in self.calls if c[0] == "POST" and c[1] == f"orgs/{ORG}/discoveries"]
        self.assertEqual(sent, [dict(scope="org"), dict(scope="tag", tag="prod"),
                                dict(scope="group", ns_group_id=GROUP), dict(scope="zones", zones=["bravo.example."])])

    def test_group_from_discovered_zone(self):
        self.sign_in()
        self.page.get_by_role("tab", name="Nameserver groups").click()
        self.page.get_by_role("tabpanel").get_by_role("button", name="New group").click()
        form = self.page.get_by_role("form", name="New nameserver group")
        form.get_by_label("Discover from zone").fill("found.example")
        form.get_by_role("button", name="Discover", exact=True).click()
        expect(form.get_by_role("status")).to_contain_text("Filled from found.example.", timeout=15000)
        expect(form.get_by_label("Nameservers")).to_have_value(
            "ns1.found.example. 192.0.2.1 2001:db8::1\nns2.found.example.")
        expect(form.get_by_label("Name", exact=True)).to_have_value("found.example")
        expect(form.get_by_label("DS at parent")).to_have_value("true")
        expect(form.get_by_label("SOA RNAME")).to_have_value("hostmaster.found.example.")
        started = [c for c in self.calls if c[0] == "POST" and c[1] == "discoveries"]
        self.assertEqual(json.loads(started[0][2]), dict(kind="zone", name="found.example"))
        form.get_by_role("button", name="Save group").click()
        expect(form).to_have_count(0)
        created = next(c for c in self.calls if c[0] == "POST" and c[1].endswith("/ns-groups"))
        self.assertEqual(json.loads(created[2])["servers"][0],
                         dict(host="ns1.found.example.", addresses=["192.0.2.1", "2001:db8::1"]))

    def test_import_preview_filter_and_apply(self):
        self.sign_in()
        self.page.get_by_role("tab", name="Import CSV").click()
        form = self.page.get_by_role("form", name="Import CSV")
        csv = "zone,tags,nameserver_group,health_score\ndelta.example,new,Primary,1\n"
        form.get_by_label("…or paste CSV").fill(csv)
        form.get_by_role("button", name="Preview import").click()
        preview = self.page.get_by_role("region", name="Import preview")
        expect(preview.locator("tbody tr")).to_have_count(3)
        expect(preview).to_contain_text("Ignored columns: health_score")
        upload = next(c for c in self.calls if c[0] == "POST" and c[1].endswith("/imports"))
        self.assertEqual(upload[2], csv)
        preview.get_by_role("button", name="Error (1)").click()
        expect(preview.locator("tbody tr")).to_have_count(1)
        expect(preview).to_contain_text("Only public DNS names")
        preview.get_by_role("button", name="Apply 1 new and 1 updated zones").click()
        expect(preview).to_contain_text("Applied: 1 created, 1 updated, 1 skipped")

    def test_add_to_organization_from_zone_view(self):
        self.sign_in()
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/#kind=zone&name={ZONE}")
        expect(self.page.get_by_role("status").filter(has_text="health summary is not available")).to_be_visible()
        self.page.get_by_role("button", name="Add to Ops").click()
        expect(self.page.get_by_role("link", name="Managed in Ops →")).to_be_visible()
        self.assertIn(ZONE, self.zones[-1]["zone"])


if __name__ == "__main__":
    unittest.main()
