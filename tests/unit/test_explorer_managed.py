import unittest
from unittest.mock import patch

from apps.explorer_api.managed import import_view
from apps.explorer_api.nsgroup import conformance
from apps.explorer_api.zone_csv import parse_import, safe_cell, write_csv

FACTS = {"child_ns": ["a.ns.example.net.", "b.ns.example.net."],
         "ns_addresses": {"a.ns.example.net.": ["192.0.2.1", "2001:db8::1"], "b.ns.example.net.": ["192.0.2.2"]},
         "ds_present": True, "soa_mname": "a.ns.example.net.", "soa_rname": "hostmaster.example.net."}


def group(*hosts, **extra):
    return {"servers": [{"host": h, "addresses": []} if isinstance(h, str) else h for h in hosts], **extra}


class ConformanceTests(unittest.TestCase):
    def test_exact_match_scores_100(self):
        result = conformance(group("A.ns.example.net", "b.ns.example.net.", expect_ds=True,
                                   soa_mname="a.ns.example.net", soa_rname="hostmaster.example.net"), FACTS)
        self.assertEqual((result["score"], result["status"]), (100, "match"))
        self.assertEqual(set(result["components"]), {"hosts", "dnssec", "soa"})

    def test_missing_and_extra_hosts_count_alike(self):
        missing = conformance(group("a.ns.example.net.", "b.ns.example.net.", "c.ns.example.net."), FACTS)
        extra = conformance(group("a.ns.example.net."), FACTS)
        self.assertEqual((missing["score"], extra["score"]), (67, 50))
        self.assertEqual(missing["components"]["hosts"]["missing"], ["c.ns.example.net."])
        self.assertEqual(extra["components"]["hosts"]["extra"], ["b.ns.example.net."])
        self.assertEqual(missing["status"], "drift")
        self.assertEqual(missing["reason"], "missing c.ns.example.net.")

    def test_weights_renormalize_over_defined_components(self):
        result = conformance(group({"host": "a.ns.example.net.", "addresses": ["192.0.2.1", "2001:DB8:0::1"]},
                                   "b.ns.example.net.", expect_ds=False), FACTS)
        # hosts 1.0*0.5 + addresses 1.0*0.2 + dnssec 0*0.15, over 0.85.
        self.assertEqual(result["score"], 82)
        self.assertIn("DS present", result["reason"])
        wrong_ip = conformance(group({"host": "a.ns.example.net.", "addresses": ["192.0.2.9"]},
                                     "b.ns.example.net."), FACTS)
        self.assertEqual(wrong_ip["components"]["addresses"]["missing"], ["a.ns.example.net. 192.0.2.9"])
        self.assertEqual(len(wrong_ip["components"]["addresses"]["extra"]), 2)

    def test_unknown_without_observation_and_none_without_group(self):
        self.assertIsNone(conformance(None, FACTS))
        self.assertEqual(conformance(group("a.ns.example.net."), None)["status"], "unknown")
        self.assertEqual(conformance(group("a.ns.example.net."), {"child_ns": []})["status"], "unknown")


class ImportCsvTests(unittest.TestCase):
    def test_rows_errors_and_blank_cells(self):
        rows, ignored = parse_import(
            "\ufeffZone,Tags,Notes,Nameserver Group,score\r\n"
            "Example.NET,a; b ;a,,Primary,9\r\n,,,,\r\nbücher.de.,,\"x, y\",,\r\n"
            "example.net,,,,\r\nlocalhost,,,,\r\n.,,,,\r\nshort,\r\n".encode())
        self.assertEqual(ignored, ["score"])
        self.assertEqual(rows[0], {"line": 2, "zone": "example.net.", "tags": ["a", "b"], "notes": None,
                                   "nameserver_group": "Primary", "error": None})
        self.assertEqual((rows[1]["zone"], rows[1]["notes"], rows[1]["tags"]), ("xn--bcher-kva.de.", "x, y", None))
        self.assertEqual([r["error"] is None for r in rows], [True, True, False, False, False, False])
        self.assertIn("duplicate of line 2", rows[2]["error"])
        self.assertIn("columns", rows[5]["error"])

    def test_invalid_files(self):
        for data in (b"tags\nx\n", b"zone,zone\nx\n", b"zone\n", b"zone\n\xff\n", b'zone\n"open\n', b"zone\nx\x00\n"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                parse_import(data)


class ExportCsvTests(unittest.TestCase):
    def test_formula_cells_are_neutralized(self):
        self.assertEqual([safe_cell(v) for v in ("=1+1", "+1", "-x", "@a", "\tx", "ok", 5, None)],
                         ["'=1+1", "'+1", "'-x", "'@a", "'\tx", "ok", 5, ""])
        self.assertEqual(write_csv(["a", "b"], [["=x", 1]]), "a,b\r\n'=x,1\r\n")


class ImportPreviewSearchTests(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(line=i + 2, zone=f"zone-{i}.example.", action="create", changes=[],
                          tags=["prod"], notes=None, nameserver_group=None, error=None) for i in range(405)]
        self.rows[-1].update(action="error", zone="LAST.example.", tags=["RareTag"], notes="Special note",
                             nameserver_group="Primary", changes=["notes"], error="Invalid public name")
        self.preview = dict(id="preview", rows=self.rows, created_at=None, expires_at=None,
                            applied_at=None, outcome=None, ignored=[])

    def test_searches_all_rows_before_pagination(self):
        found = import_view(self.preview, q="  LAST.EXAMPLE  ")
        self.assertEqual((found["matching"], found["rows"][0]["line"], found["next_offset"]), (1, 406, None))
        page = import_view(self.preview, offset=200, q="prod")
        self.assertEqual((page["matching"], len(page["rows"]), page["next_offset"]), (404, 200, 400))
        self.assertEqual(import_view(self.preview, offset=400, q="prod")["rows"][-1]["line"], 405)
        self.assertEqual(found["summary"], dict(create=404, update=0, unchanged=0, error=1, total=405))
        self.assertEqual(len(self.rows), 405)

    def test_visible_fields_labels_empty_queries_and_action_compatibility(self):
        for query in ("raretag", "special NOTE", "Primary", "Invalid public", "406"):
            with self.subTest(query=query):
                self.assertEqual(import_view(self.preview, q=query)["matching"], 1)
        self.assertEqual(import_view(self.preview, q="new")["matching"], 404)
        self.assertEqual(import_view(self.preview, q="keep")["matching"], 404)
        self.assertEqual(import_view(self.preview, q="  ")["matching"], 405)
        self.assertEqual(import_view(self.preview, action="error", q="last")["matching"], 1)
        self.assertEqual(import_view(self.preview, action="create", q="last")["matching"], 0)
        self.assertEqual(import_view(self.preview, q="missing")["rows"], [])

    def test_api_query_is_bounded_and_authorized(self):
        from fastapi.testclient import TestClient
        from apps.explorer_api.main import app
        from apps.explorer_api.accounts import require_user

        with patch("apps.explorer_api.managed.store.connection") as connection, \
                patch("apps.explorer_api.managed.membership") as membership, \
                patch("apps.explorer_api.managed.load_import", return_value=self.preview):
            app.dependency_overrides[require_user] = lambda: {"id": "test"}
            self.addCleanup(app.dependency_overrides.pop, require_user, None)
            client = TestClient(app)
            url = "/api/v1/orgs/00000000-0000-4000-8000-000000000001/imports/00000000-0000-4000-8000-000000000002"
            self.assertEqual(client.get(url, params={"q": "x" * 201}).status_code, 422)
            result = client.get(url, params={"q": "last"})
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json()["matching"], 1)
            membership.assert_called_once()
            connection.assert_called_once()


if __name__ == "__main__":
    unittest.main()
