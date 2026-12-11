import unittest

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


if __name__ == "__main__":
    unittest.main()
