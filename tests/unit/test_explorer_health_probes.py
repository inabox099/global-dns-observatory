"""Zone health data sources: direct conformance queries, recursive lookups, DNSSEC profile."""

import base64
import errno
import json
import subprocess
import unittest
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype as rt
import dns.rrset
from dns.rdtypes.ANY.DNSKEY import DNSKEY

from apps.explorer_api import _lookup, _validator, conformance
from apps.explorer_api.validation import lookup_names


class _Result:
    def __init__(self, msg, secure=True, bogus=False):
        self.packet = msg.to_wire()
        self.answer_len = len(self.packet)
        self.secure, self.bogus = secure, bogus


class _AsyncContext:
    """libunbound stand-in: answers from a table; names missing from it never answer."""

    def __init__(self, table):
        self.table, self.pending, self.cancelled = table, [], []

    def resolve_async(self, name, key, callback, typ, _cls):
        self.pending.append((name, rt.to_text(typ), key, callback))
        return 0, len(self.pending)

    def poll(self):
        return any((n, t) in self.table for n, t, _, _ in self.pending)

    def process(self):
        waiting = []
        for name, typ, key, callback in self.pending:
            if (name, typ) in self.table:
                callback(key, 0, self.table[name, typ])
            else:
                waiting.append((name, typ, key, callback))
        self.pending = waiting

    def cancel(self, async_id):
        self.cancelled.append(async_id)


def _response(name, typ, answer=(), authority=(), rcode=0, sign=None):
    msg = dns.message.make_response(dns.message.make_query(name, typ))
    msg.set_rcode(dns.rcode.Rcode(rcode))
    for rrset in answer:
        msg.answer.append(rrset)
        if sign:
            msg.answer.append(sign(rrset))
    for rrset in authority:
        msg.authority.append(rrset)
    return msg


class LookupTests(unittest.TestCase):
    def test_addresses_cname_ptr_and_asn(self):
        host, ip = "ns1.example.net.", "192.0.2.53"
        ptr = "53.2.0.192.in-addr.arpa."
        table = {
            (host, "A"): _Result(_response(host, "A", [
                dns.rrset.from_text(host, 300, "IN", "CNAME", "real.example.net."),
                dns.rrset.from_text("real.example.net.", 300, "IN", "A", ip)])),
            (host, "AAAA"): _Result(_response(host, "AAAA")),
            (ptr, "PTR"): _Result(_response(ptr, "PTR", [dns.rrset.from_text(ptr, 300, "IN", "PTR", "NS1.Example.NET.")])),
            (_lookup.cymru_name(ip), "TXT"): _Result(_response(_lookup.cymru_name(ip), "TXT", [
                dns.rrset.from_text(_lookup.cymru_name(ip), 300, "IN", "TXT", '"64500 64501 | 192.0.2.0/24 | ZZ | test |"')])),
        }
        out = _lookup.lookup(_AsyncContext(table), [host], [ip], budget=1)
        self.assertTrue(out["complete"])
        self.assertEqual(out["hosts"][host], {"cname": "real.example.net.", "A": [ip], "AAAA": [],
                                              "rcode": {"A": 0, "AAAA": 0}, "terminal_aaaa": "unknown"})
        self.assertEqual(out["ptr"][ip], {"rcode": 0, "names": ["ns1.example.net."]})
        self.assertEqual(out["asn"][ip], {"rcode": 0, "asns": [64500, 64501], "prefix": "192.0.2.0/24"})

    def test_cymru_names(self):
        self.assertEqual(_lookup.cymru_name("192.0.2.1"), "1.2.0.192.origin.asn.cymru.com.")
        self.assertTrue(_lookup.cymru_name("2001:db8::1").startswith("1.0.0.0."))
        self.assertTrue(_lookup.cymru_name("2001:db8::1").endswith(".8.b.d.0.1.0.0.2.origin6.asn.cymru.com."))

    def test_deadline_returns_partial_and_cancels(self):
        ctx = _AsyncContext({})
        out = _lookup.lookup(ctx, ["ns.example.net."], ["192.0.2.1"], budget=0.05)
        self.assertFalse(out["complete"])
        self.assertEqual(out["hosts"]["ns.example.net."]["rcode"], {"A": None, "AAAA": None})
        self.assertEqual(out["asn"]["192.0.2.1"], {"rcode": None, "asns": [], "prefix": None})
        self.assertEqual(len(ctx.cancelled), 4)


class LookupBounds(unittest.TestCase):
    @patch("apps.explorer_api.validation.subprocess.run")
    def test_inputs_filtered_and_deadline_bounded(self, run):
        run.return_value = SimpleNamespace(stdout=json.dumps({"hosts": {}, "ptr": {}, "asn": {}}).encode())
        out = lookup_names(["NS1.Example.NET", "localhost", "bad\\name"], ["192.0.2.1", "224.0.0.1", "8.8.8.8"])
        self.assertEqual(out["status"], "complete")
        sent = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(sent["hosts"], ["localhost.", "ns1.example.net."])
        self.assertEqual(sent["addresses"], ["192.0.2.1", "8.8.8.8"])
        self.assertLessEqual(run.call_args.kwargs["timeout"], 15)
        self.assertNotIn("shell", run.call_args.kwargs)

    @patch("apps.explorer_api.validation.subprocess.run", side_effect=subprocess.TimeoutExpired("lookup", 15))
    def test_timeout(self, _run):
        self.assertEqual(lookup_names(["ns.example.net."], ["8.8.8.8"])["status"], "timeout")


def _rsa_key(bits):
    modulus = b"\xc0" + b"\x01" * (bits // 8 - 1)
    return base64.b64encode(b"\x03\x01\x00\x01" + modulus).decode()


class Signer:
    """Builds DNSKEY and RRSIG rdata; the profile reports signers, it never re-verifies signatures."""

    def __init__(self, zone, key, algorithm, flags=257):
        self.zone, self.algorithm = zone, algorithm
        self.dnskey = cast(DNSKEY, dns.rdata.from_text("IN", "DNSKEY", f"{flags} 3 {algorithm} {key}"))
        self.key_tag = dns.dnssec.key_id(self.dnskey)

    def rrset(self, typ, *rdatas):
        return dns.rrset.from_rdata_list(self.zone, 300, [
            r if isinstance(r, dns.rdata.Rdata) else dns.rdata.from_text("IN", typ, r) for r in rdatas])

    def sign(self, rrset):
        labels = len(rrset.name.labels) - 1
        return dns.rrset.from_text(rrset.name, 300, "IN", "RRSIG",
                                   f"{rt.to_text(rrset.rdtype)} {self.algorithm} {labels} 300 "
                                   f"20300101000000 20200101000000 {self.key_tag} {self.zone} AAAA")


class ProfileTests(unittest.TestCase):
    def profile(self, zone, table):
        names = {"zz": None}

        class Ctx(_AsyncContext):
            def resolve_async(self, name, key, callback, typ, cls):
                if name.startswith("zz-"):
                    names["zz"] = name
                    authority = table.pop(("zz", "A"))
                    table[name, rt.to_text(typ)] = _Result(_response(name, "A", authority=authority, rcode=3))
                return super().resolve_async(name, key, callback, typ, cls)

        return _validator.profile(Ctx(table), zone, budget=1)

    def test_signed_zone_facts(self):
        zone = "example.net."
        ksk = Signer(zone, _rsa_key(1024), 8)
        zsk = Signer(zone, base64.b64encode(b"\x02" * 64).decode(), 13, flags=256)
        dnskey = ksk.rrset("DNSKEY", ksk.dnskey, zsk.dnskey)
        ds = dns.dnssec.make_ds(zone, ksk.dnskey, "SHA256")
        nsec3 = dns.rrset.from_text("abc." + zone, 300, "IN", "NSEC3",
                                    "1 1 5 ABCD CK0Q2D6NI4I7EQH8NA30NS61O48UL8G5 A")
        table = {
            (zone, "DNSKEY"): _Result(_response(zone, "DNSKEY", [dnskey], sign=ksk.sign)),
            (zone, "SOA"): _Result(_response(zone, "SOA", [zsk.rrset("SOA", "ns. host. 1 2 3 4 5")], sign=zsk.sign)),
            (zone, "NS"): _Result(_response(zone, "NS", [zsk.rrset("NS", "ns.example.org.")], sign=zsk.sign)),
            (zone, "CDS"): _Result(_response(zone, "CDS", [ksk.rrset("CDS", "0 0 0 00")], sign=ksk.sign)),
            (zone, "CDNSKEY"): _Result(_response(zone, "CDNSKEY")),
            (zone, "NSEC3PARAM"): _Result(_response(zone, "NSEC3PARAM", [zsk.rrset("NSEC3PARAM", "1 0 5 ABCD")])),
            (zone, "DS"): _Result(_response(zone, "DS", [ksk.rrset("DS", ds, ds.replace(key_tag=1))])),
            ("zz", "A"): [nsec3],
        }
        out = self.profile(zone, table)
        self.assertTrue(out["denial"]["qname"].startswith("zz-"))
        keys = {k["key_tag"]: k for k in out["dnskey"]}
        self.assertEqual(keys[ksk.key_tag]["key_bits"], 1024)
        self.assertTrue(keys[ksk.key_tag]["sep"])
        self.assertIsNone(keys[zsk.key_tag]["key_bits"])
        self.assertEqual(sorted(d["matches_dnskey"] for d in out["ds"]), [False, True])
        self.assertEqual(out["cds"], [{"key_tag": 0, "algorithm": 0, "digest_type": 0, "delete": True,
                                       "matches_dnskey": False}])
        self.assertEqual(out["nsec3param"], [{"algorithm": 1, "flags": 0, "iterations": 5, "salt_length": 2}])
        self.assertEqual(out["rrsets"]["DNSKEY"]["signers"], [{"algorithm": 8, "key_tag": ksk.key_tag}])
        self.assertEqual(out["rrsets"]["SOA"]["signers"], [{"algorithm": 13, "key_tag": zsk.key_tag}])
        self.assertFalse(out["rrsets"]["CDNSKEY"]["present"])
        self.assertEqual(out["denial"]["rcode"], 3)
        self.assertEqual(out["denial"]["types"], ["NSEC3"])
        self.assertEqual(out["denial"]["nsec3"], {"iterations": 5, "salt_length": 2, "opt_out": True})

    def test_unanswered_queries_do_not_block(self):
        out = _validator.profile(_AsyncContext({}), "example.net.", budget=0.05)
        self.assertEqual(out["dnskey"], [])
        self.assertFalse(out["rrsets"]["SOA"]["present"])


class ConformanceTests(unittest.TestCase):
    def test_mixed_case(self):
        self.assertEqual(conformance.mixed_case(dns.name.from_text("example.net.")).to_text(), "ExAmPlE.NeT.")

    def test_summary_fields(self):
        query = conformance.make(conformance.mixed_case(dns.name.from_text("example.net.")), rt.SOA)
        resp = dns.message.make_response(query)
        resp.flags |= dns.flags.AA
        resp.use_edns(0, 0x0080, 1232)
        resp.answer.append(dns.rrset.from_text("example.net.", 300, "IN", "SOA", "ns. host. 1 2 3 4 5"))
        out = conformance.summarize(resp, query, 0.0123, 100)
        self.assertEqual((out["rcode"], out["aa"], out["tc"], out["edns_version"], out["edns_z"]), (0, True, False, 0, 0x80))
        self.assertTrue(out["question_case_preserved"])
        self.assertEqual(out["answer"], [{"owner": "example.net.", "type": "SOA", "count": 1}])
        resp.question[0] = dns.rrset.RRset(dns.name.from_text("example.net."), dns.rdataclass.IN, rt.SOA)
        self.assertFalse(conformance.summarize(resp, query, 0, 100)["question_case_preserved"])

    def test_banner_sanitized(self):
        query = conformance.make("version.bind.", rt.TXT, rdclass=dns.rdataclass.CH)
        resp = dns.message.make_response(query)
        resp.answer.append(dns.rrset.from_text("version.bind.", 0, "CH", "TXT", '"BIND 9.18\\010x"'))
        self.assertEqual(conformance.summarize(resp, query, 0, 50)["banner"], "BIND 9.18?x")

    def test_targets_include_private_unicast_and_are_capped(self):
        def rec(owner, rrtype, value, role, zone="example.net.", endpoint=""):
            return SimpleNamespace(owner=owner, rrtype=rrtype, value=value, role=role, zone=zone, endpoint=endpoint)
        records = [rec("example.net.", "NS", "ns1.example.net.", "parent_ns", endpoint="8.8.4.4"),
                   rec("example.net.", "NS", "ns2.example.org.", "child_ns"),
                   rec("ns1.example.net.", "A", "8.8.8.8", "glue"),
                   rec("ns1.example.net.", "A", "10.0.0.1", "glue"),
                   rec("ns1.example.net.", "A", "224.0.0.1", "glue"),
                   rec("ns2.example.org.", "AAAA", "2001:4860:4860::8888", "resolved"),
                   rec("ns2.example.org.", "A", "8.8.8.8", "resolved"),
                   rec("other.example.", "A", "1.1.1.1", "glue")]
        endpoints, parents, total = conformance.targets(cast(Any, SimpleNamespace(records=records)), "example.net.")
        self.assertEqual(endpoints, {"10.0.0.1": ["ns1.example.net."], "2001:4860:4860::8888": ["ns2.example.org."],
                                     "8.8.8.8": ["ns1.example.net.", "ns2.example.org."]})
        self.assertEqual((parents, total), (["8.8.4.4"], 3))

    def test_root_skips_upward_referral_and_case_tests(self):
        self.assertNotIn("upward_referral", conformance.tests(dns.name.root))
        self.assertIn("mixed_case_soa", conformance.tests(dns.name.from_text("example.net.")))

    @patch("apps.explorer_api.conformance.dns.query.udp", side_effect=__import__("dns.query").query.UnexpectedSource)
    def test_unexpected_source_is_reported(self, _udp):
        query = conformance.make("example.net.", rt.SOA)
        self.assertEqual(conformance.send("192.0.2.1", query), {"outcome": "unexpected_source"})


    def test_local_route_errors_are_not_server_failures(self):
        query = conformance.make("example.net.", rt.SOA)
        for err, outcome in ((errno.ENETUNREACH, "no_route"), (errno.ECONNREFUSED, "network_error")):
            with patch("apps.explorer_api.conformance.dns.query.tcp", side_effect=OSError(err, "x")):
                self.assertEqual(conformance.send("2001:db8::1", query, tcp=True), {"outcome": outcome})
                self.assertEqual(conformance.axfr("2001:db8::1", dns.name.from_text("example.net."))["outcome"], outcome)


if __name__ == "__main__":
    unittest.main()
