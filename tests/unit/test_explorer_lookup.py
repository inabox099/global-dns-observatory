import os
import threading
import unittest
from unittest import mock
from uuid import uuid4

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rrset
from fastapi.testclient import TestClient

from apps.explorer_api import lookup
from apps.explorer_api.lookup_contract import ContractError, LookupBody, NoNames, digest, items, normalize
from apps.explorer_api.main import app
from global_dns_observatory.storage.postgres import admin

RESOLVERS = [{"id": "alpha", "label": "Alpha DNS", "addresses": ["8.8.8.8", "2001:4860:4860::8888"]},
             {"id": "beta", "label": "Beta DNS", "addresses": ["1.1.1.1"]}]


def request(names, types=("A",), mode="resolver", resolver="alpha", custom=(), **options):
    body = LookupBody(names=list(names), types=list(types),
                      servers={"mode": mode, "resolver": resolver, "custom": list(custom)}, options=options)
    return normalize(body, RESOLVERS)


def reply(query, *answers, rcode=dns.rcode.NOERROR, tc=False, authority=(), nsid=None):
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    if tc:
        response.flags |= dns.flags.TC
    for name, rtype, *rdatas in answers:
        response.answer.append(dns.rrset.from_text(name, 300, "IN", rtype, *rdatas))
    for name, rtype, *rdatas in authority:
        response.authority.append(dns.rrset.from_text(name, 300, "IN", rtype, *rdatas))
    if nsid is not None:
        response.use_edns(0, 0, 1232, options=[dns.edns.GenericOption(dns.edns.OptionType.NSID, nsid)])
    return response


class FakeTransport:
    """Answers from a handler; records every send. No packet leaves the test."""

    def __init__(self, handler):
        self.handler = handler
        self.sent = []
        self.lock = threading.Lock()

    def _call(self, kind, query, address):
        with self.lock:
            self.sent.append((kind, address, query.question[0].name.to_text(),
                              dns.rdatatype.to_text(query.question[0].rdtype)))
        result = self.handler(kind, query, address)
        if isinstance(result, BaseException):
            raise result
        return result

    def udp(self, query, address, timeout):
        response = self._call("udp", query, address)
        return response, len(response.to_wire())

    def tcp(self, query, address, timeout):
        response = self._call("tcp", query, address)
        return response, len(response.to_wire())

    def xfr(self, query, address, timeout):
        for response in self._call("xfr", query, address):
            yield response, len(response.to_wire())


class FakeWriter:
    def __init__(self):
        self.records, self.queries, self.discovered, self.done = [], [], [], 0
        self.cancelled = threading.Event()
        self.lock = threading.Lock()

    def add_records(self, rows):
        with self.lock:
            self.records.extend(rows)

    def add_query(self, row, discovery=None):
        with self.lock:
            self.queries.append(row)
            if discovery is not None:
                self.discovered.append(discovery)

    def add_discovery(self, entries):
        with self.lock:
            self.discovered.extend(entries)

    def item_done(self):
        with self.lock:
            self.done += 1


class FakeWalker:
    def __init__(self, located=None, hosts=None):
        self.located = located
        self.hosts = hosts or {}
        self.calls = []

    def locate(self, name, mode, versions):
        self.calls.append((name, mode))
        return self.located

    def host_addresses(self, host, versions):
        self.calls.append((host, None))
        return self.hosts.get(host, ([], "no_address"))


def run(req, handler, walker=None, versions=("v4", "v6")):
    writer, transport = FakeWriter(), FakeTransport(handler)
    lookup.Lookup(uuid4(), req, writer, transport, walker or FakeWalker(), list(versions)).run(4)
    writer.queries.sort(key=lambda r: (r["item"], r["ord"]))
    return writer, transport


class Contract(unittest.TestCase):
    def test_bulk_lines_are_validated_one_by_one(self):
        req, rejected = request(["example.org", "", "# comment", "Example.ORG.", "8.8.8.8", "10.0.0.1", "bad..name",
                                 "_dmarc.example.org", "localhost", "BÜCHER.de", "224.0.0.1"], types=("a", "MX", "A"))
        self.assertEqual([(n["name"], n["ptr"]) for n in req["names"]], [
            ("example.org.", False), ("8.8.8.8.in-addr.arpa.", True), ("1.0.0.10.in-addr.arpa.", True),
            ("_dmarc.example.org.", False), ("localhost.", False), ("xn--bcher-kva.de.", False)])
        self.assertEqual(req["types"], ["A", "MX"])
        self.assertEqual(req["total"], 2 + 1 + 1 + 2 + 2 + 2)
        self.assertEqual([r["line"] for r in rejected], [7, 11])
        self.assertEqual(req["servers"], {"mode": "resolver", "resolvers": [RESOLVERS[0]]})

    def test_request_wide_errors(self):
        cases = [
            dict(types=("A",), qclass="CH"),
            dict(types=("TXT",), qclass="CH", mode="authoritative"),
            dict(edns=False, do=True),
            dict(resolver="missing"),
            dict(mode="custom", custom=["224.0.0.53"]),
            dict(mode="custom", custom=[" "]),
            dict(types=("FOO",)),
            dict(ecs="224.1.0.0/16"),
            dict(ecs="not-a-prefix"),
        ]
        for case in cases:
            with self.subTest(case=case):
                qclass = case.pop("qclass", "IN")
                with self.assertRaises(ContractError):
                    body = LookupBody(names=["example.org"], types=list(case.pop("types", ("A",))), qclass=qclass,
                                      servers={"mode": case.pop("mode", "resolver"), "resolver": case.pop("resolver", "alpha"),
                                               "custom": case.pop("custom", [])}, options=case)
                    normalize(body, RESOLVERS)

    def test_resolver_mode_defaults_to_the_first_listed_resolver(self):
        req, _ = request(["example.org"], resolver=None)
        self.assertEqual(req["servers"], {"mode": "resolver", "resolvers": [RESOLVERS[0]]})
        with self.assertRaises(ContractError):
            normalize(LookupBody(names=["example.org"]), [])

    def test_no_valid_names_lists_every_rejected_line(self):
        with self.assertRaises(NoNames) as caught:
            request(["224.0.0.1", "", "a..b"])
        self.assertEqual([r["line"] for r in caught.exception.rejected], [1, 3])

    def test_custom_servers_and_client_subnet_are_canonical(self):
        req, _ = request(["example.org"], mode="custom", custom=["9.9.9.9", " ns1.Example.NET. ", "9.9.9.9", ""],
                         ecs="8.8.8.7/24")
        self.assertEqual(req["servers"], {"mode": "custom", "custom": ["9.9.9.9", "ns1.example.net."]})
        self.assertEqual(req["options"]["ecs"], "8.8.8.0/24")
        all_req, _ = request(["example.org"], mode="all")
        self.assertEqual(all_req["servers"]["resolvers"], RESOLVERS)

    def test_selected_sources_are_canonical_and_validate_every_selection(self):
        def selected(**fields):
            return LookupBody(names=["example.org"], servers={"mode": "selected", **fields})

        first, _ = normalize(selected(resolver_ids=["beta", "alpha", "alpha"], iterative=True, authoritative=True,
                                      parent=True, custom=["ns1.Example.NET"]), RESOLVERS)
        second, _ = normalize(selected(resolver_ids=["alpha", "beta"], iterative=True, authoritative=True,
                                       parent=True, custom=["ns1.example.net."]), RESOLVERS)
        self.assertEqual(first["servers"]["sources"], [
            {"mode": "resolver", "resolvers": RESOLVERS}, {"mode": "iterative"}, {"mode": "authoritative"},
            {"mode": "parent"},
            {"mode": "custom", "custom": ["ns1.example.net."]},
        ])
        self.assertEqual(digest(first), digest(second))
        for fields, error in (({}, "at least one"), ({"resolver_ids": ["beta", "disabled"]}, "no longer enabled"),
                              ({"resolver_ids": ["alpha"], "custom": ["224.0.0.53"]}, "not a unicast")):
            with self.subTest(fields=fields), self.assertRaisesRegex(ContractError, error):
                normalize(selected(**fields), RESOLVERS)
        with self.assertRaisesRegex(ContractError, "Class CH queries"):
            normalize(LookupBody(names=["version.bind"], types=["TXT"], qclass="CH",
                                 servers={"mode": "selected", "resolver_ids": ["alpha"], "parent": True}), RESOLVERS)

    def test_digest_ignores_spelling_but_not_questions(self):
        first, _ = request(["Example.org"])
        second, _ = request(["example.org."])
        third, _ = request(["example.org"], types=("AAAA",))
        self.assertEqual(digest(first), digest(second))
        self.assertNotEqual(digest(first), digest(third))

    def test_items_give_reverse_names_a_single_ptr_question(self):
        req, _ = request(["example.org", "8.8.4.4", "example.net"], types=("A", "AAAA"))
        self.assertEqual([group for _, _, group in items(req)],
                         [[(0, "A"), (1, "AAAA")], [(2, "PTR")], [(3, "A"), (4, "AAAA")]])


class Messages(unittest.TestCase):
    OPTIONS = dict(rd=True, cd=False, ad=False, do=False, edns=True, bufsize=1232, nsid=False, cookie=False, ecs=None)

    def test_query_flags_and_edns_options(self):
        query = lookup.build_query("example.org.", "DS", "IN", {**self.OPTIONS, "rd": False, "cd": True, "ad": True,
                                                                "do": True, "nsid": True, "cookie": True,
                                                                "ecs": "8.8.8.0/24", "bufsize": 4096})
        self.assertFalse(query.flags & dns.flags.RD)
        self.assertTrue(query.flags & dns.flags.CD and query.flags & dns.flags.AD)
        self.assertTrue(query.ednsflags & dns.flags.DO)
        self.assertEqual(query.payload, 4096)
        self.assertEqual(sorted(o.otype for o in query.options),
                         sorted([dns.edns.OptionType.NSID, dns.edns.OptionType.COOKIE, dns.edns.OptionType.ECS]))
        plain = lookup.build_query("example.org.", "A", "CH", {**self.OPTIONS, "edns": False})
        self.assertEqual(plain.edns, -1)
        self.assertTrue(plain.flags & dns.flags.RD)

    def test_response_meta_records_and_nsid(self):
        query = lookup.build_query("example.org.", "MX", "IN", self.OPTIONS)
        response = reply(query, ("example.org.", "MX", "10 mail.example.org."),
                         authority=[("example.org.", "NS", "ns1.example.org.")], nsid=b"fra1")
        meta = lookup.response_meta(response)
        self.assertEqual(meta["rcode"], "NOERROR")
        self.assertIn("qr", meta["flags"].split())
        self.assertEqual(meta["nsid"], "fra1")
        self.assertEqual(meta["edns"]["options"][0]["name"], "NSID")
        self.assertEqual(lookup.message_records(response), [
            (0, "example.org.", 300, "IN", "MX", "10 mail.example.org."),
            (1, "example.org.", 300, "IN", "NS", "ns1.example.org.")])

    def test_answer_digest_ignores_order_and_ttl_but_not_rcode(self):
        one, two = lookup.AnswerDigest(), lookup.AnswerDigest()
        one.add("a.", "IN", "A", "8.8.8.8")
        one.add("a.", "IN", "A", "8.8.4.4")
        two.add("a.", "IN", "A", "8.8.4.4")
        two.add("a.", "IN", "A", "8.8.8.8")
        self.assertEqual(one.hexdigest("NOERROR"), two.hexdigest("NOERROR"))
        self.assertNotEqual(one.hexdigest("NOERROR"), two.hexdigest("SERVFAIL"))
        self.assertEqual(len(one.hexdigest("NOERROR")), 32)

    def test_root_hints_include_both_families(self):
        roots = lookup.root_servers()
        self.assertEqual(len(roots), 13)
        self.assertTrue(all({4, 6} == {lookup.ipaddress.ip_address(a).version for a in ips} for ips in roots.values()))

    def test_static_destinations_follow_family_and_address_options(self):
        req, _ = request(["example.org"], mode="all")
        both = lookup.static_destinations(req["servers"], req["options"], ["v4", "v6"], FakeWalker())
        self.assertEqual([(d.label, d.address) for d in both], [("Alpha DNS", "8.8.8.8"), ("Beta DNS", "1.1.1.1")])
        req["options"]["all_addresses"] = True
        v6 = lookup.static_destinations(req["servers"], req["options"], ["v6"], FakeWalker())
        self.assertEqual([(d.label, d.address, d.error) for d in v6],
                         [("Alpha DNS", "2001:4860:4860::8888", None), ("Beta DNS", None, "no_v6_address")])
        custom, _ = request(["example.org"], mode="custom", custom=["9.9.9.9", "ns1.example.net"])
        walker = FakeWalker(hosts={"ns1.example.net.": (["8.8.4.4", "2001:4860:4860::8844"], None)})
        found = lookup.static_destinations(custom["servers"], custom["options"], ["v4", "v6"], walker)
        self.assertEqual([(d.label, d.address, d.host) for d in found],
                         [("9.9.9.9", "9.9.9.9", None), ("ns1.example.net.", "8.8.4.4", "ns1.example.net.")])


def answer_a(kind, query, address):
    name = query.question[0].name.to_text()
    if dns.rdatatype.to_text(query.question[0].rdtype) == "PTR":
        return reply(query, (name, "PTR", "dns.google."))
    if name.startswith("missing."):
        return reply(query, rcode=dns.rcode.NXDOMAIN, authority=[("example.org.", "SOA",
                     "ns1.example.org. hostmaster.example.org. 1 7200 3600 1209600 300")])
    return reply(query, (name, dns.rdatatype.to_text(query.question[0].rdtype),
                         "93.184.216.34" if query.question[0].rdtype == dns.rdatatype.A else "2606:2800:220:1::1"))


class Engine(unittest.TestCase):
    def test_resolver_lookup_writes_answers_and_progress(self):
        req, _ = request(["example.org", "missing.example.org", "8.8.8.8"], types=("A", "AAAA"))
        writer, transport = run(req, answer_a)
        self.assertEqual(writer.done, req["total"])
        self.assertEqual(len(transport.sent), 5)
        self.assertTrue(all(kind == "udp" and address == "8.8.8.8" for kind, address, _, _ in transport.sent))
        rows = {(r["name"], r["qtype"]): r for r in writer.queries}
        self.assertEqual(rows[("example.org.", "A")]["rcode"], "NOERROR")
        self.assertEqual(rows[("example.org.", "A")]["record_count"], 1)
        self.assertEqual(rows[("missing.example.org.", "A")]["rcode"], "NXDOMAIN")
        self.assertEqual(rows[("8.8.8.8.in-addr.arpa.", "PTR")]["server_label"], "Alpha DNS")
        self.assertTrue(all(r["step"] == "query" and r.get("error") is None and r["transport"] == "udp" for r in writer.queries))
        sections = {(row[1], row[3]) for row in writer.records}
        self.assertIn((rows[("missing.example.org.", "A")]["item"], 1), sections)

    def test_all_resolvers_are_compared(self):
        req, _ = request(["example.org"], mode="all")

        def handler(kind, query, address):
            if address == "1.1.1.1":
                return reply(query, ("example.org.", "A", "8.8.4.4"))
            return reply(query, ("example.org.", "A", "8.8.4.4"))

        writer, _ = run(req, handler)
        self.assertEqual([r["server_label"] for r in writer.queries], ["Alpha DNS", "Beta DNS"])
        self.assertEqual(len({r["answer_digest"] for r in writer.queries}), 1)

        def differing(kind, query, address):
            return reply(query, ("example.org.", "A", "8.8.4.4" if address == "1.1.1.1" else "8.8.8.8"))

        writer, _ = run(req, differing)
        self.assertEqual(len({r["answer_digest"] for r in writer.queries}), 2)
        self.assertEqual(writer.done, 1)

    def test_selected_sources_share_question_progress_and_keep_distinct_result_rows(self):
        req, _ = normalize(LookupBody(names=["example.org"], types=["A", "AAAA"],
            servers={"mode": "selected", "resolver_ids": ["beta"], "iterative": True, "parent": True,
                     "custom": ["9.9.9.9"]}, options={"trace": True}), RESOLVERS)

        class Walker(FakeWalker):
            def locate(self, name, mode, versions):
                self.calls.append((name, mode))
                parent = mode == "parent"
                zone = "org." if parent else name
                address = "8.8.4.4" if parent else "149.112.112.112"
                return lookup.Located(zone=zone, destinations=[lookup.Destination("ns." + zone, address)],
                    steps=[lookup.Step(name, "SOA", "198.41.0.4", "udp", "NOERROR", "qr", 3.0, None, records=[])])

        walker = Walker()
        writer, transport = run(req, answer_a, walker)
        self.assertEqual(walker.calls, [("example.org.", "iterative"), ("example.org.", "parent")])
        self.assertEqual(writer.done, 2)
        self.assertEqual(len(transport.sent), 8)
        self.assertEqual({a for _, a, _, _ in transport.sent}, {"1.1.1.1", "9.9.9.9", "149.112.112.112", "8.8.4.4"})
        self.assertEqual([(r["ord"], r["server_mode"]) for r in writer.queries if r["item"] == 0],
                         [(0, "iterative"), (1, "parent"), (2, "resolver"), (3, "custom"),
                          (4, "iterative"), (5, "parent")])
        self.assertEqual({r["server_mode"] for r in writer.queries if r["item"] == 1},
                         {"resolver", "iterative", "parent", "custom"})

    def test_first_server_only_is_applied_per_selected_source(self):
        req, _ = normalize(LookupBody(names=["example.org"], options={"only_first": True},
            servers={"mode": "selected", "resolver_ids": ["alpha", "beta"], "custom": ["9.9.9.9", "8.8.4.4"]}), RESOLVERS)
        writer, transport = run(req, answer_a)
        self.assertEqual({a for _, a, _, _ in transport.sent}, {"8.8.8.8", "9.9.9.9"})
        self.assertEqual((writer.done, len(writer.queries)), (1, 2))

    def test_truncated_udp_answers_are_retried_over_tcp(self):
        req, _ = request(["example.org"], types=("TXT",))

        def handler(kind, query, address):
            if kind == "udp":
                return reply(query, tc=True)
            return reply(query, ("example.org.", "TXT", '"long"'))

        writer, transport = run(req, handler)
        self.assertEqual([s[0] for s in transport.sent], ["udp", "tcp"])
        row = writer.queries[0]
        self.assertTrue(row["truncated_retry"])
        self.assertEqual((row["transport"], row["record_count"]), ("tcp", 1))

    def test_timeouts_are_retried_then_reported(self):
        req, _ = request(["example.org"], retries=2)
        writer, transport = run(req, lambda *_: dns.exception.Timeout())
        self.assertEqual(len(transport.sent), 3)
        self.assertEqual(writer.queries[0]["error"], "timeout")
        self.assertEqual(writer.done, 1)
        refused, _ = run(req, lambda *_: ConnectionRefusedError())
        self.assertEqual(refused.queries[0]["error"], "connection_refused")

    def test_zone_transfer_streams_every_record(self):
        req, _ = request(["example.org"], types=("AXFR",), mode="custom", custom=["9.9.9.9"])
        soa = ("example.org.", "SOA", "ns1.example.org. hostmaster.example.org. 1 7200 3600 1209600 300")

        def handler(kind, query, address):
            self.assertEqual(kind, "xfr")
            return [reply(query, soa, ("example.org.", "NS", "ns1.example.org.")),
                    reply(query, ("www.example.org.", "A", "8.8.8.8")), reply(query, soa)]

        writer, _ = run(req, handler)
        row = writer.queries[0]
        self.assertEqual((row["error"], row["record_count"], row["messages"], row["transport"]), (None, 4, 3, "tcp"))
        self.assertEqual([r[4] for r in writer.records], [0, 1, 2, 3])
        self.assertTrue(all(r[3] == 0 for r in writer.records))
        cut, _ = run(req, lambda kind, query, address: [reply(query, soa)])
        self.assertEqual(cut.queries[0]["error"], "incomplete_transfer")
        refused, _ = run(req, lambda kind, query, address: [reply(query, rcode=dns.rcode.REFUSED)])
        self.assertEqual((refused.queries[0]["rcode"], refused.queries[0]["error"]), ("REFUSED", None))

    def test_iterative_lookup_walks_and_writes_trace(self):
        req, _ = request(["www.example.org"], types=("A", "AAAA"), mode="iterative", trace=True)
        located = lookup.Located(zone="example.org.", destinations=[
            lookup.Destination("ns1.example.org.", "8.8.8.8", "ns1.example.org.", "example.org."),
            lookup.Destination("ns1.example.org.", "2001:4860:4860::8888", "ns1.example.org.", "example.org."),
            lookup.Destination("ns2.example.org.", None, "ns2.example.org.", "example.org.", "timeout")],
            steps=[lookup.Step("www.example.org.", "SOA", "198.41.0.4", "udp", "NOERROR", "qr", 3.0, None,
                               records=[(1, "org.", 172800, "IN", "NS", "a0.org.")])])
        walker = FakeWalker(located)
        writer, transport = run(req, answer_a, walker, versions=("v4",))
        self.assertEqual(walker.calls, [("www.example.org.", "iterative")])
        self.assertEqual([(r["item"], r["ord"], r["step"]) for r in writer.queries],
                         [(0, 0, "trace"), (0, 1, "query"), (0, 2, "query"), (1, 0, "query"), (1, 1, "query")])
        self.assertEqual({a for _, a, _, _ in transport.sent}, {"8.8.8.8"})
        failed = [r for r in writer.queries if r["step"] == "query" and r.get("error")]
        self.assertEqual({(r["server_host"], r["error"]) for r in failed}, {("ns2.example.org.", "timeout")})
        self.assertEqual(writer.done, 2)

    def test_authoritative_mode_uses_only_the_zone_apex_ns(self):
        class Record:
            def __init__(self, zone, value):
                self.role, self.zone, self.value, self.parent_zone = "parent_ns", zone, value, "org."

        class Attempt:
            endpoint = "192.0.2.1"

        class Trace:
            def __init__(self, apex_ns):
                self.apex_ns = apex_ns

            def walk(self, name, kind, branch, live=False):
                response = dns.message.make_response(dns.message.make_query(name, kind))
                response.flags |= dns.flags.AA
                response.answer.append(dns.rrset.from_text(
                    "example.org.", 300, "IN", "SOA", "ns1.example.org. host.example.org. 1 60 60 60 60"))
                return response, Attempt(), "example.org."

            def snapshot(self):
                return [Record("example.org.", "ns1.example.org."), Record("example.org.", "old.example.net.")]

            def ask(self, name, kind, endpoints, branch):
                response = dns.message.make_response(dns.message.make_query(name, kind))
                if self.apex_ns:
                    response.answer.append(dns.rrset.from_text(name, 300, "IN", "NS", *self.apex_ns))
                return response, Attempt()

        walker = lookup.TraceWalker()
        apex = ["ns1.example.org.", "ns2.example.org."]
        self.assertEqual(walker._servers(Trace(apex), "www.example.org.", "iterative"),
                         ("example.org.", {"ns1.example.org.", "ns2.example.org.", "old.example.net."}))
        self.assertEqual(walker._servers(Trace(apex), "www.example.org.", "authoritative"),
                         ("example.org.", {"ns1.example.org.", "ns2.example.org."}))
        with self.assertRaisesRegex(lookup.BudgetExceeded, "no_zone_ns"):
            walker._servers(Trace([]), "www.example.org.", "authoritative")

    def test_parent_mode_reports_walk_errors_without_sending(self):
        req, _ = request(["org"], mode="parent")
        walker = FakeWalker(lookup.Located(zone=None, destinations=[], steps=[], error="root_has_no_parent"))
        writer, transport = run(req, answer_a, walker)
        self.assertEqual(walker.calls, [("org.", "parent")])
        self.assertEqual(transport.sent, [])
        self.assertEqual(writer.queries[0]["error"], "root_has_no_parent")

    def test_private_destinations_are_queried_but_multicast_is_not(self):
        req, _ = request(["example.org"], mode="custom", custom=["ns.example.net"])
        walker = FakeWalker(hosts={"ns.example.net.": (["10.0.0.53"], None)})
        writer, transport = run(req, answer_a, walker)
        self.assertEqual(transport.sent, [("udp", "10.0.0.53", "example.org.", "A")])
        walker = FakeWalker(hosts={"ns.example.net.": (["224.0.0.53"], None)})
        writer, transport = run(req, answer_a, walker)
        self.assertEqual(transport.sent, [])
        self.assertEqual(writer.queries[0]["error"], "non_unicast_destination")

    def test_cancelled_lookup_sends_nothing(self):
        req, _ = request(["example.org", "example.net"])
        writer, transport = FakeWriter(), FakeTransport(answer_a)
        writer.cancelled.set()
        lookup.Lookup(uuid4(), req, writer, transport, FakeWalker(), ["v4"]).run(2)
        self.assertEqual((transport.sent, writer.queries), ([], []))
        self.assertEqual(writer.done, 0)

    def test_names_skipped_by_a_cancel_are_not_counted_as_done(self):
        req, _ = request(["example.org"], types=("A", "AAAA"), mode="all")
        writer = FakeWriter()

        def handler(kind, query, address):
            # Cancel arrives while the first query is answered; nothing else is sent.
            writer.cancelled.set()
            return answer_a(kind, query, address)

        transport = FakeTransport(handler)
        lookup.Lookup(uuid4(), req, writer, transport, FakeWalker(), ["v4"]).run(1)
        self.assertEqual((len(transport.sent), len(writer.queries), writer.done), (1, 1, 0))


class LookupRoutes(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        env = mock.patch.dict(os.environ, {"EXPLORER_RATE_KEY": "k" * 32})
        env.start()
        self.addCleanup(env.stop)
        patcher = mock.patch("apps.explorer_api.lookups.resolvers", return_value=RESOLVERS)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_options_list_types_modes_and_resolvers(self):
        data = self.client.get("/api/v1/lookup/options").json()
        self.assertIn("AXFR", data["types"])
        self.assertEqual(data["modes"], ["resolver", "all", "iterative", "authoritative", "parent", "custom", "selected"])
        self.assertEqual([r["id"] for r in data["resolvers"]], ["alpha", "beta"])
        self.assertTrue(data["defaults"]["rd"])

    @mock.patch("apps.explorer_api.store.connection", side_effect=AssertionError("must not reach the database"))
    def test_submission_needs_csrf_and_valid_names(self, _connection):
        body = {"names": ["example.org"], "servers": {"mode": "resolver", "resolver": "alpha"}}
        self.assertEqual(self.client.post("/api/v1/lookups", json=body).status_code, 403)
        headers = {"X-GDO-CSRF": "1"}
        bad = self.client.post("/api/v1/lookups", json={**body, "names": ["224.0.0.1", "a..b"]}, headers=headers)
        self.assertEqual(bad.status_code, 422)
        self.assertEqual([r["line"] for r in bad.json()["detail"]["rejected"]], [1, 2])
        for extra in ({"servers": {"mode": "custom", "custom": ["224.0.0.1"]}}, {"options": {"port": 5353}},
                      {"types": ["A"], "qclass": "HS"}, {"names": []}):
            with self.subTest(extra=extra):
                self.assertEqual(self.client.post("/api/v1/lookups", json={**body, **extra}, headers=headers).status_code, 422)

    @mock.patch("apps.explorer_api.store.job")
    def test_discovery_job_route_does_not_expose_lookups(self, job):
        job.return_value = {"id": uuid4(), "kind": "lookup", "state": "complete"}
        self.assertEqual(self.client.get(f"/api/v1/discoveries/{uuid4()}").status_code, 404)


class ResolverValidation(unittest.TestCase):
    def test_only_unicast_addresses(self):
        self.assertEqual(admin._resolver_address(" 2606:4700:4700::1111 "), "2606:4700:4700::1111")
        self.assertEqual(admin._resolver_address("10.0.0.1"), "10.0.0.1")
        for value in ("0.0.0.0", "224.0.0.1", "ff02::1", "::", "fe80::1%eth0", "dns.google", "8.8.8.8:53"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                admin._resolver_address(value)

    def test_label_id_and_address_count_are_checked_before_writing(self):
        with mock.patch("apps.admin_api.main.admin.connect", side_effect=AssertionError("no database")):
            for kwargs in (dict(resolver_id="Bad_Id"), dict(label=" "), dict(addresses=[]),
                           dict(addresses=[f"8.8.8.{i}" for i in range(1, 18)])):
                args = dict(resolver_id="ok", label="Ok", addresses=["8.8.8.8"]) | kwargs
                with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                    admin.save_resolver("", 1, args["resolver_id"], args["label"], args["addresses"], True, 1, create=True)
        self.assertEqual(admin._resolver("x", ["8.8.8.8", "8.8.8.8"]), ("x", ["8.8.8.8"]))


if __name__ == "__main__":
    unittest.main()
