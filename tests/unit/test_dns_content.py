import time
import unittest
from datetime import timedelta
from uuid import uuid4

import dns.message
import dns.rcode
import dns.rrset

from global_dns_observatory.contracts.models import Task, now
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.probes.dns_content import run_dns_content
from global_dns_observatory.probes.dns_trace.adapter import Adapter
from global_dns_observatory.storage.postgres.database import validate_policy_result
from tests.fixtures.dns.server import FixtureDNS


class DNSContentTests(unittest.TestCase):
    def task(
        self, probe_type: str, parameters: dict[str, str] | None = None, target: str = "example.test.",
    ) -> Task:
        scope = PolicyScope(probe_type=probe_type, endpoint="127.0.0.1", parameters=parameters or {})
        return Task(task_id=uuid4(), execution_id=uuid4(), worker_startup=uuid4(), target=target,
                    expires_at=now() + timedelta(seconds=20), probe_type=probe_type, policy_scope=scope)

    def test_spf_preserves_txt_chunks_and_returns_static_findings(self):
        def respond(query, proto):
            answer = dns.message.make_response(query)
            answer.answer.append(dns.rrset.from_text(
                "example.test.", 60, "IN", "TXT", '"v=spf1 " "include:_spf.example.test -all"',
            ))
            return answer

        with FixtureDNS(respond) as server:
            task = self.task("spf_policy")
            adapter = Adapter(time.monotonic() + 10, limit=8, fixture_endpoint=server.udp.server_address)
            result = run_dns_content(task, adapter)

        self.assertEqual((result.verdict, result.completeness), ("records_found", "complete"))
        self.assertEqual(result.findings["mechanisms"], [["include:_spf.example.test", "-all"]])
        self.assertEqual(len(result.rrsets[0].txt_chunks[0]), 2)
        validate_policy_result(result, {attempt.measurement_id: attempt for attempt in adapter.attempts})

    def test_dmarc_queries_well_known_name_and_parses_tags(self):
        def respond(query, proto):
            answer = dns.message.make_response(query)
            self.assertEqual(str(query.question[0].name), "_dmarc.example.test.")
            answer.answer.append(dns.rrset.from_text(
                "_dmarc.example.test.", 60, "IN", "TXT", '"v=DMARC1; p=reject; rua=mailto:dmarc@example.test"',
            ))
            return answer

        with FixtureDNS(respond) as server:
            task = self.task("dmarc_policy")
            adapter = Adapter(time.monotonic() + 10, limit=8, fixture_endpoint=server.udp.server_address)
            result = run_dns_content(task, adapter)

        self.assertEqual(result.findings["tags"][0]["p"], "reject")
        self.assertEqual(result.query_types, ["TXT"])

    def test_dkim_selector_is_required_and_fully_scoped(self):
        with self.assertRaises(ValueError):
            PolicyScope(probe_type="dkim_key", endpoint="127.0.0.1")
        with self.assertRaises(ValueError):
            PolicyScope(probe_type="dkim_key", endpoint="127.0.0.1", parameters={"selector": "../bad"})
        with self.assertRaises(ValueError):
            PolicyScope(probe_type="spf_policy", endpoint="127.0.0.1", parameters={"selector": "default"})

        def respond(query, proto):
            answer = dns.message.make_response(query)
            self.assertEqual(str(query.question[0].name), "s1._domainkey.example.test.")
            answer.answer.append(dns.rrset.from_text(
                "s1._domainkey.example.test.", 60, "IN", "TXT", '"v=DKIM1; k=rsa; p=publickey"',
            ))
            return answer

        with FixtureDNS(respond) as server:
            task = self.task("dkim_key", {"selector": "s1"})
            adapter = Adapter(time.monotonic() + 10, limit=8, fixture_endpoint=server.udp.server_address)
            result = run_dns_content(task, adapter)
        self.assertEqual(result.findings["records"][0]["k"], "rsa")

    def test_nxdomain_is_a_complete_negative_observation(self):
        def respond(query, proto):
            answer = dns.message.make_response(query)
            answer.set_rcode(dns.rcode.NXDOMAIN)
            return answer

        with FixtureDNS(respond) as server:
            task = self.task("caa_policy")
            adapter = Adapter(time.monotonic() + 10, limit=8, fixture_endpoint=server.udp.server_address)
            result = run_dns_content(task, adapter)

        self.assertEqual((result.verdict, result.completeness), ("nxdomain", "complete"))
        validate_policy_result(result, {attempt.measurement_id: attempt for attempt in adapter.attempts})

    def test_mx_follows_mail_exchanger_addresses(self):
        def respond(query, proto):
            answer = dns.message.make_response(query)
            qname = str(query.question[0].name)
            qtype = query.question[0].rdtype
            if qtype == dns.rdatatype.MX:
                answer.answer.append(dns.rrset.from_text(
                    qname, 60, "IN", "MX", "10 mail.example.test.",
                ))
            elif qtype == dns.rdatatype.A and qname == "mail.example.test.":
                answer.answer.append(dns.rrset.from_text(qname, 60, "IN", "A", "192.0.2.25"))
            return answer

        with FixtureDNS(respond) as server:
            task = self.task("mx_lookup")
            adapter = Adapter(time.monotonic() + 10, limit=8, fixture_endpoint=server.udp.server_address)
            result = run_dns_content(task, adapter)

        self.assertEqual(result.query_types, ["MX", "A", "AAAA"])
        self.assertEqual(result.findings["address_records"], ["192.0.2.25"])

    def test_cname_follows_alias_and_captures_terminal_addresses(self):
        def respond(query, proto):
            answer = dns.message.make_response(query)
            qname = str(query.question[0].name)
            qtype = query.question[0].rdtype
            if qtype == dns.rdatatype.CNAME and qname == "www.example.test.":
                answer.answer.append(dns.rrset.from_text(
                    qname, 60, "IN", "CNAME", "alias.example.test.",
                ))
            elif qtype == dns.rdatatype.A:
                answer.answer.append(dns.rrset.from_text(qname, 60, "IN", "A", "192.0.2.53"))
            return answer

        with FixtureDNS(respond) as server:
            task = self.task("cname_lookup", target="www.example.test.")
            adapter = Adapter(time.monotonic() + 10, limit=8, fixture_endpoint=server.udp.server_address)
            result = run_dns_content(task, adapter)

        self.assertEqual(result.query_names, [
            "www.example.test.", "alias.example.test.", "alias.example.test.", "alias.example.test.",
        ])
        self.assertEqual(result.findings["terminal_addresses"], ["192.0.2.53"])
        validate_policy_result(result, {attempt.measurement_id: attempt for attempt in adapter.attempts})

    def test_dnssec_inventory_and_nameserver_content_query_related_records(self):
        def respond(query, proto):
            answer = dns.message.make_response(query)
            qname = str(query.question[0].name)
            qtype = query.question[0].rdtype
            if qtype == dns.rdatatype.DNSKEY:
                answer.answer.append(dns.rrset.from_text(
                    qname, 60, "IN", "DNSKEY", "257 3 13 YWJj",
                ))
            elif qtype == dns.rdatatype.NS:
                answer.answer.append(dns.rrset.from_text(
                    qname, 60, "IN", "NS", "ns1.example.test.",
                ))
            elif qtype == dns.rdatatype.SOA:
                answer.answer.append(dns.rrset.from_text(
                    qname, 60, "IN", "SOA",
                    "ns1.example.test. hostmaster.example.test. 1 3600 600 86400 60",
                ))
            return answer

        with FixtureDNS(respond) as server:
            task = self.task("dnssec_inventory")
            adapter = Adapter(time.monotonic() + 10, limit=8, fixture_endpoint=server.udp.server_address)
            dnssec = run_dns_content(task, adapter)
            dnssec_measurements = {attempt.measurement_id: attempt for attempt in adapter.attempts}
            task = self.task("nameserver_content")
            adapter = Adapter(time.monotonic() + 10, limit=8, fixture_endpoint=server.udp.server_address)
            nameserver = run_dns_content(task, adapter)

        self.assertEqual(dnssec.query_types, ["DS", "DNSKEY"])
        self.assertEqual([rrset.rrtype for rrset in dnssec.rrsets], ["DNSKEY"])
        self.assertEqual(nameserver.query_types, ["NS", "SOA"])
        self.assertEqual([rrset.rrtype for rrset in nameserver.rrsets], ["NS", "SOA"])
        validate_policy_result(dnssec, dnssec_measurements)

    def test_https_record_query(self):
        def respond(query, proto):
            answer = dns.message.make_response(query)
            answer.answer.append(dns.rrset.from_text(
                "example.test.", 60, "IN", "HTTPS", "1 . alpn=h2",
            ))
            return answer

        with FixtureDNS(respond) as server:
            task = self.task("https_lookup")
            adapter = Adapter(time.monotonic() + 10, limit=8, fixture_endpoint=server.udp.server_address)
            result = run_dns_content(task, adapter)

        self.assertEqual(result.query_types, ["HTTPS"])
        self.assertEqual([rrset.rrtype for rrset in result.rrsets], ["HTTPS"])


if __name__ == "__main__":
    unittest.main()
