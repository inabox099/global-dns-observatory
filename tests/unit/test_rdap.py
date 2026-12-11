import socket
import threading
import time
import unittest
from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

import httpx2

from global_dns_observatory.contracts.models import Event, RDAPResult, Task, now
from global_dns_observatory.probes.rdap import (
    BootstrapCache, CachedBootstrap, PublicHTTPTransport, RDAPFailure, _request, _safe_public_url, lookup_rdap,
    _nameservers, _registrar_entity, _secure_dns, run_rdap,
)


def task() -> Task:
    return Task(task_id=uuid4(), execution_id=uuid4(), worker_startup=uuid4(),
                target="example.test.", probe_type="rdap_enrich", expires_at=now() + timedelta(seconds=60))


class RDAPTests(unittest.TestCase):
    def test_registrar_name_prefers_org_and_falls_back_to_fn_without_contacts(self):
        for entries, expected in (
            ([["fn", {}, "text", "MarkMonitor Inc."]], "MarkMonitor Inc."),
            ([["fn", {}, "text", "Display name"], ["org", {}, "text", "Organization"]], "Organization"),
            ([["org", {}, "text", ["Example", "Registrar"]]], "Example Registrar"),
            ([["org", {}, "text", ["bad", 42]], ["fn", {}, "text", "Fallback"]], "Fallback"),
            ([["org", {}, "text", " "], ["fn", {}, "text", " Fallback "]], "Fallback"),
            ([["org", {}, "text", {"contact": "private"}], ["email", {}, "text", "private"]], None),
        ):
            with self.subTest(entries=entries):
                result = _registrar_entity({"entities": [
                    {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Private person"]]]},
                    {"roles": ["registrar"], "vcardArray": ["vcard", entries]},
                ]})
                self.assertEqual(result["name"], expected)
                self.assertNotIn("Private person", str(result))
        self.assertIsNone(_registrar_entity({"entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["org", {}, "text", "Private"]]]},
        ]}))

    def test_registered_nameservers_include_unicode_fallback_and_are_distinct(self):
        self.assertEqual(_nameservers({"nameservers": [
            {"ldhName": "NS1.EXAMPLE.NET"}, {"ldhName": "ns1.example.net."},
            {"unicodeName": "ns.bücher.de."}, {"ldhName": "ns2.example.net", "unicodeName": "ignored.de"},
            {"ldhName": 123}, {"ldhName": "bad name"}, None,
        ]}), ["ns1.example.net.", "ns.xn--bcher-kva.de.", "ns2.example.net."])
        self.assertEqual(_nameservers({"nameservers": "invalid"}), [])

    def test_secure_dns_preserves_unknown_false_and_allowlisted_ds_and_key_values(self):
        self.assertIsNone(_secure_dns({}))
        unknown = _secure_dns({"secureDNS": {}})
        self.assertIsNone(unknown.zone_signed)
        self.assertIsNone(unknown.delegation_signed)
        data = _secure_dns({"secureDNS": {
            "zoneSigned": True, "delegationSigned": False, "maxSigLife": 0,
            "dsData": [{"keyTag": 12345, "algorithm": 13, "digestType": 2, "digest": "ABCD",
                        "events": [{"contact": "private"}]}],
            "keyData": [{"flags": 257, "protocol": 3, "algorithm": 13, "publicKey": "AQID",
                         "links": [{"href": "https://private.example"}]}],
            "contact": "private",
        }})
        self.assertEqual(data.model_dump(), {
            "zone_signed": True, "delegation_signed": False, "max_sig_life": 0,
            "ds_data": [{"key_tag": 12345, "algorithm": 13, "digest_type": 2, "digest": "ABCD"}],
            "key_data": [{"flags": 257, "protocol": 3, "algorithm": 13, "public_key": "AQID"}],
        })

    def test_malformed_or_excessive_secure_dns_is_explicit(self):
        for raw in ("invalid", {"zoneSigned": "false"}, {"delegationSigned": 1},
                    {"maxSigLife": -1}, {"maxSigLife": "60"}, {"dsData": "invalid"},
                    {"dsData": [None]}, {"dsData": [{"keyTag": 65536}]}, {"dsData": [{}] * 65},
                    {"keyData": [{"flags": 257, "protocol": 3, "algorithm": 13, "publicKey": 123}]}):
            with self.subTest(raw=raw), self.assertRaisesRegex(RDAPFailure, "invalid_secure_dns"):
                _secure_dns({"secureDNS": raw})

    def test_lookup_parses_registrar_fn_and_reports_invalid_dnssec_without_losing_registry(self):
        for secure_dns, expected in (({"delegationSigned": False}, "found"), ("invalid", "partial")):
            with self.subTest(secure_dns=secure_dns):
                domain = {
                    "objectClassName": "domain", "handle": "DOMAIN-1",
                    "nameservers": [{"ldhName": "ns.example.test"}],
                    "secureDNS": secure_dns,
                    "entities": [{"roles": ["registrar"], "handle": "292",
                                  "vcardArray": ["vcard", [["fn", {}, "text", "MarkMonitor Inc."]]]}],
                }
                def handler(request):
                    bootstrap = request.url.host == "data.iana.org"
                    data = {"services": [[["test"], ["https://rdap.example/"]]]} if bootstrap else domain
                    return httpx2.Response(200, headers={
                        "content-type": "application/json" if bootstrap else "application/rdap+json"}, json=data)
                with httpx2.Client(transport=httpx2.MockTransport(handler)) as client, \
                        patch("socket.getaddrinfo", return_value=[
                            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]):
                    result = lookup_rdap("example.test.", client)
                self.assertEqual(result.registrar_name, "MarkMonitor Inc.")
                self.assertEqual(result.dns_nameservers, ["ns.example.test."])
                self.assertEqual(result.registry_handle, "DOMAIN-1")
                self.assertEqual((result.verdict, result.completeness), (expected, "partial"))
                if expected == "partial":
                    self.assertEqual(result.reason, "invalid_secure_dns")
                    self.assertIsNone(result.secure_dns)
                else:
                    self.assertIsNone(result.secure_dns.zone_signed)
                    self.assertFalse(result.secure_dns.delegation_signed)

    def test_public_destination_validation_rejects_mixed_and_special_answers(self):
        def answer(address):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            return (family, socket.SOCK_STREAM, 6, "", (address, 443))

        with patch("socket.getaddrinfo", return_value=[
            answer("8.8.8.8"), answer("2606:4700:4700::1111"), answer("8.8.8.8"),
        ]):
            self.assertEqual(_safe_public_url("https://rdap.example/domain/example.net"),
                             ("8.8.8.8", "2606:4700:4700::1111"))
        for unsafe in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "192.0.2.1",
                       "224.1.1.1", "::1", "::ffff:8.8.8.8", "2002:0808:0808::1",
                       "2606:4700:4700::1111%eth0"):
            with self.subTest(address=unsafe), patch("socket.getaddrinfo", return_value=[
                answer("8.8.8.8"), answer(unsafe),
            ]), self.assertRaisesRegex(RDAPFailure, "non_public_destination"):
                _safe_public_url("https://rdap.example/")

    def test_unsafe_urls_and_failed_resolution_are_explicit(self):
        for url in ("http://rdap.example/", "https://user@rdap.example/", "https://@rdap.example/",
                    "https://:@rdap.example/", "https://rdap.example:8443/",
                    "https://rdap.example/#fragment", "https://rdap.example:bad/"):
            with self.subTest(url=url), patch("socket.getaddrinfo") as resolve:
                with self.assertRaisesRegex(RDAPFailure, "unsafe_url"):
                    _safe_public_url(url)
                resolve.assert_not_called()
        with patch("socket.getaddrinfo", side_effect=socket.gaierror("unavailable")):
            with self.assertRaisesRegex(RDAPFailure, "host_resolution_failed"):
                _safe_public_url("https://rdap.example/")

    def test_transport_pins_public_ip_preserves_host_and_sni_and_falls_back(self):
        request = httpx2.Request("GET", "https://rdap.example/domain/example.net", extensions={
            "gdo_public_addresses": ("8.8.8.8", "1.1.1.1"),
            "timeout": {"connect": 5.0}, "sni_hostname": "previous",
        })
        attempts = []

        def send(req):
            attempts.append((req.url.host, req.headers["Host"], req.extensions["sni_hostname"],
                             req.extensions["timeout"]["connect"]))
            if len(attempts) == 1:
                raise httpx2.ConnectError("unreachable", request=req)
            return httpx2.Response(200, request=req)

        transport = PublicHTTPTransport()
        self.addCleanup(transport.close)
        with patch.object(httpx2.HTTPTransport, "handle_request", side_effect=send):
            response = transport.handle_request(request)
        self.assertEqual(response.status_code, 200)
        self.assertEqual([attempt[:3] for attempt in attempts], [
            ("8.8.8.8", "rdap.example", "rdap.example"),
            ("1.1.1.1", "rdap.example", "rdap.example"),
        ])
        self.assertGreater(attempts[1][3], attempts[0][3])
        self.assertLessEqual(attempts[1][3], 5.0)
        self.assertEqual(request.url.host, "rdap.example")
        self.assertEqual(request.extensions["sni_hostname"], "previous")
        self.assertEqual(request.extensions["timeout"]["connect"], 5.0)

    def test_transport_refuses_missing_or_unsafe_pins(self):
        transport = PublicHTTPTransport()
        self.addCleanup(transport.close)
        for addresses in (None, (), ("127.0.0.1",), ("not-an-ip",)):
            with self.subTest(addresses=addresses), patch.object(httpx2.HTTPTransport, "handle_request") as send:
                request = httpx2.Request("GET", "https://rdap.example/", extensions={
                    "gdo_public_addresses": addresses,
                })
                with self.assertRaisesRegex(RDAPFailure, "missing_public_addresses"):
                    transport.handle_request(request)
                send.assert_not_called()

    def test_transport_exposes_connect_failure_and_restores_request(self):
        request = httpx2.Request("GET", "https://rdap.example/", extensions={
            "gdo_public_addresses": ("8.8.8.8", "1.1.1.1"), "timeout": {"connect": 5.0},
        })
        transport = PublicHTTPTransport()
        self.addCleanup(transport.close)
        with patch.object(httpx2.HTTPTransport, "handle_request",
                          side_effect=httpx2.ConnectTimeout("unreachable")) as send:
            with self.assertRaises(httpx2.ConnectTimeout):
                transport.handle_request(request)
        self.assertEqual(send.call_count, 2)
        self.assertEqual(request.url.host, "rdap.example")
        self.assertNotIn("sni_hostname", request.extensions)
        self.assertEqual(request.extensions["timeout"]["connect"], 5.0)

    def test_each_http_request_revalidates_destination_without_dns_answer_reuse(self):
        pins = []
        answers = [[(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]
                   for ip in ("8.8.8.8", "1.1.1.1")]

        def handler(request):
            pins.append(request.extensions["gdo_public_addresses"])
            return httpx2.Response(200, headers={"content-type": "application/json"}, json={})

        with httpx2.Client(transport=httpx2.MockTransport(handler)) as client, \
                patch("socket.getaddrinfo", side_effect=answers) as resolve:
            for _ in range(2):
                _request(client, "https://rdap.example/", "registry", [], time.monotonic() + 10)
        self.assertEqual(resolve.call_count, 2)
        self.assertEqual(pins, [("8.8.8.8",), ("1.1.1.1",)])

    def test_rdap_query_parameters_are_not_logged_but_other_http_logging_is_unchanged(self):
        requests = []

        def handler(request):
            requests.append(str(request.url))
            return httpx2.Response(200, headers={"content-type": "application/json"}, json={})

        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
        with httpx2.Client(transport=httpx2.MockTransport(handler)) as client, \
                patch("socket.getaddrinfo", return_value=fake_dns):
            with self.assertNoLogs("httpx2", level="INFO"):
                observations = []
                _request(client, "https://rdap.example/path?token=private", "registrar",
                         observations, time.monotonic() + 10)
            self.assertEqual(requests[0], "https://rdap.example/path?token=private")
            self.assertEqual(observations[0].url, "https://rdap.example/path")
            with self.assertLogs("httpx2", level="INFO") as logs:
                client.get("https://other.example/status")
            self.assertIn("https://other.example/status", logs.output[0])

    def test_rdap_log_filter_does_not_suppress_other_threads(self):
        started, release = threading.Event(), threading.Event()
        errors = []

        def handler(request):
            if request.url.host == "rdap.example":
                started.set()
                if not release.wait(5):
                    raise AssertionError("request was not released")
            return httpx2.Response(200, headers={"content-type": "application/json"}, json={})

        def probe():
            try:
                with httpx2.Client(transport=httpx2.MockTransport(handler)) as client:
                    _request(client, "https://rdap.example/?token=private", "registrar", [], time.monotonic() + 10)
            except Exception as exc:
                errors.append(exc)

        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
        thread = threading.Thread(target=probe)
        with patch("socket.getaddrinfo", return_value=fake_dns), self.assertLogs("httpx2", level="INFO") as logs:
            thread.start()
            try:
                self.assertTrue(started.wait(5))
                with httpx2.Client(transport=httpx2.MockTransport(handler)) as client:
                    client.get("https://other.example/status")
            finally:
                release.set()
                thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(logs.output), 1)
        self.assertIn("https://other.example/status", logs.output[0])

    def test_redirect_to_mixed_public_and_private_answers_is_never_followed(self):
        requests = []

        def handler(request):
            requests.append(request.url.host)
            return httpx2.Response(302, headers={"location": "https://internal.example/private"})

        def resolve(host, *_args, **_kwargs):
            addresses = ["8.8.8.8", "127.0.0.1"] if host == "internal.example" else ["8.8.8.8"]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443)) for address in addresses]

        with httpx2.Client(transport=httpx2.MockTransport(handler)) as client, \
                patch("socket.getaddrinfo", side_effect=resolve):
            result = run_rdap(task(), client)
        self.assertEqual((result.verdict, result.reason), ("error", "non_public_destination"))
        self.assertEqual(requests, ["data.iana.org"])
        self.assertEqual(result.observations[0].redirects, [])

    def test_lookup_uses_exact_subdomain_without_parent_fallback(self):
        requests = []

        def handler(request):
            requests.append(str(request.url))
            if request.url.host == "data.iana.org":
                return httpx2.Response(200, headers={"content-type": "application/json"},
                                       json={"services": [[["com"], ["https://rdap.example/"]]]})
            return httpx2.Response(404)

        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
        with httpx2.Client(transport=httpx2.MockTransport(handler)) as client, \
                patch("socket.getaddrinfo", return_value=fake_dns):
            result = lookup_rdap("www.example.com.", client)
        self.assertEqual((result.lookup_subject, result.verdict, result.completeness),
                         ("www.example.com.", "not_found", "complete"))
        self.assertEqual(requests[-1], "https://rdap.example/domain/www.example.com")

    def test_bootstrap_registry_and_related_registrar_enrichment_minimize_contacts(self):
        requests = []
        bootstrap = {"services": [[["test"], ["https://rdap.example/"]]]}
        domain = {
            "objectClassName": "domain", "handle": "EXAMPLE-TEST",
            "status": ["active"], "events": [{"eventAction": "registration", "eventDate": "2020-01-01"}],
            "nameservers": [{"ldhName": "ns1.example.test"}],
            "secureDNS": {"zoneSigned": True, "delegationSigned": True,
                          "dsData": [{"keyTag": 12345, "algorithm": 13, "digestType": 2, "digest": "ABCD"}]},
            "entities": [
                {"roles": ["registrant"], "vcardArray": ["vcard", [["email", {}, "text", "person@example.test"]]]},
                {
                    "handle": "REG-1", "roles": ["registrar"],
                    "publicIds": [{"type": "IANA Registrar ID", "identifier": "42"}],
                    "vcardArray": ["vcard", [["org", {}, "text", "Example Registrar"],
                                              ["email", {}, "text", "registrar@example.test"]]],
                    "links": [{"rel": "related", "type": "application/rdap+json",
                               "href": "https://registrars.example/registrar/1"}],
                },
            ],
        }
        registrar = {"objectClassName": "entity", "handle": "REG-1", "status": ["active"]}

        def handler(request):
            requests.append(request)
            if request.url.host == "data.iana.org":
                return httpx2.Response(200, headers={"content-type": "application/json"}, json=bootstrap)
            if request.url.host == "rdap.example":
                return httpx2.Response(200, headers={"content-type": "application/rdap+json"}, json=domain)
            return httpx2.Response(200, headers={"content-type": "application/rdap+json"}, json=registrar)

        client = httpx2.Client(transport=httpx2.MockTransport(handler))
        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
        with patch("socket.getaddrinfo", return_value=fake_dns):
            result = run_rdap(task(), client)
        client.close()

        self.assertIsInstance(result, RDAPResult)
        self.assertEqual((result.verdict, result.completeness), ("found", "complete"))
        self.assertEqual((result.registrar_name, result.registrar_iana_id), ("Example Registrar", "42"))
        self.assertEqual(result.dns_nameservers, ["ns1.example.test."])
        self.assertTrue(result.secure_dns.zone_signed)
        self.assertEqual(result.secure_dns.ds_data[0].key_tag, 12345)
        self.assertEqual([item.stage for item in result.observations], ["bootstrap", "registry", "registrar"])
        self.assertEqual(len(requests), 3)
        result_wire = Event.model_validate({
            "schema_version": 2, "task_id": uuid4(), "execution_id": uuid4(), "target": "example.test.",
            "kind": "result", "result": result.model_dump(mode="json"),
        })
        encoded = result_wire.encoded().decode()
        self.assertNotIn("person@example.test", encoded)
        self.assertNotIn("registrar@example.test", encoded)

    def test_unsafe_http_redirect_is_rejected(self):
        def handler(request):
            return httpx2.Response(302, headers={"location": "http://127.0.0.1/private"})

        client = httpx2.Client(transport=httpx2.MockTransport(handler))
        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
        with patch("socket.getaddrinfo", return_value=fake_dns):
            result = run_rdap(task(), client)
        client.close()

        self.assertEqual(result.verdict, "error")
        self.assertEqual(result.reason, "unsafe_url")
        self.assertEqual(len(result.observations), 1)
        self.assertEqual(result.observations[0].redirects, [])

    def test_bootstrap_rate_limit_is_classified(self):
        client = httpx2.Client(transport=httpx2.MockTransport(
            lambda request: httpx2.Response(429, headers={"retry-after": "60"}),
        ))
        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
        with patch("socket.getaddrinfo", return_value=fake_dns):
            result = run_rdap(task(), client)
        client.close()

        self.assertEqual((result.verdict, result.reason), ("rate_limited", "bootstrap_rate_limited"))
        self.assertEqual(result.observations[0].retry_after, "60")

    def test_redirect_budget_fits_result_contract(self):
        requests = []
        bootstrap = {"services": [[["test"], ["https://rdap.example/"]]]}
        domain = {
            "objectClassName": "domain", "handle": "EXAMPLE-TEST",
            "entities": [{
                "handle": "REG-1", "roles": ["registrar"],
                "vcardArray": ["vcard", [["org", {}, "text", "Example Registrar"]]],
                "links": [{"rel": "related", "type": "application/rdap+json",
                           "href": "https://registrars.example/registrar/1"}],
            }],
        }
        registrar = {"objectClassName": "entity", "handle": "REG-1"}

        def handler(request):
            requests.append(request)
            host = request.url.host
            if host == "data.iana.org":
                if request.url.path.endswith("dns.json"):
                    return httpx2.Response(302, headers={"location": "/redirect1"})
                if request.url.path == "/redirect1":
                    return httpx2.Response(302, headers={"location": "/redirect2"})
                if request.url.path == "/redirect2":
                    return httpx2.Response(302, headers={"location": "/redirect3"})
                return httpx2.Response(200, headers={"content-type": "application/json"}, json=bootstrap)
            if host == "rdap.example":
                if request.url.path == "/domain/example.test":
                    return httpx2.Response(302, headers={"location": "/redirect1"})
                if request.url.path == "/redirect1":
                    return httpx2.Response(302, headers={"location": "/redirect2"})
                if request.url.path == "/redirect2":
                    return httpx2.Response(302, headers={"location": "/redirect3"})
                if request.url.path == "/redirect3":
                    return httpx2.Response(200, headers={"content-type": "application/rdap+json"}, json=domain)
                return httpx2.Response(200, headers={"content-type": "application/rdap+json"}, json=domain)
            if request.url.path == "/registrar/1":
                return httpx2.Response(302, headers={"location": "/redirect1"})
            if request.url.path == "/redirect1":
                return httpx2.Response(302, headers={"location": "/redirect2"})
            if request.url.path == "/redirect2":
                return httpx2.Response(302, headers={"location": "/redirect3"})
            if request.url.path == "/redirect3":
                return httpx2.Response(200, headers={"content-type": "application/rdap+json"}, json=registrar)
            return httpx2.Response(200, headers={"content-type": "application/rdap+json"}, json=registrar)

        client = httpx2.Client(transport=httpx2.MockTransport(handler))
        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
        with patch("socket.getaddrinfo", return_value=fake_dns):
            result = run_rdap(task(), client)
        client.close()

        self.assertEqual(result.verdict, "found")
        self.assertEqual(result.attempt_count, 12)
        self.assertEqual(len(requests), 12)

    def test_shared_cache_fetches_bootstrap_once_and_records_provenance(self):
        requests = []
        bootstrap = {"services": [[["test"], ["https://rdap.example/"]]]}
        domain = {"objectClassName": "domain", "handle": "EXAMPLE-TEST", "status": ["active"]}

        def handler(request):
            requests.append(request.url.host)
            if request.url.host == "data.iana.org":
                return httpx2.Response(200, headers={"content-type": "application/json"}, json=bootstrap)
            return httpx2.Response(200, headers={"content-type": "application/rdap+json"}, json=domain)

        cache = BootstrapCache()
        client = httpx2.Client(transport=httpx2.MockTransport(handler))
        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
        with patch("socket.getaddrinfo", return_value=fake_dns):
            first = run_rdap(task(), client, cache)
            second = run_rdap(task(), client, cache)
        client.close()

        self.assertEqual(requests, ["data.iana.org", "rdap.example", "rdap.example"])
        self.assertFalse(first.bootstrap_cached)
        self.assertTrue(second.bootstrap_cached)
        self.assertEqual([item.stage for item in second.observations], ["registry"])
        self.assertEqual(second.attempt_count, 1)
        self.assertEqual(second.bootstrap_sha256, first.bootstrap_sha256)
        self.assertEqual(second.bootstrap_fetched_at, first.bootstrap_fetched_at)
        self.assertEqual(second.verdict, "found")

    def test_cache_expires_and_failed_bootstrap_is_never_cached(self):
        calls = []

        def handler(request):
            calls.append(request.url.host)
            return httpx2.Response(429, headers={"retry-after": "5"})

        cache = BootstrapCache(ttl=0.0)
        client = httpx2.Client(transport=httpx2.MockTransport(handler))
        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
        with patch("socket.getaddrinfo", return_value=fake_dns):
            run_rdap(task(), client, cache)
            run_rdap(task(), client, cache)
        client.close()

        self.assertEqual(calls, ["data.iana.org", "data.iana.org"])
        self.assertIsNone(cache.get())

    def test_zero_ttl_cache_never_serves_entries(self):
        cache = BootstrapCache(ttl=0.0)
        cache.put(CachedBootstrap("https://data.iana.org/rdap/dns.json", "0" * 64, {"services": []}, now()))
        self.assertIsNone(cache.get())


if __name__ == "__main__":
    unittest.main()
