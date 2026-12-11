import subprocess
import unittest
from unittest.mock import patch

from apps.explorer_api.validation import validate_zone


class ValidationBounds(unittest.TestCase):
    @patch("apps.explorer_api.validation.subprocess.run")
    def test_deadline(self, run):
        run.side_effect = subprocess.TimeoutExpired("validator", 18)
        result = validate_zone("Example.ORG")
        self.assertEqual(result["status"], "indeterminate")
        self.assertEqual(result["qname"], "example.org.")
        self.assertIn("budget", result["reason"])
        self.assertLessEqual(run.call_args.kwargs["timeout"], 18)
        self.assertNotIn("shell", run.call_args.kwargs)

    @patch("apps.explorer_api.validation.subprocess.run")
    def test_admission_before_execution(self, run):
        for name in ("bad\\name", "localhost", "127.0.0.1"):
            with self.assertRaises(ValueError):
                validate_zone(name)
        self.assertEqual(validate_zone("a." * 12)["status"], "indeterminate")
        run.assert_not_called()

    @patch("apps.explorer_api.validation.subprocess.run", side_effect=FileNotFoundError)
    def test_no_fallback_to_system_dns(self, run):
        self.assertEqual(validate_zone("org")["status"], "indeterminate")
        run.assert_called_once()


def _message(name, typ, answer=(), authority=(), rcode=0):
    import dns.message
    import dns.rcode
    import dns.rrset

    msg = dns.message.make_response(dns.message.make_query(name, typ))
    msg.set_rcode(dns.rcode.Rcode(rcode))
    labels = len(name.rstrip(".").split(".")) if name != "." else 0
    for rdata in answer:
        msg.answer.append(dns.rrset.from_text(name, 300, "IN", typ, rdata))
        msg.answer.append(dns.rrset.from_text(
            name, 300, "IN", "RRSIG", f"{typ} 13 {labels} 300 20300101000000 20200101000000 1 {name} AAAA"))
    for owner, rtype, rdata in authority:
        msg.authority.append(dns.rrset.from_text(owner, 300, "IN", rtype, rdata))
    return msg


_SIGNED = {"DNSKEY": "257 3 13 AwEAAQ==", "DS": "1 13 2 " + "ab" * 32, "SOA": "ns. host. 1 2 3 4 5"}
_NSEC3 = ("ck0pojmg874ljref7efn8430qvit8bsm.com.", "NSEC3", "1 1 0 - CK0Q2D6NI4I7EQH8NA30NS61O48UL8G5 NS")


class _Result:
    def __init__(self, msg, secure, bogus):
        self.packet = msg.to_wire()
        self.answer_len = len(self.packet)
        self.secure, self.bogus = secure, bogus


class _Context:
    """Stands in for libunbound: every query is answered from a fixed table."""

    def __init__(self, overrides):
        self.overrides = overrides

    def resolve(self, name, typ, _cls):
        import dns.rdatatype

        text = dns.rdatatype.to_text(typ)
        if (name, text) in self.overrides:
            msg, secure, bogus = self.overrides[name, text]
            return 0, _Result(msg, secure, bogus)
        return 0, _Result(_message(name, text, [_SIGNED[text]]), True, False)


class ChainOfTrust(unittest.TestCase):
    def measure(self, name, **overrides):
        from apps.explorer_api._validator import measure

        result = measure(_Context({tuple(k.split("|")): v for k, v in overrides.items()}), name)
        return result, [(c["zone"], c["kind"], c["verdict"]) for c in result["checks"]]

    def test_signed_chain_is_secure(self):
        result, checks = self.measure("example.com.")
        self.assertEqual(result["status"], "secure")
        self.assertEqual(checks, [
            (".", "trust_anchor", "pass"), ("com.", "ds_match", "pass"), ("com.", "dnskey_rrset", "pass"),
            ("example.com.", "ds_match", "pass"), ("example.com.", "dnskey_rrset", "pass"),
            ("example.com.", "target_rrsig", "pass")])

    def test_opt_out_unsigned_delegation_is_insecure(self):
        result, checks = self.measure(
            "unsigned.com.",
            **{"unsigned.com.|DS": (_message("unsigned.com.", "DS", authority=[_NSEC3]), False, False),
               "unsigned.com.|SOA": (_message("unsigned.com.", "SOA", [_SIGNED["SOA"]]), False, False)})
        self.assertEqual(result["status"], "insecure")
        self.assertIn(("unsigned.com.", "insecure_delegation", "pass"), checks)

    def test_insecure_without_denial_records_is_not_trusted(self):
        result, _ = self.measure(
            "unsigned.com.",
            **{"unsigned.com.|DS": (_message("unsigned.com.", "DS"), False, False),
               "unsigned.com.|SOA": (_message("unsigned.com.", "SOA", [_SIGNED["SOA"]]), False, False)})
        self.assertEqual(result["status"], "indeterminate")

    def test_rejected_dnskey_is_bogus(self):
        result, checks = self.measure(
            "broken.org.", **{"broken.org.|DNSKEY": (_message("broken.org.", "DNSKEY", [_SIGNED["DNSKEY"]]), False, True)})
        self.assertEqual(result["status"], "bogus")
        self.assertEqual(checks[-2:], [("broken.org.", "ds_match", "unknown"), ("broken.org.", "dnskey_rrset", "fail")])

    def test_unauthenticated_nxdomain_is_indeterminate(self):
        result, _ = self.measure(
            "missing.com.", **{"missing.com.|DS": (_message("missing.com.", "DS", authority=[_NSEC3], rcode=3), False, False)})
        self.assertEqual(result["status"], "indeterminate")
        self.assertIn("NXDOMAIN", result["reason"])

    def test_rrsig_attributes_and_validity_window(self):
        result, _ = self.measure("example.com.")
        target = result["checks"][-1]["validator_evidence"]
        sig = target["signatures"][0]
        self.assertEqual({k: sig[k] for k in ("section", "owner", "ttl", "type_covered", "algorithm", "labels",
                                              "original_ttl", "inception", "expiration", "key_tag", "signer",
                                              "signature", "validity")},
                         {"section": "answer", "owner": "example.com.", "ttl": 300, "type_covered": "SOA",
                          "algorithm": 13, "labels": 2, "original_ttl": 300, "inception": "2020-01-01T00:00:00Z",
                          "expiration": "2030-01-01T00:00:00Z", "key_tag": 1, "signer": "example.com.",
                          "signature": "AAAA", "validity": "valid"})
        self.assertEqual(sig["lifetime_seconds"], 315619200)
        self.assertGreater(sig["remaining_seconds"], 0)

    def test_expired_rrsig_is_flagged(self):
        import dns.rrset

        msg = _message("old.com.", "SOA")
        msg.answer.append(dns.rrset.from_text("old.com.", 300, "IN", "SOA", _SIGNED["SOA"]))
        msg.answer.append(dns.rrset.from_text(
            "old.com.", 300, "IN", "RRSIG", "SOA 13 2 300 20200201000000 20200101000000 7 old.com. AAAA"))
        result, _ = self.measure("old.com.", **{"old.com.|SOA": (msg, False, True)})
        sig = result["checks"][-1]["validator_evidence"]["signatures"][0]
        self.assertEqual(sig["validity"], "expired")
        self.assertLess(sig["remaining_seconds"], 0)
