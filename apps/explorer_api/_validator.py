"""Private entrypoint for the distro interpreter; stdout contains only reviewed fields."""

import base64
import hashlib
import secrets
import json
import resource
import sys
import time
from datetime import datetime, timezone
from importlib import import_module
from pathlib import Path

import dns.dnssec
import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype as rt

ANCHOR = Path("/usr/share/dns/root.key")
CONFIG = Path(__file__).with_name("validator.conf")


class Observation:
    def __init__(self, ctx, name: str, typ: rt.RdataType, resolved=None):
        self.owner = dns.name.from_text(name)
        self.typ = typ
        code, result = resolved if resolved is not None else ctx.resolve(name, int(typ), 1)
        self.secure = bool(not code and result.secure and not result.bogus)
        self.bogus = bool(not code and result.bogus)
        self.observed_at = datetime.now(timezone.utc).isoformat()
        self.msg = None
        self.digest = None
        if not code and 0 < result.answer_len <= 65535:
            packet = result.packet
            msg = dns.message.from_wire(packet)
            if (len(msg.question) == 1 and msg.question[0].name == self.owner
                    and msg.question[0].rdtype == typ and msg.question[0].rdclass == 1):
                self.msg = msg
                self.digest = hashlib.sha256(packet).hexdigest()

    def answer(self):
        if not self.msg or self.msg.rcode() != dns.rcode.NOERROR:
            return None
        return next((r for r in self.msg.answer
                     if r.name == self.owner and r.rdtype == self.typ and r.rdclass == 1), None)

    def apex_signature(self):
        if not self.msg:
            return False
        return any(s.signer == self.owner and s.labels == len(self.owner.labels) - 1
                   for rr in self.msg.answer if rr.name == self.owner
                   and rr.rdtype == rt.RRSIG and rr.covers == self.typ for s in rr)

    def denial(self):
        return (self.secure and self.msg and not self.msg.answer
                and self.msg.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN)
                and any(r.rdtype in (rt.NSEC, rt.NSEC3) for r in self.msg.authority))

    def unsigned_delegation(self):
        # With only the root anchor configured, libunbound reports an answer as
        # insecure (rather than bogus) only after proving the DS absence, e.g.
        # through an NSEC3 opt-out span covering an unsigned delegation.
        return bool(not self.secure and not self.bogus and self.msg and not self.msg.answer
                    and self.msg.rcode() == dns.rcode.NOERROR
                    and any(r.rdtype in (rt.NSEC, rt.NSEC3) for r in self.msg.authority))

    def nxdomain(self):
        return bool(self.msg and self.msg.rcode() == dns.rcode.NXDOMAIN)

    def evidence(self):
        """Bounded RRset references, not untrusted text/RDATA or invented peer IPs."""
        if not self.msg:
            return {}
        rrsets = []
        for rr in self.msg.answer + self.msg.authority:
            if rr.rdtype not in (rt.DS, rt.DNSKEY, rt.RRSIG, rt.NSEC, rt.NSEC3, rt.SOA):
                continue
            records = sorted(r.to_digestable() for r in rr)
            fingerprint = hashlib.sha256(b"".join(len(r).to_bytes(2, "big") + r for r in records))
            rrsets.append({"type": rt.to_text(rr.rdtype), "count": len(rr),
                           "owner_sha256": hashlib.sha256(rr.name.to_digestable()).hexdigest(),
                           "rdata_sha256": fingerprint.hexdigest()})
            if len(rrsets) >= 16:
                break
        return {"source": "local_libunbound", "qtype": rt.to_text(self.typ),
                "observed_at": self.observed_at, "packet_sha256": self.digest,
                "rcode": self.msg.rcode(), "rrsets": rrsets, "signatures": self.signatures()}

    def signatures(self):
        """Parsed RRSIG fields and their validity window at the time of observation."""
        if not self.msg:
            return []
        observed = int(datetime.fromisoformat(self.observed_at).timestamp())
        signatures = []
        for section, rrsets in (("answer", self.msg.answer), ("authority", self.msg.authority)):
            for rr in rrsets:
                if rr.rdtype != rt.RRSIG or rr.rdclass != 1:
                    continue
                for sig in rr:
                    if len(signatures) >= 16:
                        return signatures
                    state = ("not_yet_valid" if observed < sig.inception
                             else "expired" if observed > sig.expiration else "valid")
                    signatures.append({
                        "section": section, "owner": rr.name.to_text(), "ttl": rr.ttl,
                        "type_covered": rt.to_text(sig.type_covered), "algorithm": int(sig.algorithm),
                        "labels": sig.labels, "original_ttl": sig.original_ttl,
                        "inception": _iso(sig.inception), "expiration": _iso(sig.expiration),
                        "key_tag": sig.key_tag, "signer": sig.signer.to_text(),
                        "signature": base64.b64encode(sig.signature).decode("ascii"),
                        "validity": state, "lifetime_seconds": sig.expiration - sig.inception,
                        "remaining_seconds": sig.expiration - observed,
                    })
        return signatures


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")


def measure(ctx, name: str) -> dict:
    checks = []

    def check(obs, kind, verdict, reason):
        # Network measurement links, if available, are scoped by the run writer.
        # libunbound does not expose an authoritative endpoint with ub_result.
        checks.append({"zone": obs.owner.to_text(), "kind": kind, "verdict": verdict,
                       "reason": reason, "evidence": [], "validator_evidence": obs.evidence()})

    def finish(status, reason):
        return {"status": status, "reason": reason, "checks": checks}

    def failure(obs, kind):
        if obs.bogus:
            reason = "Libunbound rejected the DNSSEC proof."
            check(obs, kind, "fail", reason)
            return finish("bogus", reason)
        reason = ("The name does not exist (NXDOMAIN) and the denial was not authenticated."
                  if obs.nxdomain() else "Required validated RRset or denial proof was not available.")
        check(obs, kind, "unknown", reason)
        return finish("indeterminate", reason)

    root = Observation(ctx, ".", rt.DNSKEY)
    if not (root.secure and root.answer() and root.apex_signature()):
        return failure(root, "trust_anchor")
    check(root, "trust_anchor", "pass", "Root DNSKEY RRset validated against the packaged anchor.")

    labels = dns.name.from_text(name).labels
    proven_absence = False
    for i in range(len(labels) - 2, -1, -1):
        zone = dns.name.Name(labels[i:]).to_text()
        ds = Observation(ctx, zone, rt.DS)
        if ds.denial():
            check(ds, "authenticated_denial", "pass",
                  "Validator authenticated the absence of DS; this alone does not establish a cut.")
            proven_absence = True
            continue
        if not ds.secure and not ds.bogus and proven_absence:
            break  # Only the target query can now attest an insecure answer.
        if ds.unsigned_delegation():
            check(ds, "insecure_delegation", "pass",
                  "Validator proved the parent holds no DS for this name (unsigned delegation).")
            proven_absence = True
            continue
        if not (ds.secure and ds.answer()):
            return failure(ds, "ds_match")
        key = Observation(ctx, zone, rt.DNSKEY)
        if not (key.secure and key.answer() and key.apex_signature()):
            check(ds, "ds_match", "unknown",
                  "Parent DS RRset authenticated, but no validated DNSKEY RRset matched it.")
            return failure(key, "dnskey_rrset")
        check(ds, "ds_match", "pass", "Authenticated parent DS and validated child DNSKEY RRset.")
        check(key, "dnskey_rrset", "pass", "Libunbound validated the child DNSKEY signature.")
        proven_absence = False

    soa = Observation(ctx, name, rt.SOA)
    if soa.denial():
        reason = "Authenticated negative SOA response; no zone apex was validated."
        check(soa, "authenticated_denial", "pass", reason)
        return finish("indeterminate", reason)
    if soa.secure and soa.answer() and soa.apex_signature():
        reason = "Exact apex SOA signature validated to the root trust anchor."
        check(soa, "target_rrsig", "pass", reason)
        return finish("secure", reason)
    if not soa.bogus and not soa.secure and soa.answer() and proven_absence:
        reason = "Libunbound classified the SOA as insecure below authenticated DS absence."
        check(soa, "target_rrsig", "unknown", reason)
        return finish("insecure", reason)
    return failure(soa, "target_rrsig")


def _rsa_bits(key: bytes) -> int | None:
    if not key:
        return None
    if key[0]:
        exp_len, offset = key[0], 1
    elif len(key) >= 3:
        exp_len, offset = int.from_bytes(key[1:3], "big"), 3
    else:
        return None
    modulus = key[offset + exp_len:]
    return int.from_bytes(modulus, "big").bit_length() if modulus else None


_RSA = {1, 5, 7, 8, 10}


def _matches_ds(owner, ds, dnskeys) -> bool:
    for key in dnskeys:
        if key.algorithm != ds.algorithm or dns.dnssec.key_id(key) != ds.key_tag:
            continue
        try:
            if dns.dnssec.make_ds(owner, key, ds.digest_type).digest == ds.digest:
                return True
        except (dns.exception.DNSException, ValueError, TypeError):
            continue
    return False


def _signers(obs):
    """(algorithm, key tag) of RRSIGs covering the queried type at the owner."""
    if not obs.msg:
        return []
    return sorted({(int(s.algorithm), s.key_tag) for rr in obs.msg.answer
                   if rr.name == obs.owner and rr.rdtype == rt.RRSIG and rr.covers == obs.typ for s in rr})


def drain(ctx, ids: list[int], done: dict, deadline: float) -> None:
    """Process async answers until all arrive or the deadline passes; cancel stragglers."""
    while len(done) < len(ids) and time.monotonic() < deadline:
        if ctx.poll():
            ctx.process()
        else:
            time.sleep(0.01)
    if len(done) < len(ids):
        for async_id in ids:
            ctx.cancel(async_id)


def profile(ctx, name: str, budget: float = 6.0) -> dict:
    """Zone-level DNSSEC facts for health checks, from one parallel batch of validator queries."""
    owner = dns.name.from_text(name)
    probe = f"zz-{secrets.token_hex(6)}.{name}" if name != "." else f"zz-{secrets.token_hex(6)}."
    types = [rt.DNSKEY, rt.SOA, rt.NS, rt.CDS, rt.CDNSKEY, rt.NSEC3PARAM] + ([rt.DS] if name != "." else [])
    batch = [(name, t) for t in types] + [(probe, rt.A)]
    obs = {}

    def done(key, status, result):
        # The result buffer is only valid inside the callback.
        qname, typ = key
        obs[(qname, rt.RdataType(typ))] = Observation(ctx, qname, rt.RdataType(typ), (status, result))

    deadline = time.monotonic() + budget
    ids = [ctx.resolve_async(qname, (qname, int(typ)), done, int(typ), 1)[1] for qname, typ in batch]
    drain(ctx, ids, obs, deadline)
    for qname, typ in batch:
        obs.setdefault((qname, typ), Observation(ctx, qname, typ, (1, None)))
    get = lambda t: obs[(name, t)]  # noqa: E731
    rdata = lambda o: list(o.answer() or [])  # noqa: E731

    keys = rdata(get(rt.DNSKEY))
    dnskeys = [{"flags": k.flags, "protocol": k.protocol, "algorithm": int(k.algorithm),
                "key_tag": dns.dnssec.key_id(k), "sep": bool(k.flags & 1), "revoked": bool(k.flags & 0x80),
                "zone_key": bool(k.flags & 0x100),
                "key_bits": _rsa_bits(k.key) if int(k.algorithm) in _RSA else None} for k in keys][:16]
    ds = [{"key_tag": d.key_tag, "algorithm": int(d.algorithm), "digest_type": d.digest_type,
           "matches_dnskey": _matches_ds(owner, d, keys)} for d in rdata(obs[(name, rt.DS)])][:16] \
        if name != "." else []
    cds = [{"key_tag": d.key_tag, "algorithm": int(d.algorithm), "digest_type": d.digest_type,
            "delete": int(d.algorithm) == 0, "matches_dnskey": int(d.algorithm) != 0 and _matches_ds(owner, d, keys)}
           for d in rdata(get(rt.CDS))][:16]
    key_wire = {k.to_digestable() for k in keys}
    cdnskey = [{"flags": k.flags, "algorithm": int(k.algorithm), "key_tag": dns.dnssec.key_id(k),
                "delete": int(k.algorithm) == 0, "matches_dnskey": k.to_digestable() in key_wire}
               for k in rdata(get(rt.CDNSKEY))][:16]
    nsec3param = [{"algorithm": p.algorithm, "flags": p.flags, "iterations": p.iterations, "salt_length": len(p.salt)}
                  for p in rdata(get(rt.NSEC3PARAM))][:4]
    nx = obs[(probe, rt.A)]
    denial_types = sorted({rt.to_text(r.rdtype) for r in (nx.msg.authority if nx.msg else [])
                           if r.rdtype in (rt.NSEC, rt.NSEC3)})
    nsec3 = [{"iterations": r.iterations, "salt_length": len(r.salt), "opt_out": bool(r.flags & 1)}
             for rr in (nx.msg.authority if nx.msg else []) if rr.rdtype == rt.NSEC3 for r in rr][:1]

    def rrset(t):
        o = get(t)
        return {"present": o.answer() is not None and len(o.answer() or []) > 0, "secure": o.secure,
                "bogus": o.bogus, "signers": [{"algorithm": a, "key_tag": k} for a, k in _signers(o)]}

    return {
        "zone": name, "dnskey": dnskeys, "ds": ds, "cds": cds, "cdnskey": cdnskey, "nsec3param": nsec3param,
        "rrsets": {rt.to_text(t): rrset(t) for t in (rt.DNSKEY, rt.SOA, rt.NS, rt.CDS, rt.CDNSKEY)},
        "denial": {"qname": probe, "rcode": int(nx.msg.rcode()) if nx.msg else None, "secure": nx.secure,
                   "bogus": nx.bogus, "types": denial_types, "nsec3": nsec3[0] if nsec3 else None},
    }


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    unbound = import_module("unbound")
    ctx = unbound.ub_ctx()
    if ctx.config(str(CONFIG)):
        raise RuntimeError("configuration unavailable")
    anchor = ANCHOR.read_bytes()
    keys = [line for line in anchor.decode("ascii").splitlines()
            if line.strip() and not line.startswith(";")]
    if not keys or any(line.split()[:3] != [".", "IN", "DNSKEY"] or ctx.add_ta(line)
                       for line in keys):
        raise RuntimeError("root anchor unavailable")
    started = time.monotonic()
    result = measure(ctx, sys.argv[1])
    try:
        result["profile"] = profile(ctx, sys.argv[1], max(1.0, min(6.0, 15.0 - (time.monotonic() - started))))
    except Exception:  # A profile failure must not discard the chain-of-trust verdict.
        result["profile"] = None
    print(json.dumps({**result, "anchor_version": "sha256:" + hashlib.sha256(anchor).hexdigest(),
                      "validator_version": "libunbound " + unbound.ub_version()}))


if __name__ == "__main__":
    main()
