"""Zonemaster-related zone health checks and score, evaluated from one stored zone snapshot.

This is the single source of truth for the explorer's Tests and Summary tabs and the managed-zones
table. It is a pure function of the zone detail document served by ``/api/v1/zones``; it never sends
queries. Message texts are part of the public output and are covered by golden tests.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Callable

SCORER_VERSION = 1
MISSING: Any = object()

STATUSES = ("pass", "warning", "fail", "inconclusive", "not_tested")
LABELS = {"pass": "Observed pass", "warning": "Warning", "fail": "Failed", "inconclusive": "Inconclusive",
          "not_tested": "Not tested"}
PLANS = {"BASIC": "Basic", "DELEGATION": "Delegation", "CONNECTIVITY": "Connectivity", "CONSISTENCY": "Consistency",
         "NAMESERVER": "Nameserver", "ADDRESS": "Address", "DNSSEC": "DNSSEC"}
GROUPS = list(PLANS.values())
SCORE_FORMULA = "100 × (passes + ½ × warnings) ÷ (passes + warnings + 3 × failures)"
LEGACY = "Not collected in this snapshot; rediscover the zone to run this check."
SAMPLE = "server-check:"
RCODES = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET",
          "NOTAUTH", "NOTZONE"]
ALG = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
       10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448"}
DIGEST = {1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384"}

Add = Callable[..., None]


# --- JavaScript-compatible helpers (texts must match the former browser implementation) ---

def js(v: Any) -> str:
    """String interpolation as in a JS template literal."""
    if v is None or v is MISSING:
        return "null" if v is None else "undefined"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        return str(int(v)) if v.is_integer() else repr(v)
    if isinstance(v, list):
        return jjoin(v, ",")
    return str(v)


def jjoin(values, sep: str = ",") -> str:
    return sep.join("" if v is None else js(v) for v in values)


def jround(x: float) -> int:
    return math.floor(x + 0.5)


def truthy(v: Any) -> bool:
    if v is None or v is MISSING or v is False:
        return False
    if isinstance(v, (int, float)):
        return v == v and v != 0
    if isinstance(v, str):
        return v != ""
    return True


def uniq(values) -> list:
    return list(dict.fromkeys(values))


def _collation_rank(ch: str) -> tuple:
    # Primary-strength ICU root collation for the characters found in addresses and names.
    punct = "_-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$"
    if ch in punct:
        return (1, punct.index(ch))
    if ch.isdigit():
        return (2, ord(ch))
    if ch.isalpha():
        return (3, ch.lower())
    return (0, ord(ch))


def locale_key(s: str) -> tuple:
    return (tuple(_collation_rank(c) for c in s), s)


def name_key(name: str) -> str:
    name = name.strip()
    return (name[:-1] if name.endswith(".") else name).lower()


def same_name(a: Any, b: Any) -> bool:
    return isinstance(a, str) and isinstance(b, str) and name_key(a) == name_key(b)


def canon(name: str) -> str:
    key = name_key(name)
    return f"{key}." if key else "."


def is_below(name: str, zone: str) -> bool:
    return canon(name) != "." if canon(zone) == "." else name_key(name).endswith("." + name_key(zone))


def rcode_text(rcode: Any) -> str | None:
    if rcode is None:
        return None
    return RCODES[rcode] if isinstance(rcode, int) and 0 <= rcode < len(RCODES) else f"RCODE {js(rcode)}"


def alg(n: Any) -> str:
    return f"{js(n)} ({ALG.get(n, 'unassigned')})"


def stats(values: list[float]) -> dict | None:
    if not values:
        return None
    s = sorted(values)
    mid = len(s) >> 1
    median = s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) / 2
    return {"min": s[0], "median": median, "max": s[-1], "count": len(s)}


def _flag(flags: Any, bit: int) -> bool:
    return flags is not None and (flags & bit) != 0


def _soa_parts(value: str) -> list[str]:
    value = value.strip()
    return re.split(r"\s+", value) if value else [""]


def _serial(value: str) -> str | None:
    parts = _soa_parts(value)
    return parts[2] if len(parts) > 2 else None


# --- Nameserver report (subset of the browser zone report used by checks and facts) ---

def _family(ip: str) -> str:
    return "IPv6" if ":" in ip else "IPv4"


def samples_for(data: dict, host: str) -> list[dict]:
    return [a for a in data.get("attempts") or [] if a["branch"].startswith(SAMPLE)
            and same_name(a["branch"][len(SAMPLE):], host)]


def server_addresses(data: dict, host: str) -> list[dict]:
    records = data["result"]["records"]
    addresses: dict[str, dict] = {}

    def address(ip: str, source: str) -> dict:
        a = addresses.get(ip) or {"ip": ip, "family": _family(ip), "sources": [], "samples": []}
        if source not in a["sources"]:
            a["sources"].append(source)
        addresses[ip] = a
        return a

    for r in records:
        if not same_name(r["owner"], host) or r["rrtype"] not in ("A", "AAAA"):
            continue
        if r["role"] == "glue":
            address(r["value"], f"glue from {r.get('parent_zone') or 'parent'}")
        elif r["role"] == "resolved":
            address(r["value"], "resolved")
    for s in samples_for(data, host):
        (addresses.get(s["endpoint"]) or address(s["endpoint"], "sampled"))["samples"].append(s)
    listed = sorted(addresses.values(), key=lambda a: (locale_key(a["family"]), locale_key(a["ip"])))
    for a in listed:
        a["final"] = next((s for s in a["samples"] if s["transport"] == "tcp"),
                          a["samples"][-1] if a["samples"] else None)
    return listed


def zone_report(data: dict, zone: str) -> dict:
    records = data["result"]["records"]
    hosts = sorted(uniq(canon(r["value"]) for r in records
                        if same_name(r["zone"], zone) and r["role"] in ("parent_ns", "child_ns")))
    servers = [{"host": h, "addresses": server_addresses(data, h)} for h in hosts]
    timing = stats([x.get("duration_ms") or 0 for s in servers for a in s["addresses"] for x in a["samples"]
                    if x["outcome"] == "response"])
    return {"hosts": hosts, "servers": servers, "timing": timing}


# --- Score ---

def health_score(checks: list[dict], critical: bool = False) -> dict:
    n = {s: sum(1 for c in checks if c["status"] == s) for s in STATUSES}
    p, w, f = n["pass"], n["warning"], n["fail"]
    conclusive = p + w + f
    applicable = conclusive + n["inconclusive"]
    score = jround(100 * (p + w / 2) / (p + w + 3 * f)) if conclusive else None
    # A bogus DNSSEC chain makes the zone unresolvable for validating resolvers, whatever else passes.
    if score is not None and critical:
        score = min(score, 40)
    if score is None:
        grade, level = "Not enough evidence", "unknown"
    elif not f and not critical and score >= 90:
        grade, level = "Healthy", "good"
    elif score >= 75 and not critical:
        grade, level = "Minor issues", "fair"
    elif score >= 50 and not critical:
        grade, level = "Degraded", "poor"
    else:
        grade, level = "Unhealthy", "bad"
    return {"score": score, "grade": grade, "level": level, "pass": p, "warning": w, "fail": f,
            "inconclusive": n["inconclusive"], "notTested": n["not_tested"],
            "coverage": jround(100 * conclusive / applicable) if applicable else None}


def _order(check_id: str) -> int:
    prefix = re.sub(r"\d+$", "", check_id)
    return list(PLANS).index(prefix) * 100 + int(re.search(r"\d+$", check_id).group())  # type: ignore[union-attr]


# --- Zone checks ---

def zone_health(data: dict) -> dict:
    """Evidence-only checks: an observed pass is never a full Zonemaster-suite pass."""
    zone = data["snapshot"]["entity"]["name"]
    report = zone_report(data, zone)
    result = data["result"]
    checks: list[dict] = []
    records = [r for r in result["records"] if same_name(r["zone"], zone)]
    scope_complete = result.get("scope_complete")
    dnssec = data["dnssec"]

    def complete(r: dict) -> bool:
        key = json.dumps([r.get("role"), r.get("zone"), r.get("parent_zone"), r.get("endpoint")],
                         separators=(",", ":"), ensure_ascii=False)
        return scope_complete is not None and key in scope_complete

    def refs(rs):
        return [f"{r['endpoint']} · {r['rrtype']} {r['value']} · measurement {js(r.get('measurement_id', MISSING))}"
                for r in rs]

    # A later check with the same id (direct conformance evidence) supersedes an earlier sample-based one.
    def add(check_id: str, title: str, status: str, reason: str, evidence: list[str] | None = None) -> None:
        check = {"id": check_id, "title": title, "group": PLANS[re.sub(r"\d+$", "", check_id)], "status": status,
                 "reason": reason, "evidence": uniq(evidence or [])}
        at = next((i for i, c in enumerate(checks) if c["id"] == check_id), -1)
        if at >= 0:
            checks[at] = check
        else:
            checks.append(check)

    def ns_sets(role: str) -> list[list[dict]]:
        sets: dict[str, list[dict]] = {}
        for r in records:
            if r["role"] == role and r["rrtype"] == "NS" and complete(r):
                sets.setdefault(r["endpoint"], []).append(r)
        return list(sets.values())

    parent, child = ns_sets("parent_ns"), ns_sets("child_ns")
    soa = [r for r in records if r["role"] == "soa" and r["rrtype"] == "SOA" and same_name(r["owner"], zone)]
    same_target = same_name(result.get("target"), zone)
    established = bool(soa) or bool(child)
    add("BASIC01", "Zone apex established", "pass" if established else
        "fail" if same_target and (data.get("apex") or "") in ("nxdomain", "below_apex") else "inconclusive",
        "Authoritative apex evidence was retained. This does not verify every parent server." if established else
        "No authoritative apex evidence was retained; consult the snapshot reason for negative or incomplete discovery.",
        refs(soa + [r for s in child for r in s]))

    samples = [a for host in report["hosts"] for a in samples_for(data, host)
               if same_name(a["qname"], zone) and a["qtype"] == "SOA"]
    endpoints = uniq(a["ip"] for s in report["servers"] for a in s["addresses"])

    def final(ip: str):
        at = [a for a in samples if a["endpoint"] == ip]
        tcp = [a for a in at if a["transport"] == "tcp"]
        return tcp[-1] if tcp else at[-1] if at else None

    finals = [final(ip) for ip in endpoints]

    def authoritative(a) -> bool:
        return (a is not None and a["outcome"] == "response" and a.get("rcode") == 0 and a.get("flags") is not None
                and _flag(a["flags"], 0x0400) and not _flag(a["flags"], 0x0200)
                and any(r["endpoint"] == a["endpoint"] for r in soa))

    def sample_refs(attempts):
        return [f"{a['endpoint']} · {a['transport']} {a['outcome']} · RCODE "
                f"{'unknown' if a.get('rcode') is None else js(a['rcode'])} · measurement "
                f"{'unavailable' if a.get('measurement_id') is None else a['measurement_id']}" for a in attempts]

    def nonauth(a) -> bool:
        return ((a.get("flags") is not None and not _flag(a["flags"], 0x0400))
                or (a.get("rcode") is not None and a["rcode"] != 0))

    working = sum(1 for a in finals if authoritative(a))
    full_samples = bool(endpoints) and all(a is not None and (a["outcome"] != "response" or nonauth(a)) for a in finals)
    add("BASIC02", "Working nameserver (SOA samples)", "pass" if working else "fail" if full_samples else "inconclusive",
        f"{working} observed endpoint(s) returned a valid authoritative apex SOA from this worker location." if working
        else "No observed endpoint returned a valid authoritative apex SOA." if full_samples
        else "Missing addresses or direct samples prevent a conclusion.", sample_refs(samples))

    sets = child if zone == "." else parent + child
    counts = [len(uniq(canon(r["value"]) for r in s)) for s in sets]
    add("DELEGATION01", "Minimum NS count (names only)", "fail" if any(n < 2 for n in counts) else
        "pass" if counts and child and (zone == "." or parent) else "inconclusive",
        f"Complete observed NS sets contain {jjoin(counts, ', ')} names; at least two are expected. "
        "Per-family redundancy is not fully evaluated." if counts else
        "No complete NS RRset scope is available; absent records are not evidence of too few nameservers.",
        refs([r for s in sets for r in s]))

    lame = [a for a in finals if a is not None and a["outcome"] == "response" and nonauth(a)]
    # Direct conformance SOA probes cover addresses the trace did not sample (e.g. IPv6).
    conformance = data.get("conformance", MISSING)
    probes = ((conformance or {}).get("endpoints") or []) if same_target and conformance is not MISSING else []

    def probe_soa(ip: str):
        e = next((e for e in probes if e["endpoint"] == ip), None)
        return e["tests"].get("soa_udp") if e else None

    probe_lame = [ip for ip in endpoints if (r := probe_soa(ip)) is not None and r["outcome"] == "response"
                  and (not truthy(r.get("aa")) or r.get("rcode") != 0)]
    unroutable_ips = [ip for ip in endpoints if (r := probe_soa(ip)) is not None and r["outcome"] == "no_route"
                      and not any(a["endpoint"] == ip for a in samples)]
    judged = [ip for ip in endpoints if ip not in unroutable_ips]

    def covered(ip: str) -> bool:
        if authoritative(final(ip)):
            return True
        r = probe_soa(ip)
        return (r is not None and r["outcome"] == "response" and r.get("aa") is True and r.get("rcode") == 0
                and any(x["type"] == "SOA" for x in r.get("answer") or []))

    all_authoritative = bool(judged) and all(covered(ip) for ip in judged)
    if lame or probe_lame:
        affected = f" ({', '.join(probe_lame)})" if probe_lame else ""
        text = f"A direct SOA response lacked AA or returned a non-NOERROR RCODE{affected}."
    elif all_authoritative:
        text = f"Every {'reachable ' if unroutable_ips else ''}observed address returned an authoritative apex SOA."
    else:
        text = ("Not every observed address has conclusive authoritative SOA evidence; "
                "timeouts cannot prove a server is lame.")
    if unroutable_ips:
        text += (f" Not evaluated: {len(unroutable_ips)} address(es) unreachable from the probe host (no route): "
                 f"{', '.join(unroutable_ips)}.")
    extra = []
    for e in probes:
        if any(a["endpoint"] == e["endpoint"] for a in samples):
            continue
        r = e["tests"].get("soa_udp")
        extra.append(f"{e['endpoint']} · conformance soa_udp {r['outcome'] if r else 'not sent'}"
                     f"{' · AA' if r and truthy(r.get('aa')) else ''}")
    add("DELEGATION04", "Authority at observed addresses",
        "fail" if lame or probe_lame else "pass" if all_authoritative else "inconclusive", text,
        sample_refs(samples) + extra)
    add("DELEGATION06", "Apex SOA exists", "pass" if soa else "inconclusive",
        "An authoritative SOA with the exact zone owner was retained." if soa else
        "No authoritative apex SOA was retained.", refs(soa))
    missing = [h for h in uniq(canon(r["value"]) for s in parent for r in s)
               if any(not any(same_name(r["value"], h) for r in s) for s in child)]
    add("DELEGATION07", "Parent NS names present in child", "not_tested" if zone == "." else
        "inconclusive" if not parent or not child else "fail" if missing else "pass",
        "The root has no parent delegation." if zone == "." else
        "Complete parent and child NS scopes are both required." if not parent or not child else
        f"Parent-listed names missing from a complete child set: {', '.join(missing)}." if missing else
        "Every parent-listed name appears in each complete observed child NS set; additional child names are allowed.",
        refs([r for s in parent for r in s] + [r for s in child for r in s]))

    for check_id, transport in (("CONNECTIVITY01", "udp"), ("CONNECTIVITY02", "tcp")):
        tested = [a for a in samples if a["transport"] == transport]
        failed = [a for a in tested if a["outcome"] != "response"]
        full = bool(endpoints) and all(any(a["endpoint"] == ip and a["outcome"] == "response" for a in tested)
                                       for ip in endpoints)
        t = transport.upper()
        add(check_id, f"{t} DNS response (SOA samples)", "not_tested" if not tested else
            "fail" if failed else "pass" if full else "inconclusive",
            f"No direct {t} SOA samples were retained." if not tested else
            f"{len(failed)} direct {t} attempt(s) did not receive a DNS response." if failed else
            f"{len(uniq(a['endpoint'] for a in tested))} of {len(endpoints)} observed addresses replied. "
            "TCP is only sampled on fallback; this is not the full NS/SOA conformance test.", sample_refs(tested))

    fields = [("CONSISTENCY01", "SOA serial consistency", [2]), ("CONSISTENCY02", "SOA RNAME consistency", [1]),
              ("CONSISTENCY03", "SOA timer consistency", [3, 4, 5, 6]),
              ("CONSISTENCY06", "SOA MNAME consistency", [0])]
    parsed = [_soa_parts(r["value"]) for r in soa]
    valid_soa = all(len(parts) == 7 and all(re.fullmatch(r"[0-9]+", p) and int(p) <= 4294967295 for p in parts[2:])
                    for parts in parsed)
    for check_id, title, indices in fields:
        comparable = len(uniq(r["endpoint"] for r in soa)) >= 2 and valid_soa
        values = uniq(" ".join(canon(parts[i]) if i < 2 else str(int(parts[i])) for i in indices)
                      for parts in parsed) if valid_soa else []
        add(check_id, title, "inconclusive" if not comparable else "warning" if len(values) > 1 else "pass",
            "SOA evidence could not be parsed; no consistency verdict is possible." if not valid_soa else
            "At least two distinct responding endpoints are needed to compare SOA values." if not comparable else
            f"{'Different' if len(values) > 1 else 'Matching'} values at the sampled endpoints: {' / '.join(values)}. "
            "Unqueried servers are not covered.", refs(soa))
    child_sets = ["; ".join(sorted(uniq(f"{canon(r['owner'])} {canon(r['value'])} TTL={js(r.get('ttl', MISSING))}"
                                        for r in s))) for s in child]
    add("CONSISTENCY04", "Child NS RRset consistency", "inconclusive" if len(child) < 2 else
        "warning" if len(set(child_sets)) > 1 else "pass",
        "Complete child NS sets from at least two distinct endpoints are required." if len(child) < 2 else
        "Compared owner, NS names and TTL across complete observed child sets; unqueried servers are not covered.",
        refs([r for s in child for r in s]))

    edns = [a for a in finals if a is not None and authoritative(a) and a.get("edns_version") is not None]
    add("NAMESERVER02", "EDNS version in SOA responses", "warning" if any(a["edns_version"] != 0 for a in edns) else
        "pass" if endpoints and len(edns) == len(endpoints) else "inconclusive",
        "An authoritative sample reported an EDNS version other than zero." if any(a["edns_version"] != 0 for a in edns)
        else f"{len(edns)} of {len(endpoints)} observed addresses reported EDNS metadata. "
             "The prescribed 512-byte and no-EDNS control queries are not sent.",
        [f"{a['endpoint']} · EDNS {js(a['edns_version'])} · measurement "
         f"{'unavailable' if a.get('measurement_id') is None else a['measurement_id']}" for a in edns])

    for check_id, title, kind in (("DNSSEC02", "DS matches a validated DNSKEY", "ds_match"),
                                  ("DNSSEC08", "DNSKEY RRset signature", "trust_anchor" if zone == "." else "dnskey_rrset"),
                                  ("DNSSEC09", "Apex SOA signature", "target_rrsig")):
        matching = [c for c in dnssec.get("checks") or [] if same_name(c["zone"], zone) and c["kind"] == kind] \
            if same_target else []
        status = ("fail" if any(c["verdict"] == "fail" for c in matching) else
                  "pass" if matching and all(c["verdict"] == "pass" for c in matching) else
                  "not_tested" if not same_target or dnssec["status"] == "not_validated" or
                  (zone == "." and check_id == "DNSSEC02") else "inconclusive")
        add(check_id, title, status, " ".join(c["reason"] for c in matching) if matching else
            "The root uses a trust anchor, not a parent DS." if zone == "." and check_id == "DNSSEC02" else
            f"No matching target-zone validator check. {dnssec.get('reason')}",
            [f"{c['zone']} · {c['kind']} {c['verdict']} · response digest "
             f"{((c.get('validator_evidence') or {}).get('packet_sha256')) or 'unavailable'}" for c in matching])

    if conformance is not MISSING:
        conformance_checks(data, zone, add)
    else:
        for check_id in ("CONNECTIVITY01", "CONNECTIVITY02", "NAMESERVER02"):
            next(c for c in checks if c["id"] == check_id)["reason"] += " Rediscover to run the full conformance probes."

        def add_new(check_id, title, status, reason, evidence=None):
            if not any(c["id"] == check_id for c in checks):
                add(check_id, title, status, reason, evidence)
        conformance_checks(data, zone, add_new)
    dnssec_checks(data, zone, add)
    checks.sort(key=lambda c: _order(c["id"]))
    counts = {s: sum(1 for c in checks if c["status"] == s) for s in STATUSES}
    bogus = same_target and dnssec["status"] == "bogus"
    severity = "fail" if counts["fail"] or bogus else "warning" if counts["warning"] else "neutral"
    headline = ("Zone health issues detected" if severity == "fail" else
                "Zone health warnings detected" if severity == "warning" else
                "No issues in evaluated checks" if counts["pass"] else "Insufficient evidence")
    groups = []
    for group in GROUPS:
        g = {"group": group, **health_score([c for c in checks if c["group"] == group])}
        if g["pass"] + g["warning"] + g["fail"] + g["inconclusive"] + g["notTested"] > 0:
            groups.append(g)
    return {"checks": checks, "counts": counts, "headline": headline, "severity": severity,
            "score": health_score(checks, bogus), "groups": groups, "bogus": bogus,
            "endpoints": len(endpoints), "sampled": len(uniq(a["endpoint"] for a in samples))}


# --- Conformance probes ---

def _describe(r) -> str:
    if not r:
        return "not sent"
    if r["outcome"] != "response":
        return r["outcome"].replace("_", " ")
    flags = " ".join(f for f, on in (("AA", r.get("aa")), ("TC", r.get("tc")), ("RA", r.get("ra"))) if truthy(on))
    ev = r.get("edns_version")
    z = r.get("edns_z")
    edns = "no OPT" if ev is None else f"EDNS {js(ev)}" + (f" Z=0x{int(z):x}" if truthy(z) else "")
    duration = f" · {js(r['duration_ms'])} ms" if r.get("duration_ms") is not None else ""
    return f"{rcode_text(r.get('rcode')) or '?'}{' ' + flags if flags else ''} · {edns}{duration}"


def _worst(statuses: list[str]) -> str:
    if not statuses:
        return "inconclusive"
    if "fail" in statuses:
        return "fail"
    if "warning" in statuses:
        return "warning"
    return "pass" if all(s == "pass" for s in statuses) else "inconclusive"


def _unroutable(eps: list[dict]) -> str:
    if not eps:
        return ""
    fams = "/".join(uniq("IPv6" if e["family"] == "v6" else "IPv4" for e in eps))
    return (f" Not evaluated: {len(eps)} address{'' if len(eps) == 1 else 'es'} unreachable from the probe host "
            f"(no {fams} route): {', '.join(e['endpoint'] for e in eps)}.")


def _per_endpoint(add: Add, c: dict, check_id: str, title: str, test: str,
                  judge: Callable[[dict, dict], str], explain: dict[str, str]) -> None:
    """Conformance-style per-endpoint verdicts; a timeout is inconclusive unless the server answered the control query."""
    rows = []
    for e in c["endpoints"]:
        r = e["tests"].get(test)
        control = (e["tests"].get("soa_udp") or {}).get("outcome") == "response"
        status = ("inconclusive" if not r else judge(r, e) if r["outcome"] == "response" else
                  "fail" if r["outcome"] == "unexpected_source" else
                  "fail" if control and explain.get("dropped") else "inconclusive")
        rows.append({"e": e, "r": r, "status": status})
    # Addresses the probe host cannot route to (e.g. IPv6 without IPv6 connectivity) are left out of the verdict.
    judged = [x for x in rows if (x["r"] or {}).get("outcome") != "no_route"]
    status = _worst([x["status"] for x in judged])
    capped = (f" Only {len(c['endpoints'])} of {js(c['endpoint_count'])} addresses were probed."
              if c.get("endpoint_count", 0) > len(c["endpoints"]) else "")
    failing = [x["e"]["endpoint"] for x in judged if x["status"] == status and status != "pass"]
    if status == "pass":
        text = explain["pass"]
    elif status == "inconclusive":
        text = "Some endpoints did not give a conclusive answer." if judged else \
            "No probed address was reachable from the probe host."
    else:
        text = f"{explain.get(status) or explain.get('fail') or 'Non-conforming response.'} Affected: {', '.join(failing)}."
    add(check_id, title, status, text + _unroutable([x["e"] for x in rows if x not in judged]) + capped,
        [f"{x['e']['endpoint']} ({', '.join(x['e']['hosts'])}) · {test} · {_describe(x['r'])}" for x in rows])


def _js_number(s: str) -> float:
    s = s.strip()
    if s == "":
        return 0.0
    try:
        return float(int(s, 10)) if re.fullmatch(r"[+-]?[0-9]+", s) else float(s)
    except ValueError:
        return math.nan


def _parse_hex(s: str) -> float:
    m = re.match(r"\s*([0-9a-fA-F]+)", s)
    return float(int(m.group(1), 16)) if m else math.nan


def _bits(x: float) -> int:
    return 0 if x != x else int(x)


def is_public(ip: str) -> bool:
    if ":" in ip:
        head = ip.lower().split(":")
        first = _parse_hex(head[0] or "0")
        second = head[1] if len(head) > 1 else None
        if (_bits(first) & 0xE000) != 0x2000:
            return False
        if first == 0x2001 and (_parse_hex(second or "0") < 0x200 or second == "db8"):
            return False
        if first == 0x2002 or (first == 0x3FFF and _parse_hex(second or "0") < 0x1000):
            return False
        return True
    parts = [_js_number(p) for p in ip.split(".")] + [math.nan] * 3
    a, b, c = parts[:3]
    return not (a == 0 or a == 10 or a == 127 or a >= 224 or (a == 100 and 64 <= b < 128) or (a == 169 and b == 254)
                or (a == 172 and 16 <= b < 32) or (a == 192 and b == 168) or (a == 192 and b == 0 and c in (0, 2))
                or (a == 192 and b == 88 and c == 99) or (a == 198 and b in (18, 19)) or (a == 198 and b == 51 and c == 100)
                or (a == 203 and b == 0 and c == 113))


CONFORMANCE_IDS = [
    ("CONNECTIVITY01", "UDP SOA and NS at every address"), ("CONNECTIVITY02", "TCP SOA and NS at every address"),
    ("CONNECTIVITY03", "AS diversity"), ("CONNECTIVITY04", "IP prefix diversity"),
    ("ADDRESS01", "Nameserver addresses are globally routable"), ("ADDRESS02", "Reverse DNS exists"),
    ("ADDRESS03", "Reverse DNS matches the NS name"), ("DELEGATION02", "Distinct nameserver addresses"),
    ("DELEGATION03", "Referral fits without truncation"), ("DELEGATION05", "NS names are not aliases"),
    ("CONSISTENCY05", "Glue agrees with authoritative addresses"), ("NAMESERVER01", "Authoritative server is not a recursor"),
    ("NAMESERVER02", "EDNS0 support"), ("NAMESERVER03", "AXFR not offered to everyone"),
    ("NAMESERVER04", "Response source address"), ("NAMESERVER05", "AAAA query behavior"),
    ("NAMESERVER06", "NS names resolve"), ("NAMESERVER07", "No upward referral"),
    ("NAMESERVER08", "Case-insensitive QNAME lookup"), ("NAMESERVER09", "QNAME case preservation"),
    ("NAMESERVER10", "Undefined EDNS version"), ("NAMESERVER11", "Unknown EDNS option"),
    ("NAMESERVER12", "Unknown EDNS flags"), ("NAMESERVER13", "Truncated EDNS response keeps OPT"),
    ("NAMESERVER15", "Software-version disclosure"),
]


def conformance_checks(data: dict, zone: str, add: Add) -> None:
    ids = CONFORMANCE_IDS
    title = dict(ids)
    c = data.get("conformance", MISSING)
    if not same_name(data["result"].get("target"), zone):
        for i, t in ids:
            add(i, t, "not_tested", "Conformance probes only run for the discovered target zone.")
        return
    if c is MISSING:
        for i, t in ids:
            add(i, t, "not_tested", LEGACY)
        return
    if not c or not c["endpoints"]:
        for i, t in ids:
            add(i, t, "inconclusive", "No public nameserver address was available to probe." if c else
                "The conformance probes did not complete in this run.")
        return
    root = zone == "."
    eps = c["endpoints"]

    def responded(r) -> bool:
        return bool(r) and r["outcome"] == "response"

    for check_id, transport in (("CONNECTIVITY01", "udp"), ("CONNECTIVITY02", "tcp")):
        rows = [{"e": e, "soa": e["tests"].get(f"soa_{transport}"), "ns": e["tests"].get(f"ns_{transport}")} for e in eps]
        local = [x for x in rows if not responded(x["soa"]) and not responded(x["ns"])
                 and ((x["soa"] or {}).get("outcome") == "no_route" or (x["ns"] or {}).get("outcome") == "no_route")]
        bad = [x for x in rows if x not in local and (not responded(x["soa"]) or not responded(x["ns"]))]
        t = transport.upper()
        reached = len(rows) - len(local)
        add(check_id, title[check_id], "fail" if bad else "pass" if reached else "inconclusive",
            (f"No {t} response to SOA or NS from {', '.join(x['e']['endpoint'] for x in bad)}." if bad else
             f"All {reached} reachable probed addresses answered SOA and NS over {t}." if reached else
             "No probed address was reachable from the probe host.") + _unroutable([x["e"] for x in local]),
            [f"{x['e']['endpoint']} · SOA {_describe(x['soa'])} · NS {_describe(x['ns'])}" for x in rows])

    lookups = c.get("lookups")
    asn = (lookups or {}).get("asn") or {}
    known = [e for e in eps if (asn.get(e["endpoint"]) or {}).get("asns")]

    def diversity(check_id: str, label: str, key: Callable[[str], list[str]]) -> None:
        families = []
        for f in ("v4", "v6"):
            fe = [e for e in eps if e["family"] == f]
            if fe:
                families.append({"f": f, "values": uniq(v for e in fe for v in key(e["endpoint"])),
                                 "full": all(key(e["endpoint"]) for e in fe)})
        missing = len(eps) - len(known)
        # Shared AS/prefix is only proven when every address of that family has data.
        single = [x for x in families if x["full"] and len(x["values"]) == 1]
        add(check_id, title[check_id], "inconclusive" if not known else "warning" if single else
            "inconclusive" if missing else "pass",
            f"No {label} data was returned by the IP-to-ASN service ({(lookups or {}).get('status') or 'not run'})."
            if not known else
            f"All {' and '.join('IP' + x['f'] for x in single)} nameserver addresses share one {label}: "
            f"{', '.join(''.join(x['values']) for x in single)}." if single else
            f"{missing} address(es) lacked {label} data; diversity cannot be confirmed." if missing else
            "; ".join(f"IP{x['f']}: {len(x['values'])} distinct {label}s" for x in families) + ".",
            [f"{e['endpoint']} · AS{jjoin((asn.get(e['endpoint']) or {}).get('asns') or [], ', AS') or ' unknown'} · "
             f"{(asn.get(e['endpoint']) or {}).get('prefix') or 'prefix unknown'}" for e in eps])

    diversity("CONNECTIVITY03", "origin AS", lambda ip: [js(a) for a in (asn.get(ip) or {}).get("asns") or []])
    diversity("CONNECTIVITY04", "announced prefix",
              lambda ip: [asn[ip]["prefix"]] if (asn.get(ip) or {}).get("prefix") else [])

    records = data["result"]["records"]
    ns_hosts = {canon(r["value"]) for r in records if same_name(r["zone"], zone) and r["role"] in ("parent_ns", "child_ns")}
    address_records = [r for r in records if r["role"] in ("glue", "resolved") and r["rrtype"] in ("A", "AAAA")
                       and canon(r["owner"]) in ns_hosts]
    looked = list(((lookups or {}).get("hosts") or {}).items())
    all_addresses = uniq([r["value"] for r in address_records] + [ip for _, h in looked for ip in h["A"] + h["AAAA"]])
    reserved = [ip for ip in all_addresses if not is_public(ip)]
    add("ADDRESS01", "Nameserver addresses are globally routable", "fail" if reserved else
        "pass" if all_addresses else "inconclusive",
        f"Private, reserved or documentation addresses are published for nameservers: {', '.join(reserved)}." if reserved
        else f"All {len(all_addresses)} nameserver addresses are in globally routable unicast space "
             "(IANA special-purpose registries).", all_addresses)

    ptr = (lookups or {}).get("ptr") or {}
    ptr_rows = [{"e": e, "p": ptr.get(e["endpoint"])} for e in eps]
    unanswered = [x for x in ptr_rows if (x["p"] or {}).get("rcode") is None]
    missing_ptr = [x for x in ptr_rows if (x["p"] or {}).get("rcode") is not None and not x["p"]["names"]]
    add("ADDRESS02", "Reverse DNS exists", "warning" if missing_ptr else "inconclusive" if unanswered else "pass",
        f"No PTR record for {', '.join(x['e']['endpoint'] for x in missing_ptr)}." if missing_ptr else
        f"The reverse lookup did not complete for {', '.join(x['e']['endpoint'] for x in unanswered)}." if unanswered
        else "Every probed nameserver address has a PTR record.",
        [f"{x['e']['endpoint']} · PTR "
         f"{', '.join((x['p'] or {}).get('names') or []) or (rcode_text(x['p']['rcode']) if (x['p'] or {}).get('rcode') is not None else 'no answer')}"
         for x in ptr_rows])
    mismatch = [x for x in ptr_rows if (x["p"] or {}).get("names")
                and not any(same_name(n, h) for h in x["e"]["hosts"] for n in x["p"]["names"])]
    all_ptr = all((x["p"] or {}).get("names") for x in ptr_rows)
    add("ADDRESS03", "Reverse DNS matches the NS name", "warning" if mismatch else "pass" if all_ptr else "inconclusive",
        f"PTR names do not match the nameserver name for {', '.join(x['e']['endpoint'] for x in mismatch)}." if mismatch
        else "Every PTR record names a nameserver that uses the address." if all_ptr
        else "Not every address has a PTR record to compare.",
        [f"{x['e']['endpoint']} · NS {', '.join(x['e']['hosts'])} · PTR {', '.join((x['p'] or {}).get('names') or []) or 'none'}"
         for x in ptr_rows])

    shared = [e for e in eps if len(e["hosts"]) > 1]
    add("DELEGATION02", "Distinct nameserver addresses", "fail" if shared else "pass",
        f"Different NS names share an address: {'; '.join(e['endpoint'] + ' (' + ', '.join(e['hosts']) + ')' for e in shared)}."
        if shared else f"{len(eps)} probed addresses each belong to exactly one NS name.",
        [f"{e['endpoint']} · {', '.join(e['hosts'])}" for e in eps])

    referrals = c.get("parent_referrals") or []
    truncated = [r for r in referrals if truthy(r.get("tc"))]
    answered = [r for r in referrals if responded(r)]
    add("DELEGATION03", "Referral fits without truncation", "not_tested" if root else "fail" if truncated else
        "pass" if answered else "inconclusive",
        "The root has no parent referral." if root else
        f"The parent referral was truncated without EDNS at {', '.join(r['endpoint'] for r in truncated)}." if truncated
        else f"{len(answered)} parent server(s) returned the referral in a single 512-byte UDP response." if answered
        else "No parent server answered the plain-DNS referral query.",
        [f"{r['endpoint']} · NS {zone} without EDNS · {_describe(r)}"
         f"{' · ' + js(r['size']) + ' bytes' if r.get('size') is not None else ''}" for r in referrals])

    aliases = [(n, h) for n, h in looked if truthy(h.get("cname"))]
    unresolved = [(n, h) for n, h in looked if h["rcode"].get("A") is not None and h["rcode"].get("AAAA") is not None
                  and not h["A"] and not h["AAAA"]]
    pending = [(n, h) for n, h in looked if h["rcode"].get("A") is None or h["rcode"].get("AAAA") is None]
    no_lookups = not lookups or not looked
    status_text = (lookups or {}).get("status") or "not run"
    add("DELEGATION05", "NS names are not aliases", "fail" if aliases else "inconclusive" if no_lookups else "pass",
        "NS names resolve through CNAME: " + ", ".join(f"{n} → {h['cname']}" for n, h in aliases) + "."
        if aliases else f"NS names were not resolved ({status_text})." if no_lookups
        else f"None of {len(looked)} NS names is a CNAME.",
        [f"{n} · {'CNAME ' + h['cname'] if truthy(h.get('cname')) else 'no CNAME'}" for n, h in looked])
    add("NAMESERVER06", "NS names resolve", "fail" if unresolved else "inconclusive" if no_lookups or pending else "pass",
        f"NS names without any A or AAAA record: {', '.join(n for n, _ in unresolved)}." if unresolved else
        f"NS names were not resolved ({status_text})." if no_lookups else
        f"Resolution did not complete for {', '.join(n for n, _ in pending)}." if pending else
        f"All {len(looked)} NS names resolve to at least one address.",
        [f"{n} · A {', '.join(h['A']) or 'none'} · AAAA {', '.join(h['AAAA']) or 'none'}" for n, h in looked])

    glue: dict[str, list[str]] = {}
    for r in records:
        if r["role"] == "glue" and r["rrtype"] in ("A", "AAAA") and canon(r["owner"]) in ns_hosts:
            ips = glue.setdefault(canon(r["owner"]), [])
            if r["value"] not in ips:
                ips.append(r["value"])
    hosts_lookup = (lookups or {}).get("hosts") or {}
    compared: list[tuple[str, list[str], dict]] = [
        (host, ips, a) for host, ips in glue.items() if (a := hosts_lookup.get(host))
        and a["rcode"].get("A") is not None and a["rcode"].get("AAAA") is not None]
    differ = [x for x in compared if set(x[2]["A"] + x[2]["AAAA"]) != set(x[1])]
    add("CONSISTENCY05", "Glue agrees with authoritative addresses", "fail" if differ else
        "not_tested" if not glue else "pass" if len(compared) == len(glue) else "inconclusive",
        f"Glue differs from the resolved address set for {', '.join(x[0] for x in differ)}." if differ else
        "No in-bailiwick glue was observed; nothing to compare." if not glue else
        f"Glue matches the resolved addresses for {len(compared)} nameserver name(s)." if len(compared) == len(glue) else
        "Not every glued name could be resolved for comparison.",
        [f"{h} · glue {', '.join(ips)} · resolved {', '.join(a['A'] + a['AAAA']) or 'none'}" for h, ips, a in compared])

    def ns01(r, _e):
        rcode = r.get("rcode")
        recursed = rcode == 3 or (rcode == 0 and truthy(r.get("ra")) and len(r.get("answer") or []) > 0)
        return "fail" if recursed and not truthy(r.get("aa")) else "pass"

    _per_endpoint(add, c, "NAMESERVER01", "Authoritative server is not a recursor", "recursion", ns01,
                  {"pass": "No endpoint resolved a recursive query for a name outside its zones.",
                   "fail": "The server answered a recursive query (RD=1) for a non-existent TLD; it acts as an open resolver."})

    def ns02(r, e):
        plain = e["tests"].get("soa_udp_noedns")
        if plain and plain["outcome"] == "response" and plain.get("edns_version") is not None:
            return "fail"
        return "pass" if r.get("edns_version") == 0 and r.get("rcode") == 0 else \
            "warning" if r.get("edns_version") is None else "fail"

    _per_endpoint(add, c, "NAMESERVER02", "EDNS0 support", "soa_udp", ns02,
                  {"pass": "EDNS0 queries receive an EDNS0 response; queries without EDNS receive none.",
                   "warning": "An EDNS0 query received no OPT record; EDNS is not supported.",
                   "fail": "Unexpected EDNS version, or an OPT record in reply to a query without EDNS."})
    _per_endpoint(add, c, "NAMESERVER03", "AXFR not offered to everyone", "axfr",
                  lambda r, _e: "warning" if truthy(r.get("transfer_allowed")) else "pass",
                  {"pass": "No endpoint started a zone transfer for an anonymous client (only the first message is read).",
                   "warning": "A full zone transfer (AXFR) is offered to anyone."})
    spoofed = [e for e in eps if any((r or {}).get("outcome") == "unexpected_source" for r in e["tests"].values())]
    add("NAMESERVER04", "Response source address", "fail" if spoofed else
        "pass" if any(responded(e["tests"].get("soa_udp")) for e in eps) else "inconclusive",
        f"Replies came from a different source address than queried: {', '.join(e['endpoint'] for e in spoofed)}."
        if spoofed else "Every UDP reply came from the queried address.",
        [f"{e['endpoint']} · SOA {_describe(e['tests'].get('soa_udp'))}" for e in eps])
    _per_endpoint(add, c, "NAMESERVER05", "AAAA query behavior", "aaaa_udp",
                  lambda r, _e: "pass" if r.get("rcode") == 0 and truthy(r.get("aa")) else "fail",
                  {"pass": "Apex AAAA queries return an authoritative NOERROR response.", "dropped": "yes",
                   "fail": "An apex AAAA query was dropped or returned an unexpected RCODE."})
    _per_endpoint(add, c, "NAMESERVER07", "No upward referral", "upward_referral",
                  lambda r, _e: "warning" if not truthy(r.get("aa")) and r.get("rcode") == 0 and any(
                      a["type"] == "NS" and a["owner"] == "." for a in r.get("authority") or []) else "pass",
                  {"pass": "A root NS query is not answered with a referral to the root.",
                   "warning": "The server returned an upward referral to the root."})
    if root:
        add("NAMESERVER07", "No upward referral", "not_tested", "Not applicable to the root zone.")

    def ns08(r, e):
        base = e["tests"].get("soa_udp")
        if not base or base["outcome"] != "response":
            return "inconclusive"
        has_soa = any(a["type"] == "SOA" for a in r.get("answer") or [])
        base_soa = any(a["type"] == "SOA" for a in base.get("answer") or [])
        return "pass" if r.get("rcode") == base.get("rcode") and r.get("aa") == base.get("aa") and has_soa == base_soa \
            else "fail"

    _per_endpoint(add, c, "NAMESERVER08", "Case-insensitive QNAME lookup", "mixed_case_soa", ns08,
                  {"pass": "A mixed-case apex SOA query returns the same answer as the lower-case query.", "dropped": "yes",
                   "fail": "A mixed-case query returned a different answer than the lower-case query."})
    _per_endpoint(add, c, "NAMESERVER09", "QNAME case preservation", "mixed_case_soa",
                  lambda r, _e: "pass" if truthy(r.get("question_case_preserved")) else "warning",
                  {"pass": "The question section echoes the query name with its original case.",
                   "warning": "The question section did not preserve the query's letter case."})
    if root:
        add("NAMESERVER08", "Case-insensitive QNAME lookup", "not_tested", "The root name has no letters.")
        add("NAMESERVER09", "QNAME case preservation", "not_tested", "The root name has no letters.")
    _per_endpoint(add, c, "NAMESERVER10", "Undefined EDNS version", "edns_version1",
                  lambda r, _e: "pass" if r.get("rcode") == 16 and r.get("edns_version") == 0 else "fail",
                  {"pass": "An EDNS version 1 query is answered with BADVERS and EDNS version 0.", "dropped": "yes",
                   "fail": "An EDNS version 1 query was not answered with BADVERS and version 0."})
    _per_endpoint(add, c, "NAMESERVER11", "Unknown EDNS option", "edns_unknown_option",
                  lambda r, _e: "pass" if r.get("rcode") == 0 and r.get("edns_version") == 0
                  and 65001 not in (r.get("edns_options") or []) else "fail",
                  {"pass": "An unknown EDNS option is ignored and not echoed.", "dropped": "yes",
                   "fail": "An unknown EDNS option caused an error, was dropped, or was echoed back."})
    _per_endpoint(add, c, "NAMESERVER12", "Unknown EDNS flags", "edns_unknown_flag",
                  lambda r, _e: "pass" if r.get("rcode") == 0 and r.get("edns_version") == 0
                  and not truthy(r.get("edns_z")) else "fail",
                  {"pass": "Unknown EDNS header flags are ignored and cleared in the response.", "dropped": "yes",
                   "fail": "Unknown EDNS flags caused an error, were dropped, or were echoed back."})
    _per_endpoint(add, c, "NAMESERVER13", "Truncated EDNS response keeps OPT", "edns_512_do",
                  lambda r, _e: "fail" if truthy(r.get("tc")) and r.get("edns_version") is None else "pass",
                  {"pass": "512-byte DNSSEC queries return either a complete answer or a truncated reply that keeps OPT.",
                   "fail": "A truncated reply dropped the OPT record."})
    _per_endpoint(add, c, "NAMESERVER15", "Software-version disclosure", "version_bind",
                  lambda r, _e: "warning" if truthy(r.get("banner")) else "pass",
                  {"pass": "No software version is disclosed via version.bind.",
                   "warning": "The server discloses its software version via version.bind (informational in Zonemaster)."})
    banners = [e for e in eps if truthy((e["tests"].get("version_bind") or {}).get("banner"))]
    if banners:
        add("NAMESERVER15", "Software-version disclosure", "warning",
            f"version.bind discloses: {', '.join(uniq(e['tests']['version_bind']['banner'] for e in banners))}. "
            "Zonemaster rates this informational.",
            [f"{e['endpoint']} · CH TXT version.bind · \"{e['tests']['version_bind']['banner']}\"" for e in banners])


# --- DNSSEC profile ---

DNSSEC_IDS = [
    ("DNSSEC01", "DS digest algorithm"), ("DNSSEC03", "NSEC3 parameters"), ("DNSSEC04", "RRSIG validity period"),
    ("DNSSEC05", "DNSKEY algorithms"), ("DNSSEC06", "DNSSEC additional processing"),
    ("DNSSEC07", "Signed zone and parent DS publication"), ("DNSSEC10", "NSEC/NSEC3 denial records"),
    ("DNSSEC11", "DS requires a signed zone"), ("DNSSEC12", "Apex RRsets signed and valid"),
    ("DNSSEC13", "Every DNSKEY algorithm signs the zone"), ("DNSSEC14", "RSA key size"),
    ("DNSSEC15", "CDS/CDNSKEY presence"), ("DNSSEC16", "CDS validity"), ("DNSSEC17", "CDNSKEY validity"),
    ("DNSSEC18", "Trust from DS to CDS/CDNSKEY"),
]


def dnssec_checks(data: dict, zone: str, add: Add) -> None:
    ids = DNSSEC_IDS
    titles = dict(ids)
    dnssec = data["dnssec"]
    p = dnssec.get("profile", MISSING)
    if not same_name(data["result"].get("target"), zone) or dnssec["status"] == "not_validated":
        for i, t in ids:
            add(i, t, "not_tested", "DNSSEC is only profiled for the discovered target zone.")
        return
    if p is MISSING:
        for i, t in ids:
            add(i, t, "not_tested", LEGACY)
        return
    if not p:
        for i, t in ids:
            add(i, t, "inconclusive", "The DNSSEC profile queries did not complete in this run.")
        return
    root = zone == "."
    signed = len(p["dnskey"]) > 0
    rrsets = p.get("rrsets") or {}
    key_ref = [f"DNSKEY {js(k['flags'])} {js(k['protocol'])} {alg(k['algorithm'])} · key tag {js(k['key_tag'])}"
               f"{' · ' + js(k['key_bits']) + ' bits' if truthy(k.get('key_bits')) else ''}"
               f"{' · REVOKED' if truthy(k.get('revoked')) else ''}" for k in p["dnskey"]]
    ds_ref = [f"DS {js(d['key_tag'])} {alg(d['algorithm'])} digest {js(d['digest_type'])} "
              f"({DIGEST.get(d['digest_type'], 'unassigned')}) · "
              f"{'matches a DNSKEY' if truthy(d.get('matches_dnskey')) else 'no matching DNSKEY'}" for d in p["ds"]]

    def na(check_id: str, why: str = "Not applicable: the zone is not signed.") -> None:
        add(check_id, titles[check_id], "not_tested", why)

    if root:
        na("DNSSEC01", "The root uses a trust anchor, not a parent DS.")
    elif not p["ds"]:
        na("DNSSEC01", "No DS records are published at the parent.")
    else:
        digests = [d["digest_type"] for d in p["ds"]]
        bad = any(d not in (1, 2, 4) for d in digests)
        add("DNSSEC01", titles["DNSSEC01"], "fail" if bad else "warning" if 1 in digests else "pass",
            "A DS uses a deprecated or unassigned digest algorithm (RFC 8624)." if bad else
            "A DS uses SHA-1, which RFC 8624 says MUST NOT be used to create DS records." if 1 in digests else
            "All DS records use SHA-256 or SHA-384.", ds_ref)

    denial = p["denial"]
    n3 = p["nsec3param"][0] if p["nsec3param"] else denial.get("nsec3")
    if not signed:
        na("DNSSEC03")
    elif not n3:
        nsec = "NSEC" in denial["types"]
        add("DNSSEC03", titles["DNSSEC03"], "not_tested" if nsec else "inconclusive",
            "Not applicable: the zone uses NSEC, not NSEC3." if nsec else "No NSEC3 parameters were observed.")
    else:
        iterations, salt = n3["iterations"], n3["salt_length"]
        heavy = iterations > 0 or salt > 0
        add("DNSSEC03", titles["DNSSEC03"], "warning" if heavy else "pass",
            f"NSEC3 uses {js(iterations)} extra iteration(s) and a {js(salt)}-byte salt; RFC 9276 recommends 0 and no salt."
            if heavy else "NSEC3 uses zero extra iterations and no salt, as RFC 9276 recommends.",
            [f"NSEC3PARAM {js(x['algorithm'])} {js(x['flags'])} {js(x['iterations'])} salt {js(x['salt_length'])} bytes"
             for x in p["nsec3param"]] +
            ([f"NSEC3 in denial for {denial['qname']} · {js(denial['nsec3']['iterations'])} iterations · "
              f"opt-out {js(denial['nsec3']['opt_out'])}"] if denial.get("nsec3") else []))

    sigs = [s for c in dnssec.get("checks") or [] if same_name(c["zone"], zone)
            for s in (c.get("validator_evidence") or {}).get("signatures") or [] if same_name(s["signer"], zone)]
    by_key: dict[str, dict] = {}
    for s in sigs:
        by_key[f"{s['owner']} {s['type_covered']} {js(s['key_tag'])} {s['expiration']}"] = s
    unique = list(by_key.values())
    if not signed:
        na("DNSSEC04")
    elif not unique:
        add("DNSSEC04", titles["DNSSEC04"], "inconclusive", "No zone signatures were retained for this run.")
    else:
        expired = [s for s in unique if s["validity"] != "valid"]
        short = [s for s in unique if s["validity"] == "valid" and s["remaining_seconds"] < 12 * 3600]
        long = [s for s in unique if s["lifetime_seconds"] > 180 * 86400]
        add("DNSSEC04", titles["DNSSEC04"], "fail" if expired else "warning" if short or long else "pass",
            "A signature is expired or not yet valid." if expired else
            "A signature expires in less than 12 hours." if short else
            "A signature lifetime exceeds 180 days." if long else
            "All observed signatures are valid with more than 12 hours remaining and a lifetime of at most 180 days.",
            [f"{s['owner']} RRSIG {s['type_covered']} · key {js(s['key_tag'])} · {s['inception']} → {s['expiration']} · "
             f"{jround(s['remaining_seconds'] / 3600)} h remaining" for s in unique])

    algorithms = uniq(k["algorithm"] for k in p["dnskey"])
    if not signed:
        na("DNSSEC05")
    else:
        bad = any(a not in (5, 7, 8, 10, 13, 14, 15, 16) for a in algorithms)
        sha1 = any(a in (5, 7) for a in algorithms)
        add("DNSSEC05", titles["DNSSEC05"], "fail" if bad else "warning" if sha1 else "pass",
            "A DNSKEY uses a deprecated or unassigned algorithm (RFC 8624)." if bad else
            "A DNSKEY uses RSA/SHA-1, which RFC 8624 says MUST NOT be used for signing." if sha1 else
            f"DNSKEY algorithms in use: {', '.join(alg(a) for a in algorithms)}.", key_ref)

    c = data.get("conformance", MISSING)
    dnskey_all = [{"e": e, "r": e["tests"].get("edns_512_do")} for e in c["endpoints"]] if c and c is not MISSING else []
    replies = [x for x in dnskey_all if (x["r"] or {}).get("outcome") != "no_route"]
    if not signed:
        na("DNSSEC06")
    elif not c or c is MISSING:
        add("DNSSEC06", titles["DNSSEC06"], "not_tested" if c is MISSING else "inconclusive",
            LEGACY if c is MISSING else "The conformance probes did not complete in this run.")
    else:
        def has_rrsig(r):
            return any(a["type"] == "RRSIG" for a in r.get("answer") or [])
        missing = [x for x in replies if x["r"] and x["r"]["outcome"] == "response" and not truthy(x["r"].get("tc"))
                   and not has_rrsig(x["r"])]
        ok = [x for x in replies if x["r"] and x["r"]["outcome"] == "response"
              and (truthy(x["r"].get("tc")) or has_rrsig(x["r"]))]
        all_ok = len(ok) == len(replies) and bool(ok)
        add("DNSSEC06", titles["DNSSEC06"], "fail" if missing else "pass" if all_ok else "inconclusive",
            (f"A DNSKEY query with DO=1 returned no RRSIG and no truncation at {', '.join(x['e']['endpoint'] for x in missing)}."
             if missing else
             "DNSKEY queries with DO=1 and a 512-byte buffer return signatures or set TC." if all_ok else
             "Not every endpoint answered the DNSKEY query." if replies else
             "No probed address was reachable from the probe host.") +
            _unroutable([x["e"] for x in dnskey_all if x not in replies]),
            [f"{x['e']['endpoint']} · DNSKEY DO=1 bufsize 512 · {_describe(x['r'])} · "
             f"{', '.join(a['type'] for a in (x['r'] or {}).get('answer') or []) or 'no answer'}" for x in dnskey_all])

    has_ds = bool(p["ds"])
    add("DNSSEC07", titles["DNSSEC07"], ("pass" if signed else "fail") if root else "pass" if signed and has_ds else
        "warning" if signed else "fail" if has_ds else "not_tested",
        "The root zone is signed and anchored by the trust anchor." if root else
        "The zone publishes DNSKEY records and the parent publishes DS records." if signed and has_ds else
        "The zone is signed but the parent has no DS; the zone is an island of security." if signed else
        "The parent publishes DS but the zone has no DNSKEY." if has_ds else "Not applicable: the zone is not signed.",
        key_ref + ds_ref)

    if not signed:
        na("DNSSEC10")
    else:
        proof = any(t in ("NSEC", "NSEC3") for t in denial["types"])
        add("DNSSEC10", titles["DNSSEC10"], "inconclusive" if denial.get("rcode") is None else
            "fail" if truthy(denial.get("bogus")) or not proof else "pass" if truthy(denial.get("secure")) else "warning",
            "The non-existent-name query did not complete." if denial.get("rcode") is None else
            "The denial-of-existence proof failed validation." if truthy(denial.get("bogus")) else
            "A signed zone returned no NSEC or NSEC3 proof for a non-existent name." if not proof else
            f"A {'/'.join(denial['types'])} proof for a random non-existent name "
            f"{'validated' if truthy(denial.get('secure')) else 'was not authenticated'}.",
            [f"{denial['qname']} A · {rcode_text(denial.get('rcode')) or 'no answer'} · "
             f"{', '.join(denial['types']) or 'no denial records'} · "
             f"{'secure' if truthy(denial.get('secure')) else 'bogus' if truthy(denial.get('bogus')) else 'not validated'}"])

    if root or not has_ds:
        na("DNSSEC11", "The root has no parent DS." if root else "Not applicable: the parent publishes no DS.")
    else:
        add("DNSSEC11", titles["DNSSEC11"], "pass" if signed else "fail",
            "The parent DS points to a zone that publishes DNSKEY records." if signed else
            "The parent publishes DS but the zone is not signed.", ds_ref + key_ref)

    core = ["DNSKEY", "SOA", "NS"]

    def rrset_line(t: str) -> str:
        r = rrsets.get(t)
        signers = ", ".join(f"{js(s['key_tag'])}/{js(s['algorithm'])}" for s in (r or {}).get("signers") or [])
        return (f"{zone} {t} · {'present' if r and truthy(r.get('present')) else 'absent'} · "
                f"{'secure' if r and truthy(r.get('secure')) else 'bogus' if r and truthy(r.get('bogus')) else 'not validated'}"
                f" · signed by {signers or 'none'}")

    rrset_ref = [rrset_line(t) for t in core]
    if not signed:
        na("DNSSEC12")
        na("DNSSEC13")
    else:
        broken = [t for t in core if not (rrsets.get(t) and truthy(rrsets[t].get("present")))
                  or truthy(rrsets[t].get("bogus")) or not rrsets[t]["signers"]]
        all_secure = all(truthy(rrsets[t].get("secure")) for t in core)
        add("DNSSEC12", titles["DNSSEC12"], "fail" if broken else "pass" if all_secure else "warning",
            f"Missing, unsigned or bogus apex RRset(s): {', '.join(broken)}." if broken else
            "DNSKEY, SOA and NS are signed and validate." if all_secure else
            "Apex RRsets are signed but not all validated.", rrset_ref)
        gaps = [f"{t} lacks algorithm {alg(a)}" for t in core for a in algorithms
                if not (rrsets.get(t) and any(s["algorithm"] == a for s in rrsets[t]["signers"]))]
        add("DNSSEC13", titles["DNSSEC13"], "fail" if gaps else "pass",
            f"{'; '.join(gaps)}." if gaps else
            f"Every DNSKEY algorithm ({', '.join(alg(a) for a in algorithms)}) signs DNSKEY, SOA and NS.", rrset_ref)

    rsa = [k for k in p["dnskey"] if k["algorithm"] in (1, 5, 7, 8, 10)]
    if not signed:
        na("DNSSEC14")
    elif not rsa:
        na("DNSSEC14", "Not applicable: no RSA keys.")
    else:
        def bits(k):
            return k.get("key_bits") or 0
        small = [k for k in rsa if bits(k) < 1024]
        weak = [k for k in rsa if bits(k) < 2048]
        big = [k for k in rsa if bits(k) > 4096]
        add("DNSSEC14", titles["DNSSEC14"], "fail" if small else "warning" if weak or big else "pass",
            "An RSA key is shorter than 1024 bits." if small else "An RSA key is shorter than 2048 bits." if weak else
            "An RSA key is longer than 4096 bits." if big else "All RSA keys are between 2048 and 4096 bits.",
            [f"key tag {js(k['key_tag'])} · {alg(k['algorithm'])} · "
             f"{'unknown' if k.get('key_bits') is None else js(k['key_bits'])} bits" for k in rsa])

    def match_text(x):
        return "matches a DNSKEY" if truthy(x.get("matches_dnskey")) else "no matching DNSKEY"

    cds_ref = ([f"CDS {js(d['key_tag'])} {alg(d['algorithm'])} {js(d['digest_type'])}"
                f"{' (delete)' if truthy(d.get('delete')) else ''} · {match_text(d)}" for d in p["cds"]] +
               [f"CDNSKEY {js(k['flags'])} {alg(k['algorithm'])} key tag {js(k['key_tag'])}"
                f"{' (delete)' if truthy(k.get('delete')) else ''} · {match_text(k)}" for k in p["cdnskey"]])
    has_cds, has_cdnskey = bool(p["cds"]), bool(p["cdnskey"])
    add("DNSSEC15", titles["DNSSEC15"],
        ("pass" if has_cds or signed else "not_tested") if has_cds == has_cdnskey else "warning",
        f"Only {'CDS' if has_cds else 'CDNSKEY'} is published; RFC 7344 expects both or neither." if has_cds != has_cdnskey
        else "Both CDS and CDNSKEY are published." if has_cds else
        "Neither CDS nor CDNSKEY is published (automated DS maintenance not offered)." if signed else
        "Not applicable: unsigned zone without CDS/CDNSKEY.", cds_ref)
    for check_id, records, label in (("DNSSEC16", p["cds"], "CDS"), ("DNSSEC17", p["cdnskey"], "CDNSKEY")):
        if not records:
            na(check_id, f"Not applicable: no {label} published.")
            continue
        deletes = [x for x in records if truthy(x.get("delete"))]
        unmatched = [x for x in records if not truthy(x.get("delete")) and not truthy(x.get("matches_dnskey"))]
        rr = rrsets.get(label)
        unsigned = signed and not (rr and rr.get("signers"))
        mixed = bool(deletes) and len(deletes) != len(records)
        bogus = bool(rr) and truthy(rr.get("bogus"))
        add(check_id, titles[check_id], "fail" if mixed or unmatched or unsigned or bogus else "pass",
            f"A {label} delete record is mixed with other {label} records." if mixed else
            f"{len(unmatched)} {label} record(s) do not match any published DNSKEY." if unmatched else
            f"The {label} RRset is not signed." if unsigned else f"The {label} RRset failed validation." if bogus else
            f"A {label} delete request asks the parent to remove the DS." if deletes else
            f"Every {label} record matches a published DNSKEY.", cds_ref)
    if not has_cds and not has_cdnskey:
        na("DNSSEC18", "Not applicable: no CDS or CDNSKEY published.")
    elif root or not has_ds:
        na("DNSSEC18", "Not applicable: no parent DS to establish trust (bootstrapping is out of scope).")
    else:
        ds_tags = {d["key_tag"] for d in p["ds"] if truthy(d.get("matches_dnskey"))}
        present = [t for t in ("CDS", "CDNSKEY") if rrsets.get(t) and truthy(rrsets[t].get("present"))]
        signers = [(t, s) for t in present for s in rrsets[t]["signers"]]
        untrusted = [t for t in present if not any(s["key_tag"] in ds_tags for s in rrsets[t]["signers"])]
        add("DNSSEC18", titles["DNSSEC18"], "fail" if untrusted else "pass",
            f"{' and '.join(untrusted)} is not signed by a key referenced from the parent DS." if untrusted else
            "CDS/CDNSKEY are signed by a key that the current DS set trusts.",
            [f"{t} signed by key {js(s['key_tag'])} ({alg(s['algorithm'])}) · "
             f"{'in DS' if s['key_tag'] in ds_tags else 'not in DS'}" for t, s in signers] + ds_ref)


# --- Table facts ---

def zone_facts(data: dict) -> dict:
    """Per-snapshot facts shown in the managed-zones table and used by nameserver-group conformance."""
    zone = canon(data["snapshot"]["entity"]["name"])
    report = zone_report(data, zone)
    records = data["result"]["records"]
    target = same_name(data["result"].get("target"), zone)
    child = uniq(canon(r["value"]) for r in records if r["role"] == "child_ns" and same_name(r["zone"], zone))
    addresses = {s["host"]: [a["ip"] for a in s["addresses"] if a["sources"] != ["sampled"]] for s in report["servers"]}
    soa = [r for r in records if r["role"] == "soa" and same_name(r["zone"], zone)]
    parts = _soa_parts(soa[0]["value"]) if soa else []
    profile = (data["dnssec"].get("profile") or None) if target else None
    rdap = ((data.get("rdap") or {}).get("result")) or {}
    expiry = next((e.get("date") for e in rdap.get("registry_events") or [] if e.get("action") == "expiration"), None)
    return {
        "ns_count": len(report["hosts"]),
        "child_ns": child,
        "ns_addresses": {h: addresses[h] for h in child if h in addresses},
        "soa_serials": uniq(s for r in soa if (s := _serial(r["value"])) is not None),
        "soa_mname": canon(parts[0]) if len(parts) == 7 else None,
        "soa_rname": canon(parts[1]) if len(parts) == 7 else None,
        "median_ms": report["timing"]["median"] if report["timing"] else None,
        "dnssec_status": data["dnssec"]["status"],
        "ds_present": bool(profile["ds"]) if profile else None,
        "registrar": rdap.get("registrar_name"),
        "expires_at": expiry,
    }
