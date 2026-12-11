"""Compare a zone's observed apex nameserver set with its organization's expected nameserver group."""
import ipaddress
import math

WEIGHTS = {"hosts": 0.5, "addresses": 0.2, "dnssec": 0.15, "soa": 0.15}


def host_name(value: str) -> str:
    return value.strip().lower().rstrip(".") + "."


def address(value: str) -> str:
    return ipaddress.ip_address(value.strip()).compressed


def _jaccard(expected: set, observed: set) -> float:
    union = expected | observed
    return len(expected & observed) / len(union) if union else 1.0


def conformance(group: dict | None, facts: dict | None) -> dict | None:
    """Score 0-100 how closely discovery matches the group; extra and missing entries count alike."""
    if group is None:
        return None
    if not facts or not facts.get("child_ns"):
        return {"score": None, "status": "unknown", "reason": "No apex NS set has been observed yet.",
                "components": {}}
    servers = group["servers"]
    expected_hosts = {host_name(s["host"]) for s in servers}
    observed_hosts = {host_name(h) for h in facts["child_ns"]}
    components: dict[str, dict] = {"hosts": {
        "score": _jaccard(expected_hosts, observed_hosts),
        "missing": sorted(expected_hosts - observed_hosts), "extra": sorted(observed_hosts - expected_hosts)}}

    observed_addresses = {host_name(h): ips for h, ips in (facts.get("ns_addresses") or {}).items()}
    addressed = [s for s in servers if s.get("addresses")]
    if addressed:
        expected_pairs = {(host_name(s["host"]), address(ip)) for s in addressed for ip in s["addresses"]}
        observed_pairs = {(host_name(s["host"]), address(ip)) for s in addressed
                          for ip in observed_addresses.get(host_name(s["host"]), [])}
        components["addresses"] = {
            "score": _jaccard(expected_pairs, observed_pairs),
            "missing": [f"{h} {ip}" for h, ip in sorted(expected_pairs - observed_pairs)],
            "extra": [f"{h} {ip}" for h, ip in sorted(observed_pairs - expected_pairs)]}

    if group.get("expect_ds") is not None and facts.get("ds_present") is not None:
        components["dnssec"] = {"score": float(group["expect_ds"] == facts["ds_present"]),
                                "expected": group["expect_ds"], "observed": facts["ds_present"]}

    soa = [(field, host_name(group[field]), str(facts[field])) for field in ("soa_mname", "soa_rname")
           if group.get(field) and facts.get(field)]
    if soa:
        components["soa"] = {"score": sum(want == host_name(got) for _, want, got in soa) / len(soa),
                             "mismatched": [f"{field.removeprefix('soa_').upper()} {got} (expected {want})"
                                            for field, want, got in soa if want != host_name(got)]}

    weight = sum(WEIGHTS[k] for k in components)
    score = math.floor(100 * sum(WEIGHTS[k] * c["score"] for k, c in components.items()) / weight + 0.5)
    for c in components.values():
        c["score"] = math.floor(100 * c["score"] + 0.5)
    drift = [f"missing {h}" for h in components["hosts"]["missing"]] + \
            [f"unexpected {h}" for h in components["hosts"]["extra"]]
    if "addresses" in components:
        drift += [f"missing address {a}" for a in components["addresses"]["missing"]]
        drift += [f"unexpected address {a}" for a in components["addresses"]["extra"]]
    if components.get("dnssec", {}).get("score") == 0:
        drift.append("DS present" if facts["ds_present"] else "DS missing")
    drift += components.get("soa", {}).get("mismatched", [])
    return {"score": score, "status": "match" if score == 100 else "drift",
            "reason": "Discovery matches the nameserver group." if score == 100 else "; ".join(drift),
            "components": components}
