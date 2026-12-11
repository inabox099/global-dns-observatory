# Run only in a disposable container with --network none, using a local DNS root.
set -eu
unbound-checkconf validator.conf
for zone in signed unsigned broken root; do
    origin="$zone."
    [ "$zone" != root ] || origin=.
    cat > "$zone.zone" <<EOF
\$ORIGIN $origin
\$TTL 60
@ IN SOA ns hostmaster 1 60 60 60 60
@ IN NS ns
ns IN A 127.0.0.1
EOF
    if [ "$zone" = root ]; then
        for child in signed unsigned broken; do
            echo "$child. IN NS ns.$child." >>root.zone
            echo "ns.$child. IN A 127.0.0.1" >>root.zone
        done
        cat signed.ds broken.ds >>root.zone
    fi
    file="$zone.zone"
    if [ "$zone" != unsigned ]; then
        key=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -n ZONE "$origin")
        dnssec-dsfromkey "$key.key" >"$zone.ds"
        # Deliberately break the DS digest in the fixture root.
        [ "$zone" != broken ] || sed -i -E 's/[0-9A-Fa-f]{64}$/0000000000000000000000000000000000000000000000000000000000000000/' broken.ds
        file="$zone.signed"
        dnssec-signzone -S -z -n 1 -o "$origin" -f "$file" "$zone.zone" >/dev/null
    fi
    echo "zone \"$origin\" { type primary; file \"$file\"; };" >>zones.conf
done
cat >named.conf <<EOF
options { directory "/fixture"; listen-on { 127.0.0.1; }; listen-on-v6 { none; };
          recursion no; dnssec-validation no; pid-file none; };
controls {};
include "/fixture/zones.conf";
EOF
named -g -n 1 -c /fixture/named.conf >named.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for i in 1 2 3 4 5; do
    grep -q ' running$' named.log && break
    sleep 1
done
cat > fixture.conf <<EOF
server:
    do-not-query-localhost: no
    do-ip6: no
    module-config: "validator iterator"
    trust-anchor-file: "/fixture/root.ds"
stub-zone:
    name: "."
    stub-addr: 127.0.0.1
EOF
/usr/bin/python3 - <<'PY'
import unbound
from _validator import measure
for name, expected in (("signed.", "secure"), ("unsigned.", "insecure"), ("broken.", "bogus"),
                       ("absent.signed.", "indeterminate"), (".", "secure")):
    ctx = unbound.ub_ctx()
    assert ctx.config("fixture.conf") == 0
    result = measure(ctx, name)
    print(name, result["status"])
    assert result["status"] == expected, result
    assert result["checks"][0]["kind"] == "trust_anchor"
    if name == "signed.":
        assert [c["kind"] for c in result["checks"]] == [
            "trust_anchor", "ds_match", "dnskey_rrset", "target_rrsig"]
        assert all(c["validator_evidence"]["rrsets"] for c in result["checks"])
    if name in ("unsigned.", "absent.signed."):
        assert any(c["kind"] == "authenticated_denial" for c in result["checks"])
PY
