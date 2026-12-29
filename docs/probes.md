> Implemented probes include bounded `dns_trace`, AXFR-only `zone_transfer`, controlled `resolver_behavior`, data-driven `ns_rate_limit`, typed DNS content families, and `rdap_enrich`. See [operator setup](operations.md#opt-in-nameserver-policy-probes). DNS content checks query the selected explicit endpoint; they do not claim cryptographic DNSSEC validation or full SPF/DMARC sender evaluation. Trace follows one selected path and retains all observed members, not independent testing of every NS.

Implemented, opt-in probe families:

- NS/glue discovery through iterative delegation tracing (`dns_trace`)
- AXFR-only zone transfer (`zone_transfer`) and controlled recursion observation (`resolver_behavior`)
- Data-driven nameserver response-rate experiment (`ns_rate_limit`)
- Typed DNS content snapshots: MX, CNAME, CAA, SPF, DMARC, selector-specific DKIM, DNSKEY/DS, NS/SOA, and HTTPS
- RDAP registration and related registrar enrichment (`rdap_enrich`)

The rate-limit and DNS content probes require an exact zone, endpoint, probe type, and
parameter authorization entry. AXFR and recursion checks are DNS protocol
queries that a nameserver answers or refuses; they need no authorization entry
and run only against the zone's own published nameserver addresses from the
latest `dns_trace` (at most 16). SPF/DMARC and DKIM currently capture records
and report static parsed fields; they do not evaluate sender alignment,
cryptographic signatures, or complete policy behavior. DNSSEC inventory is
record collection, not chain validation.

Catalog items not yet implemented include full SPF/DKIM/DMARC evaluation,
cryptographic DNSSEC chain validation (`dnssec_validate`), and dangling-CNAME
classification.

## Shared probe contracts

This catalog defines the whole platform's data requirements. Scheduling uses a registered probe contract; plugins collect evidence and produce typed findings. PostgreSQL holds current result/evidence references; ClickHouse holds immutable attempts, RRsets, semantic results, and specialized experiment history. See [database.md](database.md#7-probe-catalog-storage-contracts) for the common model and [architecture.md](architecture.md#10-catalog-execution-and-message-flows) for message flows.

### Execution and result identity

- `task_id` identifies a scheduled occurrence; `execution_id` identifies one actual worker invocation. Redelivery may create another execution, not another scheduled slot.
- `measurement_id` identifies one network attempt. Retries, alternate servers, UDP/TCP fallback, and HTTP redirects are separate attempts with `parent_measurement_id` and a reason.
- `result_id` identifies an immutable semantic result; `event_id` identifies each transport event. Replays retain IDs/content. Results reference their contributing measurements and prerequisite results.
- Every event carries `schema_version`, probe type/version, profile/assignment revision, target, worker, site/region, UTC times, and correlation IDs. The MVP uses one local site/region; retain these schema fields.
- A result records `scope`, `completeness` (`complete`, `partial`, `not_run`), `verdict`, reason codes, evidence references, and evaluator/policy version. Verdict vocabulary is probe-specific. Query outcomes (`response`, `timeout`, `error`) never stand in for policy or cryptographic verdicts.
- Scope includes source endpoint, queried name/type, and relevant context such as delegation, selector, trust anchor, sender identity, or experiment parameters. A result is complete only for its declared scope, not globally.
- Missing prerequisites produce explicit `not_run`/indeterminate reasons. DNSSEC bogus, DNS absence, policy invalidity, and transport failure are different findings.

### DNS request and response evidence

Persist these attributes for every DNS attempt, null when unavailable rather than invented:

| Group | Required attributes |
|---|---|
| Request | Canonical QNAME, numeric QTYPE/QCLASS, opcode, DNS transaction ID, full header flags (including RD/CD/AD and reserved bits), section counts, EDNS version, advertised UDP size, DO bit, sent EDNS options when present. |
| Endpoint | Destination IP/port, actual UDP/TCP transport, address family, local source identity where available, worker/site/region; avoid storing credentials. |
| Timing | UTC start/end, monotonic elapsed milliseconds, configured timeout, retry/fallback/dependency reason. |
| Response header | ID and request-match validation, QR/opcode, AA/TC/RD/RA/AD/CD and reserved flags, base plus extended RCODE, section counts, EDNS version/size/options including EDE code/text when present. |
| Sections | Ordered question/answer/authority/additional records, each with owner, numeric type/class, observed TTL, section, and lossless RDATA representation. OPT is EDNS metadata, not an ordinary cacheable RRset. |
| RRsets | Owner/type/class, canonical RDATA records or wire representation, content hash, observed TTLs, responding endpoint, source role, and completeness. Hash identity excludes changing observed TTL; original evidence still retains it. |
| Validation | Malformed/mismatched response reasons, response byte length, truncation, query outcome, and explicit error detail. An invalid reply is not a trusted RRset. |

Structured fields support queries; bounded DNS request/response wire evidence is required for cryptographic revalidation and malformed-message diagnosis. Use capped inline bytes or a durable artifact reference with digest, size, retention, and encoding, never an ephemeral worker filename. Do not lose evidence by acknowledging an event before required bytes are durable. TXT RDATA must preserve each character-string as well as the concatenated logical value.

If capture/transfer limits prevent collecting required bytes, mark that evidence partial and dependent checks indeterminate; never claim revalidation support for an incomplete packet or proof. No artifact service is selected yet: the first setup may use bounded chunks durably staged in PostgreSQL and exported to ClickHouse.

`AD=1`, `+dnssec`, or `+trace` alone does not establish local cryptographic validation. RCODE `NXDOMAIN` differs from NOERROR/NODATA; distinguish authoritative negative evidence, validated denial, and absence caused by an incomplete response. RRset completeness is not guaranteed by receiving some records or by `TC=0` alone.

### Examples and operational bounds

Commands below are illustrative and are **not executed by the platform specification**. Names under `example.com.` and documentation address `192.0.2.53` are placeholders, not live test targets. Replace them with controlled fixtures or authorized endpoints. Capture full output rather than `+short` when flags/sections matter.

All probes have finite query/byte/time/concurrency budgets and observable stop reasons. Limits are configuration, not hard-coded product restrictions. Active transfer, recursion, and rate experiments require an explicit operator-selected target; general discovery must not silently launch load experiments. Transfer and recursion checks are limited to the target's published nameserver addresses. Rate experiments use controlled authorized endpoints and stop conditions, not unrestricted public traffic.

## Iterative delegation trace (`dns_trace`)

### Purpose and inputs

Discover NS records and glue by following DNS referrals from the root to the target zone, comparable to `dig +trace`. Both discovery functions belong to this probe, not separate NS/glue probes. It also records the authoritative answer for the configured query name/type. This is a structured observation probe, not a wrapper around `dig` or a requirement to reproduce its exact server choices or printed output.

Inputs include query name/type, root-hints configuration, per-query timeout, overall deadline, maximum referral depth, total query budget, and bounded endpoint retry/concurrency limits. A DNS-name target may be a candidate, not an already verified zone. The MVP runs in the default local region/site while retaining location metadata; [discovery.md](discovery.md#single-instance-budgets) defines the initial shared/per-trace limits and [refresh schedules](discovery.md#refresh-and-retry-schedule).

### Execution

1. Start from configured root hints and query servers directly with recursion disabled (`RD=0`). Record bootstrap provenance; no hidden recursive resolver supplies the main trace.
2. Record each response's answering endpoint, queried name/type, response code, authoritative/truncation flags, and relevant answer, authority, and additional records with TTLs.
3. Follow valid referrals toward the requested name. Record the parent zone, delegated child, and every NS record in each observed referral, not just the nameserver selected for the next hop. Capture associated A and AAAA glue records, including addresses not selected for querying, with owner name, TTL, supplying parent, delegated child, and answering endpoint. Accept address data as usable glue only under the applicable referral/bailiwick rules; preserve other additional data as untrusted evidence.
4. Resolve missing nameserver addresses through bounded iterative dependency lookups. Keep these branches distinct from the main trace, detect dependency cycles, and charge every query to the same overall budget.
5. Try alternative eligible endpoints under explicit retry limits. Retry truncated UDP responses over TCP, recording both attempts. Apply destination safety checks to every learned address.
6. Stop at an authoritative terminal answer, authoritative negative answer, or explicit failure/limit. An enclosing-zone negative response does not establish the requested name as a separate zone.
7. For the identified target zone, query a reachable child endpoint for apex NS/SOA evidence within the same task budget. Preserve child-reported NS records separately from the parent delegation, including disagreements. Failed or budget-limited child queries leave discovery partial rather than discarding the parent NS/glue evidence.

A CNAME/DNAME response is recorded as terminal alias evidence for the original lookup; tracing the alias target is a separate task, not silent continuation. Full DNSSEC validation is out of scope: collecting DNSSEC records does not establish a validated chain of trust.

Use the shared `presolv` query adapter, subject to verifying non-recursive queries, response-section access, and explicit transport/retry control. Trace orchestration belongs in the plugin, not the scheduler. Unsupported adapter behavior must be reported as a feasibility blocker, not replaced with a hidden recursive query.

#### Address completion, server checks and instance evidence

After the main walk, whether or not it established the target, the trace completes nameserver addresses for every delegation it crossed, not only for the hops it took:

1. **Level 0:** every NS host of every delegation crossed by the main walk or its dependency branches. The target's own hosts go first. If the target apex was established, the trace then sends one SOA query (branch `server-check:<host>`, retried over TCP on truncation) to each known, reachable address of the target's nameservers. The remaining level-0 hosts follow.
2. **Level 1:** hosts first seen in delegations crossed while completing level 0. Hosts discovered after that are recorded but not resolved (`COMPLETION_DEPTH = 1`).

A host that has glue in any referral of the same trace is not re-resolved. Every other host gets an entry in `address_outcomes`:

- `resolved`, `nxdomain`, `nodata` or `alias`;
- `failed:<reason>`;
- `skipped:<reason>`, where the reason is `depth_limit`, `deadline`, `query_budget` or `aborted`.

Answers are never cached: each address family of each host is a separate walk (A and AAAA run concurrently), and identical evidence re-observed this way is recorded once. Only root and TLD referrals may be reused, through a per-process **referral cache** whose lifetime the operator sets in the [admin console](admin.md#root-and-tld-referral-cache) (`-1` never expires, `0` disables it, otherwise a cap in seconds; default 3600). With the cache on, every walk reuses cached root referrals, and nameserver address walks also reuse cached TLD referrals. Entries last for the record TTL or the configured cap, whichever is shorter; with `-1` they never expire. The root bootstrap SOA is re-queried only once per cache lifetime, except when tracing the root itself. A walk always queries live for the traced name's own delegation and glue, and main-path TLD referrals are never taken from the cache. A cached hop sends no query and records no evidence. If no cached server answers, the entry is dropped and the walk repeats live from the root. The scheduler stamps the setting onto each `dns_trace` task. Workers apply it per task, and a change starts an empty cache. Lookups share the trace's query budget and deadline. They run after the main result is settled, so exhausting the budget during completion never discards delegation evidence.

The worker detects which IP families the site can reach at start-up and reports them as `ip_versions`. Addresses in other families are not queried, but AAAA records are still collected over IPv4.

An authoritative A/AAAA answer produces `resolved` records with evidence scope `["resolved", host, answering_zone, endpoint]`. A conclusive NXDOMAIN/NODATA marks that scope `complete_empty`.

Every query requests EDNS NSID ([RFC 5001](https://www.rfc-editor.org/rfc/rfc5001)), and a returned identifier is stored on the attempt. One vantage point cannot prove anycast:

- Several identifiers behind one address from one site make the address anycast `suspected`; a load-balanced cluster looks the same.
- `confirmed` requires differing identifier sets from different sites.
- `unicast` is only ever operator-asserted.
- Evidence never downgrades a status.

Many operators return no NSID, so its absence says nothing.

### Results and inventory effects

Emit individual query-attempt measurements plus a correlated semantic trace result containing ordered hops, dependency branches, contributing measurement IDs, and a terminal reason. Reasons distinguish answer, negative answer, alias, no usable next hop, loop, budget/deadline exhaustion, and execution error. Partial traces remain inspectable.

The semantic result MUST expose parent-side NS sets and associated glue per observed delegation, child-side NS/SOA evidence when obtained, and independently resolved nameserver addresses as a separate evidence kind. Record completeness per scope: no glue in a complete response is distinct from an incomplete/unavailable response, and independently resolved addresses MUST NOT be relabeled as glue.

Store historical traces in ClickHouse evidence history. Reconcile observed delegation and address evidence into the PostgreSQL graph with its source, scope, time, region/site, and completeness. Glue is scoped to its supplying parent/delegation. A single selected path does not verify every listed nameserver, establish every candidate as a zone, or prove global coverage. Do not withdraw relationships from incomplete traces.

Grafana should provide a hop table filtered by task/trace ID, showing queried endpoint, delegation, NS/glue evidence, outcome, and latency. It does not need a graph visualization for the MVP.

Discovery reuses this probe as a locate trace (QTYPE `SOA`) to verify candidates. Every valid cut crossed, including in address-dependency branches, feeds the `delegation_path` rule; recording that evidence does not itself admit another task. The root has no parent delegation: root hints alone are not verification, so obtain authoritative root SOA/NS evidence within budget or reuse suitable retained evidence. Missing or wildcard-synthesized SOA evidence cannot establish a candidate as an apex. Keep latest failed-attempt status separate from any prior conclusive finding; see [discovery.md](discovery.md#6-verification-and-outcomes).

### Acceptance

Controlled DNS fixtures must cover:

- Root-to-parent-to-child referrals ending in an authoritative answer.
- In-bailiwick glue and a missing-address dependency branch.
- Multiple NS records and both A/AAAA glue, including records not selected for the next hop, retained with delegation provenance and TTLs.
- Parent/child NS disagreement and independently resolved addresses differing from glue, without overwriting either evidence source.
- A complete referral with no glue distinguished from truncated or failed collection; failed child verification preserves discovered parent evidence.
- An authoritative negative answer and a terminal alias.
- Truncated UDP followed by an identifiable TCP attempt.
- Timeout with bounded alternative-server selection, referral/dependency loops, and budget exhaustion.
- Partial results preserved without destructive inventory changes.
- Candidate name without a zone row, root bootstrap versus verified root evidence, wildcard/missing SOA, and a complete parent delegation followed by failed child checks.
- Address completion of glueless hosts in every crossed delegation:
  - an independent lookup per host and address family that may reuse only cached root/TLD referrals, with identical evidence recorded once;
  - NXDOMAIN/NODATA outcomes;
  - depth-limited hosts;
  - IP-family filtering;
  - budget exhaustion between a host's A and AAAA lookups.
- Per-address SOA checks of the target, including a REFUSED server, plus NSID capture and anycast evidence that a later budget-limited run cannot erase.

Fixtures validate semantics reproducibly; optional public `dig +trace` comparisons are exploratory, not exact-output tests.

### Example commands

```bash
dig example.com. NS +trace +dnssec
dig @192.0.2.53 example.com. NS +norecurse +dnssec
dig @192.0.2.53 example.com. SOA +norecurse
```

The first illustrates referral traversal; the others illustrate explicit endpoint evidence. The plugin also records address-dependency queries and complete observed sections, not only dig's printed trace lines.

## DNSSEC record tracking (`dnssec_inventory`)

**Target/inputs:** zone, known parent/child endpoints, query transport, and query budget. Root has a configured trust-anchor source rather than a parent DS query.

**Collection and attributes:** query DS at parent endpoints and DNSKEY at child endpoints with `RD=0`, EDNS DO=1. Capture RRSIGs attached to collected RRsets and optionally selected SOA/NS/application RRsets. Preserve endpoint-specific sets rather than merging contradictory answers. Required RDATA:

- DS: key tag, algorithm, digest type, digest bytes.
- DNSKEY: flags, protocol, algorithm, public-key bytes; compute key tag as derived metadata, not a globally unique key ID.
- RRSIG: type covered, algorithm, labels, original TTL, expiration/inception, key tag, signer name, signature bytes.
- NSEC/NSEC3 records returned as denial evidence, including next name/hash, type bitmap, NSEC3 algorithm/flags/iterations/salt and opt-out bit.

**Result:** observed key/DS/signature inventory and change events relative to comparable complete snapshots. Key addition/removal and DS changes are evidence of change, not automatic rollover success/failure. Absent DS is not a proven insecure delegation without authenticated denial.

**Storage/flow:** query measurements -> RRsets -> `dnssec_inventory` result -> PostgreSQL zone/key/DS associations and current evidence -> history outbox -> ClickHouse. Key identity includes owner and full DNSKEY material; signature identity includes signed RRset and signer context.

```bash
dig @192.0.2.53 example.com. DS +norecurse +dnssec
dig @192.0.2.54 example.com. DNSKEY +norecurse +dnssec +tcp
dig @192.0.2.54 example.com. SOA +norecurse +dnssec
```

Here `.53` represents a parent endpoint and `.54` a child endpoint. **Acceptance:** distinguish parent/child scope, multiple keys and signatures, endpoint disagreement, complete key removal versus partial collection, and rollover observations without premature verdicts.

## Cryptographic chain validation (`dnssec_validate`)

**Target/inputs:** zone or explicit QNAME/QTYPE, validation time, configured trust-anchor set/version, supported algorithms/digests policy, root hints, endpoint coverage policy, and DNSSEC inventory evidence or permission to collect missing dependencies.

**Method:** construct an evidence graph from anchor to target. Check DS digest against candidate DNSKEYs, authenticate DNSKEY RRsets, verify RRSIGs over canonical RRset data, and validate target RRsets. Handle multiple DS/keys/signatures under an explicit standards-based acceptance policy; one failing alternative does not invalidate a valid authentication path. Check signer/owner, key protocol/flags and zone-key eligibility, algorithm compatibility, labels/wildcards, original TTL, signature times including DNS serial-time semantics, and chain continuity.

Validate authenticated denial for NXDOMAIN, NODATA, and no-DS delegations using NSEC/NSEC3, closest-encloser/wildcard proofs and opt-out rules where applicable. Unsupported algorithms or exhausted NSEC3 work budgets are explicit policy/indeterminate outcomes, not successful validation. Preserve proofs for insecure delegation; absence of a signed answer alone cannot prove insecurity.

**Required evidence:** shared message contract, DS/DNSKEY/RRSIG fields above, canonical signed bytes or reconstructable wire RRsets, denial proof RRsets, trust-anchor material/reference/digest, validator version, evaluation time, algorithm policy, and every validation dependency edge. Record per-endpoint discrepancies separately from aggregate chain status.

**Result:** `secure`, `insecure`, `bogus`, or `indeterminate`, with reason codes and per-check results. Check records link RRset -> RRSIG -> DNSKEY -> DS/parent RRset -> anchor. Include expired/not-yet-valid signatures, mismatched digest, missing proofs, and unsupported-policy conditions without conflating them. This is DNSViz-like cryptographic diagnostics, not a promise of exact DNSViz feature/UI parity.

**Storage/flow:** dependency measurements and inventory results feed the validator; emit immutable check nodes/edges and a versioned validation result. PostgreSQL stores current scoped verdict/references; ClickHouse stores checks, signed evidence, and history. Re-evaluation under another time/anchor/policy produces a new result without mutating observations.

```bash
dig @192.0.2.53 example.com. DS +norecurse +dnssec
dig @192.0.2.54 example.com. DNSKEY +norecurse +dnssec
dig @192.0.2.54 missing.example.com. A +norecurse +dnssec
```

These collect inputs; dig does not perform the specified local cryptographic verification. Use a suitable cryptographic DNSSEC validator in addition to the `presolv` query adapter.

**Acceptance:** secure chain, authenticated insecure delegation, wrong DS, invalid/expired RRSIG, valid alternative signature, signed NODATA/NXDOMAIN, wildcard and NSEC3 opt-out cases, unsupported algorithms, unavailable dependencies, and reproducible revalidation using stored evidence.

## Zone transfer (`zone_transfer`)

**Current scope:** one unauthenticated, bounded AXFR over TCP to one of the zone's published nameserver addresses (public glue or resolved addresses of its NS hosts in the latest trace evidence, at most 16). No authorization entry is needed; the server allows or refuses the transfer. An operator can queue one task per published address at once. Results retain counts, response metadata, opening SOA serial, and completion reason, not the transferred RDATA. IXFR, TSIG, and retained zone snapshots below are future work.

**Target/inputs:** explicit zone-at-endpoint, AXFR or IXFR, base serial and an identified baseline snapshot for IXFR application, transfer deadline, byte/RR/message limits. Authentication such as TSIG uses a secret reference, never key material in task/history payloads.

**Attributes:** TCP connection and ordered DNS messages with shared headers/sections, QTYPE AXFR/IXFR, SOA MNAME/RNAME/serial/refresh/retry/expire/minimum, message sequence, record counts, response bytes, and completion reason. Preserve transaction grouping across messages. IXFR requests carry the client's SOA/serial; preserve deletion/addition sequence and serial arithmetic. Store TSIG verification status/key identifier when used, not secrets.

**Result:** refused/not-authoritative responses, connection failure, partial transfer, complete AXFR snapshot, IXFR no-change, delta, or AXFR fallback. AXFR requires validated opening/closing SOA and complete stream framing; IXFR requires its protocol-specific sequence, not merely two SOAs. Apply deltas only to a matching complete baseline. A refusal is a received response, not a timeout.

**Storage/flow:** multi-message measurements -> manifest plus ordered RR chunks -> explicit completion event -> semantic result. Stage snapshot/chunks until completion; partial transfers cannot replace current graph state. PostgreSQL retains snapshot identity/serial/summary and discovered evidence; ClickHouse evidence history retains bounded transfer content under a stated storage policy, not one unbounded broker message.

```bash
dig @192.0.2.53 example.com. AXFR +tcp
dig @192.0.2.53 example.com. IXFR=2026110401 +tcp
```

**Acceptance:** complete multi-message transfer, refused transfer, truncated/disconnected stream, no-change IXFR, valid delta with matching baseline, and AXFR fallback. Successful transfer does not trigger unrestricted automatic expansion of every discovered name.

## Recursive resolver behavior (`resolver_behavior`)

**Current scope:** a recursion test of one of the zone's published nameserver addresses; no authorization entry is needed. By default it follows Zonemaster NAMESERVER01: one A question with RD set for a fresh random name under each of `iis.se.`, `icann.org.` and `ripe.net.`. Recursion is observed only when at least two names resolve (a non-authoritative answer, or a negative answer carrying the queried domain's SOA); one is indeterminate, and all REFUSED is a refusal. Ingestion recomputes this verdict from the stored responses. If the operator configures a recursion fixture that can serve the target, the check instead sends one fresh fixture name, and corroboration requires the expected non-authoritative answer and a matching observation from the authoritative fixture. An explicit refusal is conclusive only for the test scope. Cache/revalidation and DNSSEC checks below are future work.

**Target/inputs:** explicit resolver endpoint and controlled fixture name served by a known authoritative test zone. Specify cold/warm query context, desired RD/CD/DO settings, and authoritative-side observation availability. Never assume a random third-party name is uncached.

**Attributes:** request RD/CD/DO; response RD/RA/AD/AA/TC, RCODE/EDE, answer/authority RRsets and TTLs, timings, retry/fallback, and controlled authoritative query-log correlation when available.

**Result:** recursion observed, refused, no answer, or indeterminate; optional cache/revalidation behavior and DNSSEC behavior are separate contextual findings. RA only advertises capability. A cached answer with RD=0 or RA=1 alone cannot prove open recursion. Use fresh controlled names and authoritative observation to strengthen the inference. Do not label forwarding versus full iteration without sufficient evidence.

**Storage/flow:** task -> fixture-specific dependency/query attempts -> behavior result -> endpoint capability observation in PostgreSQL and evidence/history in ClickHouse. Retain test context so later views do not treat a one-time finding as permanent configuration.

```bash
dig @192.0.2.53 unique-token.probe.example.com. A +recurse +dnssec
dig @192.0.2.53 unique-token.probe.example.com. A +norecurse
```

**Acceptance:** controlled recursive success with upstream evidence, refusal, cached-only answer, advertised RA without successful recursion, and transport failure.

## RDAP enrichment (`rdap_enrich`)

**Current scope:** opt-in domain enrichment via the IANA DNS bootstrap dataset. The worker looks up the exact requested name, so delegated subdomains without their own registration may return not found; no registered parent is inferred. The bootstrap digest and actual lookup subject are retained. The public explorer collects the same probe concurrently with every zone discovery except the root; nameserver discovery and tab reads never start RDAP. Standalone API requests remain supported; see [explorer RDAP](explorer.md#rdap).

**Attributes:** record HTTPS URL/bootstrap provenance, HTTP status, content type, response length/hash, bounded redirects, cache headers/expiry, Retry-After, registry handle/status/events, canonical distinct DNS nameservers (`ldhName`, with `unicodeName` fallback), and registrar name/handle/IANA ID/status/events. Registrar vCards prefer `org` and fall back to `fn` only within a registrar entity; registrant contacts are excluded. Registry `secureDNS` becomes typed `secure_dns`: nullable zone/delegation signing booleans and maximum signature lifetime, plus bounded DS and key lists containing only numeric record fields and digest/public key. Missing metadata is unknown, not false; invalid metadata gives `partial` / `invalid_secure_dns` without discarding other parsed evidence. These are registry assertions, not live DNSSEC validation. Responses are capped at 1 MiB each, three redirects, twelve HTTP requests total, and 30 seconds. Only allowlisted response headers are retained; credentials, cookies, query parameters, raw JSON and registrant contact/personal fields are not stored in RDAP results. HTTPX request logging is suppressed for RDAP calls because URLs may contain private query parameters. Every HTTPS destination and redirect must resolve entirely to public addresses; connections are pinned to a validated address while preserving the original hostname for HTTPS certificate verification and the Host header.

**Result:** `found`, `not_found`, `rate_limited`, `unsupported_bootstrap`, `partial`, `error`, or `not_run`, with completeness reported separately. A `found` result can still be partial when registrar enrichment is unavailable. Registrar information is followed only through a registrar entity's `related` RDAP link. Registration data is not authoritative DNS delegation evidence; differing RDAP nameservers do not overwrite observed parent/child sets.

**Storage/flow:** operator task -> bootstrap/registry/registrar HTTP observations embedded in the typed result -> manifest. PostgreSQL keeps the current minimized result; ClickHouse retains immutable v2 result events. Explorer requests use their separate rate-limited PostgreSQL queue and do not create operator inventory. Bundled RDAP shares a zone discovery run ID, but its nameservers never enter DNS trace membership. Standalone RDAP jobs do not create DNS members. The explorer exposes a narrower non-contact projection of explorer and operator results, omitting response URLs and non-public HTTP evidence, including allowlisting each DS/key object's fields. No raw response JSON is retained.

**Bootstrap cache:** each worker process keeps one successfully validated IANA bootstrap document for one hour, so a sweep of many zones fetches it once instead of per lookup. A cache hit adds no `bootstrap` observation (so it uses one fewer of the twelve requests) and sets `bootstrap_cached=true`, with the original `bootstrap_url`, `bootstrap_sha256` and `bootstrap_fetched_at` retained for provenance. Rate-limited, non-200 and invalid responses are never cached. Injected test clients bypass the shared cache. This is a cache of the IANA service map, not a cache or reuse of DNS responses.

**Sweep:** the `<label>.<tld>.` sweep queues one `rdap_enrich` task per zone with a 12-attempt reservation, lowered to the observed request count when the result is accepted. See the README for the sweep commands.

```sh
observatory probe run example.com. --type rdap_enrich --wait
```

The service URL is derived from IANA bootstrap data, not a fixed endpoint. **Acceptance:** valid bootstrap lookup, registrar `fn` fallback and `org` precedence with malformed vCards, Unicode/duplicate nameservers, absent/false/malformed DNSSEC values and DS/key allowlisting, no matching registration, safe/unsafe redirect, 429/Retry-After, invalid JSON, byte/time limit, and a response whose nameserver list differs from DNS without changing delegation state. Explorer acceptance includes concurrent trace/validation/RDAP execution, single-job quota admission, same-run historical pinning, and side-effect-free registration tab reads.

## SPF policy (`spf_policy`)

**Target/inputs:** explicit policy domain. Static inspection is supported; an SPF authorization evaluation additionally requires client IP, MAIL FROM identity and HELO identity/context.

**Attributes:** TXT answer strings/RRsets and provenance; select SPF version records, concatenate strings within each TXT RR without concatenating separate RRs, and detect multiple SPF records. Record parsed mechanisms/modifiers/qualifiers, include/redirect dependencies, macros, and dependent A/AAAA/MX/TXT evidence where needed.

Dependent address RDATA includes the IP address; MX includes preference and exchange name. Negative lookups retain SOA serial/minimum and TTL context rather than treating an empty answer as a definitive absence. For macro-expanded requests, record the evaluated context and actual QNAME with appropriate access controls.

**Result:** static syntax/dependency findings separately from contextual SPF `pass`, `fail`, `softfail`, `neutral`, `none`, `temperror`, `permerror`. Apply standards-based DNS lookup/void-lookup and MX/PTR expansion limits and macro handling. Missing sender context is `not_run` for authorization, not neutral/pass. Dependency cycles and DNS timeouts are explicit.

**Storage/flow:** TXT observation -> parsed versioned policy -> dependency attempts -> policy/evaluation result. PostgreSQL stores policy fingerprints/current references and dependency edges scoped to the policy; ClickHouse stores all evaluated context and evidence. Do not expose supplied email identities in broad dashboards.

```bash
dig example.com. TXT
dig include.example.net. TXT
dig example.com. MX
```

These inspect policy and selected dependencies, not full SPF evaluation. **Acceptance:** split TXT strings, duplicate SPF RRs, include/redirect cycle, lookup-limit exhaustion, temporary DNS failure, and different verdicts for different supplied client identities.

## DKIM key inspection (`dkim_key`)

**Target/inputs:** signing domain and explicit selector. Selector acquisition remains unresolved; selectors may later come from operator input or separately supplied message metadata. DNS cannot enumerate all selectors; no guessed-selector sweep is implied.

**Attributes:** selector TXT/CNAME chain at `selector._domainkey.domain`, TXT string boundaries, record multiplicity, key tags such as `v`, `k`, `p`, `h`, `s`, `t`, decoded public key/type/size or digest, and dependency TTLs/provenance.

**Result:** key present and parseable, revoked (`p=` empty), missing, invalid/unsupported, or indeterminate. No selector means `not_run: selector_required`, not a missing key. Key validity does not prove any message's DKIM signature.

Message verification is a distinct optional operation requiring the supplied message's signed headers/body and DKIM-Signature fields, canonicalization, body hash, algorithm, signature, timestamps, and signing identity. Do not persist whole messages or personal headers by default; its input/privacy contract must be designed before implementation.

**Storage/flow:** explicit-selector task -> TXT/CNAME attempts -> key result. PostgreSQL associates selector/domain with versioned key evidence; ClickHouse stores observations and key changes. Never interpret a found selector as the complete selector set.

```bash
dig selector1._domainkey.example.com. TXT
dig selector1._domainkey.example.com. CNAME
```

**Acceptance:** supplied selector, absent selector input, split TXT key, revoked key, multiple records, CNAME dependency, and unsupported key algorithm; never emit message-verification success from DNS alone.

## DMARC policy (`dmarc_policy`)

**Target/inputs:** domain to inspect, organizational-domain discovery policy and its dataset/version where used. Message evaluation additionally requires RFC5322.From domain plus actual SPF/DKIM results and authenticated identifiers.

**Attributes:** `_dmarc` TXT RRsets/string boundaries, record multiplicity and syntax, parsed tags including `v`, `p`, `sp`, `adkim`, `aspf`, `pct`, `rua`, `ruf`, and applicable defaults. Record lookup/fallback steps and effective policy source; external reporting authorization lookups are separate dependencies when evaluated. Reporting URIs are policy data, not permission to send reports.

**Result:** policy found, absent, malformed, or indeterminate, with effective scope. Alignment/pass/fail is a separate contextual result requiring SPF/DKIM evidence, not inferred from `p=reject`. Record the DMARC standard/rule version used for discovery and evaluation rather than silently changing organizational-domain behavior.

**Storage/flow:** TXT/dependency attempts -> policy result; PostgreSQL stores domain/effective-policy relationships and versions; ClickHouse stores lookup/evaluation history. No mail sending or report generation is included.

```bash
dig _dmarc.sub.example.com. TXT
dig _dmarc.example.com. TXT
```

These illustrate direct and possible organizational fallback queries; fallback is governed by the selected discovery policy. **Acceptance:** direct policy, organizational fallback, invalid/multiple records, absent policy, strict/relaxed alignment with supplied inputs, and context unavailable.

## CAA policy (`caa_policy`)

**Target/inputs:** domain/hostname; optional requested CA identity, certificate type (wildcard/non-wildcard), and policy context for an authorization conclusion.

**Attributes:** CAA owner, flags/critical bit, property tag/value, alias responses and ancestor lookup path, complete RRsets/TTLs, and parsed `issue`, `issuewild`, `iodef` entries and parameters. Record the effective RRset owner rather than attaching inherited policy as if locally published.

**Result:** observed/effective CAA policy, unknown-critical-property finding, or indeterminate. Apply standards-based alias/ancestor search and wildcard handling. No CAA is not a DNS failure and does not mean all issuance prerequisites are satisfied. CA-specific parameter evaluation needs explicit context; this is not certificate-transparency tracking.

**Storage/flow:** dependency queries -> effective-policy result; PostgreSQL stores policy scope/aliases/inheritance dependencies; ClickHouse stores attempts, RRsets, and evaluation history.

```bash
dig www.example.com. CAA
dig example.com. CAA
```

**Acceptance:** local/inherited policy, alias, wildcard-specific rule, absent CAA, unknown critical tag, and partial lookup path that cannot establish an effective policy.

## Dangling CNAME (`dangling_cname`)

**Target/inputs:** explicit alias name, chain-depth/query limits, optional versioned provider classification rules. Optional service checks need a separately enabled HTTP/TLS adapter and explicit destination rules.

**Attributes:** CNAME owner/target/TTL, DNAME synthesis where encountered, terminal A/AAAA and negative SOA/proof evidence, RCODE, loops, answering endpoint, and dependency outcomes. NXDOMAIN, NODATA, SERVFAIL, and timeout remain distinct.

**Result:** resolvable chain, broken DNS dependency, loop, provider-associated suspected dangling reference, or indeterminate. A broken alias or provider error page is not proof that a resource is available to claim. Do not attempt account registration/resource claiming; report the evidence and confidence instead.

**Storage/flow:** alias/dependency attempts -> chain result; PostgreSQL stores observed alias edges and scoped findings without turning every hostname into a zone. ClickHouse retains chain/evidence history and classification-rule version.

```bash
dig alias.example.com. CNAME
dig target.example.net. A
dig target.example.net. AAAA
```

**Acceptance:** valid chain, confirmed negative terminal, NODATA versus NXDOMAIN, temporary failure, alias loop, and provider classification without a definitive takeover claim.

## Nameserver response-rate-limit characterization (`ns_rate_limit`)

**Current scope:** implemented as an opt-in policy probe. `probe run --type ns_rate_limit --endpoint IP` dispatches over the task bus with allowlist authorization; the staircase plan comes from the policy file's `rate_limit.classes` section, never from the queue. `probe rate-limit measure` runs the same bounded staircase directly from the CLI (`--authorized` required, hard rate/duration caps), and `probe rate-limit analyze` evaluates saved or synthetic evidence offline. Data-driven QNAME/QTYPE/RCODE classes run through the shared presolv query adapter (sequential paced sends, non-recursive, retries disabled). Results embed the evaluated report and evidence in the policy result; per-send attempt events are not published. See the [operator guide](operations.md#response-rate-limit-measurement-and-analysis) and the [evidence models](../src/global_dns_observatory/contracts/rate_limit.py).

**Purpose:** determine whether response limiting is observable under a specified experiment and measure its behavior. External DNS observations cannot reveal the exact configured server rate limit or reliably distinguish all network/server causes.

**Target/inputs:** explicitly authorized endpoint and controlled zone/query classes, experiment ID, configured finite offered-rate stages and durations, concurrency/query/byte ceilings, recovery windows, and stop conditions. Record source IP/site/region and whether NAT, anycast, or intermediate devices are known. Shared infrastructure requires operator coordination. No general-discovery task automatically starts this experiment.

Use baseline, controlled stages, and recovery observations; compare repeated-question/response classes with a control class and distinguish UDP/TCP where tested. Bound the total load to an operator-approved budget and stop on adverse health signals. The specification provides no unrestricted flood command or public-target rate recipe.

**Attributes:** per-attempt shared DNS headers including TC, outcome, byte counts, latency and query/response class; per-window offered versus actually sent queries, valid replies, timeouts, truncations, errors, send shortfalls, observed QPS, response ratio, and control measurements. Preserve how timeouts/windows are assigned; late replies must not be double-counted.

**Result:** `limiting_observed`, `not_observed_within_tested_range`, or `inconclusive`, with confidence, evidence, tested range and conditions. Report the lowest tested stage meeting the versioned detection rule, achieved request/response rates, loss/truncation ratios, and observed recovery. These are experimental estimates, not a server configuration value. Ordinary loss, congestion, saturation, cache effects, upstream limiting, per-source behavior, and anycast changes are explicit alternative explanations.

**Storage/flow:** experiment task -> stages/windows and bounded attempt evidence -> experiment manifest -> semantic result. PostgreSQL stores endpoint/experiment references and latest scoped findings; ClickHouse stores stage/window aggregates and capped detailed attempt evidence with explicit sampling policy. Dropped samples are not missing experiment counters.

```bash
dig @192.0.2.53 fixture.example.com. A +norecurse +tries=1 +timeout=2
dig @192.0.2.53 fixture.example.com. A +norecurse +tcp +tries=1 +timeout=2
```

These single queries illustrate baseline attributes only; dig alone does not characterize rate limiting. A controlled experiment runner is required.

**Acceptance:** a fixture with known limiting behavior, a no-limit fixture within a bounded range, injected network loss, UDP truncation/slip, client send bottleneck, and recovery. Verify counters, confidence/ambiguity, finite stop conditions, and no inference of an exact configured limit.

## Zonemaster-aligned fixture cases

The following cases map relevant [Zonemaster test specifications](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/README.md) to this catalog's probe boundaries. They are additional fixture scenarios, not a claim of full Zonemaster compatibility. Run active protocol, recursion, and transfer cases only against controlled fixtures or explicitly authorized endpoints. A probe should report scoped evidence and uncertainty rather than inherit a pass/fail policy that has not been configured.

The public explorer runs a narrow, single-query version of several of these cases against the target zone's own nameservers during every zone discovery: the NAMESERVER01–13/15 protocol queries (including one RD=1 query for a name under a non-existent TLD and one AXFR request of which only the first message is read), CONNECTIVITY01–04, ADDRESS01–03, DELEGATION02/03/05, CONSISTENCY05 and the DNSSEC policy cases. It keeps only summary fields, never zone data, and is not a substitute for the operator probes above. See [explorer Tests and zone health coverage](explorer.md#tests-and-zone-health-coverage).

| Zonemaster cases | Probe area | Additional fixture scenarios |
|---|---|---|
| [BASIC01](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Basic-TP/basic01.md), [BASIC02](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Basic-TP/basic02.md), [DELEGATION01](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Delegation-TP/delegation01.md), [DELEGATION04](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Delegation-TP/delegation04.md), [DELEGATION06](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Delegation-TP/delegation06.md) | `dns_trace` | Parent and child both answer authoritatively; parent delegation exists but child is lame; only some or no listed servers respond; NS answers without an SOA; candidate name is not a zone apex. Preserve the parent-side evidence when child verification fails. |
| [DELEGATION02](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Delegation-TP/delegation02.md), [DELEGATION05](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Delegation-TP/delegation05.md), [DELEGATION07](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Delegation-TP/delegation07.md), [NAMESERVER06](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver06.md) | `dns_trace`, address completion | NS names resolve to shared or distinct IPv4/IPv6 addresses; an NS name is a CNAME; parent glue is absent, stale, or disagrees with child-side address data; child NS data agrees or disagrees with the parent set. Keep glue, child data, and independent address resolution as separate evidence. |
| [ADDRESS01](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Address-TP/address01.md), [ADDRESS02](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Address-TP/address02.md), [ADDRESS03](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Address-TP/address03.md) | Address and reverse-DNS follow-up | Cover reachable and unreachable endpoint addresses, private/reserved addresses, absent PTR, and PTR names that do or do not include the NS hostname. Treat global reachability as vantage-point-specific; keep reverse-name observations distinct from forward resolution and do not infer hostname ownership from PTR alone. |
| [CONNECTIVITY01](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Connectivity-TP/connectivity01.md), [CONNECTIVITY02](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Connectivity-TP/connectivity02.md), [DELEGATION03](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Delegation-TP/delegation03.md), [NAMESERVER13](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver13.md) | DNS transport | Test UDP success, timeout and truncation followed by TCP success or failure, plus TCP-only failure. Preserve each transport attempt and response independently; a successful fallback must not erase UDP truncation. |
| [CONSISTENCY01](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Consistency-TP/consistency01.md), [CONSISTENCY02](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Consistency-TP/consistency02.md), [CONSISTENCY03](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Consistency-TP/consistency03.md), [CONSISTENCY04](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Consistency-TP/consistency04.md), [CONSISTENCY05](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Consistency-TP/consistency05.md), [CONSISTENCY06](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Consistency-TP/consistency06.md) | `dns_trace`, SOA/NS inventory | Give authoritative servers matching and conflicting SOA serial, RNAME, MNAME, refresh/retry/expire/minimum, and NS sets. Include parent/child NS mismatch. Compare per-endpoint observations only when collection is complete; distinguish inconsistency from timeout, stale evidence, and partial coverage. |
| [NAMESERVER01](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver01.md), [NAMESERVER02](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver02.md), [NAMESERVER05](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver05.md), [NAMESERVER07](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver07.md), [NAMESERVER08](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver08.md), [NAMESERVER09](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver09.md), [NAMESERVER10](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver10.md), [NAMESERVER11](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver11.md), [NAMESERVER12](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver12.md) | `dns_trace`, `resolver_behavior`, DNS request evidence | On controlled authorities, compare A and AAAA handling, mixed-case QNAME handling, EDNS support, and responses to unsupported EDNS version/options/flags. Detect an unexpected upward referral separately from an ordinary referral. Record exact request flags and response behavior; do not treat an unsupported feature or malformed test response as proof of general server failure. |
| [NAMESERVER03](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver03.md) | `zone_transfer` | AXFR to a published nameserver address succeeds, is refused, or ends with a truncated/disconnected stream. A refusal is distinct from transport failure, and a partial transfer must not replace complete inventory. |
| [DNSSEC01](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec01.md), [DNSSEC02](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec02.md), [DNSSEC03](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec03.md), [DNSSEC04](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec04.md), [DNSSEC05](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec05.md), [DNSSEC07](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec07.md), [DNSSEC08](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec08.md), [DNSSEC09](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec09.md), [DNSSEC10](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec10.md), [DNSSEC11](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec11.md), [DNSSEC14](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec14.md), [DNSSEC16](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec16.md), [DNSSEC17](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec17.md), [DNSSEC18](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/DNSSEC-TP/dnssec18.md) | `dnssec_inventory`, `dnssec_validate` | Exercise supported and unsupported DS digests/DNSKEY algorithms, DS-to-key mismatch, expired and not-yet-valid signatures, signed and unsigned delegation states, NSEC/NSEC3 parameters and denial proofs, DNSKEY key-size policy, and CDS/CDNSKEY presence, validation, and parent trust. Keep inventory observations separate from cryptographic verdicts and make algorithm/key-size policy versioned. |
| [CONNECTIVITY03](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Connectivity-TP/connectivity03.md), [CONNECTIVITY04](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Connectivity-TP/connectivity04.md), [NAMESERVER04](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver04.md), [NAMESERVER15](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/Nameserver-TP/nameserver15.md) | Multi-vantage and optional diagnostics | If available, retain source address/site, observed ASN and IP prefix, and queried versus responding address so diversity and source-address behavior can be evaluated without conflating them. Software-version disclosure is an optional, explicitly authorized diagnostic; retain only the minimum evidence needed and do not treat a banner as a verified software identity. |

These scenarios complement each probe's acceptance list above. Tests requiring multiple network vantage points, a reverse-DNS policy, a configured minimum NS count, or local algorithm/key-size policy remain indeterminate until those inputs and their versions are supplied.

## References

- [BIND dig manual](https://bind9.readthedocs.io/en/latest/manpages.html#dig-dns-lookup-utility) for query syntax and option semantics.
- [DNSViz](https://dnsviz.net/) for the intended authentication-chain and resolution-path diagnostic model.
- [Zonemaster test case specifications](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/README.md) for the test-case catalog referenced by this crosswalk.
- [RFC 4035](https://www.rfc-editor.org/rfc/rfc4035.html) for DNSSEC validation procedures, together with applicable updates and selected algorithm policy during implementation.
