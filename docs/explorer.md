# Search zones and nameservers

The explorer is separate from the administration console and Grafana. It starts
with the default Compose stack, needs no visitor account for searching, and listens on
**http://127.0.0.1:8081/**. [DNS lookup](#dns-lookup) queries resolvers or
nameservers directly, in bulk. Optional explorer accounts add
[managed zones](#accounts-and-managed-zones) for organizations.
The [interactive API reference](http://127.0.0.1:8081/api/docs) is served by
the same FastAPI process under `/api/`; the discovery worker is a separate
process without an HTTP listener.

## Start it

Set `GDO_EXPLORER_DB_PASSWORD` and `GDO_EXPLORER_WORKER_PASSWORD` to different
random secrets in the private `.env` used by the existing stack (local development
falls back to `explorer_dev` and `explorer_worker_dev`). These are
database role passwords, not user accounts. Keep the existing Compose project
name and volumes. From the project root:

```sh
docker compose -p gdo-mvp up -d --build
```

For Podman use `podman-compose` in place of `docker compose`. Rebuild the base
app/migration image too when upgrading an existing deployment. Open the explorer
and enter a DNS name in the single search box; stored zones and nameservers both
appear as you type. Submitting a name opens its exact stored match. An unknown name
offers **Discover … as zone** and **Discover … as nameserver**; choosing one requests
discovery; **Rediscover** queues
fresh measurements. Hints, ordinary reads and shared run links never send probes.
Run `GET /api/v1/history?kind=zone&name=...` to find previous run IDs and pass
`run_id` to the detail endpoint to inspect that observation rather than the latest.

## Views

### Inventory-wide views

Open **Statistics** for counts and DNSSEC and IPv6 coverage across all public
zones observed by the observatory. It ranks zones by total descendants and
direct child zones, and nameservers by the number of distinct observed zones
that list them. Health coverage includes only zones with a score from the
current checker version. Evidence freshness is based on the newest retained
zone or nameserver evidence: under one day, under seven days, under 30 days,
or older; zones inferred only as a parent have unknown freshness. The
single-nameserver list includes zones with one distinct listed server when at
least one of their parent or child NS listings is complete and valid. The
DNSSEC failures list includes stored `bogus` and `indeterminate` verdicts.
These figures describe the observatory's dataset, not the entire DNS.

Open **Zone Map** to browse the same zones as a network. Links are based on
recorded referrals, not guessed from names. A link's weight is the number of
observed descendants below its child, excluding the child itself. A leaf has
weight zero. Hidden zones still count. The map defaults to three DNS labels;
increase the label limit for deeper zones, or select a node and focus its
branch to browse children outside the display budget. Cytoscape lays out the
visible graph; toggling overlays recolors it without rerunning the layout or
reloading the graph. Use **Delegations**, **DNSSEC**, **IPv6**, **Health** or
**Freshness** to color nodes by their own state. Edges keep their descendant
weight and, for evidence overlays, are colored by the good-state share in the
child's subtree: secure among validated DNSSEC results, IPv6-present among
known IPv6 results, good/fair among scored health results, or fresh/recent
among zones with known freshness. Grey means there is no conclusive evidence
in that subtree. Hover an edge to see the per-state counts. Select a row in
the accessible zone table or click a node to inspect its state, subtree
breakdown, and **Recorded relationships** below the map. This panel shows
the recorded delegating parent and the nameservers listed by the parent,
child apex, or both, with each listing's source, time and completeness. It
uses the same evidence selection as Statistics (complete listings preferred,
then most recent). A listed server is not necessarily authoritative. Select
a nameserver to open its matching relationship list in Explorer. Use the zoom
controls or mouse wheel, drag to pan, arrow keys with the map focused, or
Fit map to reset the viewport.

DNSSEC uses stored zone-targeted validator results. IPv6 means at least one
listed nameserver resolved to a terminal AAAA address, including when a
recorded alias chain leads there. Glue and probe reachability do not count.
Incomplete evidence stays unknown; older observations may lack the evidence
needed for a conclusive negative. Health uses the latest stored score for the
current checker version; zones without that score are unknown. Freshness
thresholds are measured when the view is requested, using retained evidence
timestamps. Both views read stored data and never send DNS probes. They do not
expose managed-zone memberships or import metadata.
The public read endpoints are `/api/v1/analytics/summary`,
`/api/v1/analytics/graph`, and `/api/v1/analytics/relationships?zone=<zone>`.
The relationship endpoint accepts `limit` (1–100) and `offset` for pagination.

### Relationship Network

Open **Relationship Network** for an inventory-wide graph, starting with the
DNS root where it was observed. Zones are circles; nameserver hostnames are
diamonds. The graph has three types of arrows:

- **Zone delegation:** referring parent zone → delegated zone.
- **Parent NS listing:** delegated zone → nameserver listed in its referral.
  Select the arrow to see which parent supplied the listing.
- **Child-apex NS listing:** nameserver → zone whose apex lists it.

The network uses retained public observations and the same per-zone listing
selection as Statistics, not a union of superseded runs. It shows detached
zones without inventing referrals. Address records and verification of
authoritative service are not part of this network.

By default, the overview and zone views group identical nonempty **child-apex
NS sets**. Choose **Grouping source** to instead group by parent referral NS
sets, or use child-apex sets with parent referral fallback for zones without a
child-apex listing. Sets remain exact: other relationship edges connect to a
group only when their full nameserver set matches. An **Extends set** arrow goes from a smaller set to an immediate
strict superset; select the arrow to see the added nameservers. Hover over or
select a set to see its members. Parent referrals remain parent-listing edges;
they connect to a set only when their observed members match exactly.
Turn off grouping to see individual nameservers. A nameserver deep link always
opens the ungrouped graph so its original direct relationships stay visible.
Set equality and inclusion compare listed members only, not verified hosting.

**Open in network** and **Network** links in Explorer, Zone Map, and DNS lookup
open a node and its direct neighbors, not the whole graph. In Lookup, these
links appear beside IN NS results and known zones or authoritative targets.
The originating zone, when supplied, highlights its recorded links to the
nameserver. Click another node and choose **Explore**, or follow a
node link in the accessible **Visible nodes** or **Visible relationships**
tables. **Number of hops** lets you choose 1–6 hops from the focused node,
or from the DNS root in the overview. The chosen value stays in effect when
you search for or follow another node within the network. **All observed**
also includes detached observations. Choose **Force-directed (scattered)**
or **Orbit (circular)** under **Layout algorithm**. Both center the overview
on the DNS root when it is on the page, or center a focused view on its
selected node. Zone labels remain enabled at every depth. Larger results
are paginated.
Viewing the network does not start
discovery or publish Lookup results as topology evidence.

The public read endpoint is `/api/v1/analytics/relationship-network`. Pass
`kind=zone|nameserver` and `name` for one hop; `zone` is optional context
for a nameserver. Use `depth` (1–6) to expand, `grouped=true` for the
set view (overview or zone focus), and `group_source=child|referral|fallback`
to select which listing source forms the sets. `offset` and `limit` (1–500)
page large results.

### Zone and nameserver views

A zone opens on these tabs:

| Tab | Shows |
|-----|-------|
| Summary | Default tab. Zone health score and grade, test coverage, the failed and warning tests, per-category scores, key facts (delegation path, addresses, SOA serial, median response, DNSSEC algorithms, DS, denial of existence, registrar, expiry) and a nameserver table. Outcome and category entries open **Tests** with the visible search filled in. |
| Delegation graph | Every zone cut recorded by the run, laid out from `.` down to the zone. Select a zone or nameserver for details and a link to its own view. |
| Tests | Zonemaster-related cases with the health score, one text search, coverage gaps, and expandable supporting evidence. Search by test ID, category, outcome, finding or evidence; **Issues** shows failed and warning checks. Clear the search to include every test, including not-tested cases. Uses only the selected snapshot, including the conformance probes, name/PTR/ASN lookups and DNSSEC profile collected during discovery; opening the tab sends no queries. |
| Nameservers | Summary metrics (servers, addresses, median, fastest and slowest response), zone-wide findings, and one card per nameserver with each address's direct SOA check. |
| DNSSEC | A summary of the RRSIGs the validator received, with their attributes and validity windows, plus the validator's chain of trust grouped by zone, with the validator version, trust-anchor digest and a digest of each response it checked. |
| RDAP | Registration collected with the selected zone discovery: registry, registrar, registered nameservers, DNSSEC metadata and HTTP status details. No separate lookup action. |
| Evidence | The raw trace records and per-server attempts. |
| History | Previous runs; select one to pin that observation. |

A nameserver opens on **Addresses**, **Timings** (per-address samples with
median, minimum and maximum), **Configuration** (findings plus decoded flags,
RCODE, EDNS version and NSID), **Zones** (listings observed for this host) and
the same **Delegation graph**, **DNSSEC**, **Evidence** and **History** tabs.

"Latest snapshot" is the most recent run that targeted the entity itself. A
newer run that only passed through it (for example a nameserver lookup that
crossed its zone) appears in **History** but does not replace the latest view,
because only targeted runs carry validation and direct server checks.

### Tables and search

Tables keep cell values on one line without truncation. Scroll a table sideways
when its columns do not fit; the scroll area can also receive keyboard focus.
Open **Columns** to choose visible columns or **Reset columns** to restore them
all. At least one column stays visible. Choices are remembered per table type
in this browser, across organizations and snapshots; only column preferences,
not row data, are saved. If browser storage is unavailable, an error is shown
and column selection still works for the current view.

Existing list filters use one case-insensitive text search instead of dropdowns
or multi-select chips. Searches include hidden-column values. The relationship
list in **Delegation graph** searches relationship types, names and addresses.
Nameserver links in **Lookup** and in Explorer's zone and delegation views open
the nameserver's **Delegation graph** with its **Relationship list** expanded.
When the link identifies a zone or listing type, the list focuses on matching
records; select **Show all relationships** to remove that restriction. Explorer
links preserve the snapshot run, while Lookup uses the latest stored snapshot.
If none exists, use **Discover now**; following the link does not start discovery.
The public **Zone / Nameserver** selector, organization chooser and action/form
selectors remain: they select context or configure an action, not search filters.

### Delegation graph legend

- Each box is a zone cut. The root carries the trust-anchor ring; the target
  zone is highlighted. Boxes along the path to the target show **DS**,
  **DNSKEY** and, for the target, **SOA** nodes coloured by the validator.
  A dashed **no DS** node is a proven unsigned delegation.
- Edges: blue is secure (`DS → DNSKEY ✓`), dark grey insecure (`no DS ·
  unsigned`), red bogus (`chain broken ✗`), amber indeterminate, light grey
  not validated. A dotted edge means the run recorded no referral for that cut.
- Nameservers list **P** and/or **C** when the parent delegation or the zone's
  own NS RRset lists them. In the target zone a dot shows the direct check:
  green answered authoritatively, amber warning, red failed, grey not checked.

### Nameserver findings

Findings are derived from the stored observations only:

- parent and child NS RRsets differ, or only one side was observed;
- only one nameserver listed;
- an in-bailiwick nameserver without parent glue;
- no address, or no IPv4 or no IPv6 address, observed;
- an address not sampled in this run: the worker skips address families it
  cannot reach (for example IPv6 on an IPv4-only host), a zone run stops when
  its query budget runs out, and a nameserver run samples at most three
  addresses;
- timeouts and errors, non-NOERROR RCODEs, and answers without the AA flag
  (lame for the zone). AA is only expected when the host is listed for the
  run's target zone;
- a truncated UDP answer (the TCP retry is reported);
- SOA serials that differ between addresses or servers.

### Tests and zone health coverage

The **Tests** tab maps retained observations to related
[Zonemaster test cases](https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/README.md).
It is not a Zonemaster execution or a promise of full test-suite conformance.
Links open the original specifications; each row states the narrower scope
actually assessed.

- **BASIC01/02:** authoritative apex evidence and at least one observed working
  SOA endpoint.
- **DELEGATION01/04/06/07:** nameserver count in complete observed NS sets
  (names only, not full per-family redundancy), authority at sampled addresses,
  apex SOA presence, and parent NS names appearing in complete child sets.
  Additional child NS names are allowed by the parent-subset test. The root
  has no parent requirement.
- **CONNECTIVITY01/02:** every probed address answers SOA and NS over UDP and
  over TCP. An address the probe host itself cannot route to (for example IPv6
  from a host without IPv6 connectivity) is recorded as `no_route`. It is left
  out of the verdict of every direct-probe check and listed in a note; the check
  is inconclusive only if no address was reachable. **CONNECTIVITY03/04:** origin AS and announced prefix per address
  family (Team Cymru IP-to-ASN DNS service); a single AS or prefix for all
  addresses of a family is a warning.
- **CONSISTENCY01/02/03/04/06:** SOA serial, RNAME, timers and MNAME compared
  across at least two distinct responding endpoints, and child NS owner/name/TTL
  consistency where complete sets from multiple endpoints were retained.
  **CONSISTENCY05:** parent glue equals the addresses the NS names resolve to.
- **ADDRESS01–03:** nameserver addresses outside IANA special-purpose space,
  a PTR record per address, and a PTR name that matches an NS name using it.
- **DELEGATION02/03/05:** no address shared by different NS names, the parent
  referral fits a 512-byte UDP answer without EDNS, and no NS name is a CNAME.
- **NAMESERVER01–13, 15:** open recursion (RD=1 for a name under a
  non-existent TLD), EDNS0 with and without OPT, anonymous AXFR, reply source
  address, apex AAAA, NS name resolution, upward referral for `.`, mixed-case
  QNAME answer and case preservation, EDNS version 1 (BADVERS), unknown EDNS
  option and flag, OPT kept in truncated 512-byte DO answers, and
  `version.bind` disclosure (warning; Zonemaster rates it informational).
- **DNSSEC02/08/09:** matching target-zone DS/DNSKEY/SOA validator checks.
  The root has no parent DS; its DNSKEY observation maps to the trust-anchor check.
- **DNSSEC01/03/04/05/06/07/10–18:** DS digest and DNSKEY algorithms (RFC 8624),
  NSEC3 iterations and salt (RFC 9276), signature lifetime (expired, <12 h
  remaining, >180 days), RRSIG or TC in a 512-byte DO DNSKEY answer, DNSKEY and
  DS publication, an NSEC/NSEC3 proof for a random non-existent name, DNSKEY/SOA/NS
  signed by every DNSKEY algorithm, RSA key size, and CDS/CDNSKEY presence,
  validity and signing by a key the current DS trusts. These checks are not
  applicable to an unsigned zone.

An **observed pass** is limited to its stated evidence. **Inconclusive** means
the necessary observations or completeness scopes are missing, including old
snapshots without those scopes. **Not tested** means the required test was not
performed or is not applicable. Neither state is treated as failure or silently
counted as a pass. The overview shows coverage counts, not a percentage health
score or an unqualified "healthy" verdict.

Missing direct samples, unreachable worker address families, a single SOA
endpoint, partial discovery, and lookups that did not finish in time all
remain visible as coverage gaps. Snapshots taken before the conformance probes
and DNSSEC profile existed list those cases as not tested; rediscover the zone
to evaluate them. Opening the tab never starts probes.
Pinned historical observations are evaluated independently of the latest run.
See [the probe fixture crosswalk](probes.md#zonemaster-aligned-fixture-cases)
for the broader planned acceptance coverage.

### Zone health score

The Summary and Tests tabs show one score from 0 to 100, computed by the API
(`apps/explorer_api/health.py`) from the test outcomes of the selected
snapshot and returned as `health` in the zone detail. The worker stores the
same result per run, which the managed-zones table and CSV export read:

    score = round(100 × (pass + warning / 2) / (pass + warning + 3 × fail))

Inconclusive and not-tested cases do not count; they lower the **coverage**
figure (conclusive ÷ (conclusive + inconclusive)) shown next to the score.
A failure weighs three times a pass, and a warning counts half. A bogus
DNSSEC chain caps the score at 40 and grades the zone Unhealthy.

| Grade | Rule |
|-------|------|
| Healthy | no failures and score ≥ 90 |
| Minor issues | score ≥ 75 |
| Degraded | score ≥ 50 |
| Unhealthy | below 50 |
| Not enough evidence | no conclusive test |

Each category (Basic, Delegation, Connectivity, …) gets its own score with
the same formula.

The Tests tab filters by outcome (toggle buttons with counts; not-tested
cases are hidden by default) and by category; **Show all** resets both.

### NSID display

NSID payloads are shown as decoded text when every byte is printable
(e.g. `920m19`), otherwise as `0x<hex>`. The raw hex is always in the
tooltip and in the Evidence data.

### RDAP

Every new **zone** discovery collects RDAP concurrently with the DNS trace and
independent DNSSEC validator, using the IANA bootstrap to contact the registry
directly. This is one discovery job and one quota admission, not an additional
queued lookup. Nameserver-only discovery and root discovery do not query RDAP.
The lookup uses the exact submitted name: a subdomain such as `www.example.com.`
may not have its own registration, even when `example.com.` does; no registered
parent is inferred.

The tab is read-only, with no separate lookup button or polling. It displays
only the RDAP observation from the selected discovery, with the same run ID
and its own measurement timestamps. Pinning History also pins RDAP. Older
snapshots and runs that merely passed through this zone may have no RDAP;
rediscover the zone to collect it. Independent operator or standalone RDAP
results are never substituted into a DNS snapshot.

RDAP nameservers do not replace observed DNS delegation data. `secure_dns`
contains the registry's `secureDNS` metadata: nullable `zone_signed`,
`delegation_signed`, `max_sig_life`, and allowlisted `ds_data` (key tag,
algorithm, digest type, digest) and `key_data` (flags, protocol, algorithm,
public key). Missing booleans remain unknown, not false. These are registration
assertions, **not cryptographic validation**; use DNSSEC for live validation.
Malformed DNSSEC metadata is reported as a partial observation with reason
`invalid_secure_dns`, retaining other parsed registry evidence.

The DNS job's completeness remains based on DNS evidence; an RDAP error or
partial result is explicitly shown without hiding successful DNS discovery.
The RDAP verdict and
completeness are separate: for example, `found` with `partial` can mean the
registry responded but related registrar enrichment was unavailable.
`not_found`, `rate_limited`, `unsupported_bootstrap`, `partial`, `error` and
`not_run` are shown as such rather than presented as successful registrations.

`GET /api/v1/zones?name=...&run_id=...` includes the minimized same-run `rdap`
observation, or `null` when not collected. The standalone endpoints remain
available for API clients and use the same queue and limits as DNS discovery:

1. `GET /api/v1/rdap?name=example.com.` reads the latest exact-name observation
   (zone discovery, standalone or operator) as `{"item": ...}`, or
   `{"item": null}` if none is stored. It never queues
   a lookup.
2. `POST /api/v1/rdap/discoveries` with `{"name":"example.com."}` returns HTTP
   `202`, a job with `id`, `name`, `state`, `submitted_at`, `observation` and
   `failure`, and a `Location` header. The name is canonicalized; the root,
   IP literals and excluded local/special namespaces are rejected.
3. Poll `GET /api/v1/rdap/discoveries/{id}`. States are `queued`, `running`,
   `complete`, `partial` or `failed`. Completed and partial jobs include the
   minimized `observation`; a failed job has a `failure` object. An expired
   job returns `410`. HTTP `429` and `Retry-After` on submission indicate
   explorer admission limits; an RDAP server's own `429` instead appears
   in the observation as the `rate_limited` verdict and HTTP evidence.

The public result exposes registry and registrar handles, status, events,
registered nameservers, DNSSEC registration metadata, registrar name/IANA ID, bootstrap provenance,
and HTTP stage/status/Retry-After. It does not expose registrant contact data,
raw RDAP JSON, response URLs, redirect targets or other HTTP headers. This
projection also applies to previously stored operator RDAP observations.
The [interactive API reference](http://127.0.0.1:8081/api/docs) describes
the response fields.

## Reading the results

- The delegation graph follows recorded parent referrals from `.`. A parent NS
  listing, a child listing, an address supplied as glue and an authoritative
  address answer are distinct observations. Not every listed server was queried.
- Nameserver discovery needs only the hostname. The authority that supplied its
  address is not necessarily a zone served by that host. Served-zone listings
  are observational, not a reverse directory of the DNS.
- Direct timing is for the specified address, query, transport and measurement
  location. A timeout is not a successful response with a long latency. Missing
  measurements are not evidence a configuration feature is disabled. All
  explorer measurements come from the single vantage point running the worker.
- DNSSEC status is scoped to the validated question and time. `secure` is
  cryptographic validation; `insecure` is an unsigned path; `bogus` means
  validation failed; `indeterminate` means no conclusion. Historical traces
  without validation remain **not validated**. Glue is not a validated RRset.
  Only the zone a run targets is validated; nameserver runs are not.

## DNSSEC validation

Validation is independent of the delegation trace. The worker runs a
libunbound validator (`apps/explorer_api/_validator.py`) in a separate,
CPU- and memory-limited process with an 18-second deadline. It uses only the
root trust anchor from Debian's `dns-root-data` (`/usr/share/dns/root.key`)
and never falls back to system DNS. The explorer image installs
`python3-unbound`, `python3-dnspython` and `dns-root-data` from the
distribution for this reason; the validator runs under `/usr/bin/python3`,
not the application's interpreter.

For each zone from the root to the target it reports checks of these kinds:

| Check | Meaning |
|-------|---------|
| `trust_anchor` | The root DNSKEY RRset validated against the packaged anchor. |
| `ds_match` | An authenticated parent DS RRset matched a validated child DNSKEY RRset. `unknown` when the DS was authenticated but no DNSKEY validated. |
| `dnskey_rrset` | The zone's DNSKEY RRset validated. |
| `insecure_delegation` | The parent proved, with NSEC or NSEC3 (including opt-out), that no DS exists: an unsigned delegation. |
| `authenticated_denial` | A validated denial of existence for the DS or the target SOA. |
| `target_rrsig` | The target's apex SOA validated to the root. |

An NXDOMAIN target, or an unsigned answer without NSEC or NSEC3 proof, is
`indeterminate` rather than `insecure`.

Each check's `validator_evidence.signatures` lists up to 16 RRSIGs parsed from
the answer and authority sections of that check's own response, i.e. the
validator's fresh queries in the same run. Nothing is re-queried when the tab
is read. Each entry carries the `dig +dnssec +multiline` fields (owner, TTL,
type covered, algorithm, labels, original TTL, inception, expiration, key tag,
signer, base64 signature) plus `validity` (`valid`, `expired`,
`not_yet_valid`), `lifetime_seconds` and `remaining_seconds`, all measured
against the response's `observed_at`. The validity state describes only the
time window; the check verdict reports whether the signature validated
cryptographically. The DNSSEC tab de-duplicates these signatures into a
**Signatures (RRSIG)** summary with a validity-window bar and a dig-style
record for each. Snapshots taken before this field existed say the details
were not recorded.

## DNS lookup

**DNS lookup** in the header (`#view=lookup`) sends live queries and shows the
raw answers, like `dig`, for one name or many at once. It needs no account.

1. **Host:** type one DNS name or IP address and press **Look up** or Enter.
   Turn on **Multiline** to paste one name per line or upload a `.txt` or
   `.csv` file (only the first CSV column is used). There is no line limit.
   **Clean up list** strips URLs, ports, e-mail users, `*.` prefixes, comments
   and duplicates. Turning off **Multiline** submits only the first line and
   keeps the rest of your draft. An IP address becomes a PTR lookup of its
   reverse name.
2. The **RR type**, **Nameservers**, and **Class** selectors sit on one line
   below the Host search.
3. **RR type:** open the dropdown to select one or more of the 37 record
   types, including `ANY`, `AXFR`, DNSSEC and service records. `A` is
   preselected in a new draft.
   **Class CH** asks a server about itself (`version.bind`, `hostname.bind`)
   and allows only TXT with a resolver or custom nameservers.
4. **Nameservers:** open the dropdown to select any combination of the
   sources below. New drafts start with Quad9 (`9.9.9.9`) if enabled;
   otherwise the first enabled resolver is used. **Use default nameserver**
   resets the selection. Answers from different servers are shown together
   for comparison.

   | Source | Asks |
   |------|------|
   | Public resolvers | Pick individual resolvers or use **Select all public resolvers**. |
   | Iterative | Every nameserver of the name's zone, found by a fresh walk from the root for each name: the parent's delegation NS plus the zone's own apex NS. |
   | Authoritative | Only the nameservers in the zone's own apex NS RRset, found by the same walk; a zone whose apex NS cannot be read reports `no_zone_ns`. |
   | Parent zone | The parent zone's nameservers, which serve the delegation NS, DS and glue. |
   | Custom nameservers | Up to 64 public IP addresses or host names that you enter. |

5. **Query options:** Select the **?** next to any setting for a short
   explanation, even when the setting is disabled. Press Escape or click
   outside to close the help. Options include RD, CD and AD flags; EDNS with
   DNSSEC OK, NSID, cookie, client subnet and buffer size; TCP only; timeout (1–10 s) and retries
   (0–3); IPv4, IPv6 or both; **Show trace** lists every step of the walk from
   the root (iterative, authoritative and parent sources); **First server only** asks
   the first server in each selected source;
   **Every address** asks each IPv4 and IPv6 address of a server instead of
   the first usable one. A truncated UDP answer is retried over TCP.

**Look up** (or Ctrl+Enter) queues the request and opens its result at a
shareable link (`#view=lookup&id=…`). Invalid lines (bad syntax, multicast or
unspecified addresses) are listed with
their line number and reason; the rest still run, and **Remove listed lines
from the form** deletes them from the box. A request with no valid line
returns `422`. An identical request that is still running is joined instead
of being sent again.

The result shows progress and refreshes every second until it finishes:

- **Messages** shows one dig-style block per server, grouped by name and type,
  with status, flags, transport, time, size, EDNS details and the ANSWER,
  AUTHORITY and ADDITIONAL sections. With several servers, each group says
  whether all returned the same answer or how many different answers came back.
  The first 100 records of a message are shown; the rest load 5,000 at a time.
- **Table** shows one row per server with the first answer records.
- Filter by text, outcome (also by clicking an outcome count), **Only answers
  that differ between servers** and **Trace steps**. The chosen view is
  remembered in the browser.
- Each name links to [zone or nameserver discovery](#views) (`#q=name`
  discovers it as a zone and, below an apex, as a nameserver); NS and SOA
  targets and server host names open nameserver discovery. **+** adds a name
  to the lookup form.
- **CSV** and **JSON** export every message and record, streamed from the
  database. CSV cells starting with `=`, `+`, `-`, `@` or a control character
  are prefixed with `'` so spreadsheets do not run them as formulas.
- **Cancel** stops a lookup; only the client that submitted it may cancel
  (others get `403`). A queued lookup stops at once; a running one within
  about a second. Results collected
  so far are kept and the state becomes `partial`; questions that were never
  sent are not counted as done.
- **Edit as new lookup** copies the request, including every name, back into
  the form.

Finished lookups are deleted 30 days after they last changed; the link then
returns `404`. Anyone with the link can read them. AXFR answers are stored in
full; most servers refuse transfers.

The same API is available under `/api/v1/lookup/options`, `POST /api/v1/lookups`
(with the `X-GDO-CSRF: 1` header) and `/api/v1/lookups/{id}`, `/results`,
`/export?format=csv|json` and `/cancel`; see the
[API reference](http://127.0.0.1:8081/api/docs).
To combine sources in one API request, set `servers.mode` to `selected` and
provide `resolver_ids`, `iterative`, `authoritative`, `parent`, or `custom` as needed.
Existing single-mode requests and their saved results remain supported; lookups
saved before the `iterative` mode existed show their walked servers as Iterative.

## Accounts and managed zones

Searching and discovery stay anonymous. Anyone can create a local explorer
account (email and password, at least 12 characters) via **Sign in** in the
header. Accounts are unrelated to admin-console users and Grafana.

An account can create organizations and belong to several. The creator is the
**owner**; owners invite people with a single-use link (valid 1–30 days, shown
once), change roles, remove members, rename or delete the organization. Every
member can manage the organization's zones, nameserver groups and imports, and
any member can leave. An organization always keeps at least one owner. The same
zone can be managed by several organizations; observations stay shared and
public.

**Managed zones** (header link, or **Add to …** on a zone view) opens tabs:

| Tab | Shows |
|-----|-------|
| Zones | One row per zone: health score and grade, failed/warning counts, DNSSEC status, nameserver count, SOA serial(s), median response, registrar, registration expiry, last discovery, nameserver group with its conformance score and drift, tags and notes. Columns sort; one text search matches zone, tag, note, registrar, group or status (for example **Unhealthy**, **bogus** or **drift**). **Export CSV** downloads the whole list. Rows can be edited, rediscovered or removed. **Bulk discovery** rediscovers all zones of the organization, the zones with one tag, the zones assigned to one nameserver group, or the rows the current search shows (see below). |
| Nameserver groups | Expected delegations, see below. |
| Import CSV | Upload or paste a CSV, review the preview, then apply. |
| Members | Members, roles, invitation links, password change and (owners) deletion. |

**New organization**, **Add zone**, **New group** and **Invite member** open
forms in a right-side panel only when selected. Zone and group **Edit** actions
use the same panel. Close, Cancel or Escape dismisses it and returns focus to
the action; on small screens the panel fills the width. Dismissal is disabled
while a save is in flight to prevent ambiguous or duplicate submissions. Errors keep the form
and entered values visible. Successful saves refresh the list. A newly created
invitation link stays in the panel for copying until deliberately dismissed;
the token cannot be retrieved again afterward. Invitation creation remains
owner-only.

Managed zones are rediscovered automatically when their latest run is older
than `GDO_EXPLORER_MANAGED_INTERVAL` hours (default 24). Newly added zones
are queued at once. Scheduled jobs run at a lower priority than interactive
discoveries, never count towards the 32-job public cap or a client's quota,
and are limited to a backlog of 64. A zone whose discovery failed in the last
hour is retried later. Joining an interactive request to a queued scheduled
job promotes it.

### CSV format

Import and export use UTF-8 CSV with a header row. Import columns:

| Column | Required | Meaning |
|--------|----------|---------|
| `zone` | yes | Public zone name; trailing dot optional; IDNs are converted. |
| `tags` | no | Tags separated by `;` (at most 20, 50 characters each). |
| `notes` | no | Free text, at most 2000 characters. |
| `nameserver_group` | no | Name of an existing nameserver group in the organization. |

Header names are case-insensitive. Unknown columns are ignored, so an export
can be edited and imported again. A zone not yet managed is created; an
existing one is updated, and blank cells keep its current value. Invalid names,
the root zone, duplicates and unknown groups are reported per line and skipped.
The preview stays available for one hour; applying it twice has no further
effect. Files are limited by `GDO_EXPLORER_IMPORT_MAX_BYTES` (default 2 MiB),
and an organization by `GDO_EXPLORER_ORG_ZONE_LIMIT` zones (default 1000).

The preview has one text search for zone, action (**New**, **Update**,
**Unchanged**, **Error**), tags, notes, group, changes or error details. It
searches the entire preview before pagination, not just the visible page.
Changing the search returns to the first page. Search does not restrict
**Apply**: applying still processes all valid new and updated rows.
`GET /api/v1/orgs/{org_id}/imports/{import_id}?q=...&offset=0` accepts up to
200 search characters; the existing `action` API parameter remains supported.

The export adds `health_score`, `health_grade`, `failed`, `warnings`,
`inconclusive`, `dnssec`, `nameservers`, `soa_serial`, `median_ms`,
`registrar`, `registration_expires`, `last_discovery`, `nameserver_group`,
`ns_conformance` and `ns_drift`. Cells beginning with `=`, `+`, `-`, `@`, tab
or carriage return are prefixed with `'` so spreadsheets do not run them as
formulas.

### Nameserver groups and conformance

A nameserver group is the delegation a set of zones should have: one or more
nameserver hostnames, optionally with the addresses each must resolve to,
whether a DS record is expected at the parent, and the expected SOA MNAME and
RNAME. Assign a group to zones in the table, on import, or when adding them.

To create a group from an existing delegation, enter a zone under **Discover
from zone** in the group editor. The editor is filled from the zone's latest
discovery: the apex NS hosts with their observed addresses, DS presence and the
SOA MNAME/RNAME. If the zone has never been discovered, a discovery from the
root is started first; **Rediscover** always starts a new one. These discoveries
count toward the public discovery limit. Review the filled fields, then save. The
same data is available from
`GET /api/v1/orgs/{org_id}/ns-groups/discover?zone=example.com`, which returns
404 if the zone has no observation yet.

The latest discovery of each assigned zone is compared with its group:

| Component | Weight | Score |
|-----------|--------|-------|
| Nameservers | 50 % | Apex NS set vs. group hostnames: matched ÷ (expected ∪ observed). Missing and unexpected names count alike. |
| Addresses | 20 % | Only for group hosts that list addresses: matched ÷ (expected ∪ observed) over those hosts. |
| DS | 15 % | Only if set: DS present at the parent as expected. |
| SOA | 15 % | Only if set: share of MNAME/RNAME that match. |

Components the group does not define are left out and the remaining weights
re-scaled. `conformance = round(100 × Σ weight × score ÷ Σ weight)`; 100 is a
**match**, anything less is **drift**, and the drift reason lists missing and
unexpected names and addresses, DS and SOA mismatches. A zone without an
observed apex NS set is **unknown**.

### Bulk discovery

`POST /api/v1/orgs/{org_id}/discoveries` queues a rediscovery for a selection of
the organization's zones. The body is one of:

```json
{"scope": "org"}
{"scope": "tag", "tag": "prod"}
{"scope": "group", "ns_group_id": "…"}
{"scope": "zones", "zones": ["example.com", "example.net"]}
```

Tags match case-insensitively. Zones that the organization does not manage are
ignored. Jobs go to the background queue (priority −1, requester
`managed-bulk`), so they run after interactive discoveries and do not count
toward the public discovery limit. Zones already queued or running are reported
as `pending`, and zones discovered within the last
`GDO_EXPLORER_BULK_RECENT_MINUTES` minutes (default 10) are reported as
`recent`; neither is queued again. The response (202) gives `matched`,
`queued`, `pending`, `recent` and `queued_zones`. An empty selection returns
404. The table shows how many zones are being discovered and refreshes until
they finish. While bulk jobs are queued, the 24-hour scheduler adds nothing new,
because both share the background backlog limit.

### Account administration

Sessions are HttpOnly, `SameSite=Strict` cookies limited to `/api/` and valid
for 14 days; only a SHA-256 of the session token is stored. They are marked
`Secure` when requests arrive over HTTPS, or always/never with
`GDO_EXPLORER_COOKIE_SECURE=true|false` (set `true` behind a TLS-terminating
proxy). State-changing account requests require the `X-GDO-CSRF: 1` header and
a same-origin `Origin`. Login is limited per client (10 per minute) and per
account (20 per 15 minutes); registration to 5 accounts per client per hour.
An account can own at most `GDO_EXPLORER_ORG_LIMIT` organizations (default 20).

There is no email delivery. Reset a forgotten password on the host; the
command prompts for the new password (at least 12 characters) and signs the
user out everywhere:

```sh
docker compose -p gdo-mvp exec -it explorer \
  python -m apps.explorer_api.accounts reset-password user@example.org
```

### API keys and rate limits

Scripts can authenticate with an API key issued in the
[admin console](admin.md#rate-limits) instead of a session cookie. Send it as
`Authorization: Bearer gdo_…` or `X-API-Key: gdo_…`. Requests then act as the
key's account. POST requests still need the `X-GDO-CSRF: 1` header.

- An unknown or revoked key gets `401`.
- If the database can't be reached to check a key, the request gets `503`.

The admin console can limit API requests per minute:

- per client IP for anonymous callers;
- per account and per group for signed-in callers.

Over a limit, `/api/` returns `429` with a `Retry-After` header. Changes made in
the console take effect within 30 seconds.

Behind a proxy or rootless port forwarding, every client may share one peer
address. In that case they also share the anonymous limit.

Upgrading applies migrations `0019_explorer_accounts.sql` and `0020_explorer_bulk_discovery.sql`; rerun explorer provisioning afterwards so the API role may call `enqueue_managed`.
`0023_response_discovery.sql` adds `enqueue_discovery`; rerun explorer provisioning (the `migrate` service does this) so the worker role may call it. Until then the worker logs a warning per job and keeps storing runs.
`0021_explorer_lookup.sql` adds DNS lookups and the public resolver list; the
`migrate` service provisions the explorer roles again when
`GDO_EXPLORER_DB_PASSWORD` is set, so run it and then restart `explorer` and
`explorer-worker`. The worker scores
new runs as they finish and backfills older stored runs in the background; to
do it immediately run
`python -m apps.explorer_api.worker --backfill` in the `explorer-worker`
container.

## Operational boundaries

Reads use PostgreSQL projections over published explorer results and accepted
operator DNS traces (including their retained direct measurements). No access
to raw wire captures, policy results or admin routes is granted. New explorer
runs use a separate durable PostgreSQL queue and do not create inventory,
recurring probes, sweeps, transfers or rate experiments. The worker role may
only append bounded response summaries to the observatory's
[response-apex discovery](discovery.md#response-apex-discovery-response_apex-version-1)
queue through `gdo_explorer.enqueue_discovery`; zones they prove are
inventoried automatically and re-traced daily (see `discovery-auto` below).
Resolver responses are not sent to that queue. Separately, every completed
IN lookup of any type and server mode with a NOERROR answer queues an Explorer
zone discovery (`lookup-auto`) for each queried name, without per-lookup or
hourly caps. It runs behind interactive discoveries and skips zones with an
existing or pending zone run. A failed verification (for example a name that
is not a zone apex) is not published and is not retried automatically for one
day, but its responses still feed response-apex discovery, which finds the
enclosing zone. Only a trace confirming the requested apex publishes an
Explorer snapshot. Zones in `gdo_explorer.discovered_zone` are re-traced as
`discovery-auto` jobs every `GDO_EXPLORER_DISCOVERED_INTERVAL` (default one
day), up to `GDO_EXPLORER_DISCOVERED_WINDOW` (default 200) per scheduling cycle. The HTTP role may
submit a bounded job but cannot modify published observations or choose a
destination port or probe type; only DNS lookups accept destination addresses,
and only unicast ones (private and reserved ranges included).

DNS lookups run in their own worker process, `explorer-lookup-worker`
(`python -m apps.explorer_api.worker --lane lookup`), while `explorer-worker`
runs only the discovery lane (`--lane discovery`) together with scoring,
scheduling and run expiry. Each lane holds its own Postgres advisory lock, so
exactly one process serves it and lookups never compete with discovery for
threads or CPU. Without `--lane` one process serves both lanes. Up to
`EXPLORER_LOOKUP_SLOTS` (default 4, 8 in compose) lookups run at once,
each with up to `EXPLORER_LOOKUP_CONCURRENCY` (default 64) queries in flight
and at most `EXPLORER_LOOKUP_WALKS` (default 16) parallel root walks. Lookups are not limited per client and do
not count towards the discovery admission limit or queue cap; a bulk request
may hold any number of names. Only the worker sends packets, always to port
53: resolver addresses come from the admin-managed list (unicast
addresses only, see [Admin console](admin.md#public-resolvers)), custom
addresses must be unicast, and custom host names and iterative, authoritative
or parent servers are resolved by discovery's iterative walk from the root (NS,
SOA, A and AAAA only, without recursion), not by libunbound. Every destination
is screened again right before each send; a multicast or unspecified address is
recorded as `non_unicast_destination` and not queried. Private, loopback and
reserved addresses are queried. Lookup answers are never
cached or reused; walks may start from a cached root referral (see below), but
parent-server lookups always walk live. A walk looks up a nameserver's A and AAAA
addresses at once on one of `GDO_TRACE_FAMILY_THREADS` (default 32) threads
shared by the process; when all are busy it asks for them one after the other,
so nested walks do not multiply threads. AXFR is streamed to the database over TCP and stored in full.

The worker runs up to `EXPLORER_WORKER_SLOTS` (default 16) discoveries at once,
each without a query or time cap (only the 512-record snapshot limit applies),
and is woken by a PostgreSQL `NOTIFY` when a job is queued, with a 5-second
fallback poll. Only the process holding the queue lock runs jobs; a standby
replica takes over when it exits. Equivalent in-flight requests join the same
job.

Discovery favours speed over politeness: queries are never paced. Each run
shares one multithreaded presolv engine, sends independent probes (root SOA,
delegation hops, glueless nameserver lookups, server checks, the child SOA and
per-address samples) in parallel, and runs DNSSEC validation alongside the
trace. Each run may send at most 256 queries within 30 seconds.

DNS answers are never cached or reused, not even within a run. Only root
and TLD referrals may be reused, through the worker's referral cache. Its
lifetime is set in the [admin console](admin.md#root-and-tld-referral-cache)
(`-1` never expires, `0` off, otherwise a cap in seconds; default 3600), and
the worker re-reads the setting every minute. With the cache on, walks reuse
cached root referrals, and glueless nameserver lookups also reuse cached TLD
referrals. A cached hop sends no query and appears in no evidence. Every other
hop, including the traced zone's own delegation and glue, is queried live,
even when a concurrent probe has just asked the same question. A stale entry
is dropped as soon as its servers stop answering, and the walk is repeated
live from the root. Identical evidence re-observed by such repeated live queries is
listed once in the result, and only distinct records count towards the
512-record limit. The DNSSEC validator is a fresh libunbound process per
run; whatever it holds in memory while chasing the DS/DNSKEY chain is
discarded when that single validation exits.

After the trace of a zone, discovery runs the Tests probes in parallel with
validation and RDAP:

- **Conformance queries** go directly to every public address of the zone's
  nameservers (at most 32), one fresh query per test with one UDP retry and a
  2-second timeout: SOA/NS over UDP and TCP, SOA without EDNS, apex AAAA, EDNS
  version 1, an unknown EDNS option and flag, a DNSKEY query with DO and a
  512-byte buffer, `version.bind` (CH TXT), a recursive query for a name under
  a non-existent TLD, `.` NS, a mixed-case SOA and an AXFR request. Only the
  first AXFR message is read, to tell whether a transfer is offered; no zone
  data is kept. Up to 8 parent servers get a referral query without EDNS.
  Only header fields, EDNS metadata, RRset owner/type/count and a sanitized
  80-character `version.bind` banner are stored.
- **Lookups** run in a separate libunbound process with an 11-second budget:
  A/AAAA (and CNAME) for each NS name, PTR for each address, and the origin AS
  and prefix from the public Team Cymru IP-to-ASN DNS service. Unanswered
  queries are cancelled and reported as missing, not failed.
- **DNSSEC profile:** the validator process also fetches DNSKEY, DS, CDS,
  CDNSKEY, NSEC3PARAM, SOA and NS for the zone and a random non-existent name,
  and reports key algorithms, sizes and tags, DS/CDS matches, signers per RRset
  and the denial proof.

A failure in these probes only drops Tests evidence; the trace,
validation and RDAP are kept.

Admission allows six new jobs per client in a rolling minute, shared across
zone, nameserver and RDAP discoveries, with at most 32 queued or running jobs
overall. There is no separate per-name cooldown or hourly job limit. Once a
job finishes, the same name can be rediscovered immediately if the client has
quota available; equivalent in-flight requests join the existing job without
using another admission. `429` includes `Retry-After`. Client identity uses
the connection peer, not arbitrary forwarded headers; behind a reverse proxy,
its clients will share a quota by default. Terminate TLS at a trusted proxy
and apply request/body and connection limits before exposing this anonymous
service beyond localhost.

New explorer DNS and RDAP observations are retained for 30 days, then return
`410 Gone` by job/run ID until their 60-day job tombstone is removed. Operator
observations follow the main stack's retention. A failed worker job does not
overwrite the previous result. Outbound UDP/TCP 53 from the discovery
infrastructure is necessary for live DNS observations; a blocked or incomplete
path cannot be shown as secure. RDAP discovery additionally requires public
HTTPS access to IANA and the selected registry and, when provided, its related
registrar. Only HTTPS port 443 and validated public destinations are allowed.
