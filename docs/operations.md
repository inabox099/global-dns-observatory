# Operator guide

Start with the [local quickstart](../README.md#quickstart). Keep the same Compose
project name for all commands so they use the same volumes. The examples below
use `podman-compose`; substitute `docker compose` if using Docker.

## Local inventory

The image includes only the starter inventory and root hints. To apply a
custom inventory, mount it read-only rather than baking it into the image:

```sh
podman-compose -p gdo-mvp --profile tools run -T --rm --no-deps \
  -v "$PWD/config/inventory.local.yaml:/tmp/inventory.yaml:ro" \
  cli inventory apply /tmp/inventory.yaml
```

Use `:ro,Z` instead of `:ro` if rootless Podman with SELinux needs a private
label on a file you own. Applying identical inventory is a no-op; changing it
back to an earlier version still records a new revision.

`probe run --wait` returns 0 when a complete run has exported its history,
3 for a terminal partial or expired run, and 4 when its 300-second wait
expires. Invalid input returns 2. Operational errors are not DNS negatives.

## IANA TLD sweeps

The operator scope is any well-formed DNS name except the root (special-use and
private names included); the sweep label is `example`. A sweep traces and performs an RDAP lookup for `example.<tld>.` for every TLD
in [IANA's list](https://data.iana.org/TLD/tlds-alpha-by-domain.txt). The
scheduler needs outbound HTTPS to `data.iana.org` to fetch the list.

```sh
observatory sweep start        # request a sweep; the scheduler fetches the latest list
# Alternatively, reuse a stored list without fetching:
observatory sweep start --stored
observatory sweep start --list-version 1  # replace 1 with a stored version_id
observatory sweep status       # state, list version, progress by probe type and state (--json available)
observatory sweep report       # outcomes, RDAP verdicts, budget, existing zones + registrar
observatory sweep pause        # stop dispatching; resume with `sweep resume`
observatory sweep cancel       # end a pending sweep, or withdraw queued tasks; running ones finish normally
observatory tld-list refresh   # optional: fetch, validate and store the list now; no DNS queries
observatory tld-list show      # latest stored IANA version
```

Run these through the `cli` service as shown in the quickstart. Choose one `sweep start`
variant; optionally add `--trace-allowance N` (unlimited by default) and `--window 4` (the default).

- `sweep start` only records a **pending** sweep; it makes no network call. The
  **scheduler** then fetches the latest list, stores it in PostgreSQL
  (`tld_list_version`/`tld_list_entry`), registers every `<label>.<tld>.` in the
  inventory (source `iana-tld-sweep`), queues two items per zone (`dns_trace`,
  then `rdap_enrich`) and makes the sweep `active`. No `tld-list refresh` is
  needed, and a restarted scheduler picks a pending sweep up again.
- The list is fetched from that exact URL only (no redirects, 256 KiB cap,
  `text/plain`, 10-second operation timeouts, and a 20-second elapsed-download
  check between chunks) and must parse as
  400-5000 unique LDH labels including `com`. A list identical to the stored
  one is reused. A different list that is not newer by IANA version is
  rejected, so a stale mirror cannot roll the sweep back. A running sweep keeps
  its list when a newer one is stored later.
- A failed fetch or list-validation/storage rejection is recorded on the sweep (`sweep status`
  shows the last error and the attempt) and retried after 60, 120, 240 and 480
  seconds; the fifth failure makes the sweep `failed`. A scheduler that stops
  mid-fetch is retried when its 120-second lease expires. There is **no
  fallback to an older stored list**: start from one deliberately with
  `sweep start --stored` or `--list-version` (for example when offline).
- Only one sweep may be pending, active or paused at a time.
- The scheduler keeps `--window` sweep tasks outstanding (default 4) and
  dispatches one task at a time. Manually requested runs always go first. A
  paused or cancelled sweep dispatches nothing.
- Each result is classified per zone: `zone` (delegation found), `nonexistent`
  (authoritative NXDOMAIN for `<label>.<tld>. NS`), `undetermined` (the trace ended
  without an authoritative answer, e.g. timeouts, or the name exists but is not a
  delegated zone), or `pending`. RDAP adds `found`/`not_found`/`rate_limited`/…
  and, when the registry names one, the registrar. `not_found` and
  `nonexistent` are findings; `undetermined` is **not** proof of absence.
- A TLD with no `<label>.` name is recorded as `nonexistent`; the sweep never
  retraces a zone it has already completed.
- There is no daily attempt budget; sweep throughput is bounded by the worker
  concurrency (see [Operation and recovery](#operation-and-recovery)).
- The IANA RDAP bootstrap file is cached in each worker process for one hour and
  reused across lookups; results record `bootstrap_cached`,
  `bootstrap_sha256` and `bootstrap_fetched_at`. The sweep does not add
  nameserver probes: rate-limit and record checks need an explicit `authorized`
  entry, and AXFR/recursion checks run only when scheduled or requested.

## Opt-in nameserver policy probes

Tracked zones include inventoried, swept and automatically discovered zones. Tracking a
nameserver does
**not** authorize rate-limit or record testing. Enable those checks only for
endpoints you own or have explicit authorization to test. RDAP is an opt-in
enrichment of the tracked domain via IANA's bootstrap data. No probes run by
default or on trace discovery.

AXFR (`zone_transfer`) and recursion (`resolver_behavior`) are DNS protocol
checks: a nameserver answers or refuses them like any other query, so they need
**no** `authorized` entry. They run only against the zone's own published
nameserver addresses: the public glue or resolved addresses of its NS hosts in
the latest `dns_trace` evidence, at most 16 per zone. Run `dns_trace` first;
without trace evidence there is nothing to test. See
[AXFR and recursion checks](#axfr-and-recursion-checks).

Create `local-policy/policy.yaml` (or set `GDO_POLICY_DIR` to an operator-owned
host directory). Start with `authorized: []`. Add one entry to `authorized`
per approved combination of `zone`, `endpoint` (public unicast IP, DNS port 53),
and DNS `probe_type` (`ns_rate_limit`,
`mx_lookup`, `cname_lookup`, `caa_policy`, `spf_policy`, `dmarc_policy`,
`dkim_key`, `dnssec_inventory`, `nameserver_content`, or `https_lookup`).
Older `zone_transfer` and `resolver_behavior` entries are still accepted but
ignored; the admin console marks them *Not needed*. The
worker and CLI read the same file. Replace it atomically to add or revoke
authorization, or [edit it in the admin console](admin.md#manage-the-authorization-policy).
DKIM entries must include the same `parameters.selector` used
on the command line. The examples below are not pre-authorized by the sample
policy; add only reviewed entries for endpoints you control or are explicitly
authorized to test. For example, append an exact-scope entry (replace the
address only with an approved endpoint):

```yaml
authorized:
  - zone: example.com.
    endpoint: 192.0.2.53
    probe_type: caa_policy
  - zone: example.com.
    endpoint: 192.0.2.53
    probe_type: dkim_key
    parameters:
      selector: default
```

The `192.0.2.0/24` address is documentation-only; it will not be accepted as
a live authorized endpoint.
On a native install, set `GDO_POLICY_CONFIG` to the file path for both processes.

For record and rate-limit checks, use the policy override with the same project
name for startup and CLI commands. Set `TRACKED_ZONE` and `AUTHORIZED_IP` to your
allowlisted scope before running:

```sh
podman-compose -f compose.yaml -f compose.policy.yaml -p gdo-mvp up -d --build
podman-compose -f compose.yaml -f compose.policy.yaml -p gdo-mvp --profile tools run -T --rm --no-deps cli \
  probe run "$TRACKED_ZONE" --type caa_policy --endpoint "$AUTHORIZED_IP" --wait
```

- Read `verdict`, `reason`, and `policy_result` in `probe status <run-id>`.
  `--wait` exit 0 means the observation is complete, not that policy passed.
  Revoked authorization before dispatch produces `not_run` without DNS traffic.
  Policy history is in ClickHouse `policy_events_read` and `policy_results_complete`.

DNS content probes preserve query attempts, response wire and typed RRsets.
Available families include MX/address observations, bounded CNAME following,
CAA, static SPF/DMARC parsing, selector-specific DKIM key inspection,
DNSKEY/DS inventory, NS/SOA, and HTTPS DNS records. DNSKEY/DS collection does
not perform cryptographic DNSSEC validation. These probes are opt-in and
require an endpoint allowlist entry.

```sh
observatory probe run "$TRACKED_ZONE" --type caa_policy --endpoint "$AUTHORIZED_IP" --wait
observatory probe run "$TRACKED_ZONE" --type dkim_key --endpoint "$AUTHORIZED_IP" \
  --selector default --wait
observatory probe run "$TRACKED_ZONE" --type rdap_enrich --wait
```

RDAP follows the IANA DNS bootstrap response and a registrar entity's related
RDAP link when present. Requests are HTTPS-only, destination-checked, bounded
to 1 MiB per response, three redirects and 30 seconds total. Results retain
response digests, allowlisted cache/rate headers and non-personal registration
fields; they do not retain raw JSON or registrant contact fields. RDAP data
does not replace observed DNS delegation.

### AXFR and recursion checks

Pass one published nameserver address with `--endpoint`; the CLI rejects any
other address and lists the known ones. The policy override is not needed. In
the admin console, **All published nameservers** queues one task per address.
Recurring fan-out needs migration `0022_protocol_recurring_fanout.sql`, which the
`migrate` service applies; it allows one live recurring task per address instead
of one per zone and check.

```sh
podman-compose -p gdo-mvp --profile tools run -T --rm --no-deps cli \
  probe run "$TRACKED_ZONE" --type zone_transfer --endpoint "$PUBLISHED_NS_IP" --wait
podman-compose -p gdo-mvp --profile tools run -T --rm --no-deps cli \
  probe run "$TRACKED_ZONE" --type resolver_behavior --endpoint "$PUBLISHED_NS_IP" --wait
```

By default the recursion check follows Zonemaster NAMESERVER01: it asks the
nameserver (RD=1) for an A record of one fresh random name under each of
`iis.se.`, `icann.org.` and `ripe.net.`. It reports `recursion_observed` only if
at least two names resolve (a non-authoritative answer, or a negative answer
carrying the queried domain's SOA). One resolved name is `indeterminate`, all
REFUSED responses are `recursion_refused`, and `RA=1` alone is never proof.
Ingestion recomputes the verdict from the stored responses and rejects a result
that does not match them. The worker only enforces public unicast addresses; the
console, scheduler and CLI enforce "published" before admitting a task.

Optionally, configure a `recursion_fixture` mapping in `policy.yaml` (the worker
then needs the policy override). When the fixture can serve the target, the
recursion check uses it instead of the out-of-zone names:

```yaml
recursion_fixture:
  zone: controlled.example.   # replace with a zone you control, outside the tracked zone
  answer_ip: 192.0.2.1        # must match the fixture's wildcard A answer
  observation_dir: observations
```

Serve the configured positive wildcard A answer for fresh names under the
fixture zone. A trusted authoritative log adapter must publish `<token>.json`
atomically in `observation_dir`, with `qname` (full canonical query name),
`qtype: "A"`, and `observed_at` (UTC ISO 8601 timestamp). The directory is
relative to `policy.yaml` unless absolute. Synchronize clocks and publish
within two seconds of the DNS response. The stack consumes these files; it
does not provision the fixture zone or log adapter. Without corroboration,
a matching answer is indeterminate, not proof of recursion. Expire old
observation files on the producer side.

- AXFR records a conclusive allow or refusal separately from interrupted or
  failed transfers. Only metadata is retained, not transferred records.
- `recursion_observed` violates the authoritative-only policy. `RA=1` alone
  is not proof; neither a referral nor a refusal is a recursive answer.
- Neither probe updates delegation inventory or runs response-rate experiments.
- Read results with `probe status <run-id>` as for the other policy probes.

## Query pacing

Outgoing DNS queries can be paced per category (core, discovery, lookup). Set
the limits under [Rate limits](admin.md#rate-limits) in the admin console;
`0` means unlimited. Each category has two limits: a total rate in queries per
second, and a rate per nameserver IP.

**How the limits are applied**

- **Core:** the scheduler divides the core limits by the number of live
  workers and stamps the result on each task. Tasks that are already queued keep
  their old rates.
- **Discovery and lookup:** each runs in a single Explorer worker, which reloads
  the limits every minute.
- **Batches:** queries are spaced evenly as they are sent. Concurrent batches
  respect the limits on average, not burst by burst.

**Effect on measurements**

Pacing applies to every DNS send, including the probes in the
response-rate-limit staircase below. A low limit therefore caps the rates that
staircase can measure.

## Response-rate-limit measurement and analysis

```sh
observatory probe rate-limit measure --endpoint 192.0.2.53 --zone example.test. --authorized
```

`measure` sends a bounded staircase of fixed-rate queries to **one endpoint you
operate** — `--authorized` is required. By default it checks positive SOA and
NXDOMAIN classes separately, with baseline and control checks per stage, two
repetitions, and recovery probes after a limited stage. Hard caps: 1000 qps per
stage, 6 stages per class, 50 s per stage, 4096 planned sends and 300 s
execution time. `--query-class ID,QNAME,QTYPE,RCODE,RATES` (repeatable;
colon-separated rates) defines custom classes. Keep raw evidence with
`--out evidence.json`.

```sh
observatory probe rate-limit analyze --demo
observatory probe rate-limit analyze --evidence evidence.json
```

`analyze` evaluates synthetic or saved evidence offline and makes no network
requests. Both commands work without the running stack. See the
[version 2 evidence models](../src/global_dns_observatory/contracts/rate_limit.py).

```sh
observatory probe run "$TRACKED_ZONE" --type ns_rate_limit --endpoint "$AUTHORIZED_IP" --wait
```

Host-side CLI use (outside the compose network) needs the published ports and
explicit roles: export `POSTGRES_HOST=127.0.0.1 RABBITMQ_HOST=127.0.0.1
CLICKHOUSE_HOST=127.0.0.1`, run `migrate` as `POSTGRES_USER=observatory`
(superuser), and runs as `POSTGRES_USER=observatory_runtime` with
`POSTGRES_PASSWORD="$POSTGRES_RUNTIME_PASSWORD"`.

Bus-dispatched runs require the endpoint, zone, and probe type to be
allowlisted in the policy file, and the staircase plan (`rate_limit.classes`,
stage and timeout bounds) comes from that file — never from the queue. Define
each class with its `qname`, `qtype`, expected `rcode`, and increasing rates. A
`qname` without a trailing dot, or `@` for the apex, is placed inside each
authorized zone, so one plan can serve several zones; an absolute name fits only
its own zone, and rate-limit checks for other zones are denied. The
worker sends paced sequential queries through the shared presolv adapter with
a plan-sized budget, and the result event embeds the evaluated report and raw
evidence (no per-attempt events). Results land in `run_status.policy_result`
like other policy probes.

The report shows the observed limiting-onset QPS range, per-repetition recovery
bounds, and per-stage slip fraction and drop counts where server counters
support attribution. Received `TC=1` responses are client-verified slips;
client timeouts remain **unanswered**, not confirmed drops. Sends are
sequential, so each drop stalls the next send by one timeout: onset upper
bounds report the planned stage rate, with achieved rates visible per stage.
A recovery estimate is not the configured window. Exit 0 means the evidence was
analyzed, not that the result is conclusive.

## Review results

Open <http://localhost:3000/d/gdo-ns-glue> (development login: `admin` /
`admin_dev`, unless changed in `.env`). The run command prints a filtered link.

- PostgreSQL panels show run/export state, current NS, scoped glue, independent
  address evidence, parent/child differences, direct authority, and completeness.
- ClickHouse panels show individual attempts and manifest-verified results for
  the selected run. Duplicate delivery/export does not inflate read counts.
- Default scope is the configured primary target; change it to `com.` or `.` to inspect dependencies.
- Current-state panels may retain evidence from older runs. Check each row's
  time, endpoint and run ID. History panels always use the selected run.
- `complete_empty` for a glue scope means the parent supplied no glue in that
  referral. No scope/rows means unavailable evidence, **not** proven absence.
- Associated in-domain and sibling glue within the supplying parent's
  bailiwick are retained. Other additional addresses are untrusted; independently
  resolved addresses are never relabeled as glue.
- An NS listing does not verify every address. `directly_observed` means an
  associated endpoint has supplied authoritative evidence for that zone.

Open <http://localhost:3000/d/gdo-sweep-overview> for the `<label>.<tld>.` sweep:
its state, IANA list version and any list-fetch error, then progress, trace
outcomes, RDAP verdicts, the daily attempt budget and the registrars of zones
that exist. Pick a sweep from the **Sweep** selector; a pending or failed sweep
has no zones yet, so only its status row is filled.

Open <http://localhost:3000/d/gdo-nameservers> for the nameserver view. Set
**Nameserver contains** to filter every panel.

- One row per delegation and nameserver shows `bailiwick` and `address_status`.
  `glue` means this delegation's own referral carried the address;
  `glue_other_zone` means another referral did. `missing_glue_in_bailiwick` is a
  delegation defect.
- `not_attempted` with `skipped:depth_limit` means the host was found too deep in
  the dependency chain to resolve.
- Per-FQDN and per-address tables show every IPv4/IPv6 address, whether it came
  from glue or resolution, NSID instances, and anycast status.
- Anycast is never proven from one site: several NSIDs behind one address make it
  `suspected`. Many operators return no NSID.
- The per-address SOA check of the target shows outcome, serial and
  `serials_behind`, which flags secondaries that have not yet picked up the
  latest serial.
- Addresses of an IP family the site cannot reach are listed but not queried.

## Response-apex discovery

The `discovery` service automatically inventories zone apexes that observatory and Explorer responses prove and that are not yet known zones ([rules](discovery.md#response-apex-discovery-response_apex-version-1)). There is no approval step and no daily cap: each new zone gets a daily `dns_trace` in the **Discovered zones** group and a daily Explorer trace. The Explorer worker schedules up to `GDO_EXPLORER_DISCOVERED_WINDOW` (default 200) due discovered zones per cycle, each re-traced every `GDO_EXPLORER_DISCOVERED_INTERVAL` (default `24 hours`). The service logs queue depth, the age of the oldest pending response and outcome counts every minute. To stop core inventory additions, disable the `discovery:response_apex` inventory source.

List the newest discovered zones and their evidence:

```sh
podman-compose exec postgres psql -U observatory -d observatory -c "
SELECT n.canonical_name, c.state, o.source_mode, o.basis, o.first_subject, o.sightings, o.last_seen_at
FROM observatory.candidate_observation o
JOIN observatory.zone_candidate c USING (candidate_id)
JOIN observatory.dns_name n USING (name_id)
ORDER BY o.first_seen_at DESC LIMIT 50"
```

Rows with outcome `failed` record their last database error in `last_error`.

## Operation and recovery

Compose runs `GDO_WORKER_REPLICAS` (default 2) core workers and
`GDO_INGESTION_REPLICAS` (default 2) ingestion consumers. The workers share the
`gdo.tasks` queue, and each one heartbeats under its own startup ID. The scheduler
keeps up to `GDO_WORKER_CONCURRENCY` (default 16) tasks dispatched or running per
live worker, and each worker runs that many concurrently. A grant is addressed to
the least-loaded worker for accounting, but whichever worker receives it runs it
and takes it over when it starts. There is no outstanding
request limit and no daily attempt budget. A trace has no attempt, time,
referral-hop or dependency-depth cap and sends are not paced; each attempt waits
two seconds and is retried at most once per endpoint. A running trace expires only
when its worker stops heartbeating for 60 seconds. Every unicast destination,
private and reserved ranges included, may be queried; only multicast, unspecified
and zone-scoped addresses are refused.

Each ingestion consumer stores up to `GDO_INGESTION_CONCURRENCY` (default 8)
result events in parallel, each on its own reused database connection. Events
of one execution are serialised by a row lock; a transaction that Postgres
aborts as a deadlock is retried.

Every `gdo.*` queue holds at most `GDO_QUEUE_MAX_LENGTH` messages (default
100000; `0` is unlimited). When a queue is full, RabbitMQ rejects new messages
and publishers wait and retry with backoff, so workers slow down instead of
failing. RabbitMQ cannot change a queue's limit in place: on startup an empty
queue with a different limit is recreated, while a non-empty one makes the
service exit with a message to drain or delete the queue first.

Each dispatch records an attempt allowance (none for a trace unless the sweep
was started with `--trace-allowance`, 12 for RDAP and 4096 for a rate
experiment). When a result is accepted, the charge is lowered to the
attempts that execution actually used, so a trace that finished in 9 queries is
charged 9; the daily total is reported, not enforced. An interrupted grant gets at most
one replacement execution under the same run ID; terminal DNS results are never
automatically rerun. Expired tasks remain visible.

Grant expiry and in-process grant consumption prevent redelivery from starting
duplicate network work. The worker has broker credentials only.
Runtime PostgreSQL and ClickHouse exporter users are separate from migration
owners and read-only Grafana users.

```sh
podman-compose -p gdo-mvp logs --tail=80 scheduler worker ingestion migrate
podman-compose -p gdo-mvp exec -T postgres psql -U observatory -d observatory \
  -c 'SELECT * FROM observatory.run_status ORDER BY created_at DESC LIMIT 10'
```

`history_pending`/`export_error` indicate export lag, not DNS failure. Restoring
ClickHouse lets the exporter retry its durable outbox. Missing manifests never
publish current inventory; malformed/conflicting evidence is quarantined in
PostgreSQL and counted in run status when its task is identifiable. Malformed
tasks go to `gdo.quarantine`. RabbitMQ management is at <http://localhost:15672>.
Inspect health failures/logs before rerunning a partial trace.

If rootless Podman reports `.erlang.cookie: eacces`, a root `rabbitmq-diagnostics`
or `rabbitmqctl` call created the cookie before the broker's first boot. The
Compose health check runs as the `rabbitmq` user to prevent this. Restart the
container and the image entrypoint restores the cookie's ownership. Never erase
the volume to repair it.

To upgrade, retain the original project name and volumes, back up PostgreSQL,
rebuild the image, then run `up -d` again. The migration ledger verifies checksums.
A pre-ledger database is adopted only if its columns/constraints match migration
0001. Do not edit an applied migration or reapply 0001 manually. Database-owner
credentials and the initial Grafana role must exist before running migrations.
Password changes on existing volumes require explicit database/broker rotation;
changing `.env` alone does not rotate existing accounts. Upgrades that change a
service's major version need the data steps in
[Upgrading the service stack](#upgrading-the-service-stack).

```sh
podman-compose -p gdo-mvp stop
# Or remove containers/network while preserving all named volumes:
podman-compose -p gdo-mvp down
```

Do not use `down -v` unless you deliberately want to destroy inventory/history.
PostgreSQL graph/evidence and pending outboxes are retained; ClickHouse history
expires after 30 days. Outbox and PostgreSQL evidence compaction are future work.

## Upgrading the service stack

A project created with the previous Compose file (PostgreSQL 16, RabbitMQ 3.13,
ClickHouse 24.8, Grafana 11.2, Python 3.12) needs a one-time migration:

- **PostgreSQL 19** cannot open a version 16 data directory. Since 18 the
  official image also keeps data in `/var/lib/postgresql/<major>/docker`.
  Compose therefore mounts a new `postgres_cluster` volume at
  `/var/lib/postgresql`. You copy the cluster into it with `pg_dumpall`; the
  old `postgres_data` volume is only read.
- **RabbitMQ 4.4** cannot be reached in place from 3.13; 4.2 is a mandatory
  intermediate release. The broker only holds in-flight work, so drain it and
  start a fresh node in the new `rabbitmq_node` volume. The node name is now
  fixed (`rabbit@rabbitmq`). The old containers used random hostnames, so their
  queues never survived re-creation anyway.
- **ClickHouse 26.8** and **Grafana 13.3** upgrade `clickhouse_data` and
  `grafana_data` in place on first start and cannot be downgraded afterwards,
  so back them up. `migrate` re-creates the ClickHouse views and grants, and
  Grafana installs the pinned ClickHouse plugin (4.24.0) before it starts.

Use the project name you already use (`gdo-mvp` here) for every command. For
Docker, replace `podman` with `docker`, `podman-compose` with `docker compose`,
and back the two volumes up with a `tar` helper container instead of
`podman volume export`.

```sh
P=gdo-mvp
# Keep the current application image available for a rollback.
podman tag localhost/gdo-app:local localhost/gdo-app:pre-upgrade
# 1. Stop new dispatch and let the worker and ingestion drain the broker.
podman-compose -p $P stop scheduler
podman-compose -p $P exec -T rabbitmq rabbitmqctl -q list_queues name messages
# Repeat until every gdo.* queue shows 0, then stop the stack (volumes are kept).
podman-compose -p $P stop

# 2. Back up the volumes that are upgraded in place.
podman volume export ${P}_clickhouse_data -o $P-clickhouse_data.tar
podman volume export ${P}_grafana_data -o $P-grafana_data.tar

# 3. Dump the PostgreSQL 16 cluster from the old volume.
podman run -d --name gdo-pg16-export \
  -v ${P}_postgres_data:/var/lib/postgresql/data docker.io/library/postgres:16-alpine
until podman exec gdo-pg16-export pg_isready -q -h 127.0.0.1 -U observatory; do sleep 1; done
podman exec gdo-pg16-export pg_dumpall -U observatory > $P-pg16.sql
podman stop gdo-pg16-export && podman rm gdo-pg16-export

# 4. Load the dump into a new PostgreSQL 19 cluster in the new volume.
podman run -d --name gdo-pg19-import -v ${P}_postgres_cluster:/var/lib/postgresql \
  -e POSTGRES_USER=observatory -e POSTGRES_PASSWORD=import-only -e POSTGRES_DB=postgres \
  docker.io/library/postgres:19-alpine
until podman exec gdo-pg19-import pg_isready -q -h 127.0.0.1 -U observatory; do sleep 1; done
podman exec -i gdo-pg19-import psql -X -q -U observatory -d postgres < $P-pg16.sql
podman stop gdo-pg19-import && podman rm gdo-pg19-import

# 5. Rebuild the application image and start the upgraded stack.
podman build -t localhost/gdo-app:local .
podman-compose -p $P up -d
podman-compose -p $P ps
```

Step 4 prints exactly one error, `role "observatory" already exists`, along with a
few empty `set_config` result rows. The error is expected: the dump re-creates
every role, and the connecting role already exists. The dump restores all roles
with their original passwords, including `observatory`, which replaces the
temporary `import-only` password. It also restores the Grafana and runtime roles,
the database, grants and the migration ledger. Because the new volume is no
longer empty, the Compose init scripts are skipped. `migrate` applies only the
migrations missing from the restored ledger, so the count can grow if the old
image was older than the current source. Docker Compose may warn that
`${P}_postgres_cluster` was not created by Compose; it still uses the volume.

Check the result before deleting anything:

```sh
podman-compose -p $P exec -T postgres psql -U observatory -d observatory \
  -Atc 'SHOW server_version' -c 'SELECT count(*) FROM public.gdo_migrations'
podman-compose -p $P logs --tail=20 migrate
```

`$P-pg16.sql` contains password hashes; delete it once the new cluster is
verified. Keep the old `${P}_postgres_data` and `${P}_rabbitmq_data` volumes and
the `localhost/gdo-app:pre-upgrade` image until the rollback window has passed.
To roll back after starting the new stack, stop and remove its containers without
`-v`, remove and recreate the upgraded ClickHouse and Grafana volumes, and import
their backups into the empty volumes. Then restore the previous Compose file and
application code, retag the saved application image as `localhost/gdo-app:local`,
and start the old stack:

```sh
podman-compose -p $P down
podman volume rm ${P}_clickhouse_data ${P}_grafana_data
podman volume create ${P}_clickhouse_data
podman volume create ${P}_grafana_data
podman volume import ${P}_clickhouse_data $P-clickhouse_data.tar
podman volume import ${P}_grafana_data $P-grafana_data.tar
podman tag localhost/gdo-app:pre-upgrade localhost/gdo-app:local
```

Do not remove the old PostgreSQL or RabbitMQ volumes during the rollback. If the
upgraded stack was started before step 4, `${P}_postgres_cluster` may hold a new,
empty cluster; remove that volume only if it contains nothing you need, then
repeat steps 3–5.
