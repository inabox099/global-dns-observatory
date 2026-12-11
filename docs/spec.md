# Global DNS Observatory - Inventory Platform MVP

> Status: Draft  
> Goal: A global inventory of public DNS zones and their authoritative nameservers  
> Selected: PostgreSQL, ClickHouse, Grafana, Python/`presolv`, Docker Compose  
> Initial inventory: built manually, then expanded by discovery ([discovery.md](discovery.md))  
> MVP broker: RabbitMQ; bounded discovery defaults are defined in [discovery.md](discovery.md#11-mvp-decisions-and-boundaries)
> Current implementation: bounded traces and IANA TLD sweeps, with NS/glue
> and nameserver review in Grafana. The default stack does not enable automatic
> expansion or recurring refresh. See the [README](../README.md) for the current
> operator, explorer, and admin features. The design below also includes future work.

## 1. Purpose

Build and maintain a database of public DNS zones and their authoritative nameservers. Discovery, verification, and refresh are the primary workflows. Measurements support the inventory; this is not primarily an uptime-monitoring product.

The long-term ambition is all global public DNS zones, including delegated subdomains. Complete enumeration cannot be guaranteed: public DNS does not expose an operation to list every zone, and access to registry zone files varies. The platform MUST describe its sources, coverage, and freshness rather than claim completeness.

This specification defines the MVP boundary of [architecture.md](architecture.md), [database.md](database.md), and [discovery.md](discovery.md). The full catalog in [probes.md](probes.md) is the basis for platform data/message design; implementation is staged, starting with inventory discovery.

## 2. Scope and decision status

### Confirmed direction

- PostgreSQL stores zones, nameservers, relationships, probe assignments, and scheduling state.
- ClickHouse stores historical observations; Grafana provides review.
- Python workers use `presolv` for DNS queries.
- Docker Compose is the initial development environment.
- Scheduling and message contracts are generic; DNS interpretation belongs in plugins and inventory reconciliation.
- The initial inventory is built manually. A designed discovery process ([discovery.md](discovery.md)) then expands it from evidence under bounded admission.

### MVP starting scope

- A single-instance deployment, one scheduler, a shared local worker pool, and a small manually maintained inventory file.
- Retain region/site entities, selectors, and observation metadata in the database schema; seed one default `local` region/site for the MVP.
- Apply the manual inventory, verify its zones, discover their nameservers and addresses, expand to dependency and referenced zones under the admission policy, and refresh the inventory.
- RabbitMQ with separate durable task and result queues, publisher confirms, and manual consumer acknowledgements.
- PostgreSQL represents a graph through entity and relationship tables; no dedicated graph database.
- A CLI applies the manual inventory, reviews discovery candidates, and manages profiles, assignments, and one-off runs. A custom UI/API is deferred.

The manual-first workflow is user-specified. The operational defaults are the selected MVP design baseline, not a claim of measured global capacity. Use a single local worker process initially, with the shared budgets and refresh schedules in [discovery.md](discovery.md#single-instance-budgets); larger deployments require explicit capacity validation.

### Out of scope for the first setup

- Global-scale imports, exhaustive discovery, arbitrary IP scanning, or unrestricted recursive expansion.
- Multi-region operation, broker federation, high availability, and production deployment.
- Implementing the entire catalog in the first running slice, unrestricted full-zone retention, alerting, and uptime calculations. Zone-transfer, DNSSEC cryptographic validation, mail policies, enrichment, and rate experiments are specified now to inform the platform, but implemented in later slices. Collecting trace evidence alone does not imply DNSSEC validation.
- A dedicated graph database or a custom inventory web application.

## 3. Inventory model: a graph in PostgreSQL

```mermaid
graph LR
    P["Parent zone"] -->|delegates child| Z["Zone"]
    Z -->|parent lists NS| N["Nameserver hostname"]
    Z -->|child reports NS| N
    N -->|resolves to| E["IP endpoint"]
    E -->|observed authoritative for| Z
    S["Inventory source: manual, rule, dataset"] -->|supports| Z
```

| Entity or relationship | Meaning |
|---|---|
| Zone | Canonical zone name; parent reference where established; candidate/verified state and freshness. A domain name is not automatically a zone. |
| Nameserver hostname | Canonical NS name, separate from its addresses. |
| Endpoint | IPv4/IPv6 address; DNS transport and port are recorded on observations/tasks. One address does not imply one physical server. |
| Zone -> nameserver | Parent-listed and child-reported NS relationships stored separately. |
| Nameserver -> endpoint | Address relationships, distinguishing parent glue from independently resolved A/AAAA records. |
| Endpoint -> zone | Evidence of authoritative service for that zone, not an assumption based on an NS listing alone. |
| Source/evidence | Provenance, observation ID, timestamps, vantage point, and how the relationship was learned. |

Use unique canonical names/addresses, foreign keys, indexed relationship tables, and recursive queries for traversals. Normalize DNS names to lower-case absolute names with trailing dots, with documented IDNA handling. Preserve root `.` as a valid zone.

Every relationship MUST retain provenance and first/last observation times. Distinguish current observation, stale evidence, and explicit withdrawal. Preserve disagreements across parent, child, and responding endpoints rather than overwrite them with one supposedly definitive NS set.

A timeout, partial query run, or unavailable parent is not evidence that a relationship was removed. Replace a source-specific set only with a complete successful observation for that same scope. Older or replayed observations MUST NOT overwrite newer state. Historical observations remain in ClickHouse.

## 4. Inventory bootstrap, discovery, and refresh workflow

The full design is in [discovery.md](discovery.md). In summary:

1. Apply the manually maintained inventory file with the CLI. Each apply is an idempotent, recorded source revision; removing an entry withdraws its support but deletes no data.
2. Record manual entries and discovered names as candidates until delegation or authoritative zone-apex evidence establishes a zone boundary. Recursive NS answers alone are hints, not proof.
3. Perform bounded delegation resolution with the `dns_trace` probe using explicit root hints and non-recursive queries. Record the path and answering endpoints; any separately configured recursive lookup is marked as a different evidence source, not a trace hop.
4. Within `dns_trace`, collect every NS record and associated A/AAAA glue from observed referrals, including records not selected for the next hop; separately resolve missing nameserver addresses. Preserve delegation provenance and TTLs, and mark unknown or unavailable evidence explicitly.
5. Within the same probe task and budget, query a reachable child endpoint for apex NS/SOA evidence, recording response codes, authoritative flags, and discrepancies. Establish authority for the requested apex from the response context, not merely an AA flag for an enclosing zone.
6. Publish observations; ingestion reconciles them into PostgreSQL and stages historical copies for ClickHouse.
7. Create or update refresh assignments only for admitted, supported zones, using the manual entry's profile (24 hours by default) or the discovered-zone default (7 days). Preserve other observed zone cuts without automatically scheduling them.
8. The discovery planner applies versioned rules to committed evidence (`delegation_path`, `ns_host`, `record_target` in the MVP) and proposes further names with provenance. Scope filters, hop-distance admission, operator review, budgets, and a pause switch decide which names are verified next.

The `dns_trace` plugin orchestrates DNS-specific steps; each network attempt remains identifiable under a parent task. Bound referral depth, query count, retries, rate, concurrency, and elapsed time. Detect loops. Out-of-bailiwick addresses require resolution rather than trusting unrelated referral additional data.

Discovery follows dependencies and references of known zones; it does not enumerate every child zone. Reverse discovery, transfer-based expansion, NSEC walking, and external datasets are outside the MVP. No dataset access is required; any future adapter needs its own authorization, access, and licensing design.

The initial probe set includes `dns_trace`, an iterative trace with explicit NS record and glue discovery responsibilities, specified in [probes.md](probes.md#iterative-delegation-trace-dns_trace). It follows referrals, captures scoped parent NS/glue and child-apex evidence, and retains bounded address-resolution branches and partial traces. NS/glue discovery does not require separate probes. Exhaustively checking every listed endpoint remains outside this probe's scope; a trace follows one selected path while preserving all records in its observed responses.

## 5. Platform architecture

```mermaid
flowchart LR
    CLI["Inventory/configuration CLI"] --> PG[("PostgreSQL inventory + scheduling")]
    PG <--> DP["Discovery planner"]
    PG <--> S["Generic scheduler"]
    S -->|task outbox| B["RabbitMQ"]
    B -->|task queue| W["Worker runtime + DNS plugins"]
    W -->|result queue| B
    B --> I["Ingestion / inventory reconciliation"]
    I -->|atomic inventory + history outbox| PG
    PG -->|pending history| X["History exporter"]
    X --> CH[("ClickHouse")]
    CH --> G["Grafana history dashboards"]
    PG -->|read-only inventory views| G
```

The history exporter and discovery planner run within the ingestion service initially. Logical responsibilities do not require a separate deployment per arrow.

- Workers access the broker and DNS endpoints, not databases.
- The scheduler owns assignments and dispatch state, not DNS interpretation.
- Ingestion validates observations and owns inventory reconciliation.
- The discovery planner derives candidates, applies admission policy, and records one-off verification task requests through PostgreSQL. The scheduler creates task occurrences, execution grants, and dispatch outbox entries; the planner does not publish to the broker.
- The history exporter is the only measurement/history writer to ClickHouse.
- Grafana has separate read-only accounts for PostgreSQL and ClickHouse.
- The broker transports work; PostgreSQL is the authoritative inventory and assignment store.

## 6. Generic scheduler and assignments

Keep these concepts separate:

- **Profile:** versioned probe type, compatible plugin version, validated parameters, timeout, cadence, and execution limits.
- **Assignment:** associates a profile with a DNS name, zone, endpoint, or zone-at-endpoint target, plus required worker capabilities and enabled state. Candidate verification uses a name target without requiring a verified zone row.
- **Task:** one scheduled occurrence or one-off request, with stable identity, scheduled time, deadline, and lifecycle.
- **Execution:** one actual worker invocation of a task, with its own attempt/result identities and query allowance. Redelivery is not permission to reuse a spent allowance.

A zone-discovery assignment may fan out inside its plugin to inspect that zone's NS relationships. It is not necessarily an assignment to one fixed worker. Subsequent endpoint-specific probes can have separate assignments.

Scheduler requirements:

- Support bounded one-off runs and recurring intervals. Validate profiles and targets before dispatch.
- Persist assignments, tasks, and a publication outbox in PostgreSQL. Create each scheduled occurrence and its outgoing message atomically.
- Enforce uniqueness by assignment revision and scheduled slot; one-off runs use a stable run ID. Reuse task/message IDs on uncertain publication.
- Mark publication confirmed only after the broker confirms routing to the intended durable queue and persistence. Retry pending outbox entries after restart.
- Match plugin versions and fresh worker capabilities within the shared pool; there is no location-aware routing. Record unscheduled work explicitly when no pool is eligible.
- Enforce per-endpoint and deployment-wide rate/concurrency budgets across workers; adding a worker MUST NOT multiply the endpoint's allowed rate.
- Skip missed recurring slots after downtime rather than replay a catch-up burst; record coverage gaps.
- Never start expired tasks. Missing results are execution/coverage problems, not proof of missing zones or DNS downtime.

## 7. Messaging and reliability

### Routing and envelopes

Use one RabbitMQ broker with separate task and result queues. Route tasks by probe type and compatible plugin pool; compatible workers compete for deliveries. Results go to one ingestion queue initially. Capabilities and lifecycle events use explicit routes; no independent event-stream consumers are required yet. Region/site records remain in the schema, but the MVP uses only the default local region/site, without geographic routing, federation, or edge buffering.

All messages carry a schema version, immutable message/event ID, creation time, and correlation IDs. Task messages contain assignment/profile revision, task/run ID, typed target, plugin parameters, deadline, and limits.

Observation messages contain observation/measurement ID, task ID, plugin version, worker/site/region identity, target, UTC execution times, monotonic duration, and a validated payload. Each actual DNS attempt has its own measurement ID and parent-task correlation. A semantic discovery result references its contributing attempts and records completeness and scope.

Every actual worker invocation has an `execution_id`. Attempts, RRsets, evidence chunks, interpreted results, and terminal manifests are distinct event kinds with stable IDs/digests. Probe results carry scope, completeness, reason codes, evaluator/policy version, and contributing evidence/dependency IDs. See [shared probe contracts](probes.md#shared-probe-contracts) for required DNS header/EDNS/section/RDATA fields, not just NS/SOA summaries.

For query attempts, distinguish `response`, `timeout`, and `error`; received NXDOMAIN, SERVFAIL, and REFUSED responses remain `response` with a separate response code. Missing values are null. Discovery conclusions and skipped execution are not fabricated query measurements.

### Durable processing path

1. Worker publishes persistent attempts/evidence/results and a terminal manifest and waits for confirmation of all required events before acknowledging its task. A skipped task publishes an explicit diagnostic instead; dependency suspension uses a durable checkpoint.
2. Ingestion validates the message, then commits a PostgreSQL transaction containing its processed-event identity, inventory/execution updates, and immutable history outbox entries.
3. Only after that commit does ingestion acknowledge the result. A repeated event is a verified idempotent no-op; ID reuse with conflicting content is rejected visibly.
4. The exporter inserts outbox entries into ClickHouse in batches and marks them delivered only after durable insert confirmation. On failure it retries with the original IDs/content.

PostgreSQL and ClickHouse do not share an atomic transaction. This transactional outbox avoids losing history when PostgreSQL succeeds but ClickHouse is unavailable. An uncertain ClickHouse insert may be replayed, so read-side deduplication remains necessary. The dashboard can lag the current inventory; expose exporter backlog and lag.

At-least-once delivery does not guarantee exactly-once DNS execution. Crash-induced re-execution has a new observation ID under the same task. Replays of the same observation reuse its ID. Reconcile results by evidence time and scope, not delivery order.

Ingestion stages multi-part evidence incrementally and verifies manifests before accepting a complete scoped result. Evidence arriving after a manifest is reconciled, not discarded. The exporter writes supporting history first and completion manifests last; ClickHouse views guard completeness as well as deduplication. Dependencies can be inline bounded queries or durable child tasks/continuations as described in [catalog message flows](architecture.md#10-catalog-execution-and-message-flows). A network attempt alone does not complete a multi-query task.

Use durable queues/messages, mandatory routing checks, bounded prefetch, configured acknowledgement timeouts longer than bounded task execution/publication, and bounded retry/backoff with an explicit dead-letter/quarantine path. Do not copy JetStream lease-extension assumptions into RabbitMQ consumers.

Malformed messages, unsupported schemas, exhausted retries, unroutable publication, and queue/outbox saturation MUST be operator-visible. Acknowledge quarantined messages only after durable quarantine succeeds. Backpressure pauses dispatch; it does not silently drop results. Capacity limits must cover both broker storage and PostgreSQL outboxes.

## 8. DNS implementation and safety

Use `presolv` for the network-query adapter. Verify its response, timeout, retry, fallback, and blacklist semantics before relying on them. Disable hidden attempts or expose them individually; automatic suppression MUST be a skipped diagnostic, not a fabricated timeout.

The catalog requires adapter capability checks: full DNS message/EDNS access, TCP transfer framing, cryptographic DNSSEC validation, HTTP for RDAP, and a controlled experiment runner where applicable. These are not assumed features of `presolv`. Advertise capabilities explicitly and report unsupported prerequisites rather than silently substitute a different test.

Store query name/type, queried endpoint, actual transport, response code, authoritative flag, relevant NS/SOA/address records, response size, query latency, and error detail as available. Preserve source distinctions: parent delegation, parent glue, child NS, address resolution, and direct authority verification.

Apply configured query budgets and endpoint rate limits. Reject loopback, private, link-local, multicast, and other non-public destinations by default; explicitly allow controlled test fixtures in development. Names learned from DNS are untrusted input and must not bypass these checks.

## 9. Storage and Grafana

### PostgreSQL

Store the graph-shaped inventory, discovery sources/evidence, profiles, assignments, tasks, processed-event identities, and transactional outboxes. Keep long-lived inventory independent of history retention. Do not retain full raw history indefinitely in PostgreSQL.

The [catalog storage contracts](database.md#7-probe-catalog-storage-contracts) add shared RRset/name/evidence structures, dependency and manifest staging, policy/key/check references, transfer summaries, HTTP enrichment, and experiment identities. Reuse typed evidence models rather than adding every probe's fields to the zone row.

### ClickHouse

Store immutable observations and platform lifecycle events using typed common columns and validated plugin payloads. The baseline tables and deduplicated views are in [database.md](database.md#35-clickhouse-mvp-physical-design). Semantic inventory evidence may use its own table rather than pretending to be a DNS query attempt.

Keep replay IDs and sorting-key fields immutable. Query deduplicated views before aggregation; distinguish real re-executions from delivery duplicates. Proposed MVP history retention is 30 days, not a limit on inventory lifespan.

### Grafana

Provision PostgreSQL and ClickHouse read-only data sources and version-controlled dashboards:

- Current zone, nameserver, and endpoint counts; candidate versus verified zones.
- Source coverage and inventory freshness; never a percentage of an unknown global total.
- Zone-to-nameserver/address tables and parent-versus-child discrepancies.
- Historical changes, query outcomes/response codes, and non-null latency percentiles.
- Dispatch/missing-result coverage, last successful refresh, quarantine counts, and history-export lag.
- Probe-specific verdicts with evidence links: DNSSEC checks, effective policy/dependency chains, transfer completeness, RDAP provenance, and rate experiment stages/confidence as each capability is implemented.

Use PostgreSQL views for current relationships and ClickHouse for history. Do not require cross-database SQL joins; use stable IDs and dashboard links/filters. Empty data is not 100% success; filtered observation counts are not global coverage or uptime.

## 10. First working setup and acceptance

Docker Compose runs PostgreSQL, RabbitMQ, scheduler, worker, ingestion/exporter, ClickHouse, and Grafana. Supply migrations, broker topology, CLI/configuration, dashboards, health checks, bounded readiness retries, and named volumes. Bind exposed development interfaces to localhost; keep credentials in uncommitted configuration and give each component only necessary permissions.

The first setup is accepted when:

1. A fresh deployment applies a small manual inventory file and stores candidates, source revisions, provenance, profiles, and assignments in PostgreSQL.
2. A one-off discovery run produces zone -> nameserver -> endpoint relationships and direct authority evidence visible in Grafana.
3. Controlled fixtures demonstrate parent/child disagreement, glue versus resolved-address differences, an unconfirmed candidate, timeout, and partial success without destructive inventory updates.
4. A recurring assignment refreshes evidence; newer complete observations can withdraw relationships for the same scope, while older/replayed results cannot revert state.
5. The same scheduler and transport execute a deterministic non-DNS test plugin without DNS-specific branches.
6. Replaying a result does not duplicate relationships, execution completion, or historical dashboard counts.
7. PostgreSQL failure leaves results unacknowledged. ClickHouse failure leaves committed history pending in the PostgreSQL outbox; recovery exports it without duplicate observations.
8. Worker/scheduler/exporter crashes preserve stable delivery identities; actual repeated network executions remain identifiable.
9. Rate/query limits, expired tasks, dead-letter handling, and backpressure work without silent loss or fabricated DNS conclusions.
10. Ordinary Compose restarts preserve data; Grafana cannot mutate either database.
11. The trace probe passes the controlled referral, address-dependency, negative-answer, alias, transport-fallback, and failure-budget scenarios in [probes.md](probes.md#acceptance), with individual attempts and an inspectable hop table.
12. Manual inventory and MVP discovery pass the scenarios in [discovery.md](discovery.md#10-acceptance).

Before enabling later probes, validate the corresponding catalog acceptance cases and shared event invariants: multi-message completeness, conflicting replay rejection, partial evidence preservation, dependency cycle/failure handling, and reproducible cryptographic or policy evaluation. Each DNS probe has illustrative dig commands, but commands collecting records are not a substitute for local cryptographic or contextual policy validation.

## 11. MVP decisions and deferred scope

- **Initial inventory:** operator-maintained YAML, applied transactionally and idempotently; zone names with optional expected NS, tags, refresh profiles, and discovery overrides. Promote a discovered zone by adding it to this file.
- **Discovery:** use the rules, path-based admission, and limits in [discovery.md](discovery.md#11-mvp-decisions-and-boundaries). The defaults are 100 outstanding verification tasks, 100 new non-manual admissions/day, and 10,000 DNS attempts/day across discovery and refresh.
- **Zone scope:** public DNS, including the root and delegated subdomains; no local/private discovery outside isolated test fixtures.
- **First result:** preserve parent delegation, all observed NS/glue, separately resolved addresses, and child apex NS/SOA evidence with per-scope completeness. Failed child verification does not erase a valid parent delegation.
- **Refresh:** manual zones daily, discovered zones weekly, optional explicit hourly manual profile; retries, jitter, per-endpoint limits, and overdue reporting follow the discovery baseline.
- **Broker:** use RabbitMQ for the single-instance MVP; no new channels are required by discovery.
- **External sources and enumeration:** no external dataset, reverse-discovery adapter, transfer-based expansion, or NSEC walking in the MVP. Their absence does not block the manual-first workflow.
- **Later probes:** DKIM requires supplied selectors and reports `not_run` when absent. Full message-signature verification and rate-limit experiments remain outside the first running slice; general discovery must not launch them.

These choices complete the inventory/discovery specification. Implementing runtime components, pinning their dependencies, tuning at measured scale, production deployment, and later probe capabilities are separate work. Geographic deployment stays deferred; region/site support remains in the schema with one default local region/site.
