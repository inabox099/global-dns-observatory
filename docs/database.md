# Global DNS Observatory – Database Schema (Draft)

> Status: Draft · PostgreSQL selected for inventory; ClickHouse for historical observations. The first manual-inventory/discovery foundation migration is [`0001_initial_inventory.sql`](../deploy/postgres/migrations/0001_initial_inventory.sql); the remaining catalog types are logical until implemented.
> See [architecture.md](architecture.md) for the system context and [spec.md](spec.md) for the MVP boundary.

## 1. Overview

| Store | Purpose | Data style |
|---|---|---|
| **Inventory DB (PostgreSQL)** | Entities, relationships, provenance, configuration, assignments, executions, outboxes | Relational representation of the DNS graph |
| **Time-Series DB (ClickHouse)** | Raw measurements and historical events | Timestamped analytical tables with deduplicated read views |

The running slice implements the DNS graph, one-off tasks/executions and transactional outboxes, but not recurring probe assignments or the discovery planner. The full probe catalog informs the future schema in §7. Section 3.5 describes the later split analytical tables; the current trace-only physical implementation uses `trace_events` with typed JSON envelopes (`attempt`, `result`, `finished`), a deduplicated `trace_events_read` view, and manifest-gated `trace_results_complete`. Stable event IDs and event timestamps survive export replay; all rows have 30-day retention. Result views also require the supporting member count, so expired evidence cannot leave an apparently complete history result.

Migrations [0002](../deploy/postgres/migrations/0002_trace_runtime.sql) and [0003](../deploy/postgres/migrations/0003_trace_review.sql) add source heads, execution grants, dispatch/history outboxes, digest staging, quarantine, scoped current records, authority evidence and review views. `current_record`/`evidence_scope` define current membership; the original graph relationship/evidence tables retain observed history and are not an assertion that every historical edge is current. Dependency zones have `inventory_role='dependency'` and no tracked scheduling support. [0004](../deploy/postgres/migrations/0004_nameserver_view.sql) and [0005](../deploy/postgres/migrations/0005_nameserver_status.sql) add the nameserver view ([§2.1](#nameserver-view)). Grafana reads `run_status`, `ns_glue_current`, `scope_status`, `nameserver_review`, `nameserver_overview`, `nameserver_address` and `zone_server_status`.

Migrations [0010](../deploy/postgres/migrations/0010_tld_sweep.sql), [0011](../deploy/postgres/migrations/0011_sweep_views.sql) and [0012](../deploy/postgres/migrations/0012_sweep_requests.sql) add the `<label>.<tld>.` sweep: `tld_list_version`/`tld_list_entry` (immutable stored copies of IANA's TLD list, unique by IANA version and SHA-256), `sweep` (at most one `pending`/`active`/`paused` row; states `pending`, `active`, `paused`, `cancelled`, `complete` and `failed`; the per-trace `trace_allowance` and outstanding `window_size`; `list_source`, `latest` when the scheduler fetches the list and `stored` when started from a stored copy; `refresh_attempts`, `next_refresh_at` and `last_error` for the fetch; and a `list_version_id` that stays null until the list is stored) and `sweep_item` (one `dns_trace` and one `rdap_enrich` item per zone, linked to its `probe_task` once fed). Grafana reads `sweep_progress`, `sweep_zone` (per-zone outcome, RDAP verdict, registrar and nameserver count) and `attempt_budget_daily`, plus the `sweep` and `tld_list_version` tables for the sweep selector and status panel (the read-only role has default `SELECT` on new tables). `probe_execution.allowance` is the daily-budget charge: it is the reservation at dispatch (null, meaning unlimited, for a trace without a sweep `trace_allowance`, see [0027](../deploy/postgres/migrations/0027_remove_safety_limits.sql)) and is set to the proven attempt count when a result is accepted.

### Logical Types

| Type | Meaning |
|---|---|
| `id` | Opaque unique identifier (e.g. UUID) |
| `string` | Text |
| `fqdn` | Fully qualified domain name, normalized lower-case, trailing dot |
| `ip` | IPv4 or IPv6 address |
| `int` / `float` / `bool` | Numeric / boolean |
| `timestamp` | UTC timestamp |
| `duration` | Time span |
| `enum` | Fixed set of values (listed per field) |
| `json` | Structured document (type-specific parameters / payloads) |
| `list` | Ordered collection of a scalar type |

---

## 2. Inventory DB

The model is split into four domains. Entities that appear in more than one diagram are shown with key fields only outside their home domain.

### 2.1 DNS Topology & Discovery

```mermaid
erDiagram
    ZONE ||--o{ ZONE : "parent of"
    ZONE ||--o{ ZONE_DELEGATION : "delegated to"
    NS_HOST ||--o{ ZONE_DELEGATION : "serves"
    NS_HOST ||--o{ NS_HOST_ADDRESS : "resolves to"
    DNS_SERVER ||--o{ NS_HOST_ADDRESS : "addressed by"
    NETWORK ||--o{ DNS_SERVER : "originates"
    DISCOVERY_SOURCE ||--o{ DNS_SERVER : "found"
    DISCOVERY_SOURCE ||--o{ ZONE : "found"

    ZONE {
        id zone_id PK
        fqdn name UK
        id parent_zone_id FK
        enum status "active | lame | retired"
        id discovery_source_id FK
        timestamp first_seen
        timestamp last_seen
    }
    NS_HOST {
        id ns_host_id PK
        fqdn name UK
        timestamp first_seen
        timestamp last_seen
    }
    ZONE_DELEGATION {
        id zone_id PK, FK
        id ns_host_id PK, FK
        enum origin PK "parent | child"
        timestamp first_seen
        timestamp last_seen
    }
    DNS_SERVER {
        id server_id PK
        ip address UK
        enum ip_version "v4 | v6"
        enum role "authoritative | recursive | forwarder | unknown"
        id network_id FK
        enum status "active | unreachable | retired"
        id discovery_source_id FK
        timestamp first_seen
        timestamp last_seen
    }
    NS_HOST_ADDRESS {
        id ns_host_id PK, FK
        id server_id PK, FK
        timestamp first_seen
        timestamp last_seen
    }
    NETWORK {
        id network_id PK
        string prefix UK
        int asn
        string as_name
        string country_code
    }
    DISCOVERY_SOURCE {
        id discovery_source_id PK
        enum kind "manual | discovery_rule | dataset | operator"
        string reference
        bool enabled
    }
```

Notes:

- `DNS_SERVER` is one **IP endpoint**. A name server host name (`NS_HOST`) can resolve to several endpoints, and one endpoint can serve many host names. One endpoint may also be an anycast address served by many instances; see [Nameserver view](#nameserver-view).
- `ZONE_DELEGATION.origin` records whether the NS set came from the parent or from the child zone, so the two can be compared for consistency.
- `first_seen` / `last_seen` give simple history without moving inventory data into the time-series store.

#### MVP graph and evidence requirements

The diagram above is a logical starting point, not a complete migration design. The MVP must additionally represent:

- Candidate versus verified zones, with evidence establishing the zone boundary; manual entries and discovered names are candidates ([§2.5](#25-manual-inventory-and-discovery)).
- Provenance on relationships, not just a single discovery source on an entity. Sources can supply overlapping or contradictory evidence.
- Address evidence distinguishing parent glue from independently resolved A/AAAA records.
- Direct endpoint-to-zone authority observations, distinct from an NS listing.
- Per-scope completeness, observation identity/time, and freshness. Only a newer complete observation may replace a same-scope set; timeout/partial results cannot withdraw relationships.

Implement these using indexed entity/relationship/evidence tables in PostgreSQL, preserving root-zone identity and canonical DNS names. No dedicated graph database is required. Historical evidence is exported to ClickHouse while current graph state survives history expiry.

#### Nameserver view

Tables added by migration 0004:

| Table | Key | Content |
|---|---|---|
| `dns_server` (extended) | `server_id` | `anycast_status` (`unknown`, `suspected`, `confirmed`, `unicast`), `anycast_basis`, `anycast_updated_at`. Evidence only raises `unknown` → `suspected` → `confirmed`. `unicast` is operator-set and never changed by evidence. |
| `server_instance_observation` | server, site, NSID | EDNS NSID (hex, plus printable text) seen behind an address, with first/last seen and an observation count. |
| `zone_server_check` | zone, server, site | Latest per-address SOA check: outcome (`ok`, `not_authoritative`, `rcode_error`, `no_soa`, `truncated`, `timeout`, `error`, `not_run`), rcode, AA flag, serial, NSID, duration and transport. |
| `ns_host_resolution` | host, site | Latest address lookup outcome. A `skipped:*` outcome never replaces a conclusive one. |

Independently resolved addresses use the evidence scope `["resolved", host, answering_zone, endpoint]`. In `scope_status`, `zone` is the host and `parent_zone` is the zone that answered.

Views:

- `nameserver_review`: one row per target, delegation and NS name. It adds:
  - `bailiwick`: `in` (under the zone), `sibling` (under the parent), `out` or `unknown`;
  - `address_outcome`;
  - `address_status`, described below.
- `nameserver_overview`: one row per NS FQDN, with zones, IPv4/IPv6 address counts, address sources, latest outcome, anycast and NSID counts, and server-check totals.
- `nameserver_address`: one row per NS FQDN and IP. It shows `glue`/`resolved` sources, `glue_from` (supplying parents), `answered_by`, TTL, anycast status and basis, NSID instances, and the latest check.
- `zone_server_status`: one row per zone and address checked. `serial_status` compares serials seen from the same site.

`address_status` takes the first value that applies:

1. `missing_glue_in_bailiwick`: the parent lists an in-bailiwick host without glue in that delegation's referral (a delegation defect).
2. `glue+resolved`, `glue` or `resolved`: glue carried by this delegation's own referral, and/or an authoritative answer.
3. `glue_other_zone`: the address is known only from another delegation's referral.
4. `no_address`: NXDOMAIN, NODATA or alias.
5. `lookup_failed`.
6. `not_attempted`: no lookup was made, for example beyond the completion depth, or a row from an older run.

#### Transactional processing and scheduling

Persist profiles, assignments, individual executions, processed-event IDs, and outboxes in PostgreSQL. A task occurrence and its outgoing message are committed atomically, then published with stable IDs and broker confirmation.

For results, commit the processed-event identity, inventory/execution changes, and immutable history outbox entries in one transaction before acknowledging RabbitMQ. Duplicate deliveries must not reapply changes; conflicting content under the same ID is an explicit error. The history exporter inserts pending entries into ClickHouse and marks them delivered only after durable confirmation. An uncertain insert is retried and deduplicated on read. Monitor pending age/size, enforce backpressure, and clean delivered entries under a documented policy; never delete pending history silently.

### 2.2 Probing Infrastructure

```mermaid
erDiagram
    REGION ||--o{ PROBE_SITE : contains
    PROBE_SITE ||--o{ PROBE_AGENT : hosts
    PROBE_AGENT ||--o{ AGENT_CAPABILITY : advertises
    PROBE_TYPE ||--o{ AGENT_CAPABILITY : "implemented by"
    PROBE_TYPE ||--o{ PROBE_PROFILE : "configured by"
    PROBE_PROFILE ||--o{ PROBE_ASSIGNMENT : "scheduled as"
    PROBE_AGENT ||--o{ PROBE_ASSIGNMENT : executes
    PROBE_TARGET ||--o{ PROBE_ASSIGNMENT : "measured by"
    DNS_SERVER |o--o{ PROBE_TARGET : "is"
    ZONE |o--o{ PROBE_TARGET : "is"
    DNS_NAME |o--o{ PROBE_TARGET : "is"

    REGION {
        id region_id PK
        string name UK
        string description
    }
    PROBE_SITE {
        id site_id PK
        id region_id FK
        string name UK
        string country_code
        float latitude
        float longitude
        int asn
        list ip_versions "v4, v6"
        enum status "active | maintenance | retired"
    }
    PROBE_AGENT {
        id agent_id PK
        id site_id FK
        string name UK
        string runtime_version
        enum status "online | offline | draining"
        timestamp registered_at
        timestamp last_heartbeat_at
    }
    PROBE_TYPE {
        id probe_type_id PK
        string name UK "e.g. reachability, zone_consistency"
        string description
        json parameter_schema
        json result_schema
        list required_adapter_capabilities
    }
    AGENT_CAPABILITY {
        id agent_id PK, FK
        id probe_type_id PK, FK
        string plugin_version
        list transports
        list adapter_capabilities
        timestamp updated_at
    }
    PROBE_PROFILE {
        id profile_id PK
        string name UK
        id probe_type_id FK
        json parameters
        json required_capabilities
        duration interval
        duration timeout
        json target_selector
        json region_selector
        int min_regions
        bool enabled
    }
    PROBE_TARGET {
        id target_id PK
        enum kind "name | server | zone | server_zone"
        id name_id FK "nullable"
        id server_id FK "nullable"
        id zone_id FK "nullable"
    }
    PROBE_ASSIGNMENT {
        id assignment_id PK
        id profile_id FK
        id agent_id FK
        id target_id FK
        timestamp assigned_at
        timestamp last_run_at
        timestamp next_run_at
        enum status "active | paused | revoked"
    }
    DNS_SERVER {
        id server_id PK
    }
    ZONE {
        id zone_id PK
    }
```

Notes:

- `PROBE_TARGET` gives one reference type for a DNS name, server, zone, or zone queried at a specific server. The `name` kind references `dns_name` (§7.2), so candidate verification does not require inventing a verified zone. Enforce the matching non-null fields for each kind: name only, server only, zone only, or server plus zone.
- `PROBE_TYPE.parameter_schema` / `result_schema` describe the type-specific `parameters` and measurement `payload`, so new probe types need no schema change.
- `PROBE_ASSIGNMENT` is the Scheduler's persisted plan. PostgreSQL also stores individual execution identities/lifecycle and dispatch outboxes; deliveries live in RabbitMQ. The MVP assigns to eligible worker pools rather than requiring the fixed `agent_id` shown in the longer-term diagram.
- Region/site entities and profile selectors remain in the schema for future distribution. The MVP seeds one `local` region and one `local` site, assigns every worker to that site, and uses `min_regions = 1`. Location metadata is retained without requiring multi-region scheduling or deployment.

### 2.3 Availability

```mermaid
erDiagram
    AVAILABILITY_POLICY ||--o{ AVAILABILITY_POLICY_PROBE_TYPE : counts
    PROBE_TYPE ||--o{ AVAILABILITY_POLICY_PROBE_TYPE : "counted in"
    AVAILABILITY_POLICY ||--o{ SERVER_AVAILABILITY : "evaluated with"
    DNS_SERVER ||--o{ SERVER_AVAILABILITY : has
    REGION ||--o{ SERVER_AVAILABILITY : "scoped to"

    AVAILABILITY_POLICY {
        id policy_id PK
        string name UK
        json scope_selector
        duration evaluation_window
        float degraded_latency_ms
        float degraded_error_ratio
        float down_error_ratio
        int region_quorum "K of N regions; future policy"
        int min_coverage "minimum agents per region"
        bool is_default
    }
    AVAILABILITY_POLICY_PROBE_TYPE {
        id policy_id PK, FK
        id probe_type_id PK, FK
    }
    SERVER_AVAILABILITY {
        id server_id PK, FK
        id region_id PK, FK
        id policy_id FK
        enum state "UP | DEGRADED | DOWN | UNKNOWN"
        timestamp since
        timestamp last_evaluated_at
    }
    DNS_SERVER {
        id server_id PK
    }
    REGION {
        id region_id PK
    }
    PROBE_TYPE {
        id probe_type_id PK
    }
```

Notes:

- `SERVER_AVAILABILITY` holds **current state only**. Its history lives in the time-series `availability_transition` series (§3.3).
- Availability evaluation is deferred, but regional scope and quorum configuration remain in the model. PostgreSQL primary keys cannot contain null: a future aggregate verdict must use a reserved scope identity rather than a null `region_id`. The MVP does not evaluate regional quorum.

### 2.4 Alerting

```mermaid
erDiagram
    ALERT_RULE ||--o{ ALERT : produces
    PROBE_TARGET ||--o{ ALERT : "subject of"
    ALERT_RULE ||--o{ ALERT_RULE_CHANNEL : notifies
    NOTIFICATION_CHANNEL ||--o{ ALERT_RULE_CHANNEL : "used by"
    SILENCE }o--o{ ALERT : suppresses

    ALERT_RULE {
        id rule_id PK
        string name UK
        enum source "availability | measurement | inventory | agent_liveness"
        json condition
        json scope_selector
        enum severity "info | warning | critical"
        duration for_duration
        duration repeat_interval
        bool enabled
    }
    ALERT {
        id alert_id PK
        id rule_id FK
        string fingerprint UK "dedup key"
        id target_id FK "nullable"
        id agent_id FK "nullable, liveness alerts"
        enum severity
        enum state "pending | firing | resolved"
        bool silenced
        json labels
        string summary
        timestamp started_at
        timestamp resolved_at
        timestamp last_evaluated_at
    }
    SILENCE {
        id silence_id PK
        json matcher
        timestamp starts_at
        timestamp ends_at
        string created_by
        string comment
    }
    NOTIFICATION_CHANNEL {
        id channel_id PK
        string name UK
        enum kind "webhook | mail | chat | on_call"
        json config "secrets by reference only"
        bool enabled
    }
    ALERT_RULE_CHANNEL {
        id rule_id PK, FK
        id channel_id PK, FK
        enum min_severity
    }
    PROBE_TARGET {
        id target_id PK
    }
```

Notes:

- `ALERT` holds active and recently resolved alerts. The full lifecycle history is written to the time-series `alert_event` series (§3.4).
- `fingerprint` (rule + target + relevant labels) is used to deduplicate alerts and to match a fired event with its resolution.
- `NOTIFICATION_CHANNEL.config` must reference secrets stored elsewhere and never contain credentials directly.

### 2.5 Manual inventory and discovery

Logical storage for the manually built inventory and the discovery process in [discovery.md](discovery.md). `DISCOVERY_SOURCE` in §2.1 is the `INVENTORY_SOURCE` entity below.

The initial migration supplies local region/site metadata, manual source revisions, names, zones/candidates, graph evidence and discovery design tables. The runtime migrations add one-off task grants, evidence/message outboxes and trace history; automatic discovery rules are disabled and their policy paused. Source heads permit chronological A -> B -> A revisions, and multiple evidence scopes can reference the same semantic result. These migrations do not implement recurring assignments or the full catalog schema.

```mermaid
erDiagram
    INVENTORY_SOURCE ||--o{ SOURCE_REVISION : "applied as"
    INVENTORY_SOURCE ||--o{ MANUAL_ENTRY : declares
    DNS_NAME ||--o{ MANUAL_ENTRY : "names"
    DNS_NAME ||--o| ZONE_CANDIDATE : "proposed as"
    ZONE_CANDIDATE ||--o{ CANDIDATE_DERIVATION : "supported by"
    DISCOVERY_RULE ||--o{ CANDIDATE_DERIVATION : produced
    ZONE_CANDIDATE ||--o{ ADMISSION_DECISION : "decided by"
    DISCOVERY_POLICY ||--o{ ADMISSION_DECISION : "applied in"
    ZONE |o--o| ZONE_CANDIDATE : "verified as"

    INVENTORY_SOURCE {
        id source_id PK
        enum kind "manual | discovery_rule | dataset | operator"
        string reference UK
        bool enabled
    }
    SOURCE_REVISION {
        id revision_id PK
        id source_id FK
        string digest
        string vcs_revision
        string actor
        string license_terms
        json normalized_entries
        timestamp applied_at
    }
    MANUAL_ENTRY {
        id source_id PK, FK
        id name_id PK, FK
        json expected_ns
        id refresh_profile_id FK
        json tags
        json discovery_overrides
        id added_revision_id FK
        id withdrawn_revision_id FK
    }
    ZONE_CANDIDATE {
        id candidate_id PK
        id name_id FK, UK
        enum state "proposed | pending_review | admitted | deferred | rejected | verifying | decided"
        enum outcome "zone | not_a_zone_cut | nonexistent | undetermined"
        id enclosing_zone_id FK
        id zone_id FK
        int reference_distance
        int dependency_depth
        int attempts
        timestamp next_attempt_at
        id outstanding_task_id FK
        id outcome_result_id
        timestamp outcome_evidence_time
        id last_attempt_result_id
        enum last_attempt_status "conclusive | inconclusive | not_run"
        timestamp retry_cycle_started_at
    }
    CANDIDATE_DERIVATION {
        id derivation_id PK
        id candidate_id FK
        string rule_id FK
        int rule_version FK
        id source_candidate_id FK
        string source_relationship_scope
        id evidence_ref
        enum relation_class "dependency | reference"
        bool active
        timestamp first_derived
        timestamp last_derived
    }
    DISCOVERY_RULE {
        string rule_id PK
        int rule_version PK
        enum relation_class "dependency | reference"
        json input_evidence_kinds
        json parameters
        bool enabled
    }
    DISCOVERY_POLICY {
        int policy_version PK
        int auto_admit_distance
        int max_dependency_depth
        json budgets
        json scope_filters
        bool paused
        bool active
    }
    ADMISSION_DECISION {
        id decision_id PK
        id candidate_id FK
        enum decision "admit | review | reject | defer | approve"
        string actor "policy | operator identity"
        string reason
        int policy_version FK
        json eligibility_path
        timestamp decided_at
    }
```

| Table | Invariants |
|---|---|
| `inventory_source`, `source_revision` | Each manual file, dataset import, or rule is a source. Revisions are immutable and record the digest, actor, time, and normalized manual entry set so prior edits/removals can be reconstructed. Dataset license terms are reserved for later adapters; no external dataset is required by the MVP. |
| `manual_entry` | One current row per source and name. Applying a revision replaces the source's complete entry set transactionally. Removal sets `withdrawn_revision_id`; readdition reuses the row and records the new revision while immutable source revisions preserve history. `expected_ns` remains an expectation, never observed NS evidence. Manual roots are represented here, not as derivations with fictitious rule/evidence IDs. |
| `zone_candidate` | Each canonical name has one candidate; outcome and zone links are nullable before evidence exists. Keep latest attempt status separately from the last conclusive outcome: failure cannot erase a known zone or negative finding. Only newer complete same-scope evidence may replace a conclusive outcome. Each candidate has at most one outstanding verification task, with retry-cycle count and next eligible time retained across replay/restart. Cached distance/depth describe one actual path, not independently minimized values. |
| `candidate_derivation` | Unique on (`rule_id`, `rule_version`, `source_candidate_id`, `evidence_ref`, `candidate_id`). Preserve the source candidate and relationship scope for rooted reachability. A complete withdrawal deactivates all evidence-derived edges supported only by that scope, including older observations; partial/stale evidence does not. Evaluate distance, depth, and overrides together along a manual-rooted path; cycles cannot create support. |
| `discovery_policy` | Versioned limit/filter values use the defaults in [discovery.md](discovery.md#single-instance-budgets). Values within a version are immutable; activation and pause/resume are audited operational transitions. Do not silently adopt new defaults on restart. |
| `admission_decision` | Append-only automatic and operator decisions, with policy version, reason, and the eligibility path/root revision used. Operator approval is target-specific; rejection persists until explicitly changed. Manual promotion establishes a new root by file apply, not by rewriting this history. |
| `discovery_task_request` | Stable request ID, candidate/name target, profile revision, trigger/decision reference, due time, lifecycle, and resulting task ID. Enforce at most one open verification request/task per candidate. The scheduler consumes requests and commits task occurrence, quota reservation, and dispatch outbox atomically. |
| `discovery_budget` / `budget_reservation` | Persist UTC-window counters and execution-specific reservations with task, worker startup identity, grant ID, allowed attempts, expiry, usage/result reference, and settlement state. Reserve admissions/queries atomically; redelivery cannot reuse grants or count a candidate twice. Unknown usage stays charged, and proven unused quota is released once into its original window only. |
| `response_observation` | Work queue of the `response_apex` rule ([discovery.md](discovery.md#response-apex-discovery-response_apex-version-1)). One row per producer exchange, unique on `source_key` (`core:<measurement_id>` or `explorer:<job_id>:<exchange>`), holding a bounded observation rather than the raw message. Core ingestion inserts in the execution's acceptance transaction; Explorer roles insert only through `gdo_explorer.enqueue_discovery`, which validates keys, modes and sizes. The worker claims rows with `FOR UPDATE SKIP LOCKED`, records `outcome` (`added`, `admitted`, `known`, `duplicate`, `no_claim`, `rejected`, `malformed`, `failed`) and the apex, retries database errors with backoff up to 5 attempts, and deletes processed rows after 7 days. |
| `candidate_observation` | Deduplicated `response_apex` provenance: one row per candidate, rule version, source mode and basis, with first source key and subject, first/last seen time and sighting count. Kept after the queue rows expire. |
| `gdo_explorer.discovered_zone` | Zones inventoried by `response_apex` discovery, with admission and last Explorer scheduling time. `gdo_explorer.schedule_discovered` queues due ones as `discovery-auto` jobs. Migration 0026 dropped the former `response_discovery_budget`. |
| `discovery_work` | Outbox written by ingestion in the evidence transaction. It stores the work ID, evidence/result reference, kind, creation time, claim, and processed time. The planner claims rows with `FOR UPDATE SKIP LOCKED` and marks them processed in the derivation transaction. |

`ZONE` gains `tracking_state` (`tracked | unsupported`), `unsupported_since`, and the time of its last support change, separate from DNS `status`. Tracking requires an in-scope manual entry, target-specific operator approval, or an admitted eligible path rooted at an active manual entry. An observed zone awaiting admission is stored without automatically scheduling refresh. Removing the last root makes an otherwise self-supporting cycle unsupported; stop expansion immediately and existing refresh after the 7-day grace period. Explicit rejection/scope exclusions stop future dispatch immediately. Keep evidence and history under their retention policies.

ClickHouse `discovery_events` receives append-only candidate transitions, derivations, decisions, and budget deferrals through `history_outbox`. Rows include event ID, candidate name ID, event kind, rule and version, distance and depth, root/source revision and eligibility-path references, policy version, actor, related task or result ID, reason, and UTC time. CLI/planner changes stage their history in the same PostgreSQL transaction as current state, just as ingestion does for probe results.

---

## 3. Time-Series DB

Each series is described generically as:

- **timestamp**
- **tags** – indexed dimensions used for filtering and grouping
- **fields** – the measured values

Only Ingestion's history exporter writes to these series from the PostgreSQL outbox. Identifiers reference PostgreSQL inventory entities. In ClickHouse, tags are ordinary typed columns, not separate time-series tags.

> **Cardinality:** `server_id`, `target_id` and `zone_id` are high-cardinality dimensions.
> - Store these as columns; do not make a table or partition per target.
> - Validate sorting keys and query cost with representative cardinality.

### 3.1 `measurement` – raw probe results

| Kind | Name | Type | Notes |
|---|---|---|---|
| time | `timestamp` | timestamp | Probe execution start |
| tag | `probe_type` | string | |
| tag | `probe_version` | string | Plugin version for comparability |
| tag | `region` | string | MVP: `local` |
| tag | `site_id` | id | MVP: default local site |
| tag | `agent_id` | id | |
| tag | `target_id` | id | |
| tag | `server_id` | id | Nullable for zone-only targets |
| tag | `zone_id` | id | Nullable for server-only targets |
| tag | `transport` | string | |
| tag | `ip_version` | enum | `v4`, `v6` |
| field | `outcome` | enum | `response`, `timeout`, `error`; received DNS error codes remain `response` |
| field | `rcode` | int | DNS response code, nullable |
| field | `latency_ms` | float | Nullable; query latency, distinct from total execution duration |
| field | `response_size` | int | Nullable; bytes |
| field | `task_id` | id | Correlation with the scheduled task |
| field | `payload` | json | Type-specific, validated against `PROBE_TYPE.result_schema` |

The MVP additionally stores immutable measurement identity, profile revision, scheduling correlation, execution timing, and error details as shown in §3.5.

### 3.2 `agent_heartbeat` – probe coverage

| Kind | Name | Type | Notes |
|---|---|---|---|
| time | `timestamp` | timestamp | |
| tag | `agent_id` | id | |
| tag | `site_id` | id | |
| tag | `region` | string | MVP: `local` |
| field | `runtime_version` | string | |
| field | `queue_depth` | int | |
| field | `tasks_executed` | int | Since last heartbeat |
| field | `tasks_failed` | int | Since last heartbeat |

Used to tell `UNKNOWN` (no coverage) apart from `DOWN`.

### 3.3 Availability

**`availability_transition`** – one point per state change

| Kind | Name | Type | Notes |
|---|---|---|---|
| time | `timestamp` | timestamp | Time of transition |
| tag | `server_id` | id | |
| tag | `region` | string | Regional scope or reserved aggregate scope; future use |
| tag | `policy_id` | id | |
| field | `from_state` | enum | `UP`, `DEGRADED`, `DOWN`, `UNKNOWN` |
| field | `to_state` | enum | |
| field | `cause` | string | Short reason, e.g. `timeout_ratio>0.5` |
| field | `failing_regions` | list | Future regional verdict evidence |

**`availability_rollup`** – periodic aggregation

| Kind | Name | Type | Notes |
|---|---|---|---|
| time | `window_start` | timestamp | |
| tag | `server_id` | id | |
| tag | `region` | string | Regional scope or reserved aggregate scope; future use |
| tag | `granularity` | enum | `hour`, `day`, `month` |
| tag | `policy_id` | id | |
| field | `up_seconds` | int | |
| field | `degraded_seconds` | int | |
| field | `down_seconds` | int | |
| field | `unknown_seconds` | int | |
| field | `uptime_ratio` | float | Derived, formula is an open decision |

Rollups store the seconds spent in each state, so the uptime formula (e.g. whether `DEGRADED` counts as up) can change. Rollups can be recomputed from the stored transitions.

### 3.4 `alert_event` – alert history

| Kind | Name | Type | Notes |
|---|---|---|---|
| time | `timestamp` | timestamp | |
| tag | `alert_id` | id | |
| tag | `rule_id` | id | |
| tag | `severity` | enum | |
| tag | `target_id` | id | Nullable |
| tag | `server_id` | id | Nullable, denormalized for the uptime overlay |
| tag | `zone_id` | id | Nullable |
| field | `event` | enum | `fired`, `resolved`, `silenced`, `unsilenced`, `escalated` |
| field | `fingerprint` | string | |
| field | `summary` | string | |
| field | `labels` | json | |

### 3.5 ClickHouse MVP physical design

The baseline tables are `measurements` and `platform_events`. Availability, rollups, and alerts are deferred. The following DDL is the baseline for implementation migrations; the database name is `observatory`. Section 7 defines the additional logical tables and field contracts needed by the complete catalog; this DDL alone is not the complete platform migration.

```sql
CREATE DATABASE IF NOT EXISTS observatory;

CREATE TABLE observatory.measurements
(
    schema_version UInt16,
    measurement_id UUID,
    task_id UUID,
    execution_id UUID,
    parent_measurement_id Nullable(UUID),
    profile_id String,
    profile_version String,
    run_id Nullable(String),
    probe_type LowCardinality(String),
    probe_version LowCardinality(String),
    agent_id String,
    site_id String,
    region LowCardinality(String),
    target_id String,
    started_at DateTime64(3, 'UTC'),
    finished_at DateTime64(3, 'UTC'),
    duration_ms Float64,
    outcome Enum8('response' = 1, 'timeout' = 2, 'error' = 3),
    error_code Nullable(String),
    error_detail Nullable(String),
    endpoint Nullable(String),
    port Nullable(UInt16),
    query_name Nullable(String),
    query_type Nullable(String),
    transport LowCardinality(String),
    rcode Nullable(UInt16),
    query_class Nullable(UInt16),
    dns_id Nullable(UInt16),
    request_attributes String,
    response_attributes String,
    evidence_manifest_id Nullable(UUID),
    latency_ms Nullable(Float64),
    response_size Nullable(UInt32),
    payload String,
    ingested_at DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(ingested_at)
PARTITION BY toYYYYMM(started_at)
ORDER BY (probe_type, target_id, started_at, measurement_id)
TTL toDateTime(started_at) + INTERVAL 30 DAY DELETE;

CREATE TABLE observatory.platform_events
(
    schema_version UInt16,
    event_id UUID,
    event_at DateTime64(3, 'UTC'),
    event_type LowCardinality(String),
    task_id Nullable(UUID),
    profile_id String,
    profile_version String,
    target_id String,
    region LowCardinality(String),
    scheduled_at DateTime64(3, 'UTC'),
    expires_at Nullable(DateTime64(3, 'UTC')),
    reason Nullable(String),
    payload String,
    ingested_at DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(ingested_at)
PARTITION BY toYYYYMM(event_at)
ORDER BY (event_type, event_at, event_id)
TTL toDateTime(event_at) + INTERVAL 30 DAY DELETE;

CREATE VIEW observatory.measurements_read AS
SELECT * FROM observatory.measurements FINAL;

CREATE VIEW observatory.platform_events_read AS
SELECT * FROM observatory.platform_events FINAL;
```

Ingestion validates JSON text in `payload` against the plugin schema and extracts DNS columns. For non-DNS probes these nullable columns remain null; `transport` is an empty string when inapplicable. Store event timestamps in UTC and measure elapsed time with a monotonic clock. Ingestion rejects invalid durations, unknown outcomes, inconsistent IDs, and unsupported schema versions explicitly.

Scheduler events include `dispatched`, `unscheduled`, `skipped`, and `expired`. Every event identifies its profile revision, target, region, and scheduled slot; `task_id` is null for slots never dispatched. Dispatch events include the deadline. The MVP writes `local` region metadata and the configured local site ID on measurements. Quarantined delivery diagnostics remain in the broker's operator-review channel rather than being inserted as fake measurements.

Worker `execution_skipped` events use the same platform-event envelope with the task's scheduled-slot identifiers and an explicit reason. They are coverage diagnostics, not DNS response or timeout measurements.

**Replay invariant:** the producer reuses the event ID and all original event fields, including timestamps and sorting-key fields, when republishing. Ingestion may change only `ingested_at`. Identity creation must prevent ID reuse for different observations. ReplacingMergeTree matches the full sorting key, not just the ID, so changing a key on replay would break deduplication.

Background merges are asynchronous. Grafana MUST use the `*_read` views, whose `FINAL` reads deduplicate before aggregation. Separate re-executions have separate measurement IDs and remain visible; task-level counts use distinct `task_id`, not row count.

Coverage queries start from dispatch events and join terminal execution manifests by `task_id`, not merely the first query measurement: multi-query probes may emit many attempts without completing. Distinguish no evidence, partial execution, and complete result. A task is missing only after its deadline with no terminal result; late completion reconciles coverage and can be counted separately. Unscheduled/skipped slots are shown separately. Select scheduled slots using `scheduled_at`, but do not restrict matched results to the same event-time window: a result may finish outside it. Coverage is limited by the retained history.

Both tables retain 30 days; TTL cleanup is asynchronous, so dashboard queries also apply an explicit 30-day lower bound. Raw history is sufficient for the MVP; materialized aggregates and long-term retention need separate design.

Provision a Grafana-specific account with SELECT access to the read views and only the underlying read permissions required by the chosen ClickHouse view security mode/plugin. Do not grant INSERT, ALTER, DELETE, or general administrative access. The history exporter has insert privileges; schema migration credentials are separate. A separate PostgreSQL read-only account exposes current inventory views, never the processed-event/outbox internals. Grafana links the data sources by stable IDs rather than cross-database SQL joins.

---

## 4. Cross-Store References

```mermaid
flowchart LR
    subgraph INV["Inventory DB"]
        S[DNS_SERVER]
        Z[ZONE]
        T[PROBE_TARGET]
        AG[PROBE_AGENT]
        PT[PROBE_TYPE]
        AP[AVAILABILITY_POLICY]
        AR[ALERT_RULE]
        AL[ALERT]
    end
    subgraph TS["Time-Series DB"]
        M[measurement]
        HB[agent_heartbeat]
        TR[availability_transition]
        RU[availability_rollup]
        AE[alert_event]
    end
    M -.-> S & Z & T & AG & PT
    HB -.-> AG
    TR -.-> S & AP
    RU -.-> S & AP
    AE -.-> AL & AR & S
```

These references are logical only. Referential integrity across the two stores is not enforced.

## 5. Retention (initial proposal)

| Data | Proposed retention |
|---|---|
| `measurement` | MVP: 30 days in ClickHouse |
| `platform_events` | MVP: 30 days in ClickHouse |
| `agent_heartbeat` | Short |
| `availability_transition` | Long (source of truth for uptime) |
| `availability_rollup` | Long |
| `alert_event` | Long |
| Inventory entities | Indefinite; retired entities kept with `status` |

## 6. Open Questions

- ClickHouse sorting-key tuning and query cost for high-cardinality dimensions (§3).
- Concrete PostgreSQL relationship/evidence migrations and traversal indexes for the graph-shaped model.
- Candidate/derivation index tuning at representative cardinality; discovery budgets and schedules are already defined in [discovery.md](discovery.md#11-mvp-decisions-and-boundaries).
- Production retention periods and downsampling rules; MVP retention is 30 days.
- Uptime formula and treatment of `DEGRADED`.
- Whether to keep zone record snapshots (e.g. SOA serial history) as a separate series.
- Multi-tenancy / access control fields, if required.

## 7. Probe catalog storage contracts

These are logical schema requirements for [the probe catalog](probes.md), not deployed migrations. Use PostgreSQL foreign keys/uniqueness constraints for current state; history references in ClickHouse are logical and need ingestion/export consistency checks. All result/evidence history retains region/site and worker attribution; the single-instance MVP seeds one local region/site.

### 7.1 Identity and execution tables

| PostgreSQL table | Required fields and invariants |
|---|---|
| `probe_execution` | `execution_id`, `task_id`, worker/site/region, actual plugin version, start/end, lifecycle, terminal result/manifest ID. One task may have several actual executions. |
| `probe_dependency` | Parent execution, prerequisite result or child task, typed dependency role, scope, requested policy/version, state. Deduplicate equivalent dependency requests within a run and detect cycles. |
| `execution_checkpoint` | Execution ID, checkpoint event/digest, durable continuation input, dependency-set identity and consumed state. Uniqueness prevents duplicate continuations after replay; a waiting checkpoint is not final task completion. |
| `probe_schema_version` | Probe type + schema version as identity, immutable parameter/event/result schemas, evaluator compatibility and required adapter capabilities. Preserve older schema definitions for queued events and historical interpretation. |
| `processed_event` | Event ID, payload digest, schema version, commit time. Same ID/different digest is an error. Retain the identity for at least the maximum redelivery/outbox replay horizon, including archived messages permitted for replay. |
| `evidence_manifest` | Manifest ID, execution/result ID, expected chunk count/bytes, digest, completion state, terminal reason, schema version. Completion cannot be inferred from receiving any one chunk. |
| `evidence_chunk` | Manifest ID plus sequence as unique key, immutable digest/size, durable staging bytes or reference, ingestion state. Same sequence/different digest is an error. |
| `history_outbox` | Event ID, logical destination table, immutable payload/digest, creation time, attempt state, delivered time. Retain undelivered content; bound backlog and pause dispatch before capacity exhaustion. |

Task IDs identify scheduled occurrences, not network packets. Observation IDs identify attempts; result IDs identify interpretations. A new validator time/policy/anchor creates a new result over existing evidence.

### 7.2 Current DNS graph and shared evidence

Keep the existing zone, NS-host, endpoint, delegation, site/region and assignment entities. Add the following shared structures rather than a separate table for each DNS RR type:

| Table | Shape and purpose |
|---|---|
| `dns_name` | Canonical name ID/name. Alias owners, mail-policy domains, selectors and query names need not be zones. Link to `ZONE` only with zone-boundary evidence. |
| `rrset_content` | Content ID/hash, owner name, numeric type/class, canonical RDATA set/schema version. DNSSEC-bearing wire evidence is separately retained. Content hashes do not include observed TTL. |
| `rrset_record` | Content ID plus canonical record identity, typed/JSON RDATA or lossless bytes. TXT keeps string boundaries. No assumption that key tag or RDATA text alone is unique. |
| `rrset_evidence` | Evidence ID, content ID, measurement/execution/source IDs, answering endpoint, message section, parent/delegated zone where applicable, observed TTLs/time, site/region, completeness and expiry. Same content from different endpoints remains different evidence. |
| `relationship_evidence` | Typed subject/object IDs, relationship kind, observation/result references, source scope, first/last observed, stale/withdrawn state. Includes zone-NS, glue/address, direct authority, alias and policy-dependency edges. |
| `probe_result_current` | Target/scope/probe/policy identity, latest eligible result ID, verdict/reasons, evidence time, completeness, evaluator version and expiry. Late older results cannot overwrite newer comparable state. |

A `zone_ns` relationship distinguishes parent and child origin. Glue address evidence additionally identifies supplying parent and delegated child; resolved A/AAAA evidence does not replace it. RR TTL expiry marks evidence stale, not a proven withdrawal. A negative answer is represented by its response/proof context, not an empty positive RRset.

Keep only required current/recent evidence indexes in PostgreSQL, not every historical packet. Before expiring historical data, preserve the current graph's provenance summary/content and mark unavailable deep evidence explicitly; current relationships must not disappear merely because ClickHouse TTL elapsed.

### 7.3 Specialized findings and dependencies

| Probe family | PostgreSQL current model / references | ClickHouse historical payload |
|---|---|---|
| Trace, NS/glue | Delegation, scoped address and authority edges; trace-result reference | Ordered hops/branches, all observed NS/glue records, attempt IDs and terminal reason |
| DNSSEC inventory | Zone-key/DS membership and RRset references; key ID derives from owner/full key, not key tag | Key/DS/RRSIG sets and comparable snapshot changes |
| DNSSEC validation | `trust_anchor_set` identity/version/digest and validity; `validation_result` current reference; typed check/dependency references | Check IDs, RRset/signature/key/DS/anchor edges, validation time, algorithms, policy/version, proof bytes and per-check verdicts |
| Transfer | `transfer_snapshot` ID, zone/endpoint, serial, mode, baseline ID, manifest, completeness/counts/hash | Ordered messages/RR chunks, IXFR changes or AXFR snapshot, fallback and TSIG status without secrets |
| Resolver behavior | Endpoint capability evidence and fixture context, freshness and confidence | RD/RA/AD and query context, upstream/control correlation, responses and timings |
| RDAP | Current minimized registration/registrar result, actual lookup subject, bootstrap digest and freshness | Bounded HTTPS metadata/digests, parsed non-personal fields, rate-limit/cache/redirect evidence; raw JSON and contact fields are not retained |
| SPF/DMARC/CAA | `policy_snapshot` domain/kind/content hash/effective owner/rules version; dependency edges; contextual result references | Parsed policy tags, ordered lookups, effective policy selection, supplied evaluation context and findings |
| DKIM | Domain + selector -> key evidence, revocation/status; unresolved selectors create no imaginary key nodes | Selector-specific TXT/CNAME chain, key material/digest and parsing findings; optional message verification requires a future privacy contract |
| Dangling alias | Alias edges and versioned scoped finding/confidence | Resolution chain, negative proof/error evidence and optional provider-classification evidence |
| RRL | `rate_experiment` endpoint/source/site, approved parameters, manifest, result reference, confidence | Stages/windows, actual sent/offered/response rates, timeout/truncation/error counts, latency summaries, controls, recovery and sampling policy |

RRset and policy interpretation schema versions are explicit. Do not copy all parsed attributes into the zone row. Optional DNSSEC/HTTP/transfer fields remain absent for unrelated probes, not success-shaped defaults.

`policy_dependency` and cryptographic check edges carry a role (`include`, `redirect`, `alias`, `effective_policy`, `signed_by`, `matched_ds`, `authenticated_by`, `denial_proof`, etc.), ordered step, result/evidence references, and evaluation scope. This supports explanations and re-evaluation without mixing DNS topology with policy-specific conclusions.

### 7.4 ClickHouse history extensions

Extend the baseline `measurements` schema with execution/parent-attempt identity and structured request/response attributes. Those JSON text fields are schema-validated and contain the DNS header/EDNS/section attributes defined in [probes.md](probes.md#dns-request-and-response-evidence). HTTP attempts use the same common timing/correlation columns, null DNS columns and a typed HTTP payload. Promote frequently filtered attributes to columns after workload validation.

| Logical table | Minimum columns beyond common event/task/execution/target/site/region identity and UTC event time |
|---|---|
| `rrset_observations` | Evidence/content/measurement IDs, owner/type/class, section, source/delegation scope, TTLs, completeness, records and canonical/wire evidence reference |
| `probe_results` | Result ID, probe/schema/evaluator version, scope hash and structured scope, completeness, verdict/reasons, measurement/prerequisite result references, manifest ID and typed payload |
| `validation_checks` | Check/result IDs, check type/status, input/output evidence IDs, dependency edges, anchor/policy version and validation time |
| `http_observations` | Measurement ID, bootstrap/lookup subject, URL, status/headers, redirect-parent ID, response hash/size, minimized body reference and error |
| `evidence_chunks` | Manifest ID, chunk sequence, event ID, digest/size, bounded content or durable reference |
| `execution_manifests` | Execution ID, terminal state, expected chunks/results/counts, aggregate digest, completeness, terminal reason and retention status |
| `rate_windows` | Experiment/stage/window IDs, source and endpoint, bounds, counts, offered/actual rates, timing/latency summaries, control and sampling fields |

Use immutable event identity in each table's sorting key, stable partition timestamps, and deduplicated read views as in §3.5. Logical measurement identity can be shared by the generic summary and its HTTP/RRset detail rows, but those are not independent attempts to sum together. A typed, versioned payload avoids one table per probe while preserving queryable common columns.

Export to several tables is not an atomic ClickHouse transaction. Export supporting rows/chunks first and the terminal manifest last; after retry, manifest-gated read views verify required counts/digests before exposing a complete result. Dashboards may display staged partial evidence labeled as partial, never a completed snapshot from a missing chunk.

Default attempt/result/evidence retention is 30 days for the initial setup, with matching manifest/byte-reference retention. Detailed rate samples and large transfers may have a shorter explicit policy, but aggregates and manifests must state what was sampled or expired. No artifact reference may promise revalidation after its bytes expire. Pending outbox/staging data is not subject to ordinary history TTL until durably exported or explicitly quarantined under an operator-visible policy.

### 7.5 Storage acceptance requirements

- Replay identical events/chunks without duplicate edges, results, history counts, or counter increments; reject conflicting replay content.
- Retain both parent/child NS sets and glue/resolved-address discrepancies with answering-endpoint and site/region attribution.
- Never replace complete scoped state with partial transfers, missing dependencies, or stale/out-of-order observations.
- Reconstruct a DNSSEC check from retained RRsets/bytes, anchor, time and policy; expired evidence is explicitly unavailable.
- A transfer result or rate summary is complete only after its manifest and required content are verified.
- Preserve current inventory after history expiry; expose expired deep evidence and export lag without inventing provenance.
- Keep secrets, full emails, and registrant contacts out of default broker/history payloads and general Grafana views.
