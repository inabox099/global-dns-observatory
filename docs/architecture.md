# Global DNS Observatory - High-Level Architecture

> Status: Draft  
> PostgreSQL for inventory, ClickHouse for history, Grafana for review.  
> RabbitMQ is the MVP broker. The MVP is single-instance; the schema retains region/site support for future distribution.
> The base operator stack supports manual traces and IANA TLD sweeps without
> automatic expansion. Optional services add explorer discovery and configured
> schedules. See the [README](../README.md) for the current scope; this document
> also describes future workflows.

## 1. Purpose

Build a global inventory of public DNS zones and their authoritative nameservers through discovery, verification, and refresh. "Global" describes the inventory's intended coverage, not the deployment topology.

PostgreSQL stores the current graph-shaped inventory; ClickHouse retains observations. Coverage is source-dependent and cannot be guaranteed complete. See [spec.md](spec.md) for requirements and [database.md](database.md) for the logical schema.

## 2. Design principles

- **Single-instance MVP:** one deployment, one broker, one scheduler, and a shared local worker pool. Retain region/site metadata in the schema, but do not implement federation, remote sites, or regional quorum for the MVP.
- **Generic execution:** scheduling and transport do not interpret DNS; plugins execute queries and reconciliation interprets evidence.
- **Separate current state and history:** PostgreSQL owns inventory, configuration, assignments, execution state, and transactional outboxes. ClickHouse owns historical observations.
- **Durable messaging:** task and result queues decouple workers from scheduling and storage.
- **Transactional ingestion:** inventory updates and pending history commit together before acknowledging results.
- **Explicit evidence:** parent delegation, child NS records, glue, resolved addresses, and observed authority remain distinct.
- **Visible uncertainty:** incomplete observations, stale evidence, and missing execution coverage never become fabricated DNS conclusions.

## 3. Component overview

```mermaid
flowchart LR
    CLI["Inventory / configuration CLI"] --> PG[("PostgreSQL")]
    PG <--> DP["Discovery planner"]
    PG <--> S["Scheduler + dispatch outbox publisher"]
    S -->|tasks| B["RabbitMQ"]
    B -->|competing consumers| W["Probe workers + plugins"]
    W -->|results / capabilities| B
    B -->|capabilities| S
    S -->|lifecycle events| B
    B -->|results / lifecycle events| I["Ingestion / reconciliation"]
    I -->|inventory + history outbox transaction| PG
    PG -->|pending history| X["History exporter"]
    X --> CH[("ClickHouse")]
    PG -->|read-only inventory views| G["Grafana"]
    CH -->|deduplicated history views| G
```

The exporter runs within ingestion. The current slice has one local worker and one active trace; discovery planning is disabled. A later discovery milestone may add the planner and increase concurrency up to 4. Additional workers require a deployment-wide limiter enforcing the same [discovery budgets](discovery.md#single-instance-budgets); they must not multiply permitted traffic. This introduces no geographic placement or location-aware scheduling.

## 4. Components and ownership

| Component | Responsibility |
|---|---|
| Inventory/configuration CLI | Apply the manual inventory file as an idempotent source revision; review/approve/reject discovery candidates; pause discovery; manage profiles and assignments; trigger one-off runs. |
| Discovery planner | Consume the `discovery_work` outbox; apply versioned rules to committed evidence; record rooted candidates, derivations, and admission decisions; persist one-off `dns_trace` task requests in PostgreSQL. See [discovery.md](discovery.md). |
| Scheduler | Consume requests and create due task occurrences, match capabilities, reserve quotas/worker-bound execution grants, track deadlines, publish through the dispatch outbox. For a requested `<label>.<tld>.` sweep it also fetches and stores IANA's TLD list (one fixed HTTPS URL; its only outbound request) and feeds the sweep's tasks; it never interprets DNS. |
| RabbitMQ | Durable task/result delivery, acknowledgements, backpressure, retries, and quarantine routing. |
| Probe worker | Advertise plugin capabilities, consume tasks, enforce execution limits, publish observations. No database access. |
| DNS plugins | Use Python/`presolv` for bounded discovery and verification; preserve per-attempt evidence. |
| Ingestion | Validate messages, reconcile inventory, update execution state, stage immutable history atomically. |
| History exporter | Retry pending history inserts; sole measurement/history writer to ClickHouse. |
| PostgreSQL | DNS graph, evidence, profiles, assignments, executions, processed-event IDs, and outboxes. |
| ClickHouse | Historical measurements and lifecycle/evidence events with deduplicated read views. |
| Grafana | Read-only inventory, freshness, discrepancies, measurement history, and pipeline health review. |

Services exchange work/events through the broker, except for owned database access and Grafana's read-only queries. PostgreSQL execution state lets ingestion and the scheduler share durable task completion without requiring another completion-message channel.

## 5. Probe extensibility and scheduling

A profile specifies probe type/version, parameter schema, cadence, timeout, and execution limits. An assignment connects a profile to a DNS name, zone, endpoint, or zone-at-endpoint target; use name targets for unverified candidates. A task is one scheduled occurrence or one-off request, and an execution is one actual worker invocation.

Workers publish supported plugins/versions and liveness. Tasks route by probe type and compatible plugin pool, not by region in the MVP. Common envelopes carry task/assignment IDs, worker/site/region identity, timestamps, outcomes, and plugin payloads. One default `local` region/site supplies this metadata; profile region selectors resolve only to that region initially.

Adding a probe requires its plugin, parameter/result schemas, and any type-specific reconciliation. It must not require DNS-specific scheduler or broker logic.

The [full catalog](probes.md) drives platform contracts even when a probe is implemented later. Workers advertise adapter capabilities as well as probe versions: non-recursive DNS/EDNS and response-section access, bounded TCP multi-message transfers, cryptographic DNSSEC validation, HTTP, or controlled experiment execution as required. `presolv` is the DNS query adapter, not an assumed implementation of every capability.

## 6. Messaging and processing

| Logical channel | Producer -> consumer | Purpose |
|---|---|---|
| `agent.register`, `agent.heartbeat` | Workers -> scheduler | Capabilities and current liveness. |
| `probe.tasks.{type}.{version}` | Scheduler -> compatible workers | Durable work queue; competing consumers, not broadcast. |
| `probe.results.{type}` | Workers -> ingestion | Query observations and semantic discovery results. |
| `probe.dependencies` | Workers -> ingestion | Optional durable requests for prerequisite tasks; generic dependency records, not direct worker-to-scheduler calls. |
| `scheduler.events` | Scheduler -> ingestion | Dispatch, unscheduled, skipped, and expiry history. |
| `worker.events` | Workers -> ingestion | Explicit skipped-execution diagnostics. |
| `platform.invalid` | Validation/delivery handling -> operator review | Malformed messages and exhausted retries, with reasons. |

Channel names are logical routing keys; the initial result routes feed one ingestion queue. Use durable queues/messages, mandatory routing checks, publisher confirms, bounded prefetch, manual acknowledgements, and bounded retry/dead-letter handling.

Discovery adds no channels. The planner works from a PostgreSQL `discovery_work` outbox written by ingestion and requests verification as ordinary scheduler tasks ([discovery.md](discovery.md#7-components-and-message-flow)). Task envelopes include execution grants bound to the worker startup identity, attempt allowance, and UTC expiry. A stale/consumed grant produces a `worker.events` diagnostic (`fresh_grant_required`), not DNS traffic. Ingestion records it for the scheduler, which issues a fresh grant only after the previous invocation is terminal/expired and the task still needs a retry. Duplicate deliveries cannot start concurrent invocations or rerun completed tasks.

```mermaid
sequenceDiagram
    participant S as Scheduler
    participant PG as PostgreSQL
    participant B as RabbitMQ
    participant W as Worker
    participant I as Ingestion
    participant X as History exporter
    participant CH as ClickHouse
    S->>PG: Commit execution + task outbox
    S->>B: Publish task with stable ID
    B-->>S: Confirm routed and persisted
    B->>W: Deliver task
    W->>W: Execute bounded plugin
    W->>B: Publish observations
    B-->>W: Confirm persisted
    W->>B: Acknowledge task
    B->>I: Deliver observations
    I->>PG: Commit dedup ID + inventory/execution + history outbox
    I->>B: Acknowledge observations
    X->>PG: Read pending history
    X->>CH: Insert immutable history batch
    CH-->>X: Confirm durable insert
    X->>PG: Mark history delivered
```

Redelivery is expected. Replayed observations retain their IDs; actual repeated executions have new observation IDs under the same task. Reconcile inventory by evidence time and scope, not arrival order. ClickHouse deduplicated read views protect aggregates after uncertain insert retries.

For multi-query probes the worker publishes a terminal execution manifest as well as attempts and semantic results. A single attempt never marks the whole execution complete; the detailed rules are in §10.

Database/broker outages produce backlog and visible errors, not target downtime. Queue and outbox limits pause dispatch before storage is exhausted.

## 7. Review and deferred monitoring

Grafana reads PostgreSQL views for current relationships, source coverage, and freshness, and ClickHouse views for historical evidence, query outcomes, latency, and pipeline coverage. Stable IDs link dashboards without cross-database SQL joins.

Uptime, alerting, an Analyzer, notifications, and a custom Query API/Web UI remain future capabilities. If availability is added, missing probe coverage must remain `UNKNOWN`, not `DOWN`; alert state must not determine uptime. No regional quorum or geographic breakdown is required in the current design.

## 8. Development deployment

The Compose project runs PostgreSQL, RabbitMQ, scheduler, one worker, ingestion/exporter, ClickHouse, and Grafana. Named volumes preserve database history, pending messages, and application state. A one-shot migration service gates startup; the on-demand CLI applies inventory and submits runs. Both Grafana datasources are read-only, with NS/glue and trace-history tables. Starting services submits no DNS work.

Bind exposed development ports to localhost, keep service ports internal when possible, and supply credentials through uncommitted configuration. Health checks and bounded readiness retries handle startup and recovery.

Seed one default `local` region and site in PostgreSQL and associate all workers with it. Preserve location columns and future regional policy fields, but deploy no remote broker links, edge buffers, or geographic placement logic. Schema readiness does not require distributed MVP operation.

## 9. MVP baseline and later work

- Operator inventory is restricted to the primary target and `<label>.<tld>.`
  names for the configured sweep label. See the [operator guide](operations.md)
  for manual inventory and sweeps, and the [admin guide](admin.md) for opt-in
  scheduling. The proposed discovery planner is future work.
- RabbitMQ carries the initial task/result queues. Discovery relies on existing routes and transactional PostgreSQL requests/outboxes.
- External datasets, NSEC walking, reverse discovery, and transfer-based expansion are outside the MVP rather than unselected dependencies.
- Concrete migrations, scoped local credentials, runtime images and services are implemented for the trace slice. Capacity tuning, production deployment, broader access control and monitoring are later tasks.

## 10. Catalog execution and message flows

### Common event path

```mermaid
flowchart LR
    TASK["Scheduled task"] --> EXEC["Actual execution"]
    EXEC --> ATT["DNS / HTTP attempts"]
    ATT --> EVID["RRsets / responses / chunks"]
    EVID --> RES["Semantic result + evidence references"]
    RES --> MAN["Terminal manifest"]
    ATT --> Q["Result queue"]
    EVID --> Q
    RES --> Q
    MAN --> Q
    Q --> ING["Ingestion: validate + stage + reconcile"]
    ING --> PG[("PostgreSQL: current state + outbox")]
    PG --> EXP["Exporter: support rows first, manifest last"]
    EXP --> CH[("ClickHouse: history + manifest-gated views")]
```

Versioned event kinds distinguish `attempt.observed`, `rrset.observed`, `evidence.chunk`, `probe.result`, `execution.checkpoint`, and `execution.finished`. They can share `probe.results.{type}` routing and one ingestion queue; dependency-request events use `probe.dependencies`. They do not require a separate broker per kind.

Every event has an immutable ID/digest, execution/task/assignment correlation, schema version, and site/region. Actual execution IDs distinguish worker re-execution from repeated delivery. A semantic result references measurements, RRsets, prerequisite results, evaluator version and scope. The terminal manifest declares expected event IDs/counts and chunk hashes; arrival order alone does not establish completeness.

Ingestion acknowledges each event after its own durable PostgreSQL staging/dedup/outbox transaction. It can stage attempts incrementally, but applies a complete set replacement only when the corresponding scoped evidence and manifest are verified. Explicit partial results may add supported evidence; they cannot withdraw a complete set.

After all required events and the terminal manifest are broker-confirmed, the worker acknowledges its task. A manifest can arrive at ingestion before supporting events; it remains pending until they arrive. Stalled/incomplete manifests are visible and eventually become explicit partial/failed executions under a documented timeout, not silent success.

Exported support rows and manifests can be retried independently. ClickHouse read views verify manifest requirements before presenting complete snapshots. This handles partial batches without requiring a distributed PostgreSQL/ClickHouse transaction.

### Dependencies and fan-out

Use two explicit execution modes:

1. **Inline bounded subqueries:** trace address lookups, SPF includes, or CAA ancestors execute inside a plugin invocation. Every attempt has correlation/reason and consumes the parent's shared budget; DNS semantics stay inside the plugin.
2. **Durable prerequisites:** a worker emits a versioned dependency request for a separate capability, such as DNSSEC inventory before validation. Ingestion records dependency identity and stages a child-task request transactionally in PostgreSQL. The scheduler publishes it through the ordinary dispatch outbox.

The scheduler handles typed targets, capabilities, deadlines and generic dependency states, not DS/SPF logic. Dependency requests carry parent task/execution, immutable request ID, required probe/version, input scope, freshness/policy constraints, and remaining budget. Deduplicate equivalent requests, detect cycles, bound fan-out, and propagate cancellation/deadlines.

For durable waits, publish a confirmed `waiting_for_dependencies` checkpoint and acknowledge the current delivery; do not hold a RabbitMQ delivery indefinitely. Ingestion persists the checkpoint and dependencies, and the scheduler releases a continuation only when both the checkpoint and acceptable prerequisite results exist. Dependencies that finish early are reconciled on checkpoint arrival. The continuation has a new execution ID and stable logical parent linkage. A failed/missing prerequisite yields an explicit partial/not-run result.

The first implementation can use inline dependencies. The durable contract is needed before enabling cross-capability workflows; it is not permission to spawn unlimited child tasks.

### Probe-specific flow differences

| Family | Input/dependencies | Produced evidence and interpretation |
|---|---|---|
| Trace | Manual entries and admitted discovery candidates, root hints, iterative address branches | Query attempts -> scoped NS/glue/RRsets -> trace result -> graph reconciliation + candidate outcome -> `discovery_work` |
| DNSSEC tracking/validation | DS/DNSKEY/RRSIG and denial proof dependencies; trust anchor/time/policy | RRsets -> cryptographic checks/edges -> secure/insecure/bogus/indeterminate result |
| AXFR/IXFR | Explicit zone/endpoint, optional baseline serial/snapshot | Ordered messages/chunks -> manifest -> complete snapshot/delta or partial result |
| Resolver behavior | Controlled fixture and optional authoritative logs | Query/control attempts -> contextual endpoint behavior finding |
| RDAP | IANA DNS bootstrap and related registrar link | Bounded HTTPS observations -> minimized registry/registrar result, not DNS truth |
| SPF/DMARC/CAA/DKIM | Explicit domain/context/selector and policy lookups | TXT/CAA/key evidence -> dependency graph -> static or contextual policy result |
| Dangling alias | Alias/dependency queries, optional provider-rule version | Chain/proof evidence -> broken/suspected/indeterminate finding, not claimability proof |
| RRL | Authorized controlled experiment parameters and budgets | Attempts/aggregates -> window/stage manifest -> measured behavior and confidence |

### Completion, review, and platform acceptance

- Count scheduled tasks, actual executions, network attempts, and results separately.
- Dashboard completeness comes from terminal manifests/results, not the presence of a packet. Show unresolved dependencies, partial transfers, quarantined events, export lag, and unavailable/expired evidence.
- Link current findings in PostgreSQL to historical explanations in ClickHouse by result/evidence ID; avoid cross-database SQL joins.
- Test result-before-evidence ordering, duplicate/conflicting chunks, missing manifests, dependency cycles, early prerequisite completion, worker death, and export restart.
- All contracts retain site/region fields while the MVP runs a single instance/default site without federation.
