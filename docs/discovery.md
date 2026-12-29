# Global DNS Observatory - Manual Inventory and Discovery

> Status: Design for future automatic inventory expansion. The current base
> stack supports manual traces and operator-requested IANA TLD sweeps and
> keeps seeded discovery rules disabled. For opt-in schedules and explorer
> discovery, see the [README](../README.md).
> Decided: the initial inventory is maintained manually; an automated discovery process expands it.  
> Conservative implementation defaults are selected in [§11](#11-mvp-decisions-and-boundaries). They are design decisions, not measured capacity claims, and need no further input to implement.

## 1. Purpose and principles

The manual inventory declares the zones the operator cares about. Discovery expands the inventory from those starting points by following relationships exposed in DNS evidence, then verifies each proposed name before it becomes a zone.

- **Manual entries express intent, not DNS truth.** They are verified like any other name.
- **Rules derive candidates from stored evidence.** Each discovery rule is named and versioned, and every candidate records the source evidence and rule that proposed it.
- **Candidates are not zones.** Only zone-boundary evidence ([§6](#6-verification-and-outcomes)) promotes a name to a zone.
- **Expansion is bounded.** Scope filters, admission policy, budgets, and a pause switch apply before any query is sent.
- **Existing platform components are reused.** Discovery uses the generic scheduler, the `dns_trace` probe, existing RabbitMQ flows, ingestion, and PostgreSQL outboxes. It adds no broker channels and no DNS logic in the scheduler.
- **Discovery never deletes inventory data.** Losing support changes a zone's tracking state; evidence/history follow their documented retention policies rather than being erased by discovery.

This document refines the workflow in [spec.md](spec.md#4-inventory-bootstrap-discovery-and-refresh-workflow). Storage is specified in [database.md](database.md#25-manual-inventory-and-discovery), and verification uses [`dns_trace`](probes.md#iterative-delegation-trace-dns_trace).

## 2. Lifecycle

```mermaid
flowchart LR
    F["Manual inventory file"] -->|inventory apply| C["Candidates"]
    C --> A{"Admission policy"}
    A -->|automatic| V["Verification: dns_trace"]
    A -->|beyond automatic scope| R["Operator review"]
    R -->|approve| V
    A -->|filtered / over budget| H["Rejected or deferred"]
    V --> I["Ingestion + reconciliation"]
    I --> O{"Outcome"}
    O -->|zone| Z["Zone + refresh assignment"]
    O -->|not a cut / nonexistent / undetermined| C
    I -->|evidence committed| D["Discovery planner: rules"]
    D -->|new or re-derived names| C
    Z -->|refresh evidence| I
```

1. **Bootstrap:** the operator applies the manual inventory file. Each entry becomes a candidate at hop distance 0 with `manual` provenance.
2. **Verify:** each admitted candidate gets a one-off `dns_trace` verification execution.
3. **Reconcile:** ingestion stores evidence and the candidate outcome. Admitted, supported zones receive refresh assignments; merely observing another zone does not automatically schedule it.
4. **Derive:** the discovery planner applies enabled rules to newly committed evidence and proposes further names.
5. **Admit:** policy decides whether each new candidate is verified automatically, waits for review, or is rejected or deferred.
6. Steps 2–5 repeat until no admissible candidates remain or budgets are exhausted. Refreshes produce new evidence, which can yield further candidates.

## 3. Manual inventory

### Format and workflow

A version-controlled YAML file is the source of truth for one manual source. The CLI validates and applies it (command names are illustrative):

```bash
observatory inventory plan inventory/zones.yaml    # validate, normalize, show the diff
observatory inventory apply inventory/zones.yaml   # idempotent apply
```

```yaml
version: 1
source: core-zones                  # stable manual source identity
defaults:
  refresh_profile: zone-default
  discovery:
    follow_references: true
entries:
  - zone: example.com.
    expected_ns: [ns1.example.net., ns2.example.org.]
    tags: [customer-a]
  - zone: example.org.
    refresh_profile: zone-hourly
    discovery:
      follow_references: false
```

| Field | Meaning |
|---|---|
| `source` | Manual source identity. The file is the complete entry set for that source. |
| `zone` | Required. Normalized to a lower-case absolute name using the canonical-name and IDNA rules in [spec.md](spec.md#3-inventory-model-a-graph-in-postgresql). |
| `expected_ns` | Optional operator expectation, compared with observed parent and child NS sets. It is never merged into observed evidence. |
| `refresh_profile` | Profile used for the verified zone's refresh assignment. |
| `tags` | Labels used to group zones in review dashboards. |
| `discovery` | Per-entry overrides: `follow_references` (default `true`) and `max_reference_distance` (default 1). These apply along that entry's derivation paths and cannot exceed global policy limits. |

Entries contain zone names with optional expectations, not hand-entered nameserver addresses. Nameservers, glue, and endpoints come from observation.

### Apply semantics

- Validation rejects the entire file if any name is malformed, an entry is duplicated, a profile is unknown, or the schema is invalid. Partial applies are not allowed.
- Apply runs in one PostgreSQL transaction and records the file digest, optional VCS revision, actor, and time as a source revision.
- The file replaces the complete entry set for its `source`. A removed entry withdraws that source's support, but the zone, evidence, and history remain. Other manual sources or derivations may still support the name.
- Reapplying an unchanged file is a no-op. Reapplying an older file records a new revision.
- Manual candidates are admitted at distance 0. Malformed names are still rejected ([§5](#5-admission-policy)).
- An `expected_ns` mismatch is a discrepancy finding, not a failed verification.
- If several active manual sources name the same zone, preserve their expectations separately and use the shortest requested refresh interval. Their discovery permissions remain path-specific; do not merge them into more permissive settings.

The MVP has no ad-hoc CLI edits that would make the database diverge from the file. One-off probe runs remain available for testing.

To promote a discovered zone, add its canonical name to a manual file and apply that file. Reuse its candidate/zone IDs and history, make it a manual distance-0 anchor, and use the manual refresh profile. Never rewrite the file or copy observed NS data into `expected_ns` automatically. An export-and-promote command is outside the MVP.

## 4. Discovery rules and channels

A discovery rule is a named, versioned function that maps committed evidence to proposed names. Each derivation records the rule ID and version, source entity, evidence or result reference, relation class, and hop distance.

Relation classes:

- **Dependency:** resolving the source zone depends on the proposed name, as with parent zones and nameserver-host zones. Following dependencies builds a zone's delegation dependency graph.
- **Reference:** the source zone's data mentions another name, such as an MX, CNAME, or SPF target. Following references extends the inventory to related zones.

### MVP rules

| Rule | Input evidence | Proposed name | Class |
|---|---|---|---|
| `delegation_path` | Every valid referral crossed by a `dns_trace`, including address-dependency branches | Each delegated child on the path, such as TLDs and intermediate cuts | Dependency |
| `ns_host` | Parent-side and child-side NS RRsets | Each NS hostname, to be located | Dependency |
| `record_target` | Stored RRsets and results: CNAME/DNAME targets, MX exchanges, SRV targets, SOA MNAME, SPF `include`/`redirect`/`a`/`mx` domains, DMARC `rua`/`ruf` mailbox domains | The referenced name, to be located | Reference |

A parent referral already establishes a delegation at its child name. For `delegation_path` candidates, the zone record can therefore be created from existing evidence, but child-side verification and refresh still require admission. The root `.` has no parent referral: record it as a bootstrap zone, and obtain authoritative root SOA/NS evidence within the trace budget (or reuse suitable retained evidence) before treating it as verified. Root hints alone are endpoint configuration, not zone-boundary evidence.

`ns_host` and `record_target` names are usually hostnames, not zone apexes. A locate trace verifies them ([§6](#6-verification-and-outcomes)), and every zone cut that trace crosses feeds `delegation_path`. In a controlled fixture, for example, `ns1.dns-host.example.` can reveal the cut at `dns-host.example.` without guessing its boundary. Public discovery rejects the fixture-only `.example` namespace.

`record_target` consumes only evidence already collected by enabled probes. The first trace-only slice can supply aliases and SOA MNAME; it does not add MX/SRV collection or launch mail-policy probes merely to expand discovery. Later probes can supply their typed targets through the same rule. SOA RNAME is a mailbox, not a host, so it is not followed. Skip sentinel targets such as null MX and unavailable-service SRV targets (`.`), and do not invent names from unexpanded SPF macros. For DMARC report addresses, derive only the domain, not the mailbox local-part.

The Public Suffix List may be used to prioritize or group names, with its dataset version recorded. It is never zone-boundary evidence.

### Response-apex discovery (`response_apex`, version 1)

The `discovery` service (`observatory-discovery`) inventories zone apexes that a single stored DNS response proves on its own. There is no review step: each new apex is admitted (`admitted` candidate, `admit` decision by `response_apex:1`), added to the core inventory as a manual entry of source `discovery:response_apex`, placed in the **Discovered zones** admin group (daily `dns_trace` timer, due immediately), and recorded in `gdo_explorer.discovered_zone` so the Explorer re-traces and publishes it daily. The service itself sends no DNS queries; the timer and the Explorer schedule do. Withdrawing the source's entry or disabling the `discovery:response_apex` inventory source stops core inventory additions without affecting other sources.

Producers queue responses in the same transaction that stores them. Only responses received after the rule was deployed are queued; there is no backfill.

| Source mode | Responses | Lane |
|---|---|---|
| `core` | Every exchange of an accepted observatory execution (traces and policy probes) | trusted |
| `explorer_trace` | Explorer zone/nameserver traces, lookup delegation walks, and lookup queries to servers found by the `authoritative` or `parent` walk | trusted |
| `explorer_user` | Lookup queries to user-entered `custom` servers | user |

Explorer `resolver`/`all` lookups and Explorer conformance probes are not queued. Conformance probes query only the traced zone, which the trace itself already evidences.

A response is used only if it matches its query (ID and question), has exactly one IN question with opcode QUERY, is not truncated, has rcode NOERROR or NXDOMAIN, is not a zone transfer, and has at most 64 RRsets in the answer and authority sections. The CNAME chain from the question is followed only within the response; a branch, loop or unrelated CNAME discards the response. The rule then yields at most one claim:

| Basis | Evidence | Claimed apex |
|---|---|---|
| `soa_answer` | Authoritative (AA) answer to an SOA question, with the SOA at the alias-followed name | That name |
| `soa_negative` | Authoritative NXDOMAIN or NODATA with exactly one authority SOA owner at or above the alias-followed name | The SOA owner (never the nonexistent name) |
| `referral` | Non-authoritative NOERROR to a query with RD clear, with no answer and no SOA, and every authority NS sharing one owner at or above the question | The NS owner |

The root is never claimed. Bare RDATA targets (MX, NS hostnames, SOA MNAME), NS answers, glue, authority NS in authoritative answers, AD bits and the Public Suffix List are not evidence; `record_target` and `ns_host` remain the way to follow those names.

For each claim the worker applies, in order:

1. the active policy's `scope_filters` (malformed names and the root, plus any excluded namespaces and the operator deny list and allow suffixes, all matched on label boundaries; policy version 2 excludes no namespaces or private reverse zones) — `rejected`;
2. an existing `zone` row with that name, whatever its status or tracking state — `known`;
3. an existing candidate, which is left unchanged — `duplicate`;
4. a candidate still `pending_review` or `deferred` (from before auto-admission) is admitted and inventoried — `admitted`;
5. a new `admitted` candidate with an `admit` decision by actor `response_apex:1`, inventoried as above — `added`.

There are no daily allowances. On each pass the worker also admits up to 100 older `pending_review`/`deferred` candidates that `response_apex:1` proposed. Each candidate keeps one provenance row per rule version, source mode and basis with its first response, first subject, first/last time and sighting count, so a zone's user-lane-only support stays visible.

### Outside the MVP

| Rule or adapter | Proposed names | Constraints |
|---|---|---|
| `reverse_zone` | Reverse names of nameserver endpoint addresses under `in-addr.arpa.`/`ip6.arpa.`; PTR targets | Locate reverse names with a trace. Reverse names are dependencies for endpoint attribution, and PTR targets are references. |
| `transfer_delegations` | Delegated names, meaning NS RRsets at non-apex owners, from a complete permitted `zone_transfer` | Only explicitly authorized transfer targets. Partial transfers cannot withdraw relationships. |
| `nsec_walk` | Owner names from following an NSEC chain | Not implemented or enabled in the MVP. A future design must require explicit per-zone approval and bounded queries; NSEC3 hash reversal is excluded. |
| `external_dataset` | Names from registry zone files (for example ICANN CZDS), certificate transparency logs, top-domain lists, or passive DNS | No dataset access is assumed or required. A future adapter must record license/redistribution terms, dataset version, source revision, and import time before admitting candidates. |

Brute-force label guessing and arbitrary IP scanning are out of scope. These exclusions are scope decisions, not prerequisites waiting for confirmation.

## 5. Admission policy

Admission is evaluated whenever a candidate is created, gains or loses a derivation, or the policy changes. Each decision records the policy version and reason.

### Hop distance and dependency depth

- Manual entries have reference distance 0 and dependency depth 0.
- A `reference` derivation adds 1 to the reference distance and resets dependency depth to 0.
- A `dependency` derivation keeps the source's reference distance and adds 1 to dependency depth. Every cut crossed by one trace has depth +1 relative to that trace's target, so the root and TLDs are depth 1 from any zone.
- Evaluate the pair `(reference_distance, dependency_depth)` along each active path rooted at a manual entry, together with that entry's overrides. Both limits must hold on the same path. Never combine independent minima from different paths or reset reference distance when a hostname's enclosing zone is discovered. A shorter eligible path can move a pending candidate to automatic admission.
- Self-edges and cycles cannot create support or shorten a path. Retain the source candidate and manual-root provenance needed to recompute eligibility after a source is removed.

### Decision order

1. **Scope filter:** accept every well-formed DNS name below the root, including special-use namespaces (`localhost.`, `local.`, `home.arpa.`, ...) and reverse zones for private or reserved ranges. Reject malformed names and the root. The active policy (version 2, [0027](../deploy/postgres/migrations/0027_remove_safety_limits.sql)) has an empty `namespaces` exclusion list; an operator may add suffixes again, matched on DNS label boundaries. Also reject names covered by the operator deny list; an optional allow list can restrict suffixes. Check every learned endpoint against the destination policy in [spec.md](spec.md#8-dns-implementation-and-safety), including inline dependencies. An approval does not bypass these filters.
2. **Explicit decisions and per-entry overrides:** an operator rejection remains effective until explicitly changed; a new observation alone cannot reopen it. Scope-filter rejections can be reconsidered only after a policy change. A manual path with `follow_references: false` cannot admit references, even through dependency zones. Record the derivation without granting permission.
3. **Automatic admission:** admit manual candidates, or candidates with an eligible manual-rooted path satisfying both `reference_distance <= auto_admit_distance` (1) and `dependency_depth <= max_dependency_depth` (3). An operator approval admits that exact candidate, not its descendants; promotion into the manual file is required to make a new distance-0 expansion root.
4. **Review:** place remaining in-scope candidates in `pending_review`.
5. **Budgets:** hold otherwise eligible candidates as `deferred` when a limit below is exhausted. Approval and manual membership do not bypass query, concurrency, or outstanding-task limits. Deferral is not rejection.

Candidates are prioritized as follows: manual, then dependency, then reference; then lower distance or depth; then more active derivations; then age.

### Single-instance budgets

These are conservative initial limits, tunable through a validated, versioned policy rather than hard-coded product ceilings.

| Limit | MVP default and scope |
|---|---|
| Outstanding candidate-verification tasks | 100 queued plus running across the deployment; defer additional candidates without creating tasks. |
| New non-manual admissions | 100 distinct candidate names per UTC calendar day, including operator-approved candidates and observed cuts admitted directly for refresh. Count before scheduling, not after a successful zone result; repeated deliveries or refreshes do not count as new admissions. Manual entries are exempt only from this growth limit. |
| Daily DNS allowance | 10,000 network attempts per UTC calendar day across manual verification, discovery, retries, inventory refreshes, and controlled rate experiments. DNS errors, timeouts, address branches, alternate endpoints, TCP fallback, and experiment sends consume reserved allowance. Dispatch reserves a per-probe allowance (none for a trace unless its sweep sets `trace_allowance`, 12 for RDAP, 4096 for a rate experiment); an accepted result lowers the reservation to the attempts it proved, and an unreconciled execution keeps its full reservation. |
| Worker concurrency | One local worker process, up to 4 simultaneous traces. Additional worker processes may be enabled only with a deployment-wide shared limiter; they must not multiply these limits. |
| Send rate / in-flight requests | At most 5 attempts/second globally and 1 attempt/second per destination IP, without accumulated bursts; at most 1 outstanding request per destination IP across all traces, ports, and transports. |
| Per trace | No attempt, elapsed-time, referral-hop or address-dependency-depth cap. A walk ends because each referral must move strictly closer to the target and an address dependency already on the resolution chain is a loop. Per-attempt timeout is 2 seconds, with at most one retry of the same query/endpoint/transport; TCP fallback is separately counted. A running trace is expired only when its worker stops heartbeating for 60 seconds. |
| Rate experiment | At most 4096 planned sends and 300 seconds per authorized experiment; the larger allowance is reserved atomically and charged against the same daily budget. |
| Unsupported-zone grace | 7 days after losing rooted support; no new expansion from that zone, and existing refresh stops when grace expires. |

Reserve daily allowances and admission slots atomically in PostgreSQL before dispatch. Query allowances are execution-specific and included in the task envelope; a broker redelivery cannot reset or reuse a spent allowance. Ship one worker process with a shared in-process IP/global limiter and a 1-second startup send hold to prevent restart bursts. Bind each grant to that worker's startup identity and consume it once; after a crash or expired grant, request a fresh scheduler dispatch through the existing lifecycle flow rather than running the old grant. A duplicate delivery cannot cause a second grant while the original execution is active, or rerun a completed task. Keep unaccounted reservations charged after crashes; release proven unused capacity only once after manifest reconciliation. A reservation expires at UTC midnight, so a trace deadline is the earlier of its 120-second limit and that boundary. A delayed or restarted task must obtain a current grant before sending queries.

Budget exhaustion records the limiting budget and next eligible time. Never discard an observed zone merely because the growth quota is full: store its evidence, but defer new verification/refresh assignments. Existing manual refreshes take priority over expansion; if limits prevent the stated cadence, show an overdue/coverage gap rather than claim freshness or burst after recovery.

### Operator review and control

```bash
observatory discovery review --state pending_review
observatory discovery approve example.net. --reason "Track this candidate"
observatory discovery reject example.org. --reason "Outside inventory scope"
observatory discovery pause
observatory discovery resume
```

Each decision stores the actor, time, reason, and policy version. Pausing stops new admissions and candidate-verification dispatch; already dispatched work finishes, and its evidence is still reconciled and processed by discovery rules. Existing inventory refreshes continue within their budgets. Rejections prevent future candidate dispatch and cancel unpublished requests; already collected evidence is retained. Grafana shows the review queue read-only.

## 6. Verification and outcomes

Each admitted candidate gets a one-off `dns_trace` task through the generic scheduler, using a DNS-name target even when no `ZONE` row exists. A task is a scheduled request; an execution is an actual worker invocation. Coalesce pending verification and refresh work for the same name/profile so duplicate evidence does not create concurrent checks.

Locate trace input: QNAME is the candidate, and QTYPE is `SOA`. An authoritative SOA answer owned by the exact name establishes an apex. Below an apex, authoritative NODATA/NXDOMAIN normally includes the enclosing zone's SOA. Require the exact owner, referral path, response context, and sufficient complete evidence; a missing SOA, a wildcard-synthesized SOA, or an AA flag alone cannot establish a zone boundary. An alias does not identify its enclosing zone unless the trace or an explicit bounded apex query provides that evidence.

| Outcome | Required evidence |
|---|---|
| `zone` | A valid parent referral delegating exactly this name, or non-synthesized authoritative apex SOA evidence for this exact name from the established authority (including the root). Keep delegation existence separate from child authority/reachability; a later child timeout does not erase the delegation. |
| `not_a_zone_cut` | An authoritative response from the enclosing zone shows the name inside that zone as an answer, NODATA, or alias. Record the enclosing zone, and send any alias target to `record_target`. |
| `nonexistent` | Authoritative NXDOMAIN from the enclosing zone's servers. Record the enclosing zone. |
| `undetermined` | Timeouts, SERVFAIL, lame or inconsistent responses, or budget exhaustion. This is never reported as `nonexistent`. |

- Every cut crossed by a trace feeds `delegation_path`, regardless of the candidate's outcome.
- A `zone` outcome creates or updates `ZONE` and links the candidate. A refresh assignment additionally requires current admission and rooted support; late evidence cannot resurrect a removed assignment.
- Keep the latest attempt status separate from the last conclusive candidate outcome. `undetermined` is the outcome only until conclusive evidence exists; later timeouts record failed attempts and increasing staleness without replacing an earlier `zone`/negative outcome.
- Only newer complete evidence for the same scope may replace a conclusive outcome. Conflicting parent/child evidence is retained as a discrepancy; it is not resolved by arrival order.

### Refresh and retry schedule

| Work | Default schedule |
|---|---|
| `zone-default` manual-zone refresh | Every 24 hours after the initial verification. |
| `zone-hourly` explicit manual override | Every 1 hour, within the same global budgets. |
| `zone-discovered` refresh | Every 7 days for admitted, supported discovered zones. |
| `not_a_zone_cut` / `nonexistent` recheck | Every 7 days while still supported and admitted; absence is not permanent. |
| Inconclusive or failed verification | Initial execution plus at most 3 retries, delayed 5, 10, and 20 minutes. After those 4 executions, wait 24 hours before a new retry cycle. A new derivation or replay does not reset this backoff. |

Add deterministic 0-10% positive jitter keyed by candidate and scheduled slot to periodic runs and retry delays. Deduplicate rechecks against existing refresh tasks; skip missed slots rather than catch up. TTL expiry changes evidence freshness, not the configured refresh interval or relationship existence. Budget deferral is not a failed DNS attempt and does not consume the retry count.

## 7. Components and message flow

The **discovery planner** is a logical component. It initially runs inside the ingestion process but uses separate transactions. It owns derivation, admission, and verification requests; the scheduler alone creates task occurrences, execution grants, and dispatch outbox entries.

```mermaid
sequenceDiagram
    participant I as Ingestion
    participant PG as PostgreSQL
    participant DP as Discovery planner
    participant S as Scheduler
    participant B as RabbitMQ
    participant W as Worker (dns_trace)
    I->>PG: Commit evidence + discovery work item (one transaction)
    DP->>PG: Claim pending work items
    DP->>PG: Commit derivations, candidates, decisions, task requests (one transaction)
    S->>PG: Reserve budgets + commit task and dispatch outbox
    S->>B: Publish dns_trace task
    B->>W: Deliver task
    W->>B: Publish attempts, trace result, manifest
    B->>I: Deliver results
    I->>PG: Commit evidence, candidate outcome, zone/assignment changes, next work items
```

- Ingestion writes a `discovery_work` row in the transaction that commits relevant evidence. This prevents skipped evidence while the planner is down.
- The planner claims work with `FOR UPDATE SKIP LOCKED`. It applies enabled rule versions and marks the work item processed in the same transaction as its derivations and admissions.
- Derivations are unique on rule, rule version, source candidate, source evidence, and proposed name. Replays and redeliveries cannot duplicate candidates, decisions, or tasks. Each candidate has at most one outstanding verification task.
- Verification is an ordinary scheduler task for `dns_trace`. The planner does not publish to RabbitMQ, and no new broker channels are needed. Manual apply, admission decisions, and scheduler requests use the same PostgreSQL history-outbox contract as ingested results.
- Candidate transitions, derivations, and decisions go to ClickHouse through the existing history outbox for funnel and frontier dashboards.
- Enabling a rule or changing its version creates bounded backfill work items over current PostgreSQL evidence.

### Support and withdrawal

When a complete observation withdraws a relationship, all derivations supported only by that source/relationship scope become inactive, including older observations of it. Other scopes may still support the name. A zone is `tracked` while it has an active in-scope manual entry, explicit operator approval, or an admitted eligible path rooted at an active manual entry. An observation or cycle of discovered zones cannot support itself after the last root is removed.

Without that support, a previously tracked zone becomes `unsupported` immediately; no new expansion is admitted from it, and existing refresh stops after the 7-day grace period. Evidence and history remain. A scope exclusion or explicit rejection stops future dispatch immediately, without grace. New rooted support can track the zone again. Partial, timed-out, or stale observations do not withdraw support; an explicit manual removal or policy decision can do so independently of DNS.

## 8. Storage

PostgreSQL holds sources and revisions, manual entries, rules, policy versions, candidates, rooted derivations, decisions, task requests, quota reservations, and the `discovery_work` outbox. See [database.md](database.md#25-manual-inventory-and-discovery). ClickHouse receives append-only `discovery_events` through the history outbox.

## 9. Review in Grafana

- Inventory by support: manual, dependency-only, reference-derived, and unsupported.
- Discovery funnel: proposed, admitted, and verified outcomes by rule and period.
- Frontier: candidates by state, distance, depth, and rule; review-queue size and age; deferred backlog by exhausted budget.
- `undetermined` backlog by reason, and verification latency.
- Discrepancies between manual `expected_ns` values and observed NS sets.
- Provenance drill-down explaining why a zone is in the inventory, back to a manual entry, dataset revision, or operator decision.

## 10. Acceptance

Controlled fixtures must demonstrate:

1. Applying the same manual file twice changes nothing on the second apply; an invalid file changes nothing at all.
2. Removing an entry withdraws manual support but keeps the zone, evidence, and history. The zone stays tracked while another source supports it.
3. An `expected_ns` mismatch produces a discrepancy, not a verification failure, and does not alter observed NS evidence.
4. A manual zone with out-of-bailiwick NS hosts causes the NS-host zone to be proposed, located, verified, and assigned for refresh automatically. TLD cuts are recorded through `delegation_path`; root authority has separate bootstrap/SOA evidence, not an invented parent delegation.
5. An MX target in another zone is auto-admitted at distance 1. A reference from that zone at distance 2 waits in `pending_review`, and approval records the actor and reason.
6. Local-only names and deny-listed suffixes are rejected with reasons; duplicate evidence cannot reopen them, and approval cannot bypass destination safety.
7. A hostname below an apex yields `not_a_zone_cut` with its enclosing zone. An NXDOMAIN fixture yields `nonexistent`. A timeout yields `undetermined`, is retried, and is never reported as `nonexistent`.
8. Replaying evidence or results creates no duplicate derivations, decisions, or executions.
9. Exhausted budgets defer candidates without loss. Pausing stops new admissions while in-flight results are still reconciled.
10. A zone whose only derivation is withdrawn by a complete observation becomes `unsupported`. A partial or timed-out observation does not change its support.
11. Every zone's provenance can be traced to a manual entry, dataset revision, or operator decision.
12. At the defaults, the 101st new non-manual admission in a UTC day is deferred and the 101st outstanding verification is not queued. The 10,001st network attempt is never sent; retries, TCP fallback, branch queries, and refreshes share that limit.
13. Controlled-clock tests verify 5 attempts/second globally, 1 per destination IP, no burst after restart, and at most 4 traces and 1 in-flight request per IP. (Superseded: traces now run without attempt or time caps.) Unused quota is released once only after a verified manifest; crashes/redelivery cannot reuse grants or reset counters, including across UTC midnight.
14. Controlled-clock tests verify 24-hour manual and 7-day discovered/negative refreshes, the optional hourly profile, bounded jitter, the 5/10/20-minute retries, and the 24-hour retry-cycle cooldown. Missed slots do not cause catch-up bursts, and duplicate derivations do not reset backoff.
15. A dependency path beyond reference distance 1 waits for review even if its dependency depth is below 3. Paths with pairs `(0, 4)` and `(2, 0)` cannot be combined into an admissible `(0, 0)`; a `follow_references: false` root remains restrictive through dependency zones.
16. Removing the last manual root makes a discovered A-to-B-to-A cycle unsupported. Expansion stops immediately, refresh stops after 7 days, and timeouts cannot either withdraw supported edges or re-anchor the orphaned cycle.
17. A recorded zone cut beyond the daily admission quota keeps its graph evidence without acquiring a refresh assignment. Promoting it by manual-file apply reuses its IDs/history and establishes a new root without silently changing `expected_ns`.
18. Root hints alone and wildcard SOA answers do not verify a zone. A complete parent delegation survives failed child verification. A timeout after a conclusive result updates attempt status, not the prior conclusive outcome.
19. External dataset and NSEC-walk tasks are not produced in the MVP. Missing later-probe evidence creates no invented record targets or extra probe tasks.

## 11. MVP decisions and boundaries

The manual-first workflow is user-specified. The following conservative defaults complete this discovery design; changes require a new policy/profile revision rather than further clarification before implementation.

- Manual entries contain zone names with optional expected NS hostnames, tags, refresh profiles, and discovery overrides. They do not contain hand-entered addresses.
- The manual inventory is a version-controlled YAML file applied idempotently by the CLI, without ad-hoc CLI edits.
- Public zones include the root and delegated subdomains; local namespaces and non-public endpoints are excluded outside isolated test fixtures. The deployment remains single-instance with the existing region/site fields intact.
- MVP rules are `delegation_path`, `ns_host`, and `record_target`, consuming only available evidence. Reverse discovery, transfer-based expansion, NSEC walking, and external datasets are outside the MVP; no dataset account, license, or access is required.
- Admission requires a single rooted path within reference distance 1 and dependency depth 3; farther candidates require explicit review. Approval is target-specific, while manual promotion creates a new expansion root.
- The default ceilings are 100 outstanding verification tasks, 100 new non-manual admissions/day, and 10,000 DNS attempts/day, with rate and execution limits in [§5](#single-instance-budgets).
- Verification uses `dns_trace` with QTYPE `SOA`. Manual zones refresh daily, discovered zones weekly; retries and grace periods are fixed in [§6](#refresh-and-retry-schedule) and [§7](#support-and-withdrawal).
- Promote discovered zones by editing/applying the manual YAML file. There is no automatic file mutation or export command in the MVP.
- The implemented `<label>.<tld>.` sweep is an operator-requested `dataset` inventory source (`iana-tld-sweep`) built from IANA's `tlds-alpha-by-domain.txt`. When the sweep is requested the scheduler fetches that file (one fixed HTTPS URL, bounded and validated), stores it in PostgreSQL and starts the checks; an operator can instead start from an already stored copy. A failed fetch is retried with backoff and then fails the sweep, never falling back to an older copy. It is the only dataset the MVP consumes; it adds no discovery rule, admission or recurring refresh. The only permitted targets are `example.com.` and `<label>.<tld>.`. Sweep tasks are queued by the scheduler (a small window, never above the 100-task ceiling), yield to manual tasks, and run one at a time against the shared 10,000-attempt budget. Each zone is classified `zone`, `nonexistent` (authoritative NXDOMAIN for the target's NS query), `undetermined`, or `pending`; a later inconclusive trace never overwrites an earlier outcome.

The acceptance cases above are requirements for the future implementation, not claims that a running platform or live discovery has been tested. Capacity tuning, optional adapters, and production deployment are separate future work, not unresolved discovery prerequisites.
