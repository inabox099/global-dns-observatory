# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2] - 2026-12-31

### Added

- Configurable DNS query pacing for core, discovery and lookup workers. Each
  category has a total limit in queries per second and a per-nameserver-IP
  limit. The core limits are shared across live workers.
- Explorer API rate limits in requests per minute: per client IP for
  anonymous callers, and per account and per group for signed-in callers.
  Over a limit the API returns `429` with `Retry-After`.
- Explorer API keys, created and revoked in the admin console. Send them as
  `Authorization: Bearer` or `X-API-Key`.
- Admin console **Rate limits** section and migration `0031_rate_limits.sql`.
- `GDO_QUEUE_MAX_LENGTH` (default 100000, `0` unlimited) sets the broker
  queue limit; an empty queue with a different limit is recreated on startup.
- `GDO_INGESTION_CONCURRENCY` (default 8) result events stored in parallel per
  ingestion instance, over reused database connections.
- `EXPLORER_LOOKUP_WALKS` (default 16) parallel name walks per lookup job.
- `GDO_TRACE_FAMILY_THREADS` (default 32) process-wide threads for parallel
  A/AAAA nameserver lookups.

### Changed

- `EXPLORER_WORKER_SLOTS` default lowered from 64 to 16 concurrent discoveries.

### Fixed

- Workers no longer crash when the results queue is full; they wait and retry.
- Ingestion no longer scans the whole event table for every event: index on
  `received_event(execution_id)` (migration 0032), and event payloads are read
  only once an execution's manifest is complete.
- Traces no longer start a new thread for every nameserver address lookup;
  nested walks had grown the Explorer workers to 900–1,700 threads.
- Referral cache reads no longer take a lock, and re-learning a fresh referral
  no longer writes; hundreds of threads used to queue on that lock.

### Upgrade notes

- Apply migrations 0031 and 0032, for example
  `podman-compose -p <project> run --rm --no-deps migrate`.
- The broker queue limit changes from 10000 to 100000. Let the `gdo.*` queues
  drain (or delete them) before restarting the services, otherwise they exit
  with a message asking you to.

## [0.1.1] - 2026-12-29

### Added

- Response discovery: zones proven by stored observatory and Explorer
  responses are inventoried automatically and re-traced daily
  (`observatory-discovery` service, migrations 0023 and 0025).
- Explorer analytics, relationship network and zone graph views
  (migration 0024).
- Configurable root/TLD referral cache, set in the admin UI: `-1` never
  expires, `0` disables caching, any other value is the lifetime in seconds
  (migration 0028).
- Separate Explorer worker lanes: `explorer-worker` runs discovery and
  `explorer-lookup-worker` runs lookups (`EXPLORER_LOOKUP_SLOTS`, default 8).
- Multiple core worker and ingestion instances, set with
  `GDO_WORKER_REPLICAS` and `GDO_INGESTION_REPLICAS` (default 2 each).
  The scheduler grants capacity per live worker (migration 0029).
- Lookup mode **Authoritative** that asks only the zone's own apex NS
  servers; it reports `no_zone_ns` when those cannot be read.

### Changed

- The previous Authoritative lookup mode is renamed **Iterative**
  (`iterative` in the API). Stored lookups are migrated (migration 0030).
  API clients that send `authoritative` now get the zone-NS-only mode.
- Discovery runs autonomously: approvals and safety limits are removed
  (migrations 0026 and 0027).

### Fixed

- A trace no longer re-asks nameservers that stayed silent earlier in the
  same walk, so lookups of zones with dead nameservers finish in seconds
  instead of minutes.

### Upgrade notes

- Apply migrations 0023 to 0030 before starting the new services, for
  example `podman-compose -p <project> run --rm --no-deps migrate`.

## [0.1.0] - 2026-12-13

Initial version (untagged).

### Added

- Bounded DNS delegation trace with evidence of parent/child NS records,
  glue and authoritative answers.
- Sweeps across IANA's TLD list with RDAP enrichment, Grafana dashboards.
- Explorer for zones and nameservers, including bulk DNS lookups against
  public resolvers or nameservers.
- Admin console for inventory, zone groups, recurring probe schedules and
  lookup resolvers.

[Unreleased]: https://github.com/inabox099/global-dns-observatory/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/inabox099/global-dns-observatory/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/inabox099/global-dns-observatory/compare/869760e...v0.1.1
[0.1.0]: https://github.com/inabox099/global-dns-observatory/tree/869760e
