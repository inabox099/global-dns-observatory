# Global DNS Observatory

Trace public DNS delegations and review the evidence behind each finding.
The observatory records which servers returned parent and child NS records,
which addresses came from glue or independent lookups, and which target
nameserver addresses answered authoritatively.

- **Operator stack:** Run a bounded DNS trace or request a sweep across
  IANA's TLD list with RDAP enrichment. Review current inventory and run
  history in Grafana.
- **Explorer:** Search for public zones and nameservers, and run bulk DNS
  lookups against public resolvers or nameservers. Zones they reveal feed
  response discovery.
- **Response discovery:** Zones proven by stored observatory and Explorer
  responses that are not yet known are inventoried automatically, with no
  approval step, and re-traced daily ([details](docs/discovery.md#response-apex-discovery-response_apex-version-1)).
- **Admin console:** Manage inventory, zone groups, recurring
  probe schedules, and the public resolvers offered for lookups.

The base stack does not initiate DNS probes on startup. Once traces or lookups
run, response discovery inventories the zones they reveal and schedules daily
re-traces. The operator CLI accepts any well-formed DNS name except the root,
special-use and private names (for example `localhost.`, `*.local.`, `home.arpa.`,
private reverse zones) included, see [targets.py](src/global_dns_observatory/sweep/targets.py).
Traces have no attempt, time or referral-hop cap.
Workers run `GDO_WORKER_CONCURRENCY` (default 16) tasks at once.

## Quickstart

You need Docker with Compose or Podman with `podman-compose`. Python is already
included in the application image; you do not need a local Python install to
run the stack. A live trace requires outbound UDP and TCP port 53.

From the project root, create the admin console's login password hash (it prompts for
the password; see [Admin console](docs/admin.md#enable-on-localhost)), then start every service:

```sh
test -e .env || cp .env.example .env
install -d -m 711 local-admin
(umask 077; .venv/bin/python -m apps.admin_api.password > local-admin/password.hash) &&
  chmod 0444 local-admin/password.hash
docker compose -p gdo-mvp up -d --build
docker compose -p gdo-mvp ps -a
```

For Podman, substitute `podman-compose` for `docker compose` throughout. `podman-compose ps` has no `-a` option and
already lists stopped containers, so use `podman-compose -p gdo-mvp ps`. This also applies when `docker` is Podman's
Docker shim, which hands `docker compose` off to `podman-compose`.
This starts the operator stack, Grafana (port 3000), the admin console
(http://127.0.0.1:8080) and the explorer (http://127.0.0.1:8081) with its discovery worker.
Keep the same project name to reuse the same volumes. The one-shot `migrate`
service should exit with code 0; wait for the other services to become healthy
before using `--no-deps`. Check `docker compose -p gdo-mvp logs migrate` if
the migration fails. If you already have data from an older deployment,
see the [upgrade guide](docs/operations.md#upgrading-the-service-stack) first.

Apply the bundled starter inventory, then request one trace:

```sh
docker compose -p gdo-mvp --profile tools run -T --rm --no-deps cli \
  inventory apply /app/config/inventory.example.yaml
docker compose -p gdo-mvp --profile tools run -T --rm --no-deps cli \
  probe run example.com. --type dns_trace --wait --request-key my-first-run
```

Applying inventory does not send DNS queries. Reuse the request key to retry
an uncertain submission; choose a new key for an intentional new run. If the
wait times out, check the existing run with `probe status RUN_ID` rather than
submitting it again.

Open the [NS and Glue dashboard](http://localhost:3000/d/gdo-ns-glue) or follow
the filtered link printed by the CLI. The example Grafana login is `admin` /
`admin_dev`. The published ports bind to loopback; the sample credentials are
for local development only. Replace them before exposing any service.

To stop the stack without deleting data, run `docker compose -p gdo-mvp down`.
Do not add `-v` unless you intend to delete its volumes.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Operator guide](docs/operations.md) | Sweeps, authorized policy probes, dashboards, recovery, and upgrades |
| [DNS explorer](docs/explorer.md) | Zone and nameserver search, DNS lookup, DNSSEC, and managed zones |
| [Admin console](docs/admin.md) | Inventory, recurring schedules, authorization policy, and public resolvers |
| [Architecture](docs/architecture.md) and [database](docs/database.md) | Service boundaries, storage, and data flow |
| [Design spec](docs/spec.md), [discovery](docs/discovery.md), and [probes](docs/probes.md) | Design details and planned work |

## Development

Use Python 3.14 or newer. From the project root:

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements-admin.lock
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m unittest discover -s tests/unit -v
```

For optional type checking, install `.[dev]` with pip and run
`.venv/bin/python -m pyright`. See [integration tests](tests/integration/README.md)
for the disposable service setup.

The process entry points are in [`apps/`](apps/), shared Python code in
[`src/global_dns_observatory/`](src/global_dns_observatory/), the React frontends
in [`web/`](web/), and database and dashboard provisioning in [`deploy/`](deploy/).
