# Integration tests

Integration tests exercise PostgreSQL migrations, broker/storage adapters, and
application boundaries against disposable local services. Set up Python as
described in the [README](../../README.md#development). Use controlled DNS
fixtures, not public DNS targets.

## Python suite

Set `GDO_TEST_POSTGRES_DSN` to the database-owner connection string for a local
test server with the `grafana_ro` role. The Compose stack provides this role.
Database tests create and drop uniquely named disposable databases on that
server. Tests that require a database are skipped if the DSN is not set.

```sh
.venv/bin/python -m unittest discover -s tests/integration -v
```

For RabbitMQ and ClickHouse coverage, also set `GDO_TEST_HISTORY=1`,
`POSTGRES_DSN` to the same owner DSN, and `RABBITMQ_URL`, `CLICKHOUSE_HOST`,
`CLICKHOUSE_USER`, and `CLICKHOUSE_PASSWORD` to your local test values.

### Explorer suites

`test_explorer`, `test_explorer_managed` and `test_explorer_lookup` use the
explorer's own database roles against one migrated, provisioned database on a
disposable server. Prepare it once:

```sh
.venv/bin/python - <<'EOF'
import os
from pathlib import Path
from global_dns_observatory.storage.postgres import database as db
dsn = os.environ["GDO_TEST_POSTGRES_DSN"]
db.migrate(dsn, Path("deploy/postgres/migrations"))
db.provision_explorer(dsn, "api-test", "worker-test")
EOF
```

Then set `EXPLORER_TEST_API_DSN` and `EXPLORER_TEST_WORKER_DSN` to the same
database as `gdo_explorer_api` and `gdo_explorer_worker` with those passwords,
and `EXPLORER_TEST_ADMIN_DSN` to the owner DSN (needed for the history fixture
and for every lookup test). The lookup tests answer DNS through in-process
fakes and never send packets.

The Explorer browser tests in `web/explorer/tests` mock the API. Build the
Explorer (`npm run build` in `web/explorer`), install Chromium (or set
`CHROMIUM` to its path) and run them from that directory:

```sh
cd web/explorer/tests
../../../.venv/bin/python -m unittest test_browser test_browser_managed test_browser_lookup
```

## Standalone SQL fixture

Apply [migration 0001](../../deploy/postgres/migrations/0001_initial_inventory.sql)
to a fresh test database, then run
[`postgres_inventory_bootstrap.sql`](postgres_inventory_bootstrap.sql) with
`psql -v ON_ERROR_STOP=1`. The SQL test
uses documentation-only names and addresses and rolls its fixture transaction
back at the end.
