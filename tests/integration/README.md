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

## Standalone SQL fixture

Apply [migration 0001](../../deploy/postgres/migrations/0001_initial_inventory.sql)
to a fresh test database, then run
[`postgres_inventory_bootstrap.sql`](postgres_inventory_bootstrap.sql) with
`psql -v ON_ERROR_STOP=1`. The SQL test
uses documentation-only names and addresses and rolls its fixture transaction
back at the end.
