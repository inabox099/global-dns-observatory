import json
import os

import clickhouse_connect
from clickhouse_connect.driver.exceptions import ClickHouseError

from global_dns_observatory.contracts.models import Event
from global_dns_observatory.settings import Settings
from global_dns_observatory.storage.postgres.database import connect


def client(settings: Settings):
    return clickhouse_connect.get_client(
        host=settings.clickhouse_host, username=settings.clickhouse_user,
        password=settings.clickhouse_password, database="observatory",
        connect_timeout=5, send_receive_timeout=15,
    )


def migrate(settings: Settings) -> None:
    with client(settings) as ch:
        ch.command("""
            CREATE TABLE IF NOT EXISTS observatory.trace_events (
                event_id UUID, task_id UUID, execution_id UUID, target String,
                kind LowCardinality(String), event_at DateTime64(6,'UTC'),
                digest String, payload String, inserted_at DateTime64(6,'UTC') DEFAULT now64(6)
            ) ENGINE=ReplacingMergeTree(inserted_at)
            PARTITION BY toYYYYMM(event_at) ORDER BY (event_at,event_id)
            TTL toDateTime(event_at) + INTERVAL 30 DAY DELETE
        """)
        for category, version in (("trace", 1), ("policy", 2)):
            ch.command(f"""
                CREATE OR REPLACE VIEW observatory.{category}_events_read AS
                SELECT * FROM observatory.trace_events FINAL
                WHERE JSONExtractUInt(payload,'schema_version')={version}
            """)
            ch.command(f"""
            CREATE OR REPLACE VIEW observatory.{category}_results_complete AS
            SELECT r.event_id AS event_id, r.task_id AS task_id, r.execution_id AS execution_id,
                   r.target AS target, r.kind AS kind, r.event_at AS event_at,
                   r.digest AS digest, r.payload AS payload, r.inserted_at AS inserted_at
            FROM observatory.{category}_events_read r
            INNER JOIN observatory.{category}_events_read m ON r.execution_id=m.execution_id
            INNER JOIN (
                SELECT execution_id,countIf(kind!='finished') AS members
                FROM observatory.{category}_events_read GROUP BY execution_id
            ) counts ON counts.execution_id=r.execution_id
            WHERE r.kind='result' AND m.kind='finished'
            AND toString(r.event_id)=JSONExtractString(m.payload,'manifest','result_event_id')
            AND counts.members=length(JSONExtractKeys(m.payload,'manifest','members'))
            """)
        password = os.environ["GRAFANA_CH_PASSWORD"]
        ch.command("CREATE USER IF NOT EXISTS grafana_ro IDENTIFIED WITH sha256_password BY {password:String}", parameters={"password": password})
        ch.command("ALTER USER grafana_ro SETTINGS readonly=1, max_execution_time=30 CHANGEABLE_IN_READONLY, limit=0 CHANGEABLE_IN_READONLY")
        ch.command("GRANT SELECT ON observatory.trace_events_read TO grafana_ro")
        ch.command("GRANT SELECT ON observatory.trace_events TO grafana_ro")
        ch.command("GRANT SELECT ON observatory.trace_results_complete TO grafana_ro")
        ch.command("GRANT SELECT ON observatory.policy_events_read TO grafana_ro")
        ch.command("GRANT SELECT ON observatory.policy_results_complete TO grafana_ro")
        password = os.environ["CLICKHOUSE_EXPORT_PASSWORD"]
        ch.command("CREATE USER IF NOT EXISTS observatory_export IDENTIFIED WITH sha256_password BY {password:String}", parameters={"password": password})
        ch.command("GRANT SELECT, INSERT ON observatory.trace_events TO observatory_export")


def export_batch(settings: Settings) -> int:
    with connect(settings.postgres_dsn) as conn:
        rows = conn.execute(
            "SELECT e.* FROM observatory.history_outbox h JOIN observatory.received_event e USING(event_id) "
            "WHERE h.delivered_at IS NULL AND (e.kind<>'finished' OR NOT EXISTS ("
            "SELECT 1 FROM observatory.received_event s JOIN observatory.history_outbox sh USING(event_id) "
            "WHERE s.execution_id=e.execution_id AND s.kind<>'finished' AND sh.delivered_at IS NULL)) "
            "AND (e.kind<>'finished' OR EXISTS(SELECT 1 FROM observatory.probe_execution x "
            "WHERE x.execution_id=e.execution_id AND x.state='finished')) "
            "ORDER BY e.received_at LIMIT 100 FOR UPDATE OF h SKIP LOCKED"
        ).fetchall()
        if not rows:
            return 0
        try:
            with client(settings) as ch:
                data = []
                for row in rows:
                    event = Event.model_validate(row["payload"])
                    data.append([event.event_id, event.task_id, event.execution_id, event.target,
                                 event.kind, event.event_at, row["digest"], event.encoded().decode()])
                ch.insert("trace_events", data, column_names=[
                    "event_id", "task_id", "execution_id", "target", "kind", "event_at", "digest", "payload",
                ])
        except (ClickHouseError, OSError) as exc:
            for row in rows:
                conn.execute("UPDATE observatory.history_outbox SET attempts=attempts+1,last_error=%s WHERE event_id=%s",
                             (type(exc).__name__, row["event_id"]))
            conn.commit()
            raise
        for row in rows:
            conn.execute("UPDATE observatory.history_outbox SET delivered_at=now(),attempts=attempts+1,last_error=NULL WHERE event_id=%s", (row["event_id"],))
        return len(rows)
