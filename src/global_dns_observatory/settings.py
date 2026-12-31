import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from psycopg.conninfo import make_conninfo

from global_dns_observatory.sweep.targets import PRIMARY_TARGET


def rabbitmq_url() -> str:
    if os.environ.get("RABBITMQ_URL"):
        return os.environ["RABBITMQ_URL"]
    user = quote(os.environ.get("RABBITMQ_DEFAULT_USER", "observatory"), safe="")
    password = quote(os.environ["RABBITMQ_DEFAULT_PASS"], safe="")
    host = os.environ.get("RABBITMQ_HOST", "rabbitmq")
    return f"amqp://{user}:{password}@{host}:5672/"


def worker_concurrency() -> int:
    """Executions the scheduler may grant at once; the worker runs the same number in parallel."""
    value = int(os.environ.get("GDO_WORKER_CONCURRENCY", "16"))
    if value < 1:
        raise ValueError("GDO_WORKER_CONCURRENCY must be at least 1")
    return value


def queue_max_length() -> int:
    """Message limit per broker queue; publishers wait while a queue is full. 0 is unlimited."""
    value = int(os.environ.get("GDO_QUEUE_MAX_LENGTH", "100000"))
    if value < 0:
        raise ValueError("GDO_QUEUE_MAX_LENGTH must be 0 (unlimited) or more")
    return value


def ingestion_concurrency() -> int:
    """Result events each ingestion instance stores in parallel, one database connection each."""
    value = int(os.environ.get("GDO_INGESTION_CONCURRENCY", "8"))
    if value < 1:
        raise ValueError("GDO_INGESTION_CONCURRENCY must be at least 1")
    return value


@dataclass(frozen=True)
class Settings:
    postgres_dsn: str
    rabbitmq_url: str
    clickhouse_host: str
    clickhouse_user: str
    clickhouse_password: str
    grafana_url: str
    target: str
    root_hints: Path

    @classmethod
    def load(cls) -> "Settings":
        required = (
            "POSTGRES_DSN" if os.environ.get("POSTGRES_DSN") else "POSTGRES_PASSWORD",
            "RABBITMQ_URL" if os.environ.get("RABBITMQ_URL") else "RABBITMQ_DEFAULT_PASS",
            "CLICKHOUSE_PASSWORD",
        )
        missing = [key for key in required if not os.environ.get(key)]
        if missing:
            raise ValueError(f"Missing environment variables: {', '.join(missing)}")
        return cls(
            os.environ.get("POSTGRES_DSN") or make_conninfo(
                host=os.environ.get("POSTGRES_HOST", "postgres"), dbname="observatory",
                user=os.environ.get("POSTGRES_USER", "observatory_runtime"),
                password=os.environ["POSTGRES_PASSWORD"],
            ),
            rabbitmq_url(),
            os.environ.get("CLICKHOUSE_HOST", "clickhouse"),
            os.environ.get("CLICKHOUSE_USER", "observatory"),
            os.environ["CLICKHOUSE_PASSWORD"],
            os.environ.get("GRAFANA_URL", "http://localhost:3000"),
            PRIMARY_TARGET,
            Path(os.environ.get("ROOT_HINTS", "config/root-hints.txt")),
        )
