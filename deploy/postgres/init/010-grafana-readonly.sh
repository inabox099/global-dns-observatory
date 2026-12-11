#!/bin/sh
set -eu

psql \
  --set=ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=grafana_db_password="$GRAFANA_DB_PASSWORD" \
  --file=/docker-entrypoint-initdb.d/011-grafana-readonly.sql.template
