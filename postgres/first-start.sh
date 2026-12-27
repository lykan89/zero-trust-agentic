#!/bin/sh
# Runs once, when the data volume is empty (/docker-entrypoint-initdb.d of the Postgres image), as the superuser
# "postgres": makes the owner "app" and Vault's login (roles.sql), then loads seed/*.sql as the owner. Nothing uses
# the superuser after that (ADR 0033). Locally from docker-compose.yml, in the cloud from deploy/chart.
set -eu

psql -q --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --file /database-setup/roles.sql

# "role=app": every table, function and group role below belongs to the owner, not to the superuser.
for file in /seed/*.sql; do
    echo "first start: $file"
    PGOPTIONS="-c role=app" psql -q -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --file "$file"
done
