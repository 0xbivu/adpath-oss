# Sourced by the official PostgreSQL image during initialization of a new database volume.
export ADPATH_DATABASE_ROLE_PASSWORD="$(cat /run/secrets/database_app_password)"
docker_process_sql --dbname=postgres <<'SQL'
\getenv app_password ADPATH_DATABASE_ROLE_PASSWORD
CREATE ROLE adpath WITH LOGIN PASSWORD :'app_password';
CREATE DATABASE adpath OWNER adpath;
SQL
unset ADPATH_DATABASE_ROLE_PASSWORD
