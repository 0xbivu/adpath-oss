#!/usr/bin/env bash
# Runs storage verification against a disposable local PostgreSQL instance.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  printf 'Usage: %s /path/to/adpath\n' "$0" >&2
  exit 2
fi

binary=$(realpath "$1")
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
workspace=$(mktemp -d)
container="adpath-pg-qa-${workspace##*.}"
port=
started=false

cleanup() {
  if [ "$started" = true ]; then
    docker stop --time 5 "$container" > /dev/null
  fi
}
trap cleanup EXIT

docker run -d --rm --name "$container" --publish 127.0.0.1::5432 \
  --env POSTGRES_USER=adpath_test --env POSTGRES_DB=adpath_test \
  --env POSTGRES_HOST_AUTH_METHOD=trust \
  postgres:17@sha256:d74eeac9a635390a49bc21bd49fccd973de707e2a53a76ac49b552b8712ec46f > /dev/null
started=true
for attempt in $(seq 1 30); do
  if docker exec "$container" pg_isready --quiet --host 127.0.0.1 --username adpath_test; then
    port=$(docker port "$container" 5432/tcp | sed 's/^127\.0\.0\.1://')
    break
  fi
  sleep 1
done
if [ -z "$port" ]; then
  printf 'PostgreSQL did not become ready\n' >&2
  exit 1
fi

url="postgresql://adpath_test@127.0.0.1:$port"
ADPATH_TEST_POSTGRES_URL="$url/adpath_test?sslmode=disable" \
  python3 "$root/scripts/verify-postgres.py" "$binary" > "$workspace/results.json"
cat "$workspace/results.json"

docker exec "$container" pg_dump -U adpath_test -Fc adpath_test > "$workspace/workspace.dump"
docker exec "$container" createdb -U adpath_test adpath_restored
docker exec -i "$container" pg_restore --exit-on-error -U adpath_test -d adpath_restored < "$workspace/workspace.dump"
north=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["synthetic_projects"][0])' < "$workspace/results.json")
ADPATH_POSTGRES_URL="$url/adpath_test?sslmode=disable" \
  "$binary" --project "$north" --json report --dataset nexuscorp-baseline > "$workspace/source-report.json"
ADPATH_POSTGRES_URL="$url/adpath_restored?sslmode=disable" \
  "$binary" --project "$north" --json report --dataset nexuscorp-baseline > "$workspace/restored-report.json"
cmp "$workspace/source-report.json" "$workspace/restored-report.json"
printf 'PostgreSQL backup, restore and persisted report comparison passed. Evidence directory %s\n' "$workspace"
