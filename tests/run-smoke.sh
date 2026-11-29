#!/bin/bash
# Start PostgreSQL and run the UI smoke test in the Debian test image. Run on the dev machine.
# Several runs can go at once (one per checkout): containers and network get a suffix
# (PSPM_TEST_ID, default the process id); inside, the aliases stay pspm-pg-test and
# pspm-mailpit-test.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
id=${PSPM_TEST_ID:-$$}
net=pspmtest-$id pg=pspm-pg-test-$id mp=pspm-mailpit-test-$id
cleanup() { docker rm -f "$pg" "$mp" >/dev/null 2>&1; docker network rm "$net" >/dev/null 2>&1; }
trap cleanup EXIT
cleanup
docker network create "$net" >/dev/null 2>&1 || true
docker run -d --name "$pg" --network "$net" --network-alias pspm-pg-test -e POSTGRES_USER=pspm -e POSTGRES_PASSWORD=testpw -e POSTGRES_DB=pspm postgres:18.3 >/dev/null
docker run -d --name "$mp" --network "$net" --network-alias pspm-mailpit-test axllent/mailpit:v1.21.8 >/dev/null
docker run --rm --network "$net" -v "$PWD:/src:ro" pspm-test:trixie bash /src/tests/smoke.sh
