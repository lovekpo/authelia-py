#!/usr/bin/env bash
# Bring up the reverse-proxy environment, run the e2e tests against it, tear it down.
#   e2e/run.sh            # build, test, down
#   KEEP=1 e2e/run.sh     # leave the stack running afterwards
set -euo pipefail
cd "$(dirname "$0")"
here=$PWD

if ! openssl x509 -checkend 86400 -noout -in .certs/example.test.crt >/dev/null 2>&1; then
  mkdir -p .certs
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=example.test" \
    -addext "subjectAltName=DNS:example.test,DNS:*.example.test" \
    -keyout .certs/example.test.key -out .certs/example.test.crt 2>/dev/null
  chmod 644 .certs/example.test.key   # read by the proxy containers
fi

compose=(docker compose -f "$PWD/docker-compose.yml")
if [[ -z "${KEEP:-}" ]]; then
  trap '"${compose[@]}" logs authelia > "$here/.last-authelia.log" 2>&1 || true; "${compose[@]}" down -v' EXIT
fi
"${compose[@]}" up -d --build --wait

cd ..
E2E=1 uv run pytest e2e -p no:cacheprovider "$@"
