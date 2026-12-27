#!/usr/bin/env bash
# Runs TestDatabaseThatAcceptsOnlyTls (internal/pg) against a Postgres that refuses every connection
# without TLS. Needs docker, openssl and go. The keys are made here and thrown away.
set -euo pipefail
cd "$(dirname "$0")/.."
D=$(mktemp -d); NAME="pg-tls-$$"
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$D"' EXIT
for ca in ca other-ca; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=test $ca" -keyout "$D/$ca.key" -out "$D/$ca.crt" 2>/dev/null
done
# A renewed CA: the same name and the same key, a new certificate. The server's certificate is signed with it, so
# ca.crt is the file of a client that has not seen the renewal. replaced-ca has the same name and another key.
openssl req -x509 -key "$D/ca.key" -days 2 -subj "/CN=test ca" -out "$D/renewed-ca.crt" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=test ca" -keyout "$D/replaced-ca.key" -out "$D/replaced-ca.crt" 2>/dev/null
cmp -s "$D/ca.crt" "$D/renewed-ca.crt" && { echo "FAIL: the renewed CA is the old one"; exit 1; }
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout "$D/server.key" -out "$D/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost\n' > "$D/ext"
openssl x509 -req -in "$D/server.csr" -CA "$D/renewed-ca.crt" -CAkey "$D/ca.key" -CAcreateserial -days 2 -extfile "$D/ext" -out "$D/server.crt" 2>/dev/null
printf 'local all all trust\nhostssl all all all scram-sha-256\n' > "$D/pg_hba.conf"
chmod 755 "$D"; chmod 644 "$D"/*
# Postgres takes a key only from its own user and with mode 600, so the files are copied inside first.
docker run -d --name "$NAME" -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=e2e-only -v "$D:/tls:ro" --entrypoint bash postgres:17 -c '
  install -o postgres -g postgres -m 600 /tls/server.key /tls/server.crt /tls/pg_hba.conf /var/lib/postgresql/
  exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/var/lib/postgresql/server.crt -c ssl_key_file=/var/lib/postgresql/server.key -c hba_file=/var/lib/postgresql/pg_hba.conf' >/dev/null
ready=0
for _ in $(seq 60); do
  # over TCP: the server of the image's own first set-up listens on the socket only
  if docker exec "$NAME" pg_isready -q -h 127.0.0.1; then ready=1; break; fi
  sleep 1
done
[ "$ready" = 1 ] || { docker logs "$NAME" | tail -20; echo "FAIL: the database did not start"; exit 1; }
PG_TLS_TEST_DIR="$D" go test -count=1 -v -run '^TestDatabaseThatAcceptsOnlyTls$' ./internal/pg 2>&1 | tee "$D/out"
n=$(grep -c -- '    --- PASS: TestDatabaseThatAcceptsOnlyTls/' "$D/out" || true)
[ "$n" = 11 ] || { echo "FAIL: $n of 11 cases passed"; exit 1; }
echo "PASS: 11 cases"
