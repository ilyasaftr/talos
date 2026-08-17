#!/bin/sh
# Database initialization for Ory Talos OSS (SQLite or Postgres).
set -e

echo "[init] Starting OSS database initialization..."
echo "[init] DB_DSN=${DB_DSN}"

# SQLite: ensure data dir is writable by the nonroot runtime user (UID 65532).
case "$DB_DSN" in
  sqlite*|*:memory:*|*.db*)
    mkdir -p /var/lib/talos
    chown -R 65532:65532 /var/lib/talos 2>/dev/null || true
    ;;
esac

echo "[init] Running migrations..."
/talos migrate up --database "$DB_DSN"

case "$DB_DSN" in
  sqlite*|*:memory:*|*.db*)
    chown -R 65532:65532 /var/lib/talos 2>/dev/null || true
    ;;
esac

echo "[init] OSS database initialization complete!"
