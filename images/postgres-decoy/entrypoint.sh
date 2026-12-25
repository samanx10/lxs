#!/bin/sh
set -eu
# The server starts a new log file every 10 MB (postgres-<date>-<time>.json, plus a near-empty .log
# twin). Postgres never deletes them, so this keeps the newest 50 MB: queries cannot fill the disk.
LOG_DIR="${FALSEDOOR_LOG_DIR:-/var/log/falsedoor}"
MAX_BYTES="${FALSEDOOR_LOG_MAX_BYTES:-52428800}"

prune() {
  for kind in json log; do
    # shellcheck disable=SC2012 # names are ours: letters, digits, dots and dashes
    ls -1t "$LOG_DIR"/postgres*."$kind"* 2>/dev/null | {
      total=0
      newest=1
      while read -r f; do
        size=$(wc -c <"$f" 2>/dev/null || echo 0)
        total=$((total + size))
        # The newest file is the one being written: never remove it.
        if [ "$newest" = 0 ] && { [ "$total" -gt "$MAX_BYTES" ] || [ "$kind" = log ]; }; then
          rm -f "$f"
        fi
        newest=0
      done
    } || true
  done
}

if [ "${1:-}" = prune-once ]; then
  prune
  exit 0
fi
(while sleep 5; do prune; done) &
exec /usr/local/bin/docker-entrypoint.sh "$@"
