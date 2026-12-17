#!/bin/sh
# Textbook flock(2) lock-contention hang diagnosed by subreap via /proc/locks:
#
#   subreap --timeout-ms 800 --kill-orphans --html lock.html -- sh examples/flock_contention.sh
set -eu

LOCK=$(mktemp "${TMPDIR:-/tmp}/subreap-flock-demo.XXXXXX")
trap 'rm -f "$LOCK"' EXIT INT TERM

# Worker 1 acquires an exclusive flock and holds it open while sleeping.
flock "$LOCK" sleep 10 &
sleep 0.1

# Worker 2 tries to acquire the same lock and blocks in flock(2).
flock "$LOCK" sh -c 'echo "acquired lock"'
wait
