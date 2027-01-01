#!/usr/bin/env bash
set -euo pipefail
cd /home/boxd/pointsafe
TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LOG="/home/boxd/pointsafe/logs/selftest.log"

HEALTH="$(curl -sfS --max-time 5 http://127.0.0.1:8080/health || echo fail)"
[ "$HEALTH" = "ok" ]

API_OK="$(curl -sfS --max-time 5 http://127.0.0.1:8080/api/status | /usr/local/bin/node -e 'const d = JSON.parse(require("fs").readFileSync(0,"utf8")); console.log(d.status === "ok" && d.live?.leakedTotal === 0 ? "ok" : "bad");')"
[ "$API_OK" = "ok" ]

TRAV_CODE="$(curl -sS --path-as-is --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/reports/../package.json)"
[ "$TRAV_CODE" = "404" ]

OUT="$(PATH="/usr/local/bin:/usr/bin:/bin" npm test 2>&1)"
PASS="$(printf '%s\n' "$OUT" | awk '/^(#|ℹ) pass [0-9]+/{print $3}' | tail -n 1)"
FAIL="$(printf '%s\n' "$OUT" | awk '/^(#|ℹ) fail [0-9]+/{print $3}' | tail -n 1)"
case "${PASS:-}" in ''|*[!0-9]*) exit 1 ;; esac
case "${FAIL:-}" in ''|*[!0-9]*) exit 1 ;; esac
[ "$FAIL" = "0" ] && [ "$PASS" -gt 0 ]

LINE="$TS PASS health=ok api=ok traversal=404 tests=${PASS}/$((PASS + FAIL))"
echo "$LINE"
echo "$LINE" >> "$LOG"
tail -n 200 "$LOG" > "${LOG}.tmp" && mv "${LOG}.tmp" "$LOG"
