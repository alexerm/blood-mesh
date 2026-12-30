#!/usr/bin/env bash
# Runs every Docker test, five at a time, and prints one line per test and each failed check.
# Usage: all.sh MESH LOG_DIR
set -euo pipefail
export M=$(cd "$(dirname "$1")" && pwd)/$(basename "$1") D=$(cd "$2" && pwd); cd "$(dirname "$0")"
if printf '%s\n' "networks.sh bridge" "networks.sh exit" "run.sh easy" "run.sh hard" "tickets.sh rules" "tickets.sh offline" "networks.sh names" "networks.sh two" "networks.sh lan" "networks.sh rules" "networks.sh ipv6" "systemd.sh" "service.sh" "system_test.sh" |
  xargs -P 5 -I{} bash -c '
    read -r script mode <<< "$1"
    n=${script%.sh}-${mode:-all}
    args=("$M")
    if [ -n "$mode" ]; then args=("$mode" "$M"); fi
    if [ "$script" = system_test.sh ]; then args=(); fi
    log="$D/$n.log"
    e=0
    timeout 240 bash "$script" "${args[@]}" > "$log" 2>&1 || e=$?
    failures=$(grep -c "^FAIL" "$log")
    echo "$n exit=$e ok=$(grep -c "^ok" "$log") fail=$failures"
    [ "$e" -eq 0 ] && [ "$failures" -eq 0 ]
  ' _ '{}'; then status=0; else status=1; fi
if [ "$status" -ne 0 ]; then grep '^FAIL' "$D"/*.log | cut -c1-280 || true; fi
exit "$status"
