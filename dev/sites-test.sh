#!/usr/bin/env bash
# Runs the three parts of test/sites.test.ts side by side, each in its own private network. Needs root, KUBE_BIN and BAO.
cd "$(dirname "$0")/.." || exit 1
L=$(mktemp -d); ok=0; pids=()
for p in 1 2 3; do PART=$p unshare --net --pid --fork --kill-child sh -c 'ip link set lo up; exec node --test --test-force-exit --test-reporter=spec test/sites.test.ts' > "$L/$p" 2>&1 & pids+=($!); done
for p in "${pids[@]}"; do wait "$p" || ok=1; done
for p in 1 2 3; do echo "== part $p"; if [ $ok = 0 ]; then grep -E '✔|# back|duration' "$L/$p"; else grep -v '﹣' "$L/$p" | cut -c1-500; fi; done
exit $ok
