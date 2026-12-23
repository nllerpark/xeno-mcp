#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
lean --version
xeno_scan_status=0
grep -nEw 'sorry|admit|axiom' formal/*.lean || xeno_scan_status=$?
if [ "$xeno_scan_status" -eq 0 ]; then
  echo 'Unfinished proof or custom axiom found' >&2
  exit 1
elif [ "$xeno_scan_status" -ne 1 ]; then
  exit "$xeno_scan_status"
fi
for xeno_module in formal/*.lean; do
  printf 'Checking %s\n' "$xeno_module"
  lean "$xeno_module"
done
printf 'All formal modules checked.\n'
