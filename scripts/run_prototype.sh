#!/bin/bash
# Prototype: the two oracle harnesses on v4.3.0 (vulnerable) and v4.4.0 (fixed control), 900 s each.
# Usage: OSS_CRS=/path/to/oss-crs bash scripts/run_prototype.sh [seconds]
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd); T=${1:-900}
cd "${OSS_CRS:?set OSS_CRS to an ossf/oss-crs checkout}"
for p in gobgp-v430-proto gobgp-v440-proto; do
  for h in bmp_unmasked prefixsid_wellformed; do
    echo "=== RUN $p $h ${T}s"
    uv run oss-crs run --compose-file "$HERE/compose/libfuzzer-small.yaml" \
      --fuzz-proj-path "$HERE/projects/$p" --target-harness "$h" --timeout "$T" --run-id "$p-$h"
    echo "EXIT=$?"
  done
done
