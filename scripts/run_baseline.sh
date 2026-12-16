#!/bin/bash
# Baseline: crs-libfuzzer on the existing GoBGP v4.3.0 harnesses, 900 s each.
# Usage: OSS_CRS=/path/to/oss-crs bash scripts/run_baseline.sh [seconds]
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd); T=${1:-900}
cd "${OSS_CRS:?set OSS_CRS to an ossf/oss-crs checkout}"
for h in fuzz_parse_bgp_message decode_bgp fuzz_parse_bmp_message decode_bmp fuzz_mrt decode_mrt; do
  echo "=== RUN $h ${T}s"
  uv run oss-crs run --compose-file "$HERE/compose/libfuzzer-small.yaml" \
    --fuzz-proj-path "$HERE/projects/gobgp-v430" --target-harness "$h" --timeout "$T" --run-id "gobgp-$h"
  echo "EXIT=$?"
done
