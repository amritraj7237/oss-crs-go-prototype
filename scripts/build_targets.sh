#!/bin/bash
# Build the OSS-Fuzz-style targets through OSS-CRS.
# Usage: OSS_CRS=/path/to/oss-crs bash scripts/build_targets.sh
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "${OSS_CRS:?set OSS_CRS to an ossf/oss-crs checkout}"
for p in gobgp-v430 gobgp-v430-proto gobgp-v440-proto; do
  echo "=== BUILD $p"
  uv run oss-crs build-target --compose-file "$HERE/compose/libfuzzer-small.yaml" --fuzz-proj-path "$HERE/projects/$p"
  echo "EXIT=$?"
done
