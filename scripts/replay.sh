#!/bin/bash
# Replay saved PoVs inside the target's build image, without the library's recover(),
# to read the real panic (BMP) or the rejection reason (Prefix-SID). Samples up to 400 files.
# Usage: bash scripts/replay.sh <image> <bmp|bgp> <povs-dir>
#   e.g. bash scripts/replay.sh gobgp-v430-proto:<tag> bmp .oss-crs-workdir/.../SUBMIT_DIR/bmp_unmasked/povs
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
IMG=$1; PKG=$2; POVS=$(cd "$3" && pwd)
if [ "$PKG" = bmp ]; then H=crs_bmp_unmask_fuzz_test.go; T=crs_replay_bmp_test.go; N=TestReplayBMP
else H=crs_prefixsid_wellformed_fuzz_test.go; T=crs_replay_psid_test.go; N=TestReplayPrefixSID; fi
docker run --rm -v "$HERE:/p:ro" -v "$POVS:/povs:ro" -e POVS=/povs --entrypoint bash "$IMG" -c \
  "cp /p/projects/gobgp-v430-proto/$H /p/replay/$T pkg/packet/$PKG/ && cd pkg/packet/$PKG && go test -v -count=1 -run $N ."
