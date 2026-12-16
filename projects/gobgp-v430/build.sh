#!/bin/bash -eu
# Same as google/oss-fuzz projects/gobgp/build.sh, plus the upstream
# FuzzDecodeFromBytes harnesses that OSS-Fuzz does not compile.
go get github.com/AdamKorcz/go-118-fuzz-build/testing
sed -i '/func BenchmarkNormalizeFlowSpecOpValues(/,/^}/ s/^/\/\//' pkg/packet/bgp/bgp_test.go

# --- OSS-Fuzz harnesses (unchanged) ---
compile_native_go_fuzzer $PWD/pkg/packet/rtr           FuzzParseRTR                fuzz_parse_rtr
compile_native_go_fuzzer $PWD/pkg/packet/bmp           FuzzParseBMPMessage         fuzz_parse_bmp_message
compile_native_go_fuzzer $PWD/pkg/packet/bgp           FuzzParseBGPMessage         fuzz_parse_bgp_message
compile_native_go_fuzzer $PWD/pkg/packet/bgp           FuzzParseLargeCommunity     fuzz_parse_large_community
compile_native_go_fuzzer $PWD/pkg/packet/bgp           FuzzParseFlowSpecComponents fuzz_parse_flow_spec_components
compile_native_go_fuzzer $PWD/pkg/packet/mrt           FuzzMRT                     fuzz_mrt
compile_native_go_fuzzer $PWD/pkg/zebra                FuzzZapi                    fuzz_zapi

# --- upstream harnesses not built by OSS-Fuzz ---
compile_native_go_fuzzer $PWD/pkg/packet/bgp           FuzzDecodeFromBytes         decode_bgp
compile_native_go_fuzzer $PWD/pkg/packet/bmp           FuzzDecodeFromBytes         decode_bmp
compile_native_go_fuzzer $PWD/pkg/packet/mrt           FuzzDecodeFromBytes         decode_mrt
