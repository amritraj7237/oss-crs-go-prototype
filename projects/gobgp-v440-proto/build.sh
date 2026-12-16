#!/bin/bash -eu
go get github.com/AdamKorcz/go-118-fuzz-build/testing
sed -i '/func BenchmarkNormalizeFlowSpecOpValues(/,/^}/ s/^/\/\//' pkg/packet/bgp/bgp_test.go
cp $SRC/crs_bmp_unmask_fuzz_test.go pkg/packet/bmp/
cp $SRC/crs_prefixsid_wellformed_fuzz_test.go pkg/packet/bgp/
compile_native_go_fuzzer $PWD/pkg/packet/bmp FuzzBMPUnmasked          bmp_unmasked
compile_native_go_fuzzer $PWD/pkg/packet/bgp FuzzPrefixSIDWellFormed  prefixsid_wellformed
