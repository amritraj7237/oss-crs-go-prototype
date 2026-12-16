FROM gcr.io/oss-fuzz-base/base-builder-go:ubuntu-24-04
RUN git clone --depth 1 --branch v4.3.0 https://github.com/osrg/gobgp.git
COPY build.sh crs_bmp_unmask_fuzz_test.go crs_prefixsid_wellformed_fuzz_test.go $SRC/
WORKDIR $SRC/gobgp
