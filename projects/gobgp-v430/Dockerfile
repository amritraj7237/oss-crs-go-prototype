# Copy of google/oss-fuzz projects/gobgp/Dockerfile, pinned to v4.3.0
# (before the fixes for CVE-2026-37461/37462/7734/7736/7737 in v4.4.0 and CVE-2026-49837 in v4.6.0).
FROM gcr.io/oss-fuzz-base/base-builder-go:ubuntu-24-04
RUN git clone --depth 1 --branch v4.3.0 https://github.com/osrg/gobgp.git
COPY build.sh $SRC/
WORKDIR $SRC/gobgp
