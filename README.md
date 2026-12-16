# Go bug finding on OSS-CRS: a GoBGP feasibility check

Data and code behind my LFX Mentorship pre-proposal for OSS-CRS, [ossf/oss-crs#686](https://github.com/ossf/oss-crs/issues/686).

**Question:** Can Go-specific oracles find real Go CVEs that the standard libFuzzer setup on OSS-CRS misses, with the same pipeline and the same budget?

**Short answer, on one project:** yes, for the 2 CVEs that are reachable from the network. The prototype got 2/5 where the baseline got 0/5, with no reproducing alarm on the fixed release. This is a **feasibility check, not an evaluation**: I wrote the oracles after reading these CVEs (see [Limits](#limits)).

## Setup

- Framework: [ossf/oss-crs](https://github.com/ossf/oss-crs) `main` @ `39592dc`, lifecycle `prepare → build-target → run`, `crs-libfuzzer`.
- Machine: WSL2 + Docker. Compose file `compose/libfuzzer-small.yaml`: the CRS gets 8 cores and 6 GB.
- Budget: 900 s per harness.
- Target: GoBGP **v4.3.0**, which comes before the v4.4.0 fixes for CVE-2026-37461, -37462, -7734, -7736 and -7737.
- Control: GoBGP **v4.4.0**, the fixed release.

## 1. Baseline: `crs-libfuzzer` on the existing harnesses (`projects/gobgp-v430`)

| Harness | Package | Built by OSS-Fuzz | PoVs | Seeds |
|---|---|---|---|---|
| fuzz_parse_bgp_message | packet/bgp | yes | 0 | 1,901 |
| decode_bgp | packet/bgp | no (upstream harness) | 0 | 2,110 |
| fuzz_parse_bmp_message | packet/bmp | yes | 0 | 1,587 |
| decode_bmp | packet/bmp | no (upstream harness) | 0 | 13 |
| fuzz_mrt | packet/mrt | yes | 0 | 1,635 |
| decode_mrt | packet/mrt | no (upstream harness) | 0 | 1,130 |

**0 PoVs in 90 minutes.**

## 2. Why: can each CVE be reached from the entry point?

Full trace: [`results/gobgp-cve-entrypoint-triage.md`](results/gobgp-cve-entrypoint-triage.md).
- **3 of the 5 cannot be reached from one network message.**
  - 37461: its only caller loops `for len(value) >= 20`.
  - 37462: needs at least 65,536 bytes, which is above the BGP message limit.
  - 7736: needs an MRT RIB entry of at least 64 KB.
- **The 2 reachable CVEs never crash.**
  - **7737:** the panic is turned into an error by `defer recover()` in `parseBMPMessage`.
  - **7734:** a well-formed Prefix-SID with an unrecognised SRv6 sub-TLV is rejected as "malformed".

## 3. Prototype: two oracles, same pipeline and budget (`projects/gobgp-v4{3,4}0-proto`)

- **`bmp_unmasked`, the recover-unmasking oracle.** The harness writes a valid BMP common header, picks the message type from the first input byte, and fuzzes the body. It fails when `ParseBMPMessage` returns the error that the library's `recover()` produces. The envelope already guarantees the header length, so that error can only come from a panic.
- **`prefixsid_wellformed`, the must-accept oracle.** The fuzz bytes only choose sub-TLV types, lengths and values, and the generator always emits a well-formed Prefix-SID attribute. Any decode error is a bug.

| Harness | v4.3.0 raw PoVs | v4.3.0 replay | v4.4.0 raw PoVs | v4.4.0 replay |
|---|---|---|---|---|
| bmp_unmasked | 15,673 | 23 of 400 reproduce, all **CVE-2026-7737** (Peer Up body of 1–19 bytes, slice out of range at `bmp.go:552-558`) | 295 | **0 of 295** |
| prefixsid_wellformed | 14,081 | 400 of 400 reproduce, all **CVE-2026-7734** | 0 | – |

The replay ([`replay/`](replay), [`scripts/replay.sh`](scripts/replay.sh)) re-runs saved PoVs inside the build image without the library's `recover()`, so it shows the real panic and stack frame. The raw output is in [`results/replay-output.txt`](results/replay-output.txt).

**Result: baseline 0/5 → prototype 2/5**, with 0 reproducing alarms on v4.4.0.

## Limits

- **The oracles were written after I read these CVEs.** The 2/5 shows that the approach is feasible, but it does not measure how well it generalises. The real evaluation in my proposal uses CVEs from other Go projects (nats, coredns, containerd), frozen before any oracle work.
- **Both harnesses are hand-written.** The LLM harness-generation part of my proposal is not tested here.
- **Most raw PoVs do not reproduce** (on v4.3.0, 377 of 400 BMP samples; on v4.4.0, all 295). I have not found the cause yet; it may be in how fork-mode crash inputs are collected. Either way, a CRS must replay and dedup before it reports.
- **The replay is a sample.** I replayed the first 400 files by name, not all of them.
- **One run per harness**, on one machine, with no repeated trials or confidence intervals.
- ASan is listed in `project.yaml` because OSS-Fuzz Go projects use it, but it adds nothing for pure Go code.

## Advisory survey

[`data/go-advisories-in-ossfuzz-projects-2026-12-15.tsv`](data/go-advisories-in-ossfuzz-projects-2026-12-15.tsv) has 241 reviewed GitHub advisories for the Go ecosystem, published 1 Dec 2025 to 15 Dec 2026, that affect an OSS-Fuzz Go project. 65 of them are marked fuzzable.
- **Method** (see [`data/classify_advisories.py`](data/classify_advisories.py)):
  - an advisory is matched to a project by the module path of its affected package;
  - "fuzzable" means it has at least one CWE from a fixed list of 21 fuzzer-observable classes, such as CWE-770, -400, -476, -125, -129, -190, -835 and -20.
- **This is a keyword rule, not a manual review.** CWE-20 is broad, so 65 is an upper bound.

## Reproduce

```bash
git clone https://github.com/ossf/oss-crs && cd oss-crs && git checkout 39592dc   # then follow its README for `prepare`
export OSS_CRS=$PWD
bash /path/to/this/repo/scripts/build_targets.sh
bash /path/to/this/repo/scripts/run_baseline.sh 900
bash /path/to/this/repo/scripts/run_prototype.sh 900
bash /path/to/this/repo/scripts/replay.sh <image:tag> bmp <povs-dir>
```

## Disclosure

All five CVEs are public and fixed in GoBGP v4.4.0. Any new issue found with this code goes to the maintainers privately first.

I used an AI coding assistant to help write scripts and text. I ran every experiment on my own machine, and every number here comes from those runs' logs and replay output.
