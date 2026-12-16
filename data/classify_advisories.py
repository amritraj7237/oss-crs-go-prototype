"""How data/go-advisories-in-ossfuzz-projects-2026-12-15.tsv was built.

Input 1: reviewed GitHub Security Advisories for the Go ecosystem, published 1 Dec 2025 to 15 Dec 2026
         (tab-separated: ghsa, cve, date, severity, cwes, affected module paths, summary).
Input 2: OSS-Fuzz projects with `language: go` and their main_repo URLs (google/oss-fuzz, 14 Dec 2026).

Matching: an advisory belongs to a project if one of its affected Go module paths equals the
project's github.com/<owner>/<repo> path or starts with it.

"Fuzzable" is a keyword rule, not a manual review: an advisory is marked Y if at least one of its
CWEs is in FUZZ below (crash, resource, bounds, arithmetic and input-validation classes that a fuzzer
can observe in principle). CWE-20 is broad, so the count (65 of 241) is an upper bound.
"""
import csv, re, sys

FUZZ = {"CWE-770", "CWE-400", "CWE-476", "CWE-125", "CWE-129", "CWE-674", "CWE-835", "CWE-190", "CWE-787",
        "CWE-789", "CWE-1333", "CWE-120", "CWE-131", "CWE-617", "CWE-834", "CWE-191", "CWE-436", "CWE-20",
        "CWE-703", "CWE-248", "CWE-754"}

def main(advisories_tsv, repos_tsv, out_tsv):
    repos = {}
    for proj, url in csv.reader(open(repos_tsv, encoding="utf-8"), delimiter="\t"):
        m = re.match(r"https?://(github\.com/[^/]+/[^/]+)", url.strip())
        if m:
            repos[m.group(1).lower()] = proj
    rows = []
    for line in open(advisories_tsv, encoding="utf-8"):
        f = line.rstrip("\n").split("\t")
        if len(f) < 7:
            continue
        ghsa, cve, date, sev, cwes, pkgs, summ = f[:7]
        hit = None
        for pk in pkgs.lower().split(","):
            hit = next((p for rp, p in repos.items() if pk == rp or pk.startswith(rp + "/")), None)
            if hit:
                break
        if hit:
            fz = "Y" if set(cwes.split(",")) & FUZZ else "-"
            rows.append((date, hit, ghsa, cve, sev, cwes, fz, summ[:90]))
    rows.sort(reverse=True)
    with open(out_tsv, "w", encoding="utf-8") as o:
        o.write("date\tproject\tghsa\tcve\tseverity\tcwes\tfuzzable\tsummary\n")
        for r in rows:
            o.write("\t".join(r) + "\n")
    print("matched:", len(rows), "fuzzable-class:", sum(r[6] == "Y" for r in rows))

if __name__ == "__main__":
    main(*sys.argv[1:4])
