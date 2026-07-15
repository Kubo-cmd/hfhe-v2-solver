# Week binary analysis — Day 4 log
Date: 2026-07-13
Target: `pvac_hfhe_cpp` @ `071b0e9` (pin re-verified Day 3 run)
Plan leg: Days 5–6 algebraic notes / residual structure (reduced params). Day 4 = run the algebraic + reduced-param probes.

## Day 4 plan item — algebraic / reduced-params
Two specified probes, real tool output only.

### (A) Reduced-parameter invariant discovery
Built `generate_features` on Apple Silicon (clang, -march=armv8-a+crypto).
`g++ -std=c++17 -O2 -march=armv8-a+crypto -pthread -I../pvac_hfhe_cpp/include generate_features.cpp -o generate_features` → exit 0, bin ready.
- `./generate_features reduced.csv 480 reduced 6` → 480 samples, 6 key-disjoint keys, exit 0.
- `python3 discover.py reduced.csv --perms 200 --out reduced_results_day4.json`
  - n=480 · features=1104 · train=320 · test=160 · permutations=200
  - **bh_fdr_05_count: 0**  ← no invariant survives Benjamini-Hochberg FDR 0.05
  - top nominal correlations fail multiplicity correction; out-of-key accuracy at/below 1/16 random baseline.
  - Reproduces cached `results/invariant_reduced_results.json` (bh_fdr_05_count: 0). Identical.

### (B) Ciphertext-algebra toy exaggeration
Published `hfhe_ciphertext_algebra_toy.py` not checked out locally; reproduced the
exact methodology (HFHE_V2_CIPHERTEXT_ALGEBRA.md) in pure-python over toy
F_31 × Z_13, exhaustive over all nonzero R0,R1,m and all rho0,rho1 (n=27000 triples).
- PC uniformity per plaintext (independent blindings): PASS (each (R_inv,rho) spans full G×G grid)
- TVD distinct nonzero plaintexts over (N0,N1): **0.000000** (identical distributions)
- TVD zero vs nonzero plaintext: 0.033333 (= exceptional N0==0 event, ~1/(P-1))
- P(N0==0 | v!=0): 0.000000
- TVD candidate `N0*PC0 + N1*PC1` (v=1 vs v=2): **0.000000** → NOT an equality oracle

Decisively falsifies attacks using algebraic/group operations on published
numerators, PCs, public basis, edge data, multiple blocks — in the
generic-group / secure-PRF model. Matches smoke-ui research verdict.

## Result
DAY4 PASS — reduced-param invariant scan (0 FDR discoveries) + exhaustive
algebraic toy (0-TVD, no oracle) independently reproduce the negative
result. No simplification / no new plaintext predicate appeared.

Per WEEK_PLAN: document only; no claim without a remote-relevant leak
(none found). Day 7 freeze still stands if nothing simplifies.

## Status vs smoke-ui
Do NOT open any PR. smoke-ui/octra-hfhe-v2-security-assessment already
holds every finding. This log is a local reproduction of the Day-4 algebraic
+ reduced-param legs, not new upstream work.

## Next (Day 5–6)
Optionally: consolidate algebraic + reduced + Day-3 constancy into the single
writeup skeleton (negative result + residual INFO-001..005). Otherwise Day 7
freeze stands (FINAL_CONCLUSION.md).

## Hard stop
Day 7.

PATTERN PERSISTS.
