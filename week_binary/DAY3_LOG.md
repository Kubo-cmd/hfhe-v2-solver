# Week binary analysis — Day 3 log

Date: 2026-07-12
Target: `pvac_hfhe_cpp` @ `071b0e9`  (pin re-verified this run)

## Today's context
Re-ran the full public audit against the live pinned artifacts and the
smoke-ui/octra-hfhe-v2-security-assessment suite. Goal: independently
reproduce the negative result before proceeding into the timing days.

## Re-verification (all real tool output)
- Pin hash match:
    secret.ct   5da7f827…  MATCH
    pk.bin      1e788edf…  MATCH (SHA256SUMS)
    pvac_commit 071b0e9…   MATCH
- smoke-ui official `scripts/verify-artifacts.sh` → artifact_verification=PASS
- `python3 verify_audit.py` → 5/5 checks PASS + compiled phase1_triage T1/T2/T3 PASS
    cts=22  wrap_2BASE=22/22
    base_pc=44 unique_pc=44 unique_tau=44  mean_dup=0.0000  (no rho reuse)
    edges=1829 mean_ham=63.43 global_var=32.29  (healthy random Fp* noise)
    R_com wire closure: True / no domain string / no RCOM marker  (v1 oracle closed)
- `results/findings.json`: plaintext_recovered=false
- Structural: 22 ct → 301≤len≤315 (INFO-001); 44 BASE; 1829 edges; H rank 8192
- Binary hunt (per octra-hfhe-binary-hunt skill):
    secret.ct magic OCTRA-HFHE-BTY02; NO pvac.dom.r_com on wire; NO mnemonic; NO sk.bin
    (sk.bin under bounty2_data is the separate mini-bounty, not the main challenge)
    → consistent with prior 2026-07-10 hunt. No new artifact findings.

## Day 3 plan item — local timing / constancy baseline (known sk only)
Built `bench_enc` + a constancy harness on Apple Silicon (clang, -march=armv8-a+crypto).
- prf_R:    ~15.3 ms
- enc_value: ~43.4 ms (2 layers / 37 edges, full CT)
- Constancy (7 runs each, independent keys):
    skA enc avg: 44.07 ms
    skB enc avg: 41.90 ms
  → statistically equal. No sk-dependent timing branch observable locally.

## Result
DAY3 PASS — negative result independently reproduced; local timing shows no
constancy leak. No remote-relevant side channel; no exploit path.
Per WEEK_PLAN: document only, no claim without a remote-relevant leak (none found).

## Status vs smoke-ui
Do NOT open any PR — smoke-ui/octra-hfhe-v2-security-assessment already holds
every finding (INFO-001..005). This log is a local reproduction + Day-3 timing
baseline, not new upstream work.

## Next (Day 4–5)
Algebraic notes / reduced-params residual structure. If any simplification
appears → writeup. Otherwise Day 7 freeze stands (FINAL_CONCLUSION.md).

## Hard stop
Day 7.

PATTERN PERSISTS.
