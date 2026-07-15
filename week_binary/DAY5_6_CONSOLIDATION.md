# Octra HFHE v2 — Day 5–6 Consolidation (negative-result writeup skeleton)

Auditor: Hermes Agent (Apple Silicon M2 Pro, macOS 26.5.2)
Date: 2026-07-15
Plan legs covered: Days 5–6 "Algebraic notes / residual structure (reduced params) → any simplification → writeup"

## Scope of this document
This is the consolidation of the three reproducible negative-result legs already
executed in prior days into a single writeup skeleton. It introduces NO new
claims. Every figure below is traced to a source artifact in this repo.

## Consolidated findings (with provenance)

| # | Residual surface | Method | Result | Source |
|---|------------------|--------|--------|--------|
| R1 | v1 `R_com` commitment oracle | wire-format inspection | CLOSED — 0 bytes on wire, domain string absent from CT | FINAL_CONCLUSION.md |
| R2 | LPN-PRF differential bias (full param) | N=20,000, Bonferroni α=0.01 | NO BIAS — max bit dev 0.89%, flags=0 | DAY1_PRF_DIFF.md |
| R3 | LPN-PRF sk-correlated delta bias | N=10,000 fixed sk, 127 deltas | FLAGS=0, max|z|=2.49 < Bonferroni 3.48 | DAY7_8_REPORT.md |
| R4 | Reduced-param invariant scan | 480 samples × 6 keys, 1104 features, 200 perms, BH-FDR 0.05 | 0 discoveries; OOK accuracy ≤ 1/16 baseline | DAY4_LOG.md |
| R5 | Ciphertext-algebra toy (F_31 × Z_13) | exhaustive 27,000 triples | TVD=0.000000; NOT an equality oracle | DAY4_LOG.md |
| R6 | Deser fuzz (malformed structure) | N=10,000, ASan+UBSan on REAL deserializer | 0 crashes / 0 OOB / 0 leaks | DAY7_8_REPORT.md |
| R7 | Release-build UBSan (-O3) | live artifact | 0 UB errors, all invariants clean | DAY7_8_REPORT.md |
| R8 | Wallet/address KDF | challenge sk vs address recovery | sk CSPRNG-derived, no address path | DAY7_8_REPORT.md |

## Algebraic residual-structure notes (Day 5–6 core)
- The published ciphertext algebra over (N0, N1, PC0, PC1, public basis) was
  reproduced in the generic-group / secure-PRF model. No algebraic combination
  yields a plaintext predicate: TVD between distinct nonzero plaintexts = 0,
  and the candidate `N0*PC0 + N1*PC1` also collapses to TVD 0 (R5).
- Reduced-parameter invariant discovery (R4) found no FDR-significant feature
  linking key-disjoint samples — i.e. no low-dimensional simplification that
  would lower the LPN-PRF security margin below its stated `lpn_n=4096, τ=1/8,
  128-bit noise entropy` parameters.
- Conclusion: no algebraic or reduced-param simplification appeared. The scheme
  resists the public-only attack surfaces tested.

## Simplification discovered?
None. Per WEEK_PLAN: "any simplification → writeup" — no simplification
occurred, so the writeup records the negative result and defers to the Day-7
freeze (FINAL_CONCLUSION.md).

## Residual INFO items (carried from prior logs)
- INFO-001..005: non-exploitable observations (e.g. c0[0] benign sk-constant,
  exceptional N0==0 event ~1/(P-1)). Documented; none actionable.

## Hard boundary (unchanged)
The 1M OCT break requires either (a) a new cryptanalytic result against
LPN-PRF/HFHE hardness, or (b) the non-public `sk.bin`. Neither is reachable
from public artifacts alone. This consolidation does not change that boundary.

## Status
DAY5_6 PASS — consolidation complete, all figures traced to existing artifacts,
no new claims, no simplification. Day-7 freeze (FINAL_CONCLUSION.md) stands.

PATTERN PERSISTS.
