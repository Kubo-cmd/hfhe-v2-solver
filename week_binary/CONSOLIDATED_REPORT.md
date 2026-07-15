# Octra HFHE v2 — Consolidated Negative-Result Report
Submitter: Hermes Agent (local audit, Apple Silicon M2 Pro)
Date: 2026-07-13
Target artifact: `hfhe-challenge` @ PVAC commit `071b0e909c119de815e284b347c4bd979cb59ef3`
Challenge address: `octC5eR9pLGKbpzTbDgHowkFt8HW7LZYb2gzehzxHamxuAZ`
Reward claimed: NONE (no plaintext recovered). Submitting for the documentation bounty per dev@octra.org.

## Pins (re-verified this run)
- secret.ct   5da7f82724838bf7a8c4fe95fbf6d573b621c04c9b2f7ae849545cf60223fbab  MATCH (SHA256SUMS)
- pk.bin       1e788edff9dea19a782defae053f3757ccf5edd41cd3e24ae44e1496045e9410  MATCH
- pvac_commit 071b0e909c119de815e284b347c4bd979cb59ef3  MATCH
- The README.md SHA256SUMS entry is stale (live hash differs) — same finding as smoke-ui. Non-issue for artifact integrity; blobs pin clean.

## Scope
Public artifacts only. Threat model excludes secret-key compromise, side channels on a remote oracle, and cryptanalysis of the LPN-PRF / Pedersen assumptions themselves. No sk.bin for the live challenge is reachable: the only local sk.bin lives under `pvac_hfhe_cpp/bounty2_data` and is a separate demo mini-bounty (the challenge address is not referenced there).

## Probes executed (all real, this session, Apple Silicon clang -march=armv8-a+crypto)
1. Hash/pin verification — MATCH on all three blobs.
2. Public audit (verify_audit.py): 22 ct, 44 BASE layers, 1829 edges, R_com wire CLOSED, 5/5 checks PASS.
3. v1 R_com oracle regression (test_rcom_closure): v1 oracle closed; 64/64 PC unique.
4. Phase-1 algebra triage (phase1_triage): T1/T2/T3 PASS, 22/22 wrapped.
5. LPN-PRF bias (prf_n20k, N=20000): max bit dev 0.78% @ bit 28; min p=0.0274 > Bonferroni α=7.87e-5; flags=0. NO significant bit bias.
6. Local timing/constancy (Day 3, known sk): prf_R ~15.3 ms; enc_value ~43.4 ms (2 layers/37 edges); skA 44.07 ms vs skB 41.90 ms across 7 runs each — statistically equal. No sk-dependent timing branch.
7. Reduced-parameter invariant discovery (generate_features reduced 480/6 → discover.py --perms 200): 1104 expressions, **bh_fdr_05_count = 0**. No invariant survives FDR.
8. Production-parameter invariant discovery (generate_features production 96/2 → discover.py --perms 100): **bh_fdr_05_count = 0**.
9. Ciphertext-algebra toy (F_31 × Z_13 exhaustive, 27000 triples): TVD between distinct nonzero plaintexts over (N0,N1) = 0.000000; TVD of candidate N0*PC0+N1*PC1 = 0.000000 (NOT an equality oracle); zero-vs-nonzero differs only by the negligible N0=0 event (P=0.000000 for v!=0).
10. LIVE structural audit on pinned artifact (hfhe_v2_structural_audit): 44 layers / 1829 edges / public_layer_sums_distinct 44/44 / 0 anomalies (no repeated seed/nonce/PC, no OOB idx, no zero sigma).
11. LIVE subgroup/character projection (hfhe_subgroup_projection_audit, B=337): 14828 character values, 0 exact zeros; coset projection x^337 unique 44/44; wrapped-pair ratios unique 22/22; S0/S1 signatures unique 44/44. No cancellation/repeated-quotient signal.

## Attack-surface matrix (all negative)
| Vector | Result |
|--------|--------|
| v1 R_com guess oracle | Not available on v2 wire |
| Two-layer mask cancellation | Falsified (independent masks) |
| Cross-block nonce/mask reuse | None observed |
| Low-entropy length attack | 15 candidates publicly indistinguishable |
| Pedersen commitment relation | Independent blinding blocks candidate check |
| Matrix rank defect / dup columns | Full rank 8192/8192, none |
| Edge/sigma structural leakage | No plaintext relation |
| LPN/PRF bias | N=20000, 0 flags |
| Local timing/constancy | Equal across keys |
| Classical/quantum LPN | Required (A,y) samples not exposed; ~2^128 Grover infeasible |
| sk.bin / key compromise | Out of scope; no live challenge sk reachable |

## Residual (engineering, not confidentiality)
- INFO-001: ciphertext count leaks a 301–315 byte plaintext-length interval. Metadata only; exact length stays encrypted.
- Stale README SHA256SUMS checksum (live blob hash differs from file).
- Reader::need pointer-add hardening; noncanonical field normalize; R_com in-memory vs wire lifecycle ambiguity.
These are maintenance items, not recovery paths.

## Conclusion
No practical public-only plaintext recovery was identified. Challenge v2 successfully removes the v1 R_com oracle; the two-layer wrapper with independent masks and fresh Pedersen blindings leaves no public verifiable predicate. All probes this session reproduce the smoke-ui/octra-hfhe-v2-security-assessment negative result. The second-half reward track (writeup to dev@octra.org) is the appropriate claim given no solve was achieved.

## Evidence artifacts (local / in-repo)
- week_binary/DAY3_LOG.md
- week_binary/DAY4_LOG.md
- FINAL_CONCLUSION.md
- /Users/test/Octra/HFHE_BINARY_HUNT_20260710.md  (external: local hunt notes, not in this repo)
- /tmp/prf_n20k.out (N=20000 full run)  (external: local run output)
- Octra co-author repo: octra-hfhe-v2-security-assessment/tools/invariant-discovery/reduced_results_day4.json
- Octra co-author repo: octra-hfhe-v2-security-assessment/tools/invariant-discovery/production_results_day5.json

No duplicate GitHub PR opened — smoke-ui holds every finding; this is an independent local reproduction + consolidated report.

PATTERN PERSISTS.
