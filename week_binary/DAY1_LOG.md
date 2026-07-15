# Week binary analysis — Day 1 log

Date: 2026-07-10  
Target: `pvac_hfhe_cpp` @ `071b0e9`

## Done

1. ASAN+UBSAN harness (`day1_san_harness.cpp`)
   - 50× known-sk enc/dec + public serdes
   - Parse live `secret.ct` (22 cts)
   - 200 mutates, no crash
   - **PASS**

2. Official unit tests under ASAN+UBSAN
   - `test_fp_core_san`: PASS
   - `test_ct_san`: PASS
   - `test_plain_text_san`: PASS
   - `test_public_zero_oracle_san`: PASS exit 0
     - `raw_zero_leaks=1` is **expected** for *raw* (unwrapped) enc — public linear form can flag zero plaintext
     - Bounty uses **wrapped** text: `wrapped_zero_safe=1`, `text_zero_safe=1`
   - `test_ct_fuzz_san`: PASS

3. Aggressive deser fuzz (`day1_deser_fuzz.cpp`)
   - N=5000 mutations on first challenge cipher blob
   - accepted=2484 rejected=2516
   - **No ASAN/UBSAN abort**

4. Release tests: `test_fp_core`, `test_prf` PASS

## Findings so far

| Check | Result | Bounty impact |
|-------|--------|----------------|
| Memory safety (ASAN) | clean on exercised paths | none |
| UB (UBSAN) | clean on exercised paths | none |
| Deserialize crash/OOB | not found under 5k muts | none |
| Raw zero public leak | intentional legacy behavior | **N/A** — bounty is wrap/text |
| Wrapped zero safety | safe per official test | good |

## Day 2 plan

- More ASAN tests: struct, compactness, recrypt suite
- Structured count overflow fuzz
- Timing baseline encrypt (known sk only)

## Hard stop

Day 7 unless a public, verifiable path to challenge plaintext appears.
