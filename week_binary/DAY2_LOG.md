# Week binary analysis — Day 2 log

Date: 2026-07-10  
Target: `pvac_hfhe_cpp` @ `071b0e9`

## Done

1. Structured deser fuzz (`day2_structured_fuzz.cpp`) ASAN+UBSAN  
   - N=10000 mutations (header/slots/nL/rule/nPC/truncate/extend/scramble)  
   - accept=3328 reject=6672  
   - **no sanitizer abort**

2. Known-sk wrap/plaintext edge harness  
   - empty, null blocks, 15/45 zeros, 0xFF, boundary 14+1, 16 cross-block, 315-byte, low HW  
   - independent wrap PC uniqueness  
   - depth extremes 0..32  
   - raw zero public zero (expected); wrap zero safe  
   - **edge_fail=0**

3. Extra official ASAN suite  
   - `test_struct_san`: PASS  
   - `test_compactness_san`: PASS  
   - `test_noise_struct_san`: PASS  

## Result

**DAY2 PASS** — no crash, no UB, no wrap edge failure.

## Not found

- OOB/UAF from structured length/header fuzz  
- wrap special-case leak on zero/short/long plaintexts  
- PC reuse across independent wraps  

## Next (Day 3)

Local timing baseline on encrypt (known sk only): nanosecond-ish wall timings vs sk-bit flips — document only; not a challenge exploit without remote-relevant leak.

## Hard stop

Day 7.
