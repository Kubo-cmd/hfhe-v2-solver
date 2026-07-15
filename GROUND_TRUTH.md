# Confirmed Ground Truth (live artifacts)

Measured on `public_artifacts/` (copy of official v2 package) against `pvac_hfhe_cpp` commit `071b0e909c119de815e284b347c4bd979cb59ef3`.

| Parameter | Value |
|-----------|--------|
| `secret.ct` size | 1,963,107 bytes |
| Bundle magic | `OCTRA-HFHE-BTY02` |
| Cipher count | 22 variable-length PVAC v3 blobs |
| BASE layers | 44 (exactly 2 per ciphertext — wrap encoding) |
| Unique seeds / unique PC | 44 / 44 |
| Edges (weight stats) | 1829; mean hamming 63.43; var 32.29 |
| Field `q` | `2^127 - 1` = 170141183460469231731687303715884105727 |
| Pedersen | Ristretto255 |
| `R_com` on wire | **0 bytes** (omitted by `write_layer`) |
| `pk.bin` | 3,042,901 bytes, compressed pvac-v3 (first 32B ≠ q/p) |
| Format | **Not** a flat fixed-size layer array (`1963107 % 44 = 3`) |

## BASE layer wire

```
u8 rule | u64 ztag | u64 nonce.lo | u64 nonce.hi | u64 nPC | 32*nPC PC
```

## Phase-1 measured (phase1_triage)

| Test | Result |
|------|--------|
| Commitment uniqueness | mean_dup=0, global_dup=0 |
| Mask fingerprint Δ=N0−N1 | var ≈ 6.79e30 |
| Noise (edge ham within vs global) | median within 31.46 ≈ global 32.29 |

## Reproduce

```bash
python3 verify_audit.py
python3 inspect_ground_truth.py
./phase1_triage
./test_rcom_closure
```
