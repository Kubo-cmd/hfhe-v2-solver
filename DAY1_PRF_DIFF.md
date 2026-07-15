# LPN-PRF differential probe results (definitive)

Commit: `071b0e9`  
Tools: `prf_diff_probe.cpp`, `prf_n20k.cpp`

## Structural facts

- `prf_R` = product of 3 LPN-PRF cores; row matrix A is AES-CTR expanded per `(sk, seed, domain)` — not fixed public
- Toeplitz compress stream is sk-bound
- Bounty uses `keygen()` (fresh CSPRNG sk)

## Day-1 screening

| Test | Result |
|------|--------|
| Mersenne reduce N=200k | 0 bits >2pp bias |
| AES-CTR 100k words | bit_frac 0.50005 |
| Reduced-param avalanche | mean HD ~62.8 |
| GF2 seed affine | false |

## Definitive N=20,000 full-param test (`prf_n20k`)

```
mean_avalanche_HD = 63.4695   (expect ~63.5)
max_bit_dev       = 0.0089    (0.89 percentage points)
min_bit_pvalue    = 0.0118
bonferroni α      = 0.01/127  ≈ 7.87e-5
flags_fail        = 0
chi2_lo_byte      = 245.97    (df=255)
VERDICT           = NO significant bit bias (family-wise α=0.01)
runtime           ≈ 138s PRF loop + 0.8s keygen
```

## Decision

**Implementation-bias path closed** for cheap `sk` recovery from PRF differentials.

Public-only solve of the 1M OCT challenge would require a new cryptanalytic break of LPN-PRF/HFHE hardness (or non-public `sk.bin`). That is outside completed audit scope.

## Does not decrypt secret.ct

Tests use local known `sk`. They do not extract challenge secrets from public artifacts.
