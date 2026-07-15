# Phase 2 Source Audit — pvac_hfhe_cpp @ 071b0e9

Scope: `encrypt()`, wrap path, `compute_layer_PC()`, noise generators.
Threat model: public artifacts only (pk.bin + secret.ct). No sk.

## Variable 1: Fused Mask `m`

Location: `include/pvac/ops/encrypt.hpp` `enc_fp_wrapped_depth`

```cpp
std::vector<Fp> m(v.size());
for (size_t j = 0; j < v.size(); ++j) m[j] = rand_fp_nonzero();
return combine_ciphers(pk,
    enc_fp_depth(pk, sk, field::Op::add(v, m), d),
    enc_fp_depth(pk, sk, field::Op::neg(m), d));
```

`rand_fp_nonzero()` (`core/types.hpp`) loops `csprng_u64()` until nonzero Fp.

| Risk | Classification |
|------|----------------|
| Plan table | SAFE — independent CSPRNG |
| Public exploit path | None |

Also used for length cipher via `enc_value_depth` (`m = {rand_fp_nonzero()}`).

## Variable 2: Pedersen Blinding Factor `rho`

Location: `compute_layer_PC` in `encrypt.hpp`

```cpp
Sha256 h;
h.init();
h.update(Dom::PRF_RHO, strlen(Dom::PRF_RHO));
for (int k = 0; k < 4; k++) sha256_acc_u64(h, sk.prf_k[k]);
sha256_acc_u64(h, L.seed.nonce.lo);
sha256_acc_u64(h, L.seed.nonce.hi);
sha256_acc_u64(h, (uint64_t)j);
uint8_t rho_bytes[32];
h.finish(rho_bytes);
Scalar rho_j = sc_reduce256(rho_bytes);
L.PC[j] = pedersen_commit(sc_rinv, rho_j);  // sc_rinv = sc_from_fp_signed(R^{-1})
```

| Risk | Classification |
|------|----------------|
| Pattern match (plan table) | CRITICAL pattern: rho derived from sk |
| Public recovery? | **No** — requires sk.prf_k; without sk, rho is 256-bit hash output reduced to scalar |
| R domain | Full Fp* via LPN-PRF (not ≤32-bit) — enumeration of R against PC infeasible |
| Related | R itself = prf_R(pk, sk, seed) — also sk-bound; seed (nonce) is public but insufficient |

Public-threat residual: none from rho binding alone. This is intentional PRF blinding, not independent CSPRNG rho, but does not yield a public oracle without sk or small-domain R.

## Variable 3: Noise Terms

### Structured PRF noise (delta)

`delta::Gen::scalar` → `prf_R_noise(pk, sk, s)` with s = layer seed XOR index domains.
`prf_R_noise` = product of three LPN-PRF cores under Dom::PRF_NOISE{1,2,3}.

### Graph randomness

- SigEdge free coeffs: `field::Op::rnd()` = `rand_fp_nonzero()` (CSPRNG)
- N2/N3 free coeffs: same
- Index/sign selection: `csprng_u64()`
- Layer nonce: `make_nonce128()` = two `csprng_u64()`

| Risk | Classification |
|------|----------------|
| Plan table | SAFE for public model — not derived from plaintext v |
| sk-derived PRF noise | Expected; hardness reduces to LPN-PRF + sk secrecy |
| Critical pattern (noise = hash(v) or hash(R) public) | Not present |

## Serialization (v2 public surface)

`pvac_artifact_serialize.hpp` write_layer:
- BASE: ztag, nonce.lo, nonce.hi, PC[]
- **R_com is NOT serialized** (v1 oracle closed)

## Generator unknowns resolved

```
m     = rand_fp_nonzero()          // independent CSPRNG per wrap
rho   = SHA256(PRF_RHO || sk.prf_k || seed.nonce || j) → sc_reduce256
noise = prf_R_noise(sk, seed, gid) + CSPRNG edge randomness
```
