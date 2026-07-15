# Octra HFHE v2 Public Audit Threat Model

Commit pin: `pvac_hfhe_cpp` `071b0e909c119de815e284b347c4bd979cb59ef3`  
Artifact format: `octra-hfhe-bounty-v2` / `OCTRA-HFHE-BTY02`

## In Scope

- Public artifact analysis (`secret.ct`, `pk.bin`, `params.json`, public nonces/PC)
- Public source review of encryption / wrap / commitment / noise generation
- Entropy-dependency analysis among per-ciphertext randomness generators (`m`, `rho`, noise)
- Confirmation that the v1 public commitment oracle (`R_com` serialized) is closed in v2
- Public algebra and oracle attack classes under ciphertext-only observation

## Out of Scope

- Cryptanalysis of the underlying LPN-PRF primitive
- Cryptanalysis of the Pedersen commitment scheme
- Secret-key (`sk`) exposure or theft
- Side channels (timing, power, cache, fault injection)
- Insider / supply-chain / endpoint privilege
- Adaptive online decryption oracles not present in the public package

## Verified Claims (this audit)

1. No practical public-artifact plaintext recovery path identified under the in-scope model
2. v1 serialized `R_com` public oracle is not present on the v2 wire format
3. Fused mask `m` is independent CSPRNG (`rand_fp_nonzero`)
4. `rho` is sk-bound PRF (not publicly derived from `R`/`tau`); with full-field `R`, no public PC enumeration path found
5. Noise is sk-LPN-PRF + independent CSPRNG edge noise; no plaintext-correlated public signal found
6. Phase-1 branch filters on live `secret.ct` (22 cts / 44 BASE layers) all pass

## Unverified Claims (explicitly not asserted)

- Security against adversaries with `sk`
- Hardness of LPN-PRF against specialized cryptanalysis
- Side-channel resistance of the implementation
- Unconditional / formal security proof of HFHE v2
