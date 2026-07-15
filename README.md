# Octra HFHE v2 — Public Artifact Audit Notes

![Audit Verification](https://github.com/Kubo-cmd/hfhe-v2-solver/actions/workflows/verify.yml/badge.svg)

Research notes only. **Not a formal audit or security proof.**  
Scope: public artifacts + public implementation review for Octra HFHE challenge v2  
Pin: `pvac_hfhe_cpp` commit `071b0e909c119de815e284b347c4bd979cb59ef3`

Audited against live `octra-labs/hfhe-challenge` @ `main` — artifact pins and open-PR status documented in `FINAL_CONCLUSION.md` § Scope & Provenance.

Challenge: https://github.com/octra-labs/hfhe-challenge  
Wallet (target): `octC5eR9pLGKbpzTbDgHowkFt8HW7LZYb2gzehzxHamxuAZ`

## 1-Click Verification

No compile. No absolute paths. Artifacts ship under `public_artifacts/`.

```bash
python3 verify_audit.py
```

Expected: all structural / statistical public checks `PASS`.

Optional full N0/N1 algebra (if you built `phase1_triage` locally):

```bash
# requires pvac_hfhe_cpp headers on the include path
clang++ -std=c++17 -O2 -I/path/to/pvac_hfhe_cpp/include \
  phase1_triage.cpp -o phase1_triage
./phase1_triage
python3 verify_audit.py   # also picks up ./phase1_triage if present
```

## Regression test (Octra CI-friendly)

```bash
clang++ -std=c++17 -O2 -I/path/to/pvac_hfhe_cpp/include \
  test_rcom_closure.cpp -o test_rcom_closure && ./test_rcom_closure
```

Enforces: public wire has no `R_com` field after deserialize; PC present; wrap entropy not collapsed.

## Findings (summary) — measured on live artifacts

| Check | Result |
|-------|--------|
| Format | Variable-length PVAC v3 bundle (`OCTRA-HFHE-BTY02`), **not** flat layers |
| Live shape | 22 ciphertexts, 44 BASE layers, 1829 edges |
| Field / Pedersen | `q = 2^127-1`, Ristretto255 |
| v1 `R_com` public oracle | **Closed** — 0 bytes on wire |
| Phase-1 commitment uniqueness | 44/44 unique PC, dup ratio 0 |
| Phase-1 mask fingerprint | `var(Δ=N0-N1) ≈ 6.79e30` |
| Phase-1 noise | within-layer ham var ≈ 31.46 vs global ≈ 32.29 |
| Fused mask `m` | Independent CSPRNG `rand_fp_nonzero()` |
| Pedersen `rho` | sk-bound PRF; no public path with full-field `R` |
| Noise | LPN-PRF under sk + CSPRNG edges; no public deterministic collapse |

**Conclusion (scoped):** Under the tested public-artifact threat model, no practical plaintext recovery path was identified for Octra HFHE v2 (commit `071b0e9`). LPN-PRF differential testing (N=20,000, Bonferroni α=0.01) found no exploitable bit biases. Remaining hardness rests on LPN-PRF, Pedersen, and secret-key secrecy. See `FINAL_CONCLUSION.md`, `GROUND_TRUTH.md`, `THREAT_MODEL.md`, `LIMITATIONS.md`, `DAY1_PRF_DIFF.md`.

## Layout

| Path | Purpose |
|------|---------|
| `public_artifacts/` | Official v2 challenge blobs + serialize headers (repro data) |
| `verify_audit.py` | Zero-dep public verification (stdlib Python) |
| `phase1_triage.cpp` | Full N0/N1 branch filters (C++) |
| `PHASE2_SOURCE_AUDIT.md` | Generator source classification |
| `THREAT_MODEL.md` | In/out of scope |
| `LIMITATIONS.md` | Disclaimers |
| `test_rcom_closure.cpp` | v1-fix regression |
| `.github/workflows/verify.yml` | CI badge runner |
| `requirements.txt` | Empty (stdlib only) |

## Tweet-safe claim language

Use the wording in `THREAT_MODEL.md` § Verified Claims. Do not claim unconditional security.

## License / attribution

Public research notes. Official challenge artifacts remain under Octra Labs terms. Octra team may integrate `test_rcom_closure.cpp` / checks into CI without attribution.
