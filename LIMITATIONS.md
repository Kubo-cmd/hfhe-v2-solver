# Audit Limitations

1. **Public-artifact threat model only.** This is not a formal security proof of Octra HFHE v2.
2. **Assumed hardness.** LPN-PRF and Pedersen commitment hardness are assumed, not proven here.
3. **Secret key / side channels out of scope.** sk leakage, physical attacks, and privileged endpoints are not evaluated.
4. **Pin-specific.** Verification is calibrated to artifact format at `pvac_hfhe_cpp` commit `071b0e9` and bounty package v2. Format changes require script updates.
5. **Branch filters are not proofs.** Phase-1 statistical tests eliminate obvious dependency failures; they do not prove cryptographic independence.
6. **Python verifier vs C++ triage.** `verify_audit.py` parses the real wire format and runs structural/statistical checks without `pk.powg_B`. Full public linear-form (`N0`/`N1`) algebra is in `phase1_triage.cpp` (optional binary).
7. **No reward claim.** Findings are research notes for the public challenge surface; they do not decrypt `secret.ct`.
