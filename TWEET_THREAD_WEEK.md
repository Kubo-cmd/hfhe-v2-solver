# Thread: audit published + week of continuous binary work

## Post 1 (main)

Public audit of Octra HFHE v2 (071b0e9) is out.

What is done:
- v1 R_com oracle: closed on the public wire
- public artifact triage: pass
- LPN-PRF differential (N=20k, Bonferroni): no cheap bias
- recrypt #499/#500: integrity only, not a secret.ct decrypt path

Honest boundary: public data alone did not yield a practical recovery path. Hardness assumptions remain.

Package:
https://github.com/OWNER/hfhe-v2-solver

Next: one more week of continuous binary-level work (sanitizers, UB, timing, edge fuzz). Daily notes in-thread. If nothing materializes, the published conclusion stands.

#Cryptography #HFHE

## Post 2 (process)

Method for the next 7 days:
- ASAN/UBSAN on encrypt/decrypt/keygen paths
- fuzz deserialize + wrap edges against pvac headers
- timing/constancy probes on sk-touching code
- no claim until there is a verifiable artifact

Hermes runs continuous local loops; I review and post deltas daily. Not a formal proof. Not a solve announcement.

## Post 3 (optional, if asked "why keep going")

Because residual risk lives in compiled behavior and interaction bugs, not in the checks we already closed. One week, hard stop, then freeze the audit unless a concrete public path appears.
