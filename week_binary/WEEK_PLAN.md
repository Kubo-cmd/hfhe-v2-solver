# 1-week binary / residual research plan

Hard stop: Day 7. Odds of solve remain low. Goal: either find a **public verifiable** path or freeze audit.

| Day | Focus | Exit criterion |
|-----|--------|----------------|
| 1 | ASAN/UBSAN, deser fuzz, official tests | no crash/UB on CT paths |
| 2 | More sanitizer suite + structured fuzz | same |
| 3–4 | Local timing/constancy probes (known sk) | document only; no claim without remote-relevant leak |
| 5–6 | Algebraic notes / residual structure (reduced params) | any simplification → writeup |
| 7 | Decision: exploit or publish freeze | FINAL_CONCLUSION stands if nothing |

Do **not**: classical LPN n=4096, social engineering, claim without artifact.
