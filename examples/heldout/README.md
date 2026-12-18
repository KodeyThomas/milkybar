# Held-out probe set

30 protocols written to probe `milkybar attack` for false verdicts; `expected-ground-truth.txt` holds the hand-derived truth for every goal. `scripts/check-heldout.sh` fails on a false `HOLDS` or false `ATTACK` and reports `UNKNOWN` rows as open.

- This set is held out: fix a failure with a general engine change, never a gate or special case for one file.
- Do not edit a protocol, its header or its ground truth to hide a mismatch. A ground truth changes only if the derivation was wrong, with the reason recorded.
- Many probes fail `milkybar check` by design; only `attack` verdicts are checked.
