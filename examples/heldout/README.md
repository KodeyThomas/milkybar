# Held-out probe set

These 30 small protocols were written to probe `milkybar attack` for false verdicts. They were not written against the engine, and the engine is not tuned against them. `expected-ground-truth.txt` records the hand-derived truth for every goal, and each file's header comment states the same truth and the attack in one or two lines.

`scripts/check-heldout.sh` runs `milkybar attack` on every file and compares each goal with the ground truth:

- a false `HOLDS` (truth `ATTACK`, engine `HOLDS`) or a false `ATTACK` (truth `HOLDS`, engine `ATTACK`) fails the check;
- an `UNKNOWN` where the truth is definite is reported and counted as an open row, but does not fail.

## Rules

- **This set is held out.** A failure here must be fixed by a general engine change: a deduction the attacker really has, or a completeness gate that is sound for every protocol. Never fix it with a gate or special case written for one file.
- **Files are not tuned to the engine.** Do not edit a protocol, its header or its ground truth to make a mismatch disappear. A ground truth changes only if the hand derivation was wrong, and the change must say why.
- Many probes deliberately fail `milkybar check` (the static analyzer). That is expected: only `attack` verdicts are checked here.
