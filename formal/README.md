# Formal semantic core

Spec version: `fsc-1.2.0` (baseline `main` at `9c4c34052d114a410c795568c7cea13ee7c8d564`)

This directory holds a precise description of the Milkybar semantic core that is
implemented on `main`, with stable rule IDs, code anchors and test anchors. It is
a specification, not a proof, audit or completeness claim.

## Files

| File | Purpose |
|---|---|
| `core-v1.md` | The specification: syntax, static semantics, concrete machine, verdict obligations, VM core, `fn` expansion, lowering contract (including internal aggregate calls and `bytes` values), boundaries, upkeep contract and recorded gaps. |
| `rules.json` | Machine-readable rule registry: ID, family, status, statement, code anchors, test anchors, docs. Canonical for the checker. |
| `check-rules.py` | Local consistency check. No network, no build, no engine execution. |

## Check

```
python3 formal/check-rules.py
```

The check verifies rule-ID uniqueness, version agreement, document/registry
coverage, anchor existence, and that cited code symbols and test names are still
present (`unit`, `integration` tests under `tests/`, or a `script`). It exits
non-zero on failure. CI runs it in the `formal` job on pull requests and pushes
to `main`, together with a fixture self-test of the PR-only upkeep heuristic
(`scripts/check-formal-upkeep.py`).

The heuristic compares the changed paths in base...HEAD with the code and test
anchors of `covered` and `traced` rules in the base `rules.json`. If a changed
path outside `formal/` is one of those anchor files, it fails unless the diff has
a `formal/` update (any file under `formal/` other than `formal/rules.json`, or a
`rules.json` change beyond `deferred_gaps`) or adds or updates a `deferred_gaps`
entry for each affected rule. It is a path heuristic: it cannot distinguish a
semantic change from a comment or whitespace edit, and it ignores documentation
and boundary anchors. It is advisory for now: `continue-on-error: true` on its
step in `.github/workflows/ci.yml`. To make it required, remove that
`continue-on-error` and list the `formal rules upkeep` check as required in
branch protection or the repository ruleset.

## Status vocabulary

- `covered`: formalized, with at least one code anchor and one test anchor.
- `traced`: formalized with a code anchor, but no dedicated test on the baseline.
  The missing test is a recorded gap.
- `boundary`: named as out of scope. This document makes no semantic claim about
  it.

`covered` means the cited tests exercise the rule; it does not mean every branch
has a negative test.

## Upkeep

Every PR that changes covered semantics updates the affected rule and its anchors
in the same PR, or records a reviewed deferred gap in `rules.json`. Rule IDs are
stable and never reused. The spec version follows `fsc-MAJOR.MINOR.PATCH`; the
full contract is §8 of `core-v1.md`.

## What this is not

- Not a mechanized proof. No proof assistant has checked these rules.
- Not an audit of the engine, compiler, VM, lowering crate, corpus or CI.
- Not a statement that `HOLDS` is a security proof. `HOLDS` is bounded-search
  evidence (FSC-VER-02).
- Not a claim about cryptographic primitives, zero-knowledge checking or
  empirical results, nor a preservation proof for `fn` expansion; those are
  boundaries in §7. The VM and lowering rules cover the merged `vm-isa-1`
  verifier/execution contract and the supported lowering slice (scalars, flat
  scalar arrays, `bytes` values/locals/copies, internal aggregate calls,
  flat scalar-array constants and the entry `bytes`/fixed-byte-array ABI with
  manifest); neither crate is wired into the attack verdict path. The compiled
  Keccak-256 acceptance arm is empirical evidence at a recorded head and
  profile (BND-04), not a proof of lowering correctness or compiled/interpreter
  equivalence.
