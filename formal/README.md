# Formal semantic core

Spec version: `fsc-1.0.0` (baseline `main` at `c3d88c1250a2ba76bc8b6ce7ec99dacdd9c32e9b`)

This directory holds a precise description of the Milkybar semantic core that is
implemented on `main`, with stable rule IDs, code anchors and test anchors. It is
a specification, not a proof, audit or completeness claim.

## Files

| File | Purpose |
|---|---|
| `core-v1.md` | The specification: syntax, static semantics, concrete machine, verdict obligations, boundaries and upkeep contract. |
| `rules.json` | Machine-readable rule registry: ID, family, status, statement, code anchors, test anchors, docs. Canonical for the checker. |
| `check-rules.py` | Local consistency check. No network, no build, no engine execution. |

## Check

```
python3 formal/check-rules.py
```

The check verifies rule-ID uniqueness, version agreement, document/registry
coverage, anchor existence, and that cited code symbols and unit-test names are
still present. It exits non-zero on failure. It is not wired into CI.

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
- Not an audit of the engine, compiler, VM, corpus or CI.
- Not a statement that `HOLDS` is a security proof. `HOLDS` is bounded-search
  evidence (FSC-VER-02).
- Not a claim about cryptographic primitives, resource limits, zero-knowledge
  checking, `fn` expansion or empirical results; those are boundaries in §7.
