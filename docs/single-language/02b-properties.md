# 02b · Specify functional behaviour

[Plan](README.md) / [Property rules F1–F5](SPEC.md#properties) / [Algebra](02-algebra.md)

**Owner** — language and test runner. **Depends on** — [typed program](09b-program.md) and [effects](05-effects.md).

## First example

The proposed property places an upper bound on every result of `cap`.

```text
property small_cap(x: u8) {
    assert cap(x) <= 10u8;
}
```

Use a pure `cap` function that returns its argument up to 10 and returns 10 above that. The domain contains exactly 256 values. This is small enough for a transparent, complete test and large enough to exercise interruption reporting.

## Pull requests

1. Parse property declarations alongside tests. Resolve names through the normal module graph. Reject state changes, implicit draws, messaging and time. Permit assertions and surface traps.
2. Add a finite-domain runner with explicit input bounds, case limits and deterministic iteration order. Return the number of attempted and completed cases, the declared domain and any failing input. A timeout or trap never counts as a pass.
3. Add `requires` and `ensures` to ordinary functions as an opt-in runtime contract mode. Bind `result` only in postconditions. Check the precondition before the body and the postcondition on every normal return. Keep contract-enabled builds distinguishable in their metadata.
4. Implement [uniform-v1](SPEC.md#reproducible-sampling) separately from enumeration. Check the fixed seed vectors and filtered samples in C53–C56. Emit the v2 property record under O6. Keep the existing protocol verdict vocabulary unchanged.

## Reporting contract

| Observation | Report |
|---|---|
| Declaration only | Unchecked |
| 20 selected values completed | 20 samples passed |
| All 256 inputs completed | Exhaustive for `u8` |
| Limit after 255 values | Incomplete, 255 of 256 |
| No admissible input | Empty domain |
| Assertion failed | Failing input and source location |

Reserve proof language for independently established proof evidence. A declared trait, a successful example or an empty input set supplies none.

## Acceptance

The correct fixture completes 256 cases. A version returning 11 for input 11 reports that input. A budget of 255 reports incomplete. A property filter `where false` excludes every value and reports an empty domain after full enumeration. A false function precondition during a contract-enabled call is a failure. Check the same fixtures using the interpreter and VM and compare results, including failures.
