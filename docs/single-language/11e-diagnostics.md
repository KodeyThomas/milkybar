# 11e · Show how a failure was reached

[Plan](README.md) / [Tools](11-tools.md) / [Source locations](09a-diagnostics.md)

**Stage** — D4. **Owner** — frontend, lowering and CLI. **Depends on** — [source locations](09a-diagnostics.md) (P3) and the [preview commands](09d-cli.md) (P9). **Status** — partly delivered. The rest is proposed here and not implemented.

## Problem

`rates.mb` divides without a check:

```milkybar
pub fn per_head(total: u64, heads: u64) -> u64 {
    return total / heads;
}
```

`split.mb` calls it through a function of its own:

```milkybar
import "rates.mb" as rates;

fn share(heads: u64) -> u64 {
    return rates::per_head(100u64, heads);
}

test "a group pays" {
    assert(share(4u64) == 25u64);
    assert(share(0u64) == 0u64);
}
```

`milkybar test split.mb --unified` prints this today:

```text
error[V0001]: the test trapped: DivisionByZero
  --> rates.mb:2:12
```

The author has to change the call in line 9 of `split.mb`, and nothing names it. [O3](SPEC.md#required-diagnostics) asks for the user call site, and [09a](09a-diagnostics.md#proposed-change) planned it. With D4 the same error has two related sites:

```text
error[V0001]: the test trapped: DivisionByZero
  --> rates.mb:2:12
   = note: called here (split.mb:4:12)
   = note: called here (split.mb:9:12)
```

## What is delivered

| Requirement | Rules and cases | Commit | Tests |
|---|---|---|---|
| Sites with byte ranges, Unicode columns and their own file | [L2](SPEC.md#source), C06 | `bfec5772` | [registry.rs](../../crates/milkybar-source/tests/registry.rs) `multibyte_before_error_separates_byte_and_char_columns`, `v2_json_reports_char_columns_and_related_sites_in_other_files` |
| The JSONL v2 stream, checked against the [schema](schemas/unified-jsonl-v2.schema.json) | [O4–O6](SPEC.md#unified-diagnostic-stream), C57–C59 | `68bfbd65`, `edafce0a`, `48dace71` | [unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs) `every_command_emits_a_valid_stream`, `c57_c58_a_reader_rejects_truncated_and_unknown_records`, `c59_a_sample_record_needs_its_seed` |
| Registered codes, the same in text and JSON, with `milkybar explain` | [O3](SPEC.md#required-diagnostics) | `b9f74ea6`, `970608f5` | [diag.rs](../../crates/milkybar-cli/src/diag.rs) `every_lang_code_is_registered`, [diag_cli.rs](../../crates/milkybar-cli/tests/diag_cli.rs) `explain_prints_an_entry_and_rejects_the_rest` |
| An error in the use of an import is reported at every caller | [O3](SPEC.md#required-diagnostics), C03 | `68bfbd65` | [unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs) `c03_a_private_function_is_rejected_at_both_callers` |
| Resource limits with the requested amount, the limit and the profile | [O3](SPEC.md#required-diagnostics), [T8](SPEC.md#wide-integers), C45 | `68bfbd65`, `1128b5ba`, `be045dbf` | The same file, `exhausted_limits_are_not_failures_of_the_program`, `c45_the_profile_decides_the_widest_integer`, `o3_an_oversized_entry_is_reported_at_its_largest_value` |
| Property failures with name, input and counts. A secret input is not shown. | [O3](SPEC.md#required-diagnostics), [F4](SPEC.md#choose-the-scope-of-a-claim), C16, C38 | `2eb4a7e7`, `48dace71` | The same file, `c16_a_false_assertion_reports_its_input_and_site`, `o3_a_failure_never_shows_the_value_of_a_secret_input` |
| A failure inside an operator is reported at the operator and relates the implementation | [M16](SPEC.md#operators-on-user-types) | `dd19edaf` | The same file, `an_operator_answers_for_its_implementation` |

## What is open

| Requirement of O3 | Today | Stage |
|---|---|---|
| A failure in a library includes the user call site | Only a false precondition names its call | **D4** |
| A wrong mathematical domain names both declared types and their definition sites | Both are named. Only [distinct types](07-types.md) relate their declarations. Fields, structures and enums do not. | **D4** |
| Original source sites, when a build runs | A build reports no site | [D5](11f-manifests.md) |
| Wrong dimension: relate the matrix as well as the argument | Both shapes are named, and the called function is related | [A9](02-algebra.md), C42 |
| Missing effect: the call, the permission, the context and the operation | No function can declare an effect yet | [B5](05-effects.md), [E8](SPEC.md#stateful-helpers), C21–C23 |
| Wire decoding: endpoint, expected type and malformed component | `run --events` reports it at the handler, D4-10. `run --tamper` and `--drop` change a delivery of a sequential protocol by the name of its variable. | Delivered by [B7](06-transitions.md), [H4](SPEC.md#one-event-at-a-time) |

## Decisions

D4 implements every row except the last.

| Decision | Rule | Cases |
|---|---|---|
| A trap or a false assertion relates every call that was open when it stopped, innermost first. It makes no difference which module a function is in. | [V2](SPEC.md#execution), [O3](SPEC.md#required-diagnostics) | D4-1, D4-2 |
| The primary site stays the operation or assertion that stopped, or the operator that M16 names. The code, message and status stay the same. | [O3](SPEC.md#required-diagnostics), [M16](SPEC.md#operators-on-user-types), C08, C38 | D4-1, D4-4 |
| Only calls that the author wrote are listed. The wrapper around an entry has no site. A generic function is listed at the call of the instance that stopped. | [O3](SPEC.md#required-diagnostics), [N4](SPEC.md#names) | D4-2, D4-3 |
| Sites that are related today come first and keep their order. The calls follow. No site is listed twice, so the call that a precondition judges appears once. | [F2](SPEC.md#properties), C16 | D4-4, D4-5, D4-6 |
| The interpreter and the VM give the same sites. | [V3](SPEC.md#execution) | D4-1 to D4-6 |
| Gas and fuel are spent by the whole run. When they run out, the site is the test or entry, and no call is related. Memory and call depth run out at an operation, so they relate its calls. | [O3](SPEC.md#required-diagnostics), [V2](SPEC.md#execution) | D4-7 |
| A type mismatch relates the declaration of each type that its message names, once each. This includes types inside `[F; 2]` or `Option<F>`. A built-in type has no declaration. | [O3](SPEC.md#required-diagnostics), [T2](SPEC.md#types) | D4-8 |
| The sites are ordinary `related` sites with a message. The record schema, the codes and the stream version stay the same. | [O4, O6](SPEC.md#unified-diagnostic-stream), C57, C58 | D4-9 |
| A related site is a place in the source. It never shows an argument, so it cannot reveal a secret one. | [O3](SPEC.md#required-diagnostics), [E10](SPEC.md#secrecy-labels) | D4-6 |
| A malformed delivery is reported at the binding or handler that receives it. The message names the endpoint, the expected type and the first malformed component, such as a field, an element count, a variant index or trailing bytes. It does not show the bytes. | [O3](SPEC.md#required-diagnostics), [H4](SPEC.md#one-event-at-a-time), [R6](SPEC.md#message-and-storage-lifetimes) | D4-10, implemented by B7 |

Plain `check` executes nothing and reports no calls. The [language server](11c-language-server.md) shows the declarations of mismatched types without a change, because it shows what `check` finds.

## Choice to approve

| Question | Proposal | Alternative |
|---|---|---|
| Which open calls are related? | All. Recursion is rejected (N4), so the list is no longer than the deepest chain of functions. | Only the last call in the root module. This hides which of two calls inside a library stopped. |

## Implementation

Make two independent changes.

1. **Declarations of types.** Extend the mismatch errors in [check.rs](../../crates/milkybar-lang/src/check.rs), which already relate distinct types, to every declared type. L0423 for fields takes the same path as L0204.
2. **Open calls.** Both engines already look for one open call, the operator that M16 blames. The [interpreter](../../crates/milkybar-lang/src/interpret.rs) notes it while it unwinds. [`stopped_operator`](../../crates/milkybar-lower/src/lib.rs) executes the failed entry again with the same input and an observer. Let both return all open calls and derive the operator from them. Do not add a second search. [unified.rs](../../crates/milkybar-cli/src/unified.rs) and [property.rs](../../crates/milkybar-cli/src/unified/property.rs) then turn the calls into related sites.

The second execution happens only after a failure and is deterministic (V3). A run that passes does no more work than before, so the [work counts](01b-scaling.md#gate) stay the same.

No conformance case covers related calls or the declarations of mismatched types yet. The change adds both to the [conformance table](SPEC.md#coverage-and-diagnostics) and its tests to the [conformance page](10a-conformance.md).

## Not in this stage

- **New codes or wording.** The specification leaves exact wording open.
- **Values of arguments and locals.** A property already shows its failing input. More would need a rule for secrets in every position.
- **Diagnostics of legacy commands.** They keep check JSON v1 until they are [deleted](01c-legacy-retirement.md#what-can-be-deleted).
- **Quick fixes in the editor.** Help stays text.

## Acceptance

Run every case on the interpreter and the VM where both support it.

| Case | Input | Expected observation |
|---|---|---|
| D4-1 | Run the test above. Then put `assert heads > 0u64;` before the division and run it again. | V0001 at the division, then V0002 at the assertion, both in `rates.mb`. Both relate `split.mb` 4:12, then 9:12. The call in line 8, which passes, is not listed. |
| D4-2 | Call `share` with zero in a step, in `verify Role` and in `verify` without a role | The site in `rates.mb` each time. The related calls are the one in `share` and the one in that block. No generated name has a site. |
| D4-3 | Call `fn first<const N: usize>(xs: [u8; N], i: u64) -> u8` for two lengths and leave the bounds only in the second call | One site at the index expression. The second call is related, the first is not. |
| D4-4 | Trap in the implementation of `+` for a structure, in a function that a test calls | The primary site is the operator. The implementation is related first, then the call of the function. |
| D4-5 | With `--contracts`, break a precondition two calls deep, then a postcondition | The call that broke the precondition is listed once, then the outer call. For the postcondition the return comes first, then both calls. |
| D4-6 | Let a property fail in an imported function that has a `secret` input | The property's declaration is related first, then the call. The secret value appears in no record and no text. |
| D4-7 | Exhaust gas or fuel in an imported function, then memory | `limited` in both cases, on the VM with the limit and the profile. The first has the site of the test and no calls. The second has the site of the allocation and its calls. |
| D4-8 | Across a module boundary pass a value of field `G` for field `F`, a structure for another, `[G; 1]` for `[F; 1]` and `Option<G>` for `Option<F>`. Add values of both fields. Pass a `u64` for a `u8`. | Each of the first five relates both declarations once, in their own file, and a call also relates the function. The last relates only the function. |
| D4-9 | Run D4-1 to D4-8 with `--json`, in a pipe and on a terminal | A valid v2 stream. The same code, sites and order in all three, and `milkybar explain` knows every code. |
| D4-10 | Deliver to a handler a structure one byte short, one with a trailing byte, one with a `bool` of 2 in its second field and an `Option` with index 2 | Rejected before the body. Each names the instance, the type and the malformed component at the handler, without the bytes. |
