# 4 · Check every input

[Tutorials](README.md) / Previous: [Send structured messages](03-messages.md) / Next: [Protect a secret](05-secrets.md)

A test tries the inputs you think of. A property tries the ones you do not. You write a function that passes its test, and a property finds the bug.

## State a property

This function takes a fee of three percent. Save it as `fee.mb`:

```milkybar fee.mb
pub fn fee(amount: u16) -> u16 {
    return amount * 3 / 100;
}

property fee_is_smaller(amount: u16) {
    assert fee(amount) <= amount;
}

test "three percent" {
    assert fee(1000) == 30;
}
```

`test` runs the property on every `u16`, from 0 upwards:

```console fails
$ milkybar test fee.mb --unified
ok: three percent (gas …)
FAIL fee_is_smaller (for amount = 21846, it trapped: ArithmeticOverflow; 21846 of 65536 case(s) completed)
error[V0001]: property `fee_is_smaller` failed: for amount = 21846, it trapped: ArithmeticOverflow; 21846 of 65536 case(s) completed
  --> fee.mb:2:12
   |
 2 |     return amount * 3 / 100;
   |            ^^^^^^^^^^
   = note: `fee_is_smaller` is declared here (fee.mb:5:10)
   = note: called here (fee.mb:6:12)
property failed
summary: 1 test(s) passed, 0 failed; 0 of 1 property(s) exhaustive
```

The fee fits in a `u16`, but `amount * 3` does not. The first amount that fails is 21846.

## Fix the function

Multiply in a wider type:

```diff fee.mb
-    return amount * 3 / 100;
+    return ((amount as u32) * 3 / 100) as u16;
```

```console
$ milkybar test fee.mb --unified
ok: three percent (gas …)
ok: fee_is_smaller (all 65536 case(s) of `amount: u16`)
summary: 1 test(s) passed, 0 failed; 1 of 1 property(s) exhaustive
```

`exhaustive` means that every input ran and passed. For this function, on this property, nothing is left to try.

## Restrict the inputs

A `where` filter limits a property to the inputs it is about. For example, a fee is never zero once the amount is 34 or more:

```diff fee.mb
+property fee_is_charged(amount: u16) where amount >= 34 {
+    assert fee(amount) > 0;
+}
+
 test "three percent" {
```

```console
$ milkybar test fee.mb --unified
ok: three percent (gas …)
ok: fee_is_smaller (all 65536 case(s) of `amount: u16`)
ok: fee_is_charged (all 65502 admissible case(s) of `amount: u16`, 34 excluded)
summary: 1 test(s) passed, 0 failed; 2 of 2 property(s) exhaustive
```

The output counts the excluded inputs, so a filter that is too narrow does not go unnoticed.

## Sample a large domain

There are more than four billion values of type `u32`. Save this version as `large.mb`:

```milkybar large.mb
pub fn fee(amount: u32) -> u32 {
    return ((amount as u64) * 3 / 100) as u32;
}

property fee_is_smaller(amount: u32) {
    assert fee(amount) <= amount;
}
```

By default a property stops after 65536 inputs. It then counts as `incomplete`, which is not a pass:

```console fails
$ milkybar test large.mb --unified
incomplete: property fee_is_smaller (the case limit was reached; 65536 of 4294967296 case(s) completed)
error[V0006]: property `fee_is_smaller` is incomplete: the case limit was reached; 65536 of 4294967296 case(s) completed
  --> large.mb:5:10
   |
 5 | property fee_is_smaller(amount: u32) {
   |          ^^^^^^^^^^^^^^
   = help: `--max-cases 4294967296` covers every input
property incomplete
summary: 0 test(s) passed, 0 failed; 0 of 1 property(s) exhaustive
```

You can raise the limit with `--max-cases`, or draw inputs at random with `--samples`:

```console
$ milkybar test large.mb --unified --samples 1000
seed: 0x…
ok: fee_is_smaller (1000 sample(s) passed)
summary: 0 test(s) passed, 0 failed; 1 of 1 property(s) sampled by uniform-v1 with seed 0x…
```

This says `sampled`, not `exhaustive`, because most inputs never ran. To repeat a run, pass its seed with `--seed`.
