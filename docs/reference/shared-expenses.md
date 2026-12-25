# Shared expenses

[Reference programs](README.md) / Program: [expenses.mb](../../examples/unified/expenses.mb)

Ana, Ben and Cem share a flat. Ana paid 100.00 for groceries, Ben 86.45 for dinner and Cem 50.00 for power. They agreed who carries which fraction of each bill. The program works out who pays whom, so that everybody has paid exactly their share and no cent appears or disappears.

[Set up](README.md#set-up) first. The commands on this page run in a directory with a copy of the program.

## Run it

```console
$ milkybar run expenses.mb --seed 0x0000000000000000000000000000000000000000000000000000000000000000
unchecked: property no_fairer_split
unchecked: property only_whole_shares_are_accepted
unchecked: property every_debt_is_settled
unchecked: property an_altered_dinner_is_noticed
seed: 0x0000000000000000000000000000000000000000000000000000000000000000
protocol SettleUp
  [show_bills] Ana -> Ben send groceries: 00002710000000010000000300000001000000030000000100000003
  [show_bills] Ana -> Cem send groceries: 00002710000000010000000300000001000000030000000100000003
  [show_bills] Ben -> Ana send dinner: 000021c5000000010000000200000001000000030000000100000006
  [show_bills] Ben -> Cem send dinner: 000021c5000000010000000200000001000000030000000100000006
  [show_bills] Cem -> Ana send power: 00001388000000020000000700000002000000070000000300000007
  [show_bills] Cem -> Ben send power: 00001388000000020000000700000002000000070000000300000007
  [settle] Ana -> Ben send ana_says: 00000d06000010e20000059500000000000003dd00000000
  [settle] Ana -> Cem send ana_says: 00000d06000010e20000059500000000000003dd00000000
  [settle] Ben -> Ana send ben_says: 00000d0500000b4200000594000000000000000000000000
  [settle] Ben -> Cem send ben_says: 00000d0500000b4200000594000000000000000000000000
  [settle] Cem -> Ana send cem_says: 00000d05000005a10000085f000007700000000d00000000
  [settle] Cem -> Ben send cem_says: 00000d05000005a10000085f000007700000000d00000000
  verify Ana: PASS
  verify Ben: PASS
  verify Cem: PASS
```

First everybody shows their bill to the other two. Then everybody says what they owe for each bill, and what they pay to whom. `ana_says` is six numbers of four bytes:

| Bytes | Meaning | Amount |
|---|---|---:|
| `00000d06` | Ana's share of the groceries, which she paid herself | 33.34 |
| `000010e2` | Ana's share of the dinner | 43.22 |
| `00000595` | Ana's share of the power | 14.29 |
| `00000000` | Ana pays herself | 0.00 |
| `000003dd` | Ana pays Ben | 9.89 |
| `00000000` | Ana pays Cem | 0.00 |

Ana owes Ben 43.22 and Ben owes Ana 33.33, so she pays him the difference. Cem pays Ana 19.04 and Ben 0.13.

The program draws no random values. Any other seed gives the same messages.

## How it works

### Amounts are not plain numbers

```milkybar from expenses.mb
type Cents = distinct u32;
type Balance = distinct i64;
type Share = rational::Rational<i32>;

struct Bill { amount: Cents, shares: [Share; 3] }
struct Statement { owes: [Cents; 3], pays: [Cents; 3] }
```

`Cents` is a whole number of cents that somebody owes or pays. `Balance` can be negative. Both are [distinct types](../single-language/SPEC.md#types), so a plain number, or one in place of the other, is a type error. A `Share` is an exact fraction from the [standard library](../single-language/14b-library-reference.md#number-and-polynomial-types). One third stays one third.

### Every split adds up to the bill

`split` follows the largest remainder method, which is also called Hamilton's method and has been used to hand out seats in parliaments. Balinski and Young describe it in *Fair Representation* (1982).

1. Round each exact share down to a whole cent.
2. Give the cents that are left over, one each, to those who lost the largest part of a cent.
3. If two lost the same, the one who comes first in the list goes first. The method leaves ties open, so this rule is ours.

For the dinner of 86.45, two cents are left over after the first step:

| | Exact share in cents | Rounded down | Lost | Owes |
|---|---|---:|---:|---:|
| Ana, 1/2 | 4322 1/2 | 4322 | 1/2 | 43.22 |
| Ben, 1/3 | 2881 2/3 | 2881 | 2/3 | 28.82 |
| Cem, 1/6 | 1440 5/6 | 1440 | 5/6 | 14.41 |

The remainders are fractions too, so there is no rounding in the comparison:

```milkybar from expenses.mb
fn larger(a: Share, b: Share) -> bool {
    let left = (Share::numerator(a) as i64) * (Share::denominator(b) as i64);
    let right = (Share::numerator(b) as i64) * (Share::denominator(a) as i64);
    return left > right;
}
```

### Everybody checks every statement

```milkybar from expenses.mb
fn agreed(bills: [Bill; 3], said: [Statement; 3]) -> bool {
    for who in 0..3 {
        if said[who] != statement(bills, who) {
            return false;
        }
    }
    return settled(bills, [said[ANA].pays, said[BEN].pays, said[CEM].pays]);
}
```

Each flatmate computes all three statements from the bills they hold and compares them with the ones they got. Then `settled` adds up, for each person, what they spent on bills and payments, less what they got back. It has to equal their shares of the three bills.

## Build it

```console
$ milkybar build expenses.mb --out out
…
built SettleUp: out/SettleUp/builds/…
$ milkybar run out/SettleUp --seed 0x0000000000000000000000000000000000000000000000000000000000000000
…
  verify Ana: PASS
  verify Ben: PASS
  verify Cem: PASS
```

The build gives the same transcript as the source, which it no longer needs. A [test](../../crates/milkybar-cli/tests/unified/builds.rs) compares the two.

## Change a message

`--tamper dinner` makes the dinner one cent cheaper on its way to Ana and Cem:

```console fails
$ milkybar run out/SettleUp --tamper dinner
…
  [show_bills] Ben -> Ana send dinner: 000021c4…  (TAMPERED, sent 000021c5…)
…
  verify Ana: FAIL
  verify Ben: PASS
  verify Cem: FAIL
error[V0002]: `Ana_verify` rejected: the assertion is false
  --> expenses.mb:188:18
error[V0002]: `Cem_verify` rejected: the assertion is false
  --> expenses.mb:190:18
execute failed
```

The missing cent changes only Ben's own part, so nobody owes anybody a different amount. Ana and Cem still notice it, because Ben also says what he owes for his own bill.

`--tamper` changes the first number of a value. In a bill that is the amount, and in a statement the share of the groceries. That change is refused in the other five values as well:

```console fails
$ milkybar run out/SettleUp --tamper groceries
…
  verify Ben: FAIL
…
$ milkybar run out/SettleUp --tamper power
…
  verify Ben: FAIL
…
$ milkybar run out/SettleUp --tamper ana_says
…
  verify Ben: FAIL
…
$ milkybar run out/SettleUp --tamper ben_says
…
  verify Ana: FAIL
…
$ milkybar run out/SettleUp --tamper cem_says
…
  verify Ana: FAIL
…
```

## Test it

```console
$ milkybar test expenses.mb
ok: a split gives the leftover cents to the largest remainders (gas …)
ok: a share of zero, four flatmates and the largest numbers (gas …)
ok: shares that are negative or not a whole are refused (gas …)
ok: three bills are settled with three payments (gas …)
ok: one payer gets back all but their own share (gas …)
ok: one cent too little leaves a debt (gas …)
ok: a change of fractions that changes no cent goes unnoticed (gas …)
ok: a bill is read only in its one encoding (gas …)
ok: no_fairer_split (all 16128 admissible case(s) of `amount: u8, a: Weight, b: Weight, c: Weight`, 256 excluded)
ok: only_whole_shares_are_accepted (all 65536 case(s) of `a: i8, b: i8`)
ok: every_debt_is_settled (all 1024 admissible case(s) of `groceries: u8, dinner: u8`, 64512 excluded)
ok: an_altered_dinner_is_noticed (all 256 admissible case(s) of `sent: u8, received: u8`, 65280 excluded)
summary: 8 test(s) passed, 0 failed; 4 of 4 property(s) exhaustive
$ milkybar test expenses.mb --interpreter
…
summary: 8 test(s) passed, 0 failed; 4 of 4 property(s) exhaustive
```

The expected amounts come from [gen-expenses-vectors.py](../../scripts/gen-expenses-vectors.py), a separate program in Python:

- It computes the splits with another algorithm, which sorts the remainders.
- It computes the balances and payments with the same formulas as `expenses.mb`, so a mistake in a formula could be in both.
- It gives the bytes of the six different messages above.

The refusals, the test with one cent too little and the test with changed fractions are worked out by hand.

### What a property finds and a test misses

Suppose `larger` compared only the numerators:

```diff expenses.mb
 fn larger(a: Share, b: Share) -> bool {
-    let left = (Share::numerator(a) as i64) * (Share::denominator(b) as i64);
-    let right = (Share::numerator(b) as i64) * (Share::denominator(a) as i64);
-    return left > right;
+    return Share::numerator(a) > Share::numerator(b);
 }
```

All eight tests still pass. The property fails for a bill of one cent that is split into 1/4, 1/4 and 1/2, because two flatmates now pay that cent:

```console fails
$ milkybar test expenses.mb
…
FAIL no_fairer_split (for amount = 1, a = Weight::One, b = Weight::One, c = Weight::Two, the assertion is false; 84 of 16384 case(s) completed, 2 excluded)
…
summary: 8 test(s) passed, 0 failed; 1 of 4 property(s) exhaustive
```

## Offer a wrong bill

Undo that change, and let Ben hand out only 41/42 of the dinner:

```diff expenses.mb
 fn larger(a: Share, b: Share) -> bool {
-    return Share::numerator(a) > Share::numerator(b);
+    let left = (Share::numerator(a) as i64) * (Share::denominator(b) as i64);
+    let right = (Share::numerator(b) as i64) * (Share::denominator(a) as i64);
+    return left > right;
 }
```

```diff expenses.mb
-    return Bill { amount: Cents(8_645), shares: [share(1, 2), share(1, 3), share(1, 6)] };
+    return Bill { amount: Cents(8_645), shares: [share(1, 2), share(1, 3), share(1, 7)] };
```

The bill is sent, but nobody makes a statement about it:

```console fails
$ milkybar run expenses.mb
…
  [settle] Ana -> Ben send ana_says: NOT SENT
…
error[V0002]: `Ana_step_settle_0` rejected: the assertion in `parts` is false
…
execute failed
```

A fraction without a value stops the program before Ben sends anything:

```diff expenses.mb
-    return Bill { amount: Cents(8_645), shares: [share(1, 2), share(1, 3), share(1, 7)] };
+    return Bill { amount: Cents(8_645), shares: [share(1, 2), share(1, 3), share(1, 0)] };
```

```console fails
$ milkybar run expenses.mb
…
error[V0001]: `Ben_setup` trapped: IndexOutOfBounds
…
execute failed
```

A plain number in place of `Cents` does not get that far:

```diff expenses.mb
-    return Bill { amount: Cents(8_645), shares: [share(1, 2), share(1, 3), share(1, 0)] };
+    return Bill { amount: 8_645, shares: [share(1, 2), share(1, 3), share(1, 6)] };
```

```console fails
$ milkybar run expenses.mb
error[L0204]: type mismatch: expected `Cents`, found `u64`
…
type failed
```

## Make the same mistake three times

Repair the bill, and let `payments` mix up who owes whom:

```diff expenses.mb
-    return Bill { amount: 8_645, shares: [share(1, 2), share(1, 3), share(1, 6)] };
+    return Bill { amount: Cents(8_645), shares: [share(1, 2), share(1, 3), share(1, 6)] };
```

```diff expenses.mb
-            paid[from][to] = Cents(saturating_sub(owed[from][to].value, owed[to][from].value));
+            paid[from][to] = Cents(saturating_sub(owed[to][from].value, owed[from][to].value));
```

All three flatmates run the same wrong code, so their statements agree. `settled` does not call `payments`, and refuses:

```console fails
$ milkybar run expenses.mb
…
  [settle] Cem -> Ben send cem_says: 00000d05000005a10000085f000000000000000000000000
  verify Ana: FAIL
  verify Ben: FAIL
  verify Cem: FAIL
…
execute failed
```

## What is known about it

| Question | Answer |
|---|---|
| Can it be written? | Yes, without a compiler change. Some of it is [longer than it should be](#what-was-awkward). |
| Can it be run? | Yes. The protocol runs on the VM, from source and from a build. The tests and properties run on both engines. The protocol has three flatmates. `split` alone takes up to 511 on the VM with the `default` profile, and fewer on the interpreter ([costs](#what-it-costs)). |
| What is checked for all inputs? | The four properties in the next table, each for its own small range and no further |
| What is only tested? | Larger amounts, four flatmates, the three bills of the protocol, the bytes of the messages, and a change to the first number of each message |
| What has no evidence? | The same claims outside those ranges, and everything in [What it leaves out](#what-it-leaves-out) |

| Property | Every case of | States |
|---|---|---|
| `no_fairer_split` | 0 to 255 cents, with three shares in a ratio of whole numbers from 0 to 3, not all 0 | The parts add up to the bill. Each is less than a cent away from its exact share. The leftover cents went to the largest remainders, and a tie to the first in the list. |
| `only_whole_shares_are_accepted` | Two shares of −128 to 127 twelfths, for a bill of one euro | The split is accepted exactly if neither is negative and they add up to one. |
| `every_debt_is_settled` | Groceries and dinner of 0 to 31 cents each, power for 10 cents, and the shares of this page | After the payments every balance is zero. |
| `an_altered_dinner_is_noticed` | A dinner of 0 to 15 cents that Ben sends, and one of 0 to 15 cents that both others receive | Somebody refuses exactly if the two differ. |

Each check in the program refuses at least one altered input:

| Check | Altered input | Where |
|---|---|---|
| No share is negative | 3/2 and −1/2 | Test |
| The shares add up to one | 1/3, 1/3 and 1/4, or 1/2 at the end. In the protocol, 1/7 for 1/6. | Test, [this page](#offer-a-wrong-bill) |
| A share is a fraction | 1/0 | [This page](#offer-a-wrong-bill) |
| A bill has one encoding | 2/4 for 1/2 | Test |
| The statements match the bills | The first number of each of the six values sent | [This page](#change-a-message) |
| Every balance ends at zero | One payment with a cent too little. In the protocol, payments in the wrong direction. | Test, [this page](#make-the-same-mistake-three-times) |

### What it leaves out

The program assumes that the flatmates have agreed on the fractions, and that all bills are in one currency with cents. It does not cover:

- **Who sent a message.** Nothing is signed. Somebody who controls the network can replace bills and statements together, so that every check passes.
- **A change of fractions that changes no cent.** The flatmates compare statements, never the bills. If the dinner reaches Ana and Cem with 4322/8645, 2882/8645 and 1441/8645, every check passes. Nobody owes a different amount.
- **Whether a bill is true.** Ben can claim a dinner that never happened. The others see the amount and the shares, and have to object to it themselves.
- **Privacy.** Everything is sent in the clear. The protocol states no [goal](../single-language/SPEC.md#threats-and-goals), so `scan` has nothing to decide.
- **The money.** A statement says what somebody pays. The transfer happens elsewhere.
- **The fewest transfers.** Each pair settles on its own.

## What it costs

| Measured | Result | Limit of the `default` profile |
|---|---:|---:|
| Gas of the most expensive entry, in which Cem receives two bills and shows his own | 767,345 | 10,000,000,000 |
| Gas of the whole session | 5,298,775 | None, the limit is for one entry |
| Largest frame in the build, in stack words | 40 | 1,024 |
| `milkybar run expenses.mb` | 0.2 s | |
| `milkybar run out/SettleUp` | 0.05 s | |
| `milkybar test expenses.mb` | 6 to 8 s | |

`split` compares every pair of remainders, so for many flatmates its gas grows with the square of their number. A test that splits 10,000.01 into equal shares and only asserts that `split` accepts them needs:

| Flatmates | 3 | 10 | 100 | 300 | 511 |
|---|---:|---:|---:|---:|---:|
| Gas | 43,036 | 211,282 | 13,692,440 | 118,883,912 | 342,172,044 |

The stack frame runs out long before the gas. A share takes two stack words and the amount one, so 511 flatmates fill 1,023 of the 1,024 words, and 512 are refused with `V0004`. The interpreter stops earlier. With its default limits the same test passes for 53 flatmates and ends with `MemoryLimit` for 54. `--mem` and `--fuel` raise those limits.

`run --trace` and `test` print the gas. The frame size is the largest `declared_max_stack` in the [artifacts](../../crates/milkybar-vm/README.md#r2-container-format) of the build. The times come from a release build on a shared x86-64 machine with four cores. All of these change with the compiler, and the times with your machine.

## What was awkward

| In the program | Why | Would help |
|---|---|---|
| `share` indexes an empty `Vec` to stop on an error, which is then reported as `IndexOutOfBounds` | A `match` needs a value in every arm, and there is no value for the failed one | [2K2](../single-language/13b-standard-library.md#work-items) |
| `parts` matches the same result twice, and `sum` matches in every round of its loop | There is no shorter way to pass an error on | [2E2](../single-language/13a-phase-two-work.md#e-language-and-mathematics) |
| `Weight` exists only for `no_fairer_split` | An exhaustive property takes no array, and no integer smaller than `u8` | [2G6](../single-language/13a-phase-two-work.md#g-verification) |
