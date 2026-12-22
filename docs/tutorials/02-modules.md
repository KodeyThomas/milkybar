# 2 · Share code between files

[Tutorials](README.md) / Previous: [Write a first program](01-first-program.md) / Next: [Send structured messages](03-messages.md)

A board passes a motion if at least three of its four members agree. You put that rule in a file of its own and import it into a protocol.

## Write a module

Any `.mb` file is a module. Save this one as `rules.mb`:

```milkybar rules.mb
import "std/collections/count.mb" as count;

pub fn approved(votes: [bool; 4]) -> bool {
    return count::count_true(votes) >= 3;
}

test "three of four votes approve" {
    assert approved([true, false, true, true]);
    assert !approved([true, false, false, true]);
}
```

A path that starts with `std/` names a module of the [standard library](../../lib/lang/README.md), which is part of `milkybar`. `pub` lets other files use `approved`.

```console
$ milkybar test rules.mb --unified
ok: three of four votes approve (gas …)
summary: 1 test(s) passed, 0 failed
```

## Import it

Save this as `board.mb` in the same directory. Any other path is relative to the file that imports it.

```milkybar board.mb
import "rules.mb" as rules;

protocol Board {
    role Chair {}
    role Clerk {}

    step vote {
        Chair { let votes = [true, false, true, true]; }
        Chair -> Clerk: votes;
        Clerk { let passed = rules::approved(votes); }
    }

    verify Clerk { assert passed; }
}

test "two votes are not enough" {
    assert !rules::approved([true, true, false, false]);
}
```

```console
$ milkybar test board.mb --unified
ok: two votes are not enough (gas …)
summary: 1 test(s) passed, 0 failed
$ milkybar run board.mb --unified
protocol Board
  [vote] Chair -> Clerk send votes: 01000101
  verify Clerk: PASS
```

Only the test in `board.mb` ran. The tests of an imported module run when you name that module, as you did above.

## Keep a function private

Without `pub`, a function belongs to its own file:

```diff rules.mb
-pub fn approved(votes: [bool; 4]) -> bool {
+fn approved(votes: [bool; 4]) -> bool {
```

```console fails
$ milkybar check board.mb --unified
parse: passed
error[L0445]: `approved` is private
  --> board.mb:17:13
   |
17 |     assert !rules::approved([true, true, false, false]);
   |             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
   = note: defined here (rules.mb:3:4)
error[L0445]: `approved` is private
  --> board.mb:10:30
   |
10 |         Clerk { let passed = rules::approved(votes); }
   |                              ^^^^^^^^^^^^^^^^^^^^^^
   = note: defined here (rules.mb:3:4)
resolve: failed (`approved` is private)
type: skipped (`resolve` did not pass)
effects: skipped (`resolve` did not pass)
secrecy: skipped (`resolve` did not pass)
```

Both calls are reported, each with the place of the definition. `rules.mb` itself still works:

```console
$ milkybar test rules.mb --unified
ok: three of four votes approve (gas …)
summary: 1 test(s) passed, 0 failed
```
