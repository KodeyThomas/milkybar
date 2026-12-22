# 5 · Protect a secret

[Tutorials](README.md) / Previous: [Check every input](04-properties.md) / Next: [Build a program](06-builds.md)

A receiver compares a secret tag with the one it was sent. You write the obvious comparison, see how it leaks the tag and repair it.

## Mark the secret

Save this as `tag.mb`. The label `secret` says that nobody else may learn `expected`.

```milkybar tag.mb
fn same(expected: secret [u8; 4], received: [u8; 4]) -> public bool {
    for i in 0..4 {
        if expected[i] != received[i] { return false; }
    }
    return true;
}

test "only the same tag is accepted" {
    assert same([1, 2, 3, 4], [1, 2, 3, 4]);
    assert !same([1, 2, 3, 4], [1, 2, 3, 5]);
}
```

```console fails
$ milkybar check tag.mb --unified
parse: passed
resolve: passed
type: passed
effects: passed
error[L0401]: the `if` condition depends on a secret
  --> tag.mb:3:12
   |
 3 |         if expected[i] != received[i] { return false; }
   |            ^^^^^^^^^^^^^^^^^^^^^^^^^^
   = note: the branch makes control flow and gas depend on the secret
   = help: select with masks, or `declassify(cond, "reason")` if this bit may be public
secrecy: failed (the `if` condition depends on a secret)
```

The function stops at the first byte that differs, so the time it takes tells how many bytes were right. Someone who can try many tags and measure the time finds the secret one byte at a time.

## Do the same work every time

Look at every byte, and collect the differences:

```diff tag.mb
+    let mut difference: u8 = 0;
     for i in 0..4 {
-        if expected[i] != received[i] { return false; }
+        difference = difference | (expected[i] ^ received[i]);
     }
-    return true;
+    return difference == 0;
```

```console fails
$ milkybar check tag.mb --unified
parse: passed
resolve: passed
type: passed
effects: passed
error[L0409]: the `public` value depends on a secret
  --> tag.mb:6:12
   |
 6 |     return difference == 0;
   |            ^^^^^^^^^^^^^^^
   = note: a `public` result, field, binding or parameter must not hold a secret
   = help: `declassify(value, "reason")` if the value may be public
secrecy: failed (the `public` value depends on a secret)
```

The branch is gone. What remains is the answer itself. It depends on the secret, but the function promises a `public` result.

## Release only the answer

Here the receiver does want to reveal whether the tags match. Say so, and say why:

```diff tag.mb
-    return difference == 0;
+    return declassify(difference == 0, "the receiver reports the comparison");
```

```console
$ milkybar check tag.mb --unified
parse: passed
resolve: passed
type: passed
effects: passed
secrecy: passed
$ milkybar test tag.mb --unified
ok: only the same tag is accepted (gas …)
summary: 1 test(s) passed, 0 failed
```

`declassify` releases this one result. `expected` and `difference` stay secret.

## Review what is released

`audit` lists every release in the program, with its reason:

```console
$ milkybar audit tag.mb --unified
audit: tag.mb
declassify tag.mb:6:12 in `same`: "the receiver reports the comparison"
1 declassification(s), 0 secrecy error(s), 0 warning(s)
```

Read this list when you review a change. A new line means that the program reveals something new.

## Secrets in a protocol

A role can draw a secret at random. Save this as `login.mb`:

```milkybar login.mb
protocol Login {
    role User { secret pin = random([u8; 4]); }
    role Server {}

    step enter {
        User -> Server: pin;
        Server { let first = pin[0]; }
    }

    verify Server { assert first == pin[0]; }
}
```

```console fails
$ milkybar check login.mb --unified
parse: passed
resolve: passed
type: passed
effects: passed
error[M0501]: secret `pin` cannot be sent without `reveal`
  --> login.mb:6:25
   |
 6 |         User -> Server: pin;
   |                         ^^^
secrecy: failed (secret `pin` cannot be sent without `reveal`)
```

Whoever can read the network would learn `pin`. If you accept that, say so in the program:

```diff login.mb
-        User -> Server: pin;
+        reveal User -> Server: pin;
```

```console
$ milkybar check login.mb --unified
parse: passed
resolve: passed
type: passed
effects: passed
secrecy: passed
$ milkybar run login.mb --unified
seed: 0x…
protocol Login
  [enter] User -> Server send pin: …
  verify Server: PASS
```

`reveal` is for a message what `declassify` is for a value. It does not encrypt or hide anything: the server receives `pin`, and so does everyone who can read the message. `audit` lists this release too, with the reason `reveal`.

So use it only for a value that may become public. A secret that is hidden by a fresh random `nonce` can be sent without it. The specification says [which messages need a `reveal`](../single-language/SPEC.md#labels-in-sequential-protocols).
