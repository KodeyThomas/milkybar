# 1 · Write a first program

[Tutorials](README.md) / Next: [Share code between files](02-modules.md)

A server accepts a request only if it is enabled. You write that rule once, then use it in a test and in a protocol.

## Test a function

Save this as `approval.mb`:

```milkybar approval.mb
fn accepted(enabled: bool) -> bool {
    return enabled;
}

test "enabled requests pass" {
    assert accepted(true);
}
```

`milkybar test` runs the tests of a file:

```console
$ milkybar test approval.mb --unified
ok: enabled requests pass (gas …)
summary: 1 test(s) passed, 0 failed
```

Gas counts the work that the virtual machine did.

## Use it in a protocol

A protocol says who computes what and who sends what to whom. Replace the file with this one:

```milkybar approval.mb
fn accepted(enabled: bool) -> bool {
    return enabled;
}

protocol Approval {
    role Client {}
    role Server {}

    step submit {
        Client { let enabled = true; }
        Client -> Server: enabled;
        Server { let ok = accepted(enabled); }
    }

    verify Server { assert ok; }
}

test "enabled requests pass" {
    assert accepted(true);
}
```

`check` reports mistakes without running anything. `run` plays one session:

```console
$ milkybar check approval.mb --unified
parse: passed
resolve: passed
type: passed
effects: passed
secrecy: passed
$ milkybar run approval.mb --unified
protocol Approval
  [submit] Client -> Server send enabled: 01
  verify Server: PASS
```

The client sent one byte, `01`, which stands for `true`. The server decoded it, called `accepted` and passed its verification. The test did not run, because `run` runs only the protocol.

## Send what a role needs

Each role has its own variables. The server knows `enabled` only because the client sends it. Remove the send:

```diff approval.mb
         Client { let enabled = true; }
-        Client -> Server: enabled;
         Server { let ok = accepted(enabled); }
```

```console fails
$ milkybar check approval.mb --unified
parse: passed
error[L0203]: unknown variable or constant `enabled`
  --> approval.mb:11:36
   |
11 |         Server { let ok = accepted(enabled); }
   |                                    ^^^^^^^
resolve: failed (unknown variable or constant `enabled`)
type: skipped (`resolve` did not pass)
effects: skipped (`resolve` did not pass)
secrecy: skipped (`resolve` did not pass)
```

Each error has a code. `explain` says what it means:

```console
$ milkybar explain L0203
L0203: unknown name

A variable, constant, function, type, struct or field is not defined where it is used. Define it or fix the spelling.
```

Put the send back:

```diff approval.mb
         Client { let enabled = true; }
+        Client -> Server: enabled;
         Server { let ok = accepted(enabled); }
```

## Break the rule

The test and the server call the same function, so one change affects both:

```diff approval.mb
-    return enabled;
+    return false;
```

```console fails
$ milkybar test approval.mb --unified
FAIL enabled requests pass (the assertion is false)
error[V0002]: the assertion is false
  --> approval.mb:19:5
   |
19 |     assert accepted(true);
   |     ^^^^^^^^^^^^^^^^^^^^^
test failed
summary: 0 test(s) passed, 1 failed
$ milkybar run approval.mb --unified
protocol Approval
  [submit] Client -> Server send enabled: 01
  verify Server: FAIL
error[V0002]: `Server_verify` rejected: the assertion is false
  --> approval.mb:15:21
   |
15 |     verify Server { assert ok; }
   |                     ^^^^^^^^^
execute failed
```

The client still sent `01`. Only the rule changed. Each error points to the assertion that failed, one in the test and one in the protocol.
