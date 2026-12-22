# 6 · Build a program

[Tutorials](README.md) / Previous: [Protect a secret](05-secrets.md)

`run` compiles a file each time. A build keeps the compiled program, so that you can run it without its source.

## Build a protocol

Save this as `approval.mb`. It is the program from the [first page](01-first-program.md) without its test.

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
```

```console
$ milkybar build approval.mb --unified --out out
built Approval: out/Approval/builds/…
$ milkybar run out/Approval --unified
protocol Approval
  [submit] Client -> Server send enabled: 01
  verify Server: PASS
```

The second command read only the directory `out/Approval`:

```text
out/Approval/current             the name of the build that `run` uses
out/Approval/builds/<digest>/    one build, with a program for each role
```

The name of a build is a digest of its content. If you build the same source again, you get the same name. `run` checks the files against their digests first and refuses a build that was changed.

## Survive a failed build

Make a mistake in the source:

```diff approval.mb
-fn accepted(enabled: bool) -> bool {
+fn accepted(enabled: u8) -> bool {
```

```console fails
$ milkybar build approval.mb --unified --out out
error[L0204]: type mismatch: expected `bool`, found `u8`
  --> approval.mb:2:12
   |
 2 |     return enabled;
   |            ^^^^^^^
error[L0204]: type mismatch: expected `u8`, found `bool`
  --> approval.mb:12:36
   |
12 |         Server { let ok = accepted(enabled); }
   |                                    ^^^^^^^
   = note: `accepted` is defined here (approval.mb:1:4)
type failed
```

The earlier build is untouched and still runs:

```console
$ milkybar run out/Approval --unified
protocol Approval
  [submit] Client -> Server send enabled: 01
  verify Server: PASS
```

A build changes `current` only after all its files are written and verified.

## Build one function

`--entry` builds a single `pub fn` of a file. Save this as `cap.mb`:

```milkybar cap.mb
pub fn cap(x: u8) -> u8 {
    if x > 10 { return 10; }
    return x;
}

property cap_is_small(x: u8) {
    assert cap(x) <= 10;
}
```

```console
$ milkybar build cap.mb --unified --out out --entry cap
unchecked: property cap_is_small
built cap: out/cap/builds/…
```

`build` checks the types of tests and properties but does not run them. The first line reminds you of that. Run `milkybar test` before you build.
