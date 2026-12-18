# Lowering and running bytecode

`milkybar lower` is the user-facing command for the implementation-tier compiler slice: it lowers Milkybar source to a verified `vm-isa-1` artifact, runs a named entry function through the reference VM under an explicitly chosen resource profile, and runs `test` blocks as compiled drivers differentially against the reference interpreter. The protocol commands `check`, `run` and `attack` are unchanged, and `milkybar lang run` remains the interpreter-only path.

This is a partial slice, not the full compiler. It is an execution tool: it reports what the VM returned, rejected or could not decide, and it produces no protocol verdict.

## Commands

```sh
cargo build --release --locked

# lower one entry to an artifact file
milkybar lower compile <file.mb> --entry NAME --profile default --out artifact.mbvm

# lower in memory and execute the entry on arguments
milkybar lower run <file.mb> --entry NAME --profile default --arg VALUE

# run every test block through both the interpreter and compiled drivers
milkybar lower run-tests <file.mb> --profile default
```

`lower compile` writes the verified `MBVM` container bytes and prints the artifact length and SHA-256 hash. `lower run` lowers the entry and its reachable call graph, encodes the arguments, executes the entry wrapper, and prints the outcome class with gas used and the profile's gas limit. `lower run-tests` is described below.

## Explicit profiles

Every `lower` command requires `--profile` and prints the full profile record it used. There is no hidden default:

- `--profile default` uses the reference VM's existing default caps (stack 1024 words per frame, call depth 256, memory 64 MiB, gas 10,000,000,000, schedule 1). It takes no limit overrides.
- `--profile researcher` uses the reference VM's existing researcher caps (stack 65,536 words per frame, call depth 2,048, memory 4 GiB) and requires an explicit `--gas N`.
- `--profile custom` starts from the existing default caps and overrides any of `--gas N`, `--mem N`, `--stack N` and `--depth N`; `--allow-over-hard-cap` passes through the VM's hard-cap override flag.

The VM's verification and execution use the same profile. A profile too small for the generated code is rejected when the artifact is verified and exits 2 with a profile-verification error and no source line. A profile that verifies but is too small for the run is reported as an execution outcome (`UNKNOWN` for exhaustion). `lower run-tests` also prints the interpreter's fuel, memory and call-depth profile; `--fuel`, `--interp-mem` and `--interp-depth` override those values, which otherwise equal the interpreter's existing defaults. Interpreter fuel and VM gas are different units and are reported separately, never compared.

## Entry arguments and `bytes` shapes

Parameters are supplied in source order with one `--arg VALUE` per parameter. Integer arguments are decimal or `0x` hex and must fit the declared width; `bool` arguments are `true` or `false`; `bytes` and `[u8; N]` arguments are hex with an optional `0x` prefix.

A `bytes` entry parameter has a static VM stack shape, so the artifact must be lowered for a declared message-word capacity: `--bytes-arg NAME=K` where `K = ceil(len / 32)`. A `bytes` result needs `--bytes-result K` declaring its capacity in 32-byte words. The CLI and the manifest's argument encoder check the supplied input against the declared shape and reject a wrong parameter count, out-of-range scalar, wrong fixed-byte length, or mismatched message-word count. Entries without `bytes` parameters or results need no shape flags.

## Outcomes

The output classifies every execution into one of three classes:

- `RETURN`, class `RETURN`: the entry returned normally; `result:` shows the decoded value (a scalar or bool, `0x`-hex for `bytes` and fixed byte arrays, or `()`).
- `REVERT`, class `REJECTION`: a normal `assert` rejection. The rejection tag is mapped back to the asserting function and source line when it resolves to a lowered tag. This is a decidable non-accept, not `UNKNOWN`.
- `TRAP`, class `UNKNOWN`: a sticky trap, with the trap kind, program counter, the source line when the source map has one, and whether the trap is an exhaustion (`StackOverflow`, `CallDepth` or `MemoryLimit`).
- `OutOfGas`, class `UNKNOWN`: gas exhaustion under the declared profile, with gas used and the profile gas limit; it prints no trap kind or program counter. Neither outcome is ever reported as a rejection or as success.

`lower run` exits 0 only for `RETURN` and non-zero for a rejection or an `UNKNOWN` outcome. Usage errors exit 2. The output never prints a protocol verdict label.

## Test drivers

`lower run-tests` lowers each `test` block in source order into its own zero-argument, unit-returning entry artifact behind the standard entry wrapper. A block's `assert`s become unique `REVERT` rejection tags, and the interpreter runs the same blocks with `run_tests`. For each block the two arms are compared:

- `Ok` versus `RETURN` agree.
- `Reject` versus `REVERT` agree only when the tag resolves to the same assert span the interpreter reports.
- An out-of-bounds trap versus `TRAP User(2)` agrees only when both resolve to the same source span; `MemoryLimit` and `CallDepth` traps compare by kind.
- `OutOfGas` versus `OutOfGas` agree.

Any other pairing is reported as `DIFF`, and a block that uses a construct outside the lowering slice is reported as `UNSUPPORTED` with its lowering errors at source lines. Fuel and gas are shown per block. The command exits 0 only when every block returns normally and agrees; a rejected assertion fails the command, as does a disagreement or an unsupported block.

## What is in the slice

The lowering covers fixed-width unsigned integers, `bool`, arithmetic and shifts, casts, comparisons, `assert`, `if`/`else`, nested blocks, bounded `for` loops, direct calls, flat scalar arrays (`[T; N]`) with literals, repeats, copies, indexing and `len`, `bytes` locals/copies/indexing/literals and internal `bytes` parameters/results, scalar and flat-array constants, and entry `bytes` and `[u8; N]` arguments/results.

It rejects structs, nested arrays such as `[[u64; 5]; 5]`, `bytes` concatenation, slices, equality and mutation, and non-scalar aggregate constants, with source spans. Because of those gaps, `examples/lang/keccak_f.mb` (nested arrays) and one concatenating test in `lib/lang/keccak.mb` are not lowered and are reported as unsupported; the rest of `lib/lang/keccak.mb` lowers and runs.

## Examples

`examples/lang/keccak_flat.mb` is the flat-lane form of the Keccak-f[1600] example and stays inside this slice. Its two 25-lane test vectors run through both arms:

```sh
milkybar lower run-tests examples/lang/keccak_flat.mb --profile default
milkybar lower run examples/lang/keccak_flat.mb --entry zero_state_lane --profile default --arg 0
```

`lib/lang/keccak.mb` runs end to end through the entry ABI; the empty-message Keccak-256 digest is:

```sh
milkybar lower run lib/lang/keccak.mb --entry keccak_256 --profile default --bytes-arg msg=0 --arg 0x
```

`examples/lang/modmul256.mb` exposes ordinary arguments and lowers its five test blocks:

```sh
milkybar lower run examples/lang/modmul256.mb --entry mulmod --profile default --arg 3 --arg 5 --arg 11
milkybar lower run-tests examples/lang/modmul256.mb --profile default
```

The differential is evidence that the compiled output agrees with the reference interpreter on the executed test blocks and inputs; it is not a compiler correctness proof and makes no performance or gas-cost claim. Compiled execution is not wired into protocol commands, declarations or certificates.
