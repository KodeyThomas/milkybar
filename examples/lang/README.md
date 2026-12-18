# Implementation-tier language examples

Programs written in the Milkybar implementation-tier subset (`design/lang-subset.md`), compiled and run by `crates/milkybar-lang`. These are **not** protocol files: the `.mb` name is kept so tooling stays uniform, but `milkybar check`/`run`/`attack` do not apply to them.

```sh
cargo run -p milkybar-cli -- lang check examples/lang/keccak_f.mb   # type-check
cargo run -p milkybar-cli -- lang ir    examples/lang/modmul256.mb  # print the typed IR
cargo run -p milkybar-cli -- lang run   examples/lang/keccak_f.mb   # run the test blocks
```

`scripts/check-lang-examples.sh` runs every file here in release mode; CI runs it after the protocol example suite.

| File | What it is | Vectors |
|---|---|---|
| `keccak_f.mb` | Keccak-f[1600]: 24 rounds of theta/rho/pi/chi/iota over `[[u64; 5]; 5]`, with rotation written from shifts | the all-zero state from FIPS 202 test data, plus a distinct pattern state |
| `keccak_flat.mb` | the same Keccak-f[1600] permutation over a flat `[u64; 25]` in FIPS 202 lane order, inside the current lowering slice | the same two 25-lane vectors, plus a scalar entry `zero_state_lane(index)` for `milkybar lower run` |
| `modmul256.mb` | 256-bit modular multiplication over the P-256 field prime by double-and-add with a carry-free `addmod` | (p−1)² ≡ 1, a mixed 128-bit-half product, 2^200 squared, small cases, and an anti-vacuity check |

All three files assert their expected values against values computed independently of this crate (see `design/lang-subset.md` §10). The subset has no little-endian load/store helpers yet, so `keccak_f.mb` is the permutation only, not Keccak-256 padding/sponge code; `modmul256.mb` is the reference double-and-add algorithm, not the eventual limb-based one.
