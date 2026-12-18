# milkybar-cert

Offline checker for `mb-model-check-cert-v1`, a positive model-check record for
one protocol goal. It is the AST-arm R2 artifact; it does not check compiled
bytecode, run the engine, replay attacks, or depend on `milkybar-core`,
`milkybar-lang`, `milkybar-vm`, `milkybar-lower`, or `milkybar-record`.

## Usage

```text
milkybar-cert check <certificate> --root <dir> [--expect-digest <0x64-hex>] [--json]
```

Exit codes are `0` accepted, `1` rejected, `2` CLI misuse. A rejection prints
`rejected E_<CODE> at <json-pointer>: <message>`. The checker never prints
`HOLDS`, `ATTACK`, or another verdict word: accepted output is built only from
validated structured fields (parsed goal target identifiers, fixed enums, and
hex/numbers), never from an unchecked text echo. Accepted output:

```text
accepted mb-model-check-cert-v1
  check   secrecy Initiator.n
  source  examples/checks/paired_echo.mb 0x<sha256>
  model   legacy-v1 (vetted-builtin)
  scope   1 session, passive, 2 slots, 1 configuration (exhaustive)
  digest  0x<sha256>
```

## What acceptance means, and what it does not

Accepted means the record is canonical JSON (`mb-model-check-cert-v1`); every
version is known; every referenced file exists under `--root` with the recorded
SHA-256; the goal declaration is the exact bytes at the recorded span of a
hashed source; the model is the pinned built-in `legacy-v1` declaration embedded
in this crate; the search-scope arithmetic matches `mb-search-menu-v1`; the
positive outcome requires an exhaustive, non-work-exhausted, statically clean
producer run with empty notes and all producer preconditions true; every
evidence record reports `pass` with zero failures and aborts, including a
`model-review` record with references; and the manifest options exactly cover
the files in the manifest's directory (excluding the manifest itself), with no
missing or extra entry.

Acceptance does **not** mean the claim is true, that the search ran, that the
model matches an implementation, or that the protocol is secure.

## Limits

- **Model-relative AST evidence, not proof.** The record binds one producer run
  of the AST attack engine over a declared fragment, threat, and search menu.
  The checker validates the record and its scope; it does not re-derive the
  claim or verify the engine's execution.
- **Not compiled.** `limitations.compiled_code` is `false`. Bytecode lowering,
  the VM, gas/profile accounting, and compiled Keccak acceptance are out of
  scope for this certificate and need a later version with artifact/profile
  bindings.
- **Not a real-world assurance.** `limitations.real_world` and
  `limitations.proof` are `false`. The pinned `legacy-v1` model is a vetted
  built-in declaration, not a validated implementation or security review.
- **No trust root beyond hashes.** The checker uses SHA-256 bindings and pinned
  model bytes; it does not sign certificates. A producer can fabricate a
  well-formed record absent reproduction or signatures. Independent reproduction
  with `milkybar-record` and the recorded seed is a reviewer option, not a proof.
- **Declared scope.** Threat settings and slot count are producer declarations
  bound by the source hash; the checker checks their arithmetic against
  `mb-search-menu-v1`, not the protocol text beyond the goal slice and lexical
  goal position.
- **Engine identity.** `engine.source_commit` is checked for 40-hex format and
  equality with `inputs.toolchain.source_commit`; it is not an allowlist of
  commits, and `engine.binary_sha256` is audit metadata the checker cannot
  reproduce.

## Toolchain lock binding

`inputs.toolchain.cargo_lock` binds a committed snapshot of the `Cargo.lock`
that the recorded engine commit was built with: the path must be
`certs/evidence/Cargo.lock.<first 8 hex digits of source_commit>` and its
SHA-256 must match that snapshot file. The checker verifies only the snapshot
file and never reads the live workspace `Cargo.lock`; unrelated dependency
updates in the current workspace do not change or invalidate the certificate.

## Canonical JSON and hashes

- UTF-8, no BOM, no insignificant whitespace, no trailing newline, keys sorted
  by code point, minimal string escapes (`\"`, `\\`, `\u00xx` lowercase for
  control characters below 0x20), no duplicate keys, no unknown fields.
- Limits: 1 MiB per document, nesting depth 32, arrays 4096 entries, strings
  8192 bytes.
- Hex values are `0x` plus lowercase digits; SHA-256 fields are 64 digits.
  Integer fields are decimal strings with no sign or leading zero.
- `source_bundle_sha256` is
  `SHA-256("mb-source-bundle-v1\0" || for each source sorted by path:
  u32_be(path.len()) || path || raw_file_sha256)`.
- `text_sha256` is SHA-256 of the exact goal declaration slice. In v1 the slice
  must match the strict grammar `goal secrecy <Role>.<ident>;`: ASCII
  identifier characters only (`[A-Za-z_][A-Za-z0-9_]*`), no comments, control
  characters, whitespace inside the target, or uppercase reserved verdict
  tokens (`HOLDS`, `ATTACK`, `UNKNOWN`, `UNSUPPORTED`, `VACUOUS`). Printed
  paths reject control characters and those reserved tokens as well, and
  `goal_index` must match the lexical goal position in the source.
- The certificate digest is SHA-256 of the exact certificate bytes. The
  committed certificate has a detached `certs/paired_echo.cert.json.sha256`.

## Error taxonomy

`E_IO`, `E_SIZE`, `E_UTF8`, `E_JSON`, `E_JSON_ORDER`, `E_JSON_DUP`,
`E_JSON_WS`, `E_FIELD_UNKNOWN`, `E_FIELD_TYPE`, `E_INT_FORMAT`, `E_HEX_FORMAT`,
`E_CERT_VERSION`, `E_VERSION`, `E_PATH`, `E_SOURCE_HASH`, `E_SPAN`,
`E_GOAL_TEXT`, `E_GOAL_SHAPE`, `E_MODEL_ID`, `E_MODEL_HASH`,
`E_MODEL_ASSURANCE`, `E_SEARCH_ARITY`, `E_SEARCH_RADIX`, `E_SEARCH_PRODUCT`,
`E_RESULT_SCOPE`, `E_EVIDENCE_HASH`, `E_EVIDENCE_RESULT`, `E_ENGINE`, `E_SEED`,
`E_SELF`, `E_LIMITATIONS`.

## Layout

- `src/json.rs`: strict canonical JSON parser and writer.
- `src/digest.rs`: SHA-256 helpers and source-bundle digest.
- `src/schema.rs`: typed decoding of the certificate, model declaration,
  evidence manifest, and evidence records.
- `src/model.rs`: pinned `legacy-v1` model declaration bytes and hash.
- `src/check.rs`: offline pipeline, invariants, and typed errors.
- `src/main.rs`: CLI.
- `tests/`: committed golden acceptance, canonical JSON and digest vectors, and
  typed rejection/tampered-binding tests.

No dependency other than `sha2 = "0.10.9"`; the checker does not spawn
subprocesses, use the network, clock, or environment for verification, or
contain unsafe code.
