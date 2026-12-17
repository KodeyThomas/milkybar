# RFC process

Milkybar changes to the language, VM, models or verdict rules go through a design document in `design/`. The process borrows from Rust's RFC practice but stays small: one markdown document, one manifest entry, one pull request, independent review, and merge to `main` as acceptance.

## When an RFC is required

An RFC is required before implementing a change to the protocol grammar, types or security labels, the implementation-tier language, the canonical IR, the VM instruction set or gas schedule, resource profiles, model declarations, verdict semantics, certificate format, or the toolchain boundary. A new primitive, accelerator or precompile needs its own RFC and pull request.

Typo fixes, docs-only rewrites, test additions and implementation refactors that do not change normative behaviour do not need an RFC. If a design question is still open, a draft RFC is the place to settle it before code depends on the answer.

## Numbering and files

Design documents live in `design/` as markdown files. The filename is descriptive and becomes the page slug. Numbers and metadata live in `design/rfcs.json`, not in the filename.

To add an RFC:

1. Copy the [RFC template](/rfcs/template) into `design/<topic>.md`.
2. Pick the next unused number in `design/rfcs.json` and add an entry with `file`, `number`, `title`, `short_title`, `status`, `owner_thread`, `linear_issue`, `pr` and `date`. Use `null` for a field that does not exist yet.
3. Open a pull request to `main` with the design document and manifest entry. Link the Linear issue under the Milkybar project and set its milestone.

The docs build scans `design/*.md` and generates the [RFC index](/rfcs/) and one page per document on the fly. Nothing is copied into `docs/` by hand. A new `design/*.md` file appears in the site build with draft metadata even before its manifest entry is added, and `scripts/check-docs.sh` fails until the entry is present.

## Status values

| Status | Meaning |
|---|---|
| `draft` | Being written; not yet ready for review |
| `proposed` | Written and open for review or waiting on an owner decision; not approved and not implemented |
| `accepted` | Approved in review, not yet merged to `main` |
| `merged` | Approved and on `main` |
| `superseded` | Replaced by a later RFC; kept for history with a link to the replacement |

Use `draft` while the document is still being written, and `proposed` once it is complete enough to review or to put to the owner. A `proposed` RFC can still change after review.

Acceptance is merge to `main`. A closed pull request without merge is not accepted. When a later RFC replaces one, update the old entry to `superseded` and add `superseded_by` with the replacing file.

## Review requirements

Every RFC needs independent review before merge. The reviewer should be a different model or person from the author and should test the claims that matter for the change: soundness and verdict language for security-critical work, schema and compatibility for VM or certificate work, and conformance for libraries and models.

A design document states its status and scope at the top. It does not claim implementation that has not landed. Where it changes or refines an earlier merged RFC, it says which sections it replaces and records deviations. Review findings are resolved in the document or recorded in review notes; a rejected RFC is closed, not merged.

Precompile proposals are one precompile per pull request. They follow the [adversarial precompile proposal template](https://github.com/KodeyThomas/milkybar/blob/main/experiments/compile-spike/spec/precompile-proposal-template.md): named workloads with a measured pure-bytecode baseline, a canonical reference bytecode implementation, exact input and output domains, trap behaviour, bit-exact differential tests and KATs, a derived gas formula with loss-of-equivalence analysis, trusted-core impact and versioning, determinism checks, and the listed attack classes. `vm-isa-1` has zero precompiles and the owner's R1 path evaluates reviewed precompiles one at a time under this process; a precompile that cannot show it preserves outputs and out-of-gas behaviour on its domain does not merge.

## After merge

Merged design documents stay in `design/` as the normative record. If a later RFC supersedes one, update the manifest entry and leave the old document in place for history. If a design change alters the specification in `SPEC.md` or `design/vm-isa-spec.md`, the implementation pull request updates the conformance checks and the text together.

The closed PR #3 sketches (`design/phase3-user-defined-primitives.md` and `design/phase3-partA-s1-call-by-value-fn.md`) are kept as superseded RFCs. They show the rejected shape that the north-star and Stage S1 documents replaced; they are not approved for implementation.
