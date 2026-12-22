# Cross-check of Milkybar verdicts against Tamarin

WS15 M15.10, owner decision 8 (attack README §7.3). Tamarin is the second
external oracle, advisory and non-required, for the two things ProVerif cannot
express: interleaved sessions (multiset rewriting gives them natively) and
time-indexed corruption (`Reveal`/`Corrupt` actions ordered against the goal).
The engine is not edited by the cross-check; findings are reported only.

- Tool: Tamarin 1.12.0, pinned by release URL and sha256 in
  `.github/workflows/crosscheck-tamarin.yml`, with Maude from the runner's
  package index.
- Runner: `.github/workflows/crosscheck-tamarin.yml`, nightly and on demand,
  **not** a required status check.
- Driver: `scripts/crosscheck-tamarin.sh`, rows from
  `examples/crosscheck/manifest-tamarin.tsv`.
- Locally: `TAMARIN_BIN=/path/to/tamarin-prover scripts/crosscheck-tamarin.sh`
  after `cargo build --release`.

## No Tamarin verdicts are recorded yet

**The models in `examples/crosscheck/tamarin/` have not been run.** M15.10
landed in an environment with no Tamarin and no Maude, and installing them was
refused by a permission check, so every Tamarin column below is an
*expectation* derived by hand from the same ground truth as the Milkybar
examples — not a tool result. The Milkybar column, by contrast, is a live run
of the binary at this commit.

The first nightly run is therefore the first real evidence, and it may well be
red: a model that does not parse, or a wellformedness refusal, is reported as a
tool error and fails the job on purpose, so it gets fixed rather than ignored.
Nothing is blocked while that happens — the job is advisory and the engine's
verdicts do not depend on it.

Once a run is green, paste its table into this file under a
`## Full results table` heading (the same heading the ProVerif `results.md`
uses): the script then diffs each run against it and fails on drift. Until such
a heading exists the drift gate is off, which cannot hide a contradiction — the
contradiction and false-HOLDS checks run against ground truth and the live
verdicts on every run.

## What the job fails on

| Condition | Result |
|---|---|
| Milkybar HOLDS, ground truth VIOLATED | FAIL (P0 false-HOLDS), with whether Tamarin confirms it |
| Milkybar HOLDS, Tamarin VIOLATED, `faithful` model | FAIL (P0 contradiction) |
| Milkybar HOLDS, Tamarin VIOLATED, `superset` model | warning printed, not a failure: Tamarin's adversary is stronger than the protocol's declared threat model, so the trace has to be read first |
| Tamarin cannot analyse a model, or a lemma/goal name is missing | FAIL (exit 2) |
| Tamarin times out (`TAMARIN_TIMEOUT`, 900 s a model) or reports an incomplete analysis | UNKNOWN row, not a failure |

A Milkybar VIOLATED against a Tamarin HOLDS is a gap note, as with ProVerif: the
Milkybar VIOLATED is replayed on the VM, and the weaker external model is the
suspect.

## The models

| Model | Milkybar source | What it exercises |
|---|---|---|
| `tamarin/forward_secrecy.spthy` | `examples/timed/forward_secrecy.mb` | `forward after step`, passive network, ephemeral vs static key |
| `tamarin/healing.spthy` | `examples/timed/healing.mb` | `healing after step`, post-compromise security |
| `tamarin/corrupt_after.spthy` | `examples/timed/corrupt_after.mb` | `corrupt R after step s`, state revealed at one point in the trace |
| `tamarin/dh_static_key.spthy` | `examples/corpus/dh_static_key.mb` | the `forward` goal on a corpus file ProVerif also models |
| `tamarin/interleaving_dual_confirmation.spthy` | `examples/corpus/interleaving_dual_confirmation.mb` | the cross-session splice of §4.4, native to multiset rewriting |

Each model's header records how the Milkybar threat model was encoded: role
values drawn once (a `Setup` rule with a `once` restriction), `knows` as a
persistent fact the adversary cannot replace, `network passive` as authentic
channel facts with the same values published through `Out`, and a corruption
that reveals exactly the state Milkybar reveals at that step.

## Expected rows (hand-derived, not a recorded baseline)

Milkybar verdicts below are live at the M15.10 commit; Tamarin verdicts are
expectations.

| Source | Goal | Milkybar | Tamarin (expected) | Ground truth | Model |
|---|---|---|---|---|---|
| `examples/timed/forward_secrecy.mb` | secrecy Alice.k_eph | HOLDS | HOLDS | HOLDS | faithful |
| `examples/timed/forward_secrecy.mb` | secrecy Alice.k_eph forward after step exchange | HOLDS | HOLDS | HOLDS | faithful |
| `examples/timed/forward_secrecy.mb` | secrecy Alice.k_static forward after step exchange | VIOLATED | VIOLATED | VIOLATED | faithful |
| `examples/timed/healing.mb` | secrecy Alice.k_new healing after step old | HOLDS | HOLDS | HOLDS | superset |
| `examples/timed/healing.mb` | secrecy Alice.k_stale healing after step old | VIOLATED | VIOLATED | VIOLATED | superset |
| `examples/timed/corrupt_after.mb` | secrecy Alice.k | VIOLATED | VIOLATED | VIOLATED | faithful |
| `examples/timed/corrupt_after.mb` | secrecy Alice.sa | HOLDS | HOLDS | HOLDS | faithful |
| `examples/timed/corrupt_after.mb` | secrecy Bob.z | HOLDS | HOLDS | HOLDS | faithful |
| `examples/corpus/dh_static_key.mb` | secrecy Alice.a | HOLDS | HOLDS | HOLDS | faithful |
| `examples/corpus/dh_static_key.mb` | secrecy Bob.b | HOLDS | HOLDS | HOLDS | faithful |
| `examples/corpus/dh_static_key.mb` | secrecy Alice.shared_a | HOLDS | HOLDS | HOLDS | faithful |
| `examples/corpus/dh_static_key.mb` | secrecy Alice.shared_a forward | VIOLATED | VIOLATED | VIOLATED | faithful |
| `examples/corpus/interleaving_dual_confirmation.mb` | agreement Bob accepts with Alice on {c, n1, t1, n2, t2} | VIOLATED | VIOLATED | VIOLATED | superset |

`superset` marks a model whose adversary is stronger than the Milkybar threat
model: unbounded sessions where the protocol declares two
(`interleaving_dual_confirmation`), or a compromise available at any point after
the step that Milkybar fixes (`healing`). A Tamarin VIOLATED there is not
automatically a Milkybar bug.

## Skipped, with reasons

| Milkybar source / goal | Why there is no Tamarin row |
|---|---|
| `examples/concurrent/blind_schnorr.mb`, `examples/concurrent/musig_2of2.mb` | ROS-style forgery is outside the symbolic model of both tools (attack README §4.5); Tamarin would report the goal verified, which is a weak-model answer, not an oracle. Milkybar reports UNKNOWN with a `RosLinear` note. |
| `examples/timed/corrupt_after.mb` — `agreement Alice accepts with Bob on {Y}` | VACUOUS in Milkybar: Bob is corrupt before any verify block runs, so there is no agreement claim for Tamarin to check. |
| `examples/primitives/*` (M15.8, M15.9 declarations) | Tamarin would need an encoding per declaration, and those protocols' VIOLATED verdicts are already UNKNOWN pending VM replay. ProVerif rows are the open item there (§2.6, §2.7). |
| Every other corpus and heldout file | Out of the §7.3 scope for this job: interleaving and forward secrecy only. ProVerif covers the algebraic corpus in `manifest.tsv`. |
