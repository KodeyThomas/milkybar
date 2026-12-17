#!/bin/bash
# Spec conformance: replays the normative claims in SPEC.md -> Threat Model,
# Goals, Attack Semantics (strategy menu, secrecy constant-delivery pass,
# derivation search and its fragment, closure caps, per-goal work budget),
# Runtime Execution Model, Values and Primitives, and Commands and Exit Codes,
# against the built binary.
#
#   cargo build --release && design/spec-conformance.sh
#
# Every check names the claim it covers, so a failure points at the sentence of
# SPEC.md that no longer matches the implementation.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
B="${CARGO_TARGET_DIR:-$root/target}/release/milkybar"
if [ ! -x "$B" ]; then
  echo "missing $B — run: cargo build --release" >&2
  exit 2
fi
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
fails=0
SCH="$root/examples/goals/schnorr.mb"

expect() { # name expected_exit expected_substring cmd...
  local name=$1 code=$2 needle=$3; shift 3
  local out; out=$("$@" 2>&1); local got=$?
  if [ "$got" != "$code" ] || ! printf '%s' "$out" | grep -qF -- "$needle"; then
    echo "FAIL $name (exit $got, wanted $code, wanted text: $needle)"
    printf '%s\n' "$out" | sed 's/^/    | /' | head -12
    fails=$((fails+1))
  else
    echo "ok   $name"
  fi
}

refute() { # name forbidden_substring cmd...
  local name=$1 needle=$2; shift 2
  local out; out=$("$@" 2>&1)
  if printf '%s' "$out" | grep -qF -- "$needle"; then
    echo "FAIL $name (unexpected text: $needle)"
    printf '%s\n' "$out" | sed 's/^/    | /' | head -12
    fails=$((fails+1))
  else
    echo "ok   $name"
  fi
}

count_lines() { # name expected_count needle cmd...
  local name=$1 want=$2 needle=$3; shift 3
  local out; out=$("$@" 2>&1)
  local got; got=$(printf '%s\n' "$out" | grep -cF -- "$needle")
  if [ "$got" != "$want" ]; then
    echo "FAIL $name (found $got line(s) with: $needle, wanted $want)"
    printf '%s\n' "$out" | sed 's/^/    | /' | head -12
    fails=$((fails+1))
  else
    echo "ok   $name"
  fi
}

# --- grammar: every threat and goal form parses ------------------------------
cat > "$D/all.mb" <<'EOF'
protocol All {
    group G = Ristretto255;
    role P { secret x = random(Scalar); public X = x * G; nonce k = random(Scalar); }
    role V { knows P.X; }
    step c1 { P { let R = k * G; } P -> V: R; }
    step c2 { V { let c = random(Scalar); } V -> P: c; }
    step c3 { P { let s = k + c * x; } P -> V: s; }
    verify V { assert s * G == R + c * X; }
    threat {
        sessions P = 1, V = 1;
        network passive;
        corrupt P;
        leak P.k after step c1;
        leak P.x;
    }
    goal secrecy P.x;
    goal secrecy P.x forward;
    goal agreement V accepts with P on { X, R, c, s } non_injective;
    goal agreement V accepts with P on { X };
    goal soundness V accepts => knows P.x;
    goal zero_knowledge P.x;
    goal never { s == s };
}
EOF
expect "grammar roundtrip (threat + every goal form)" 0 "threat: Some" "$B" parse "$D/all.mb"
expect "check ignores threat and goal blocks" 0 "passes static analysis" "$B" check "$D/all.mb"

# --- sessions: one global count, the maximum ---------------------------------
sed 's/sessions Prover = 2, Verifier = 2;/sessions Prover = 2;/' "$SCH" > "$D/sess_a.mb"
sed 's/sessions Prover = 2, Verifier = 2;/sessions Prover = 1, Verifier = 3;/' "$SCH" > "$D/sess_b.mb"
expect "sessions Prover = 2, Verifier = 2 -> 2 sessions" 1 "2 session(s)" "$B" attack "$SCH"
expect "sessions Prover = 2 -> the same run" 1 "2 session(s)" "$B" attack "$D/sess_a.mb"
expect "sessions Prover = 1, Verifier = 3 -> max is 3" 1 "3 session(s)" "$B" attack "$D/sess_b.mb"
expect "active menu is 4 + (sessions - 1) strategies" 1 "5 input strategies/slot" "$B" attack "$SCH"
sed 's/sessions Prover = 2, Verifier = 2/sessions Prover = 9/' "$SCH" > "$D/s9.mb"
expect "sessions outside 1..=8 is a parse error" 1 "session count must be an integer between 1 and 8" "$B" parse "$D/s9.mb"
printf 'protocol T { group G = Ristretto255; threat { } threat { } }\n' > "$D/dup.mb"
expect "a second threat block is a parse error" 1 "duplicate \`threat\` block" "$B" parse "$D/dup.mb"

# --- network mode ------------------------------------------------------------
sed 's/network active;/network passive;/' "$SCH" > "$D/passive.mb"
sed 's/network active;/network active; network passive;/' "$SCH" > "$D/override.mb"
expect "passive leaves one strategy per slot" 0 "1 input strategies/slot" "$B" attack "$D/passive.mb"
expect "passive still runs every session" 0 "2 session(s), passive network" "$B" attack "$D/passive.mb"
expect "a later network statement overrides an earlier one" 0 "1 input strategies/slot" "$B" attack "$D/override.mb"

# --- corrupt and leak --------------------------------------------------------
sed 's/threat { sessions Prover = 2, Verifier = 2; network active; }/threat { corrupt Prover; }/' "$SCH" \
  | grep -v "goal soundness" | grep -v "goal agreement" > "$D/corrupt.mb"
expect "a corrupted owner makes secrecy VACUOUS" 0 "secrecy Prover.x  VACUOUS" "$B" attack "$D/corrupt.mb"
sed 's/threat { sessions Prover = 2, Verifier = 2; network active; }/threat { leak Prover.x; }/' "$SCH" \
  | grep -v "goal soundness" | grep -v "goal agreement" > "$D/leak.mb"
sed 's/threat { leak Prover.x; }/threat { leak Prover.x after step respond; }/' "$D/leak.mb" > "$D/leakafter.mb"
expect "a leaked value is derivable" 1 "secrecy Prover.x  ATTACK" "$B" attack "$D/leak.mb"
expect "leak ... after step S ignores S (timing unmodelled)" 1 "secrecy Prover.x  ATTACK" "$B" attack "$D/leakafter.mb"

# --- threat and goal input errors are exit 2 ---------------------------------
sed 's/sessions Prover = 2, Verifier = 2/sessions Nobody = 2/' "$SCH" > "$D/badrole.mb"
expect "unknown role in threat -> exit 2" 2 "unknown role \`Nobody\`" "$B" attack "$D/badrole.mb"
sed 's/goal secrecy Prover.x;/goal secrecy Prover.zzz;/' "$SCH" > "$D/badvar.mb"
expect "goal on a value the role never holds -> exit 2" 2 "never holds a value named \`zzz\`" "$B" attack "$D/badvar.mb"
cat > "$D/noverify.mb" <<'EOF'
protocol T { group G = Ristretto255;
  role A { secret x = random(Scalar); let y = x + 1; }
  role B { knows A.y; }
  step s { A -> B: y; }
  goal agreement B accepts with A on { y };
}
EOF
expect "agreement without a verify block -> exit 2" 2 "has no \`verify B\` block" "$B" attack "$D/noverify.mb"
printf 'protocol BadStepRole { group G = Ristretto255; role A { let x = 1; } step s { A -> Ghost: x; } }\n' > "$D/badsteprole.mb"
expect "unknown role in a step -> exit 2" 2 "unknown role \`Ghost\`" "$B" attack "$D/badsteprole.mb"

# --- exit codes --------------------------------------------------------------
sed 's/Alice -> Bob: commitment;/reveal Alice -> Bob: commitment;/' \
  "$root/examples/bad_unblinded_hash.mb" > "$D/warnonly.mb"
expect "check: warnings only still exits 0" 0 "1 warning(s)" "$B" check "$D/warnonly.mb"
expect "check: an error exits 1" 1 "1 error(s)" "$B" check "$root/examples/bad_unblinded_hash.mb"

# --- unimplemented goals and the empty-goal case -----------------------------
cat > "$D/unsup.mb" <<'EOF'
protocol U { group G = Ristretto255;
  role A { secret x = random(Scalar); public X = x * G; }
  goal secrecy A.x;
  goal zero_knowledge A.x;
  goal never { true };
}
EOF
expect "zero_knowledge is UNSUPPORTED" 0 "zero_knowledge A.x  UNSUPPORTED" "$B" attack "$D/unsup.mb"
expect "never is UNSUPPORTED" 0 "never { .. }  UNSUPPORTED" "$B" attack "$D/unsup.mb"
expect "unsupported goals do not fail the exit code" 0 "secrecy A.x  HOLDS" "$B" attack "$D/unsup.mb"
printf 'protocol NG { group G = Ristretto255; role A { secret x = random(Scalar); public X = x * G; } }\n' > "$D/nogoal.mb"
expect "no goals is a note, not an error" 0 "no goals declared" "$B" attack "$D/nogoal.mb"

# --- strategy menu and --budget ----------------------------------------------
cat > "$D/menugoal.mb" <<'EOF'
protocol MenuGoal {
    group G = Ristretto255;
    role Alice { secret x = random(Scalar); public X = x * G; }
    role Bob { knows Alice.X; }
    step show { Alice { let R = x * G; } Alice -> Bob: R; }
    verify Bob { assert R == X; }
    goal agreement Bob accepts with Alice on { R };
}
EOF
cat > "$D/hashgoal.mb" <<'EOF'
protocol HashGoal {
    group G = Ristretto255;
    role Prover { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }
    step commit { Prover { nonce k = random(Scalar); let R = k * G; let t = hash("tag", R); } Prover -> Verifier: R, t; }
    verify Verifier { assert t == hash("tag", R); }
    goal agreement Verifier accepts with Prover on { R, t };
}
EOF
expect "exhaustive menu within budget reports HOLDS" 0 "agreement Bob accepts with Alice on {R}  HOLDS" "$B" attack "$D/menugoal.mb"
expect "exhaustive bounds say so" 0 "(exhaustive)" "$B" attack "$D/menugoal.mb"
expect "budget below total samples the menu: UNKNOWN, not HOLDS" 0 "agreement Bob accepts with Alice on {R}  UNKNOWN" "$B" attack "$D/menugoal.mb" --budget 1
expect "sampled bounds say so" 0 "1 configuration(s) (random sample)" "$B" attack "$D/menugoal.mb" --budget 1
expect "UNKNOWN does not fail the exit code" 0 "no attack found, but the search was sampled" "$B" attack "$D/menugoal.mb" --budget 1
expect "wire-computable hash tag agreement reports UNKNOWN" 0 "agreement Verifier accepts with Prover on {R, t}  UNKNOWN" "$B" attack "$D/hashgoal.mb"
expect "hash-tag coverage reason names the gap" 0 "hash over values computable from the wire" "$B" attack "$D/hashgoal.mb"
expect "sampled schnorr secrecy reports UNKNOWN" 1 "secrecy Prover.x  UNKNOWN" "$B" attack "$SCH" --budget 3
expect "sampled bounds say (random sample)" 1 "(random sample)" "$B" attack "$SCH" --budget 3
expect "exhaustive bounds say (exhaustive)" 1 "(exhaustive)" "$B" attack "$SCH"

# --- secrecy constant-delivery pass ------------------------------------------
expect "secrecy HOLDS bounds caption the constant-delivery pass" 1 "plus constant-delivery strategies for secrecy tried one slot at a time" "$B" attack "$SCH"
expect "--budget caps the constant-delivery pass (min(budget, 512))" 1 "the secrecy constant-delivery search hit its budget (3 deliveries)" "$B" attack "$SCH" --budget 3
cat > "$D/constresolve.mb" <<'EOF'
protocol ConstResolve { group G = Ristretto255;
  role Alice { secret a = random(Scalar); knows Bob.B; }
  role Bob { secret b = random(Scalar); public B = b * G; }
  step s1 { Bob { let c = random(Scalar); let a0 = random(Scalar); } Bob -> Alice: c, a0; }
  step s2 { Alice { let r = random(Scalar); let key = a * B; let C = key + r * (c * G - 2 * G); } reveal Alice -> Bob: C; }
  goal secrecy Alice.key;
}
EOF
expect "constant delivery leaks a secrecy goal" 1 "secrecy Alice.key  ATTACK" "$B" attack "$D/constresolve.mb"
expect "constant-delivery leak names the delivered constant" 1 "attacker delivered c' = 2" "$B" attack "$D/constresolve.mb"
expect "constant-delivery leak prints a derivation line" 1 "attacker derivation: c' = 2" "$B" attack "$D/constresolve.mb"
expect "constant-delivery trace labels the delivery DERIVED" 1 "<DERIVED c' = 2>" "$B" attack "$D/constresolve.mb"

# --- derivation search: best-effort, agreement only --------------------------
cat > "$D/forge.mb" <<'EOF'
protocol Forge {
    group G = Ristretto255;
    role Prover { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }
    step prove {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
            let s = k + 3 * x;
        }
        Prover -> Verifier: R, s;
    }
    verify Verifier { assert s * G == R + 5 * X; }
    goal agreement Verifier accepts with Prover on { R, s };
}
EOF
expect "derivation search finds an attack the menu cannot" 1 "agreement Verifier accepts with Prover on {R, s}  ATTACK" "$B" attack "$D/forge.mb"
expect "derivation attack prints its derivation" 1 "attacker derivation: R' = R - 2*Prover.X" "$B" attack "$D/forge.mb"
expect "derivation attack labels the delivery DERIVED in the trace" 1 "<DERIVED R' = R - 2*Prover.X>" "$B" attack "$D/forge.mb"
refute "derivation-only attack needs no menu option" "TAMPERED" "$B" attack "$D/forge.mb"
expect "--budget does not limit the derivation search" 1 "attacker derivation: R' = R + Prover.X" "$B" attack "$SCH" --budget 3
expect "menu ATTACK and derivation search merge in the summary" 1 "; a derivation search independently confirmed a forgery for the same goal:" "$B" attack "$SCH"
expect "merged attack keeps printing derivation lines" 1 "attacker derivation: R' = R + Prover.X" "$B" attack "$SCH"

cat > "$D/simpleok.mb" <<'EOF'
protocol CommitOnly {
    group G = Ristretto255;
    role P { secret x = random(Scalar); public X = x * G; }
    role V { knows P.X; }
    step s1 { P { let R = x * G; } P -> V: R; }
    verify V { assert R == X; }
    goal agreement V accepts with P on { R };
}
EOF
expect "in-fragment agreement HOLDS keeps the menu verdict" 0 "agreement V accepts with P on {R}  HOLDS" "$B" attack "$D/simpleok.mb"
expect "HOLDS bounds caption the best-effort derivation search" 0 "plus a best-effort (non-exhaustive) derivation search for linear acceptance conditions" "$B" attack "$D/simpleok.mb"
expect "a deriv-search budget cut is a note only" 0 "the best-effort derivation search for \`agreement V accepts with P on {R}\` hit a budget:" "$B" attack "$D/simpleok.mb"

# --- derivation search fragment: refusals are notes, verdict unchanged --------
expect "hash in the protocol: derivation search not applied" 0 "derivation search not applied for \`agreement Verifier accepts with Prover on {R, t}\`" "$B" attack "$D/hashgoal.mb"
expect "hash refusal names the reason" 0 "hash appears in a protocol expression" "$B" attack "$D/hashgoal.mb"
cat > "$D/passive2.mb" <<'EOF'
protocol PassiveSchnorr {
    group G = Ristretto255;
    role Prover { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }
    step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
    step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
    step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
    verify Verifier { assert s * G == R + c * X; }
    threat { network passive; }
    goal agreement Verifier accepts with Prover on { X, R, c, s };
}
EOF
expect "passive network: derivation search not applied" 0 "the network is passive" "$B" attack "$D/passive2.mb"
expect "passive: menu verdict stands" 0 "agreement Verifier accepts with Prover on {X, R, c, s}  HOLDS" "$B" attack "$D/passive2.mb"
cat > "$D/twogen.mb" <<'EOF'
protocol TwoGenFalseAttack {
    group G = Ristretto255;
    group H = Ristretto255;
    role Prover { secret x = random(Scalar); nonce r = random(Scalar); public C = x * G + r * H; }
    role Verifier { knows Prover.C; }
    step open { reveal Prover -> Verifier: x, r; }
    verify Verifier { assert C == x * G + r * H; }
    goal agreement Verifier accepts with Prover on { C, x, r };
}
EOF
expect "multiple generators: derivation search refused with a note" 0 "derivation search not applied for \`agreement Verifier accepts with Prover on {C, x, r}\`" "$B" attack "$D/twogen.mb"
expect "multiple generators: note says why" 0 "the protocol declares multiple generators (2); they are not distinguished by the single-basepoint symbolic model" "$B" attack "$D/twogen.mb"
expect "multiple generators: menu verdict stands and exits 0" 0 "agreement Verifier accepts with Prover on {C, x, r}  HOLDS" "$B" attack "$D/twogen.mb"

cat > "$D/leaknode.mb" <<'EOF'
protocol LeakNoDeriv {
    group G = Ristretto255;
    role Prover { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }
    step commit { Prover { nonce k = random(Scalar); let R = k * G; let s = k + x; } Prover -> Verifier: R, s; }
    verify Verifier { assert s * G == R + X; }
    threat { leak Prover.k; }
    goal agreement Verifier accepts with Prover on { R, s };
}
EOF
expect "leak: derivation search not applied" 1 "the threat model leaks a value" "$B" attack "$D/leaknode.mb"
expect "leak: menu ATTACK stands" 1 "agreement Verifier accepts with Prover on {R, s}  ATTACK" "$B" attack "$D/leaknode.mb"
cat > "$D/corruptnode.mb" <<'EOF'
protocol CorruptNoDeriv {
    group G = Ristretto255;
    role Third { secret z = random(Scalar); }
    role Prover { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }
    step commit { Prover { nonce k = random(Scalar); let R = k * G; let s = k + x; } Prover -> Verifier: R, s; }
    verify Verifier { assert s * G == R + X; }
    threat { corrupt Third; }
    goal agreement Verifier accepts with Prover on { R, s };
}
EOF
expect "corrupt: derivation search not applied" 1 "the threat model corrupts a role" "$B" attack "$D/corruptnode.mb"

# --- closure caps and the per-goal work budget --------------------------------
{
  printf 'protocol TwoGoalsProductCutDowngradesAgreement { group G = Ristretto255; role Params {'
  for i in $(seq 0 99); do printf ' public p%s = random(Scalar);' "$i"; done
  printf ' } role Prover { secret x = random(Scalar); public X = x * G; }'
  printf ' role Verifier { knows Prover.X; }'
  printf ' step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }'
  printf ' verify Verifier { assert m * G == X; }'
  printf ' goal secrecy Prover.x;'
  printf ' goal agreement Verifier accepts with Prover on { m }; }'
} > "$D/cut.mb"
expect "product-closure cut: secrecy goal is UNKNOWN, not HOLDS" 0 "secrecy Prover.x  UNKNOWN" "$B" attack "$D/cut.mb"
refute "product-closure cut never prints secrecy HOLDS" "secrecy Prover.x  HOLDS" "$B" attack "$D/cut.mb"
expect "cut verdict names the bound" 0 "no attack found, but the scalar product closure hit its budget (14 observed scalar rows, 400000 product terms, 500000 matrix cells, 100000000 work units per attack call shared across active goals)" "$B" attack "$D/cut.mb"
expect "cut note names the affected goal" 0 "the attacker's scalar product closure hit its budget (14 observed scalar rows, 400000 product terms, 500000 matrix cells, 100000000 work units per attack call shared across active goals); \`secrecy Prover.x\` is reported UNKNOWN rather than deciding the goal while its product closure is incomplete" "$B" attack "$D/cut.mb"
count_lines "one cut note per affected goal" 1 "note: the attacker's scalar product closure hit its budget" "$B" attack "$D/cut.mb"
expect "per-goal isolation: unrelated agreement goal stays HOLDS" 0 "agreement Verifier accepts with Prover on {m}  HOLDS" "$B" attack "$D/cut.mb"
expect "cut secrecy does not fail the exit code" 0 "protocol TwoGoalsProductCutDowngradesAgreement" "$B" attack "$D/cut.mb"

# --- soundness ---------------------------------------------------------------
cat > "$D/noaccept.mb" <<'EOF'
protocol NA {
    group G = Ristretto255;
    role Prover { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }
    step respond { Prover { nonce k = random(Scalar); let R = k * G; let s = k + x; } Prover -> Verifier: R, s; }
    verify Verifier { assert s * G == R; }
    goal soundness Verifier accepts => knows Prover.x;
}
EOF
expect "soundness is UNKNOWN when the honest run is not accepted" 0 "UNKNOWN" "$B" attack "$D/noaccept.mb"
expect "soundness declines when the second session is not accepted" 1 "soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript" "$B" attack "$SCH"

# --- runtime: phases, faults, verification scopes ----------------------------
expect "run passes a correct protocol" 0 "verify Verifier line" "$B" run "$SCH"
sed 's/threat { sessions Prover = 2, Verifier = 2; network active; }/threat { }/' "$SCH" > "$D/nothreat.mb"
expect "run ignores the threat model (one execution)" 0 "PASS" "$B" run "$D/nothreat.mb"
expect "--tamper corrupts the delivery and fails the check" 1 "FAIL" "$B" run "$SCH" --tamper s
expect "--tamper reports the value actually sent" 1 "TAMPERED, sent" "$B" run "$SCH" --tamper s
expect "--drop withholds the value and errors when it is read" 1 "is not available at runtime" "$B" run "$SCH" --drop s
expect "run refuses a protocol with static errors" 1 "refusing to run" "$B" run "$root/examples/bad_secret_leak.mb"
expect "--unchecked overrides the refusal" 0 "protocol BadSecretLeak" "$B" run "$root/examples/bad_secret_leak.mb" --unchecked

cat > "$D/stepassert.mb" <<'EOF'
protocol S { group G = Ristretto255;
  role A { secret x = random(Scalar); }
  role B { }
  step one { A { let y = x + 1; assert y == x; let z = y + 1; } A -> B: z; }
  step two { B { let w = z * 2; } B -> A: w; }
}
EOF
expect "a failed step assert is recorded and does not abort" 1 "one::A line" "$B" run "$D/stepassert.mb" --unchecked
expect "later steps still run after a failed assert" 1 "[two] B -> A send w" "$B" run "$D/stepassert.mb" --unchecked

cat > "$D/glob.mb" <<'EOF'
protocol G1 { group G = Ristretto255;
  role A { secret x = random(Scalar); let y = x * G; }
  step s { A -> A: y; }
  verify { assert A.y == A.y; }
}
EOF
cat > "$D/glob2.mb" <<'EOF'
protocol G1 { group G = Ristretto255;
  role A { secret x = random(Scalar); let y = x * G; }
  step s { A -> A: y; }
  verify { assert y == y; }
}
EOF
expect "role-less verify resolves Role.var" 0 "verify line" "$B" run "$D/glob.mb" --unchecked
expect "role-less verify rejects a bare name" 1 "is not available at runtime" "$B" run "$D/glob2.mb" --unchecked

# --- values and primitives ---------------------------------------------------
cat > "$D/int.mb" <<'EOF'
protocol I { group G = Ristretto255;
  role A { let p = 2 * G; let q = G + G; }
  verify A { assert p == q; }
}
EOF
expect "integer literals are Scalars" 0 "PASS" "$B" run "$D/int.mb"

cat > "$D/mixedeq.mb" <<'EOF'
protocol M { group G = Ristretto255;
  role A { let x = 1; let p = G; }
  verify A { assert x == p; }
}
EOF
expect "equality across types is an error, not false" 1 "cannot apply Eq" "$B" run "$D/mixedeq.mb" --unchecked

cat > "$D/inv0.mb" <<'EOF'
protocol V { role A { let z = inv(0); } }
EOF
expect "inv(0) is an error" 1 "inverse of zero" "$B" run "$D/inv0.mb" --unchecked

cat > "$D/curve.mb" <<'EOF'
protocol C { group G = P256; role A { } }
EOF
expect "the curve allowlist is enforced statically" 1 "unknown curve" "$B" run "$D/curve.mb"
expect "the runtime refuses a non-Ristretto255 group" 1 "only Ristretto255 is supported" "$B" run "$D/curve.mb" --unchecked

cat > "$D/alias.mb" <<'EOF'
protocol Alias { group G = Ristretto255; group H = Ristretto255;
  role A { let d = G - H; let z = 0 * G; }
  verify A { assert d != z; }
}
EOF
expect "every group declaration binds a distinct generator" 0 "PASS" "$B" run "$D/alias.mb"

cat > "$D/hashframe.mb" <<'EOF'
protocol H { role A {
    let x = hash("a", 1);
    let y = hash("a1", 1);
    let z = hash("a", 1, 1);
  }
  verify A { assert x != y; assert x != z; } }
EOF
expect "hash frames tag and argument boundaries" 0 "PASS" "$B" run "$D/hashframe.mb"
cat > "$D/hashstr.mb" <<'EOF'
protocol H { role A { let x = hash("a", "bc"); } }
EOF
expect "a String hash payload is a static error" 1 "payload arguments must be" "$B" run "$D/hashstr.mb"
cat > "$D/hashempty.mb" <<'EOF'
protocol H { role A { let x = hash("a"); } }
EOF
expect "hash needs at least one payload argument" 1 "at least one payload" "$B" run "$D/hashempty.mb"

cat > "$D/order.mb" <<'EOF'
protocol O { group G = Ristretto255;
  role V { knows P.X; let Y = X; }
  role P { secret x = random(Scalar); public X = x * G; }
  verify V { assert Y == X; }
}
EOF
expect "knows resolves across declaration order" 0 "PASS" "$B" run "$D/order.mb"

echo
if [ "$fails" -eq 0 ]; then echo "ALL CONFORMANCE CHECKS PASSED"; else echo "$fails CHECK(S) FAILED"; exit 1; fi
