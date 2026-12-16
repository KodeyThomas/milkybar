#!/bin/bash
# Spec conformance: replays the normative claims in SPEC.md -> Threat Model,
# Goals, Attack Semantics, Runtime Execution Model, Values and Primitives,
# and Commands and Exit Codes, against the built binary.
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

# --- exit codes ---------------------------------------------------------------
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

# --- search bounds -----------------------------------------------------------
expect "sampled search reports UNKNOWN, not HOLDS" 0 "UNKNOWN" "$B" attack "$SCH" --budget 3
expect "sampled search says so in the bounds" 0 "(random sample)" "$B" attack "$SCH" --budget 3
expect "exhaustive search says so in the bounds" 1 "(exhaustive)" "$B" attack "$SCH"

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
