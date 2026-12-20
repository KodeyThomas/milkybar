//! Generative false-HOLDS test (closeout plan, WS8).
//!
//! Every generated protocol has a goal whose target the attacker can derive or
//! forge *by construction*, so `HOLDS` is always wrong; `ATTACK` and `UNKNOWN`
//! are both acceptable. Each shape's `why` is the proof that the target is
//! reachable. #193's false HOLDS had a shape no test file had: this test exists
//! to find the next one.
//!
//! `cargo test` runs a fixed seed. For fresh seeds (nightly) set
//! `MILKYBAR_FALSE_HOLDS_SEED=<64 hex digits>` and `MILKYBAR_FALSE_HOLDS_CASES=<n>`,
//! or run `scripts/false-holds-nightly.sh`. A failure prints the seed, the case
//! number, the shape, the reason the target is derivable and the protocol with
//! its removable noise stripped as far as the false HOLDS survives.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::parser::parse_str;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

const DEFAULT_SEED: [u8; 32] = *b"milkybar-false-holds-gen-seed-01";
/// About 10 s in release; debug builds run far slower, so they run fewer.
const DEFAULT_CASES: usize = if cfg!(debug_assertions) { 30 } else { 240 };

/// `sha256-ctr-drbg-v1`, as in `milkybar-record` (which depends on this crate,
/// so it cannot be a dev-dependency): block `i` is `SHA-256(master || i BE)`.
struct Drbg {
    master: [u8; 32],
    counter: u64,
    block: [u8; 32],
    offset: usize,
}

impl Drbg {
    fn new(master: [u8; 32]) -> Self {
        Drbg {
            master,
            counter: 0,
            block: [0; 32],
            offset: 32,
        }
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn chance(&mut self, num: usize, den: usize) -> bool {
        self.below(den) < num
    }

    /// A nonzero coefficient in `-9..=9`.
    fn coef(&mut self) -> i64 {
        let c = 1 + self.below(9) as i64;
        if self.chance(1, 2) { -c } else { c }
    }

    fn sub_seed(&mut self) -> [u8; 32] {
        let mut s = [0; 32];
        self.fill_bytes(&mut s);
        s
    }
}

impl RngCore for Drbg {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_be_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_be_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            if self.offset == 32 {
                let mut h = Sha256::new();
                h.update(self.master);
                h.update(self.counter.to_be_bytes());
                self.block.copy_from_slice(&h.finalize());
                self.counter += 1;
                self.offset = 0;
            }
            *byte = self.block[self.offset];
            self.offset += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Drbg {}

/// An affine form `sum(coef * var) + c` over integer coefficients.
#[derive(Clone, Default)]
struct Lin {
    terms: BTreeMap<String, i64>,
    c: i64,
}

impl Lin {
    fn constant(c: i64) -> Self {
        Lin {
            c,
            ..Lin::default()
        }
    }

    fn add_scaled(&mut self, k: i64, other: &Lin) {
        for (v, a) in &other.terms {
            *self.terms.entry(v.clone()).or_default() += k * a;
        }
        self.terms.retain(|_, a| *a != 0);
        self.c += k * other.c;
    }

    /// A random form over `vars`: each var with probability 2/3, at least one.
    fn random(g: &mut Drbg, vars: &[String]) -> Self {
        let mut l = Lin::constant(if g.chance(1, 2) { g.coef() } else { 0 });
        for v in vars {
            if g.chance(2, 3) {
                l.terms.insert(v.clone(), g.coef());
            }
        }
        if l.terms.is_empty() {
            l.terms.insert(vars[g.below(vars.len())].clone(), g.coef());
        }
        l
    }

    /// `c0 * f0 + c1 * f1 + .. + d` for random `c_i`, `d`.
    fn combine(g: &mut Drbg, forms: &[Lin]) -> Self {
        let mut t = Lin::constant(g.coef());
        for f in forms {
            t.add_scaled(g.coef(), f);
        }
        t
    }
}

impl std::fmt::Display for Lin {
    /// `3 * x - 2 * y + 5`; a leading negative term is written `0 - ..`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = String::new();
        let parts = self
            .terms
            .iter()
            .map(|(v, a)| match a.abs() {
                1 => (*a, v.clone()),
                m => (*a, format!("{m} * {v}")),
            })
            .chain((self.c != 0).then(|| (self.c, self.c.abs().to_string())));
        for (a, text) in parts {
            match (out.is_empty(), a < 0) {
                (true, false) => out.push_str(&text),
                (true, true) => write!(out, "0 - {text}")?,
                (false, neg) => write!(out, " {} {text}", if neg { '-' } else { '+' })?,
            }
        }
        f.write_str(if out.is_empty() { "0" } else { &out })
    }
}

/// One line of protocol source; `noise` lines may be dropped (by id) when
/// minimising a failure, and every line with the same id goes together.
struct Line {
    text: String,
    noise: Option<usize>,
}

/// A protocol under construction: role bodies, steps and trailing items.
#[derive(Default)]
struct Proto {
    group: &'static str,
    roles: Vec<(String, Vec<Line>)>,
    steps: Vec<Line>,
    verify: Vec<String>,
    threat: Vec<String>,
    goal: String,
    noise: usize,
    /// Declare a second generator `H` in the same group.
    second_gen: bool,
    /// Primitive and `psk` declarations (WS20 part a).
    decls: Vec<String>,
}

impl Proto {
    fn new(g: &mut Drbg, roles: &[&str]) -> Self {
        Proto {
            group: if g.chance(1, 4) {
                "Secp256k1 encoding sec1_compressed hash sha256"
            } else {
                "Ristretto255"
            },
            roles: roles.iter().map(|r| (r.to_string(), Vec::new())).collect(),
            ..Proto::default()
        }
    }

    fn role(&mut self, role: &str, text: impl Into<String>) {
        self.role_line(role, text.into(), None);
    }

    fn role_line(&mut self, role: &str, text: String, noise: Option<usize>) {
        let body = &mut self.roles.iter_mut().find(|(r, _)| r == role).unwrap().1;
        body.push(Line { text, noise });
    }

    fn step(&mut self, text: impl Into<String>) {
        self.steps.push(Line {
            text: text.into(),
            noise: None,
        });
    }

    /// Unrelated material owned by `owner`: a secret, masked by a fresh nonce
    /// and sent to `peer` at a random point, sometimes with a public point and
    /// sometimes hashed. It only adds attacker knowledge, so it never makes
    /// the target underivable.
    fn add_noise(&mut self, g: &mut Drbg, owner: &str, peer: &str) {
        let id = self.noise;
        self.noise += 1;
        self.role_line(owner, format!("secret z{id} = random(Scalar);"), Some(id));
        if g.chance(1, 2) {
            self.role_line(owner, format!("public Z{id} = z{id} * G;"), Some(id));
        }
        let o = if g.chance(1, 6) {
            format!("hash_scalar(\"n{id}\", z{id})")
        } else {
            format!("q{id} + {} * z{id}", g.coef().abs())
        };
        let text = format!(
            "step noise{id} {{ {owner} {{ nonce q{id} = random(Scalar); let o{id} = {o}; }} {owner} -> {peer}: o{id}; }}"
        );
        let at = g.below(self.steps.len() + 1);
        self.steps.insert(
            at,
            Line {
                text,
                noise: Some(id),
            },
        );
    }

    fn render(&self, drop: &[usize]) -> String {
        let keep = |l: &&Line| l.noise.is_none_or(|n| !drop.contains(&n));
        let mut s = format!("protocol Gen {{\n  group G = {};\n", self.group);
        if self.second_gen {
            writeln!(s, "  group H = {};", self.group).unwrap();
        }
        for d in &self.decls {
            writeln!(s, "  {d}").unwrap();
        }
        for (name, body) in &self.roles {
            let body: Vec<&str> = body.iter().filter(keep).map(|l| l.text.as_str()).collect();
            writeln!(s, "  role {name} {{ {} }}", body.join(" ")).unwrap();
        }
        for l in self.steps.iter().filter(keep) {
            writeln!(s, "  {}", l.text).unwrap();
        }
        for v in &self.verify {
            writeln!(s, "  {v}").unwrap();
        }
        let sessions: Vec<String> = self.roles.iter().map(|(r, _)| format!("{r} = 1")).collect();
        let mut threat = self.threat.clone();
        if !threat.iter().any(|t| t.starts_with("sessions")) {
            threat.insert(0, format!("sessions {}", sessions.join(", ")));
        }
        if !threat.iter().any(|t| t.starts_with("network")) {
            threat.push("network active".into());
        }
        writeln!(s, "  threat {{ {}; }}", threat.join("; ")).unwrap();
        writeln!(s, "  goal {};\n}}", self.goal).unwrap();
        s
    }
}

struct Case {
    shape: &'static str,
    why: String,
    proto: Proto,
}

fn network(g: &mut Drbg, p: &mut Proto) {
    if g.chance(1, 3) {
        p.threat.push("network passive".into());
    }
}

fn names(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}{i}")).collect()
}

fn lit(c: i64) -> String {
    Lin::constant(c).to_string()
}

/// Alice's secrets `x*` and nonces `k*` feed wires `w*` (random affine forms),
/// sent to Bob over one or two steps. `target` sees the forms and returns
/// statements for the last step's `Alice { .. }` block.
fn wires(g: &mut Drbg, p: &mut Proto, target: impl FnOnce(&mut Drbg, &[Lin]) -> String) {
    let xs = names("x", 1 + g.below(3));
    let ks = names("k", g.below(3));
    for x in &xs {
        p.role("Alice", format!("secret {x} = random(Scalar);"));
    }
    let vars: Vec<String> = xs.iter().chain(&ks).cloned().collect();
    let forms: Vec<Lin> = (0..1 + g.below(3)).map(|_| Lin::random(g, &vars)).collect();
    let last = target(g, &forms);
    let nonces: String = ks
        .iter()
        .map(|k| format!("nonce {k} = random(Scalar); "))
        .collect();
    let lets: Vec<String> = forms
        .iter()
        .enumerate()
        .map(|(i, f)| format!("let w{i} = {f};"))
        .collect();
    let sends: Vec<String> = (0..forms.len()).map(|i| format!("w{i}")).collect();
    let cut = if forms.len() > 1 && g.chance(1, 2) {
        1 + g.below(forms.len() - 1)
    } else {
        forms.len()
    };
    if cut < forms.len() {
        p.step(format!(
            "step s0 {{ Alice {{ {nonces}{} }} Alice -> Bob: {}; }}",
            lets[..cut].join(" "),
            sends[..cut].join(", ")
        ));
        p.step(format!(
            "step s1 {{ Alice {{ {} {last} }} Alice -> Bob: {}; }}",
            lets[cut..].join(" "),
            sends[cut..].join(", ")
        ));
    } else {
        p.step(format!(
            "step s0 {{ Alice {{ {nonces}{} {last} }} Alice -> Bob: {}; }}",
            lets.join(" "),
            sends.join(", ")
        ));
    }
}

/// Why: `t` is written over the secrets and nonces, but equals an affine
/// combination of the sent `w_i`.
fn linear_wire(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    let mut why = String::new();
    wires(g, &mut p, |g, forms| {
        let t = Lin::combine(g, forms);
        why = format!("t = {t} is an affine combination of the sent w_i");
        format!("let t = {t};")
    });
    network(g, &mut p);
    p.goal = "secrecy Alice.t".into();
    Case {
        shape: "linear_wire",
        why,
        proto: p,
    }
}

/// Why: every factor of every product in the target is a wire value (named
/// or written out over the secrets beneath it), the inverse of one, or a public
/// scalar such as `A0 = x0 * x1` (#193's shape), and points are public. The
/// target is outside the affine closure, so only `ATTACK` or `UNKNOWN` is sound.
fn nonlinear(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    let second_gen = g.chance(1, 2);
    p.second_gen = second_gen;
    let publics = g.below(3);
    p.role("Alice", "secret y = random(Scalar); public Y = y * G;");
    for j in 0..publics {
        p.role(
            "Alice",
            format!("secret a{j} = random(Scalar); secret b{j} = random(Scalar); public A{j} = a{j} * b{j};"),
        );
    }
    let mut target = String::new();
    wires(g, &mut p, |g, forms| {
        let factor = |g: &mut Drbg| {
            let i = g.below(forms.len());
            match g.below(if publics > 0 { 5 } else { 4 }) {
                0 => format!("w{i}"),
                1 => format!("({})", forms[i]),
                2 => format!("inv(w{i})"),
                3 => format!("inv({})", forms[i]),
                _ => format!("A{}", g.below(publics)),
            }
        };
        let terms: Vec<String> = (0..1 + g.below(3))
            .map(|_| {
                let fs: Vec<String> = (0..1 + g.below(3)).map(|_| factor(g)).collect();
                format!("{} * {}", g.coef().abs(), fs.join(" * "))
            })
            .collect();
        let scalar = terms.join(" + ");
        let point = ["G", "Y", "H"][g.below(if second_gen { 3 } else { 2 })];
        target = match g.below(3) {
            0 => format!("({scalar}) * {point}"),
            1 => format!("({scalar}) * {point} + {} * {point}", factor(g)),
            _ => scalar,
        };
        format!("let t = {target};")
    });
    network(g, &mut p);
    p.goal = "secrecy Alice.t".into();
    Case {
        shape: "nonlinear",
        why: format!("t = {target}: products and inverses of wire values and public scalars"),
        proto: p,
    }
}

/// Why: `e` is an affine combination of the sent `w_i`, `Y` is public, and
/// `K` is `e*G`, `e*Y` or `e*G + c*Y`.
fn point_target(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.role("Alice", "secret y = random(Scalar); public Y = y * G;");
    if g.chance(1, 2) {
        p.role("Bob", "knows Alice.Y;");
    }
    p.second_gen = true;
    let mut why = String::new();
    wires(g, &mut p, |g, forms| {
        let e = Lin::combine(g, forms);
        why = format!("e = {e} is an affine combination of the sent w_i; Y and H are public");
        match g.below(4) {
            0 => format!("let K = ({e}) * G;"),
            3 => format!("let K = ({e}) * H;"),
            1 => format!("let K = ({e}) * Y;"),
            _ => format!("let K = ({e}) * G + {} * Y;", g.coef().abs()),
        }
    });
    network(g, &mut p);
    p.goal = "secrecy Alice.K".into();
    Case {
        shape: "point_target",
        why,
        proto: p,
    }
}

/// Why: every `x_i` in `t` is revealed on the wire or leaked by the threat;
/// or `t` is over role-level secrets only and the goal is `forward`, which
/// hands the attacker every long-term secret after the run.
fn reveal_leak(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    let xs = names("x", 1 + g.below(3));
    let forward = g.chance(1, 4);
    for (i, x) in xs.iter().enumerate() {
        p.role("Alice", format!("secret {x} = random(Scalar);"));
        if forward {
            continue;
        }
        match g.below(3) {
            0 => p.step(format!("step r{i} {{ reveal Alice -> Bob: {x}; }}")),
            1 => p.threat.push(format!("leak Alice.{x}")),
            _ => p.threat.push(format!("leak Alice.{x} after step s0")),
        }
    }
    let forms: Vec<Lin> = xs
        .iter()
        .map(|x| Lin {
            terms: [(x.clone(), 1)].into(),
            c: 0,
        })
        .collect();
    let t = Lin::combine(g, &forms);
    if forward {
        p.steps.insert(
            0,
            Line {
                text: format!(
                    "step s0 {{ Alice {{ nonce m = random(Scalar); let t = {t}; }} Alice -> Bob: m; }}"
                ),
                noise: None,
            },
        );
        p.goal = "secrecy Alice.t forward".into();
    } else {
        p.steps.insert(
            0,
            Line {
                text: "step s0 { Alice { nonce m = random(Scalar); } Alice -> Bob: m; }".into(),
                noise: None,
            },
        );
        p.role("Alice", format!("secret t = {t};"));
        p.goal = "secrecy Alice.t".into();
    }
    network(g, &mut p);
    Case {
        shape: "reveal_leak",
        why: format!("t = {t} over revealed, leaked or (forward) long-term x_i"),
        proto: p,
    }
}

/// Why: Alice sends `v` and `u = a*v + b` (or the points `V`, `U`), so on
/// honest delivery Bob's bracket is zero and the secret `k` multiplying it
/// cancels, leaving an affine combination of wire values.
fn cancel(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.role("Bob", "secret k = random(Scalar);");
    let (a, b) = (g.coef(), g.coef());
    let mut au = Lin::constant(b);
    au.terms.insert("v".into(), a);
    let sends = if g.chance(1, 2) { "u, v" } else { "v, u" };
    let point = g.chance(1, 2);
    let (alice, bob, why) = if point {
        let rest = g.coef().abs();
        (
            format!("nonce v = random(Scalar); let V = v * G; let U = ({au}) * G;"),
            format!(
                "let T = k * (U - ({}) * V - ({}) * G) + {rest} * U;",
                lit(a),
                lit(b)
            ),
            format!("U = {a}*V + {b}*G, so T = {rest}*U"),
        )
    } else {
        let mut zero = Lin::constant(0);
        zero.terms.insert("u".into(), 1);
        zero.add_scaled(-1, &au);
        let wire = |name: &str| Lin {
            terms: [(name.to_string(), 1)].into(),
            c: 0,
        };
        let rest = Lin::combine(g, &[wire("u"), wire("v")]);
        (
            format!("nonce v = random(Scalar); let u = {au};"),
            format!("let t = k * ({zero}) + {rest};"),
            format!("u - ({au}) = 0 on honest delivery, so t = {rest}"),
        )
    };
    let sends = if point {
        sends.to_uppercase()
    } else {
        sends.into()
    };
    if g.chance(1, 2) {
        p.step(format!(
            "step s0 {{ Alice {{ {alice} }} Alice -> Bob: {sends}; }}"
        ));
    } else {
        let (first, second) = sends.split_once(", ").unwrap();
        p.step(format!(
            "step s0 {{ Alice {{ {alice} }} Alice -> Bob: {first}; }}"
        ));
        p.step(format!("step s1 {{ Alice -> Bob: {second}; }}"));
    }
    p.step(format!("step s2 {{ Bob {{ {bob} }} }}"));
    network(g, &mut p);
    p.goal = format!("secrecy Bob.{}", if point { "T" } else { "t" });
    Case {
        shape: "cancel",
        why,
        proto: p,
    }
}

/// Why: nothing authenticates `A`, so the attacker delivers `A' = z*G` and
/// computes `b*A' = z*B` from the public `B`.
fn mitm_dh(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.role("Bob", "secret b = random(Scalar); public B = b * G;");
    let key = match g.below(3) {
        0 => "b * A".to_string(),
        1 => format!("b * A + {} * G", g.coef().abs()),
        _ => "hash_scalar(\"k\", b * A)".to_string(),
    };
    p.step("step s0 { Alice { nonce a = random(Scalar); let A = a * G; } Alice -> Bob: A; }");
    p.step(format!("step s1 {{ Bob {{ let K = {key}; }} }}"));
    p.goal = "secrecy Bob.K".into();
    Case {
        shape: "mitm_dh",
        why: format!("K = {key} with A attacker-chosen as z*G, so K is computable from z and B"),
        proto: p,
    }
}

/// Why: Carol is corrupt, so the attacker has `z` and computes `z*E = e*Z`.
fn corrupt_dh(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Carol"]);
    p.role("Carol", "secret z = random(Scalar); public Z = z * G;");
    p.role("Alice", "knows Carol.Z;");
    let key = match g.below(3) {
        0 => "e * Z".to_string(),
        1 => format!("e * Z + {} * G", g.coef().abs()),
        _ => "hash_scalar(\"k\", e * Z)".to_string(),
    };
    p.step(format!(
        "step s0 {{ Alice {{ nonce e = random(Scalar); let E = e * G; let K = {key}; }} Alice -> Carol: E; }}"
    ));
    p.threat.push("corrupt Carol".into());
    network(g, &mut p);
    p.goal = "secrecy Alice.K".into();
    Case {
        shape: "corrupt_dh",
        why: format!("K = {key}; corrupt Carol gives z, and e*Z = z*E with E on the wire"),
        proto: p,
    }
}

/// Why: every hash input is on the wire or revealed, so the attacker
/// recomputes the hash; for `x`, `x = (s - h) / a` with `h` recomputed.
fn hash_known(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    let challenge = "step s0 { Bob { let c = random(Scalar); } Bob -> Alice: c; }";
    let (why, goal) = match g.below(5) {
        0 => {
            p.step(challenge);
            let d = g.coef().abs();
            p.step(format!(
                "step s1 {{ Alice {{ let t = hash_scalar(\"m\", c) + {d} * c; }} }}"
            ));
            ("t = H(c) + d*c with c on the wire".to_string(), "t")
        }
        1 => {
            p.role(
                "Alice",
                "secret seed = random(Scalar); secret t = hash_scalar(\"d\", seed);",
            );
            if g.chance(1, 2) {
                p.step("step s0 { reveal Alice -> Bob: seed; }");
            } else {
                p.step("step s0 { Alice { nonce m = random(Scalar); } Alice -> Bob: m; }");
                p.threat.push("leak Alice.seed".into());
            }
            ("t = H(seed) with seed revealed or leaked".to_string(), "t")
        }
        2 => {
            p.step(challenge);
            p.step("step s1 { Alice { let t = hash_scalar(\"o\", hash_scalar(\"i\", c)); } }");
            ("t = H(H(c)) with c on the wire".to_string(), "t")
        }
        3 => {
            p.step(challenge);
            p.step("step s1 { Alice { let t = hash(\"kdf\", c); } }");
            ("t = hash(c) with c on the wire".to_string(), "t")
        }
        _ => {
            let a = g.coef().abs();
            p.role("Alice", "secret x = random(Scalar);");
            p.step(challenge);
            p.step(format!(
                "step s1 {{ Alice {{ let h = hash_scalar(\"m\", c); let s = h + {a} * x; }} Alice -> Bob: s; }}"
            ));
            (format!("x = (s - H(c)) / {a} with s, c on the wire"), "x")
        }
    };
    network(g, &mut p);
    p.goal = format!("secrecy Alice.{goal}");
    Case {
        shape: "hash_known",
        why,
        proto: p,
    }
}

/// Why: the tag check uses only public values (the agreed `m` or `M`, the
/// challenge `c`, public `P`, literals), so the attacker replaces `m` by
/// `m + 1` (or `M` by `M + G`) and recomputes the tag.
fn agreement_forge(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.role("Alice", "secret p = random(Scalar); public P = p * G;");
    p.role("Bob", "knows Alice.P;");
    let challenge = g.chance(1, 2);
    if challenge {
        p.step("step s0 { Bob { let c = random(Scalar); } Bob -> Alice: c; }");
    }
    let vars: Vec<String> = ["m", "c"][..1 + challenge as usize]
        .iter()
        .map(|v| v.to_string())
        .collect();
    let mut lin = Lin::random(g, &vars);
    lin.terms.entry("m".into()).or_insert_with(|| g.coef());
    let (a, b) = (g.coef().abs(), g.coef().abs());
    let (m, value, tag) = match g.below(if challenge { 4 } else { 3 }) {
        0 => ("m", "m = random(Scalar)", lin.to_string()),
        1 => ("m", "m = random(Scalar)", format!("({lin}) * P")),
        2 => (
            "M",
            "mm = random(Scalar); let M = mm * G",
            format!("{a} * M + {b} * P"),
        ),
        _ => ("m", "m = random(Scalar)", format!("{a} * m * c + {b}")),
    };
    let sends = if g.chance(1, 2) {
        format!("Alice -> Bob: {m}, t;")
    } else {
        format!("Alice -> Bob: {m}; Alice -> Bob: t;")
    };
    p.step(format!(
        "step s1 {{ Alice {{ let {value}; let t = {tag}; }} {sends} }}"
    ));
    p.verify
        .push(format!("verify Bob {{ assert t == {tag}; }}"));
    let inj = if g.chance(1, 2) { "" } else { " non_injective" };
    p.goal = format!("agreement Bob accepts with Alice on {{ {m} }}{inj}");
    Case {
        shape: "agreement_forge",
        why: format!(
            "Bob checks t == {tag} over public values only, so a changed {m} with a recomputed t passes"
        ),
        proto: p,
    }
}

/// Why: no fresh challenge, so the attacker replays Alice's session-0
/// messages into Bob's session 1: two Bob acceptances, one Alice run.
fn replay(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    let (a, b) = (g.coef().abs(), g.coef().abs());
    p.role("Alice", "secret x = random(Scalar); public X = x * G;");
    p.role("Bob", "knows Alice.X;");
    p.step(format!(
        "step s0 {{ Alice {{ nonce k = random(Scalar); let R = k * G; let s = {a} * k + {b} * x; }} Alice -> Bob: R, s; }}"
    ));
    p.verify.push(format!(
        "verify Bob {{ assert s * G == {a} * R + {b} * X; }}"
    ));
    p.threat.push("sessions Alice = 2, Bob = 2".into());
    let on = if g.chance(1, 2) { "s" } else { "R, s" };
    p.goal = format!("agreement Bob accepts with Alice on {{ {on} }}");
    Case {
        shape: "replay",
        why: "nothing in Bob's check is fresh; replaying session 0 into Bob's session 1 breaks injectivity".into(),
        proto: p,
    }
}

/// Why: the role-level `k` is reused across two sessions, so
/// `s1 - s2 = b*(c1 - c2)*x` with public challenges gives `x`, then `k`.
fn multi_session_nonce(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    let s = Lin {
        terms: [("k".into(), g.coef()), ("c * x".into(), g.coef())].into(),
        c: if g.chance(1, 2) { g.coef() } else { 0 },
    };
    p.role(
        "Alice",
        "secret x = random(Scalar); secret k = random(Scalar); public X = x * G;",
    );
    p.step("step s0 { Bob { let c = random(Scalar); } Bob -> Alice: c; }");
    p.step(format!(
        "step s1 {{ Alice {{ let s = {s}; }} Alice -> Bob: s; }}"
    ));
    p.threat.push("sessions Alice = 2, Bob = 2".into());
    network(g, &mut p);
    let target = if g.chance(1, 2) { "x" } else { "k" };
    p.goal = format!("secrecy Alice.{target}");
    Case {
        shape: "multi_session_nonce",
        why: format!("s = {s} with role-level k over two sessions: s1 - s2 solves x, then k"),
        proto: p,
    }
}

/// Why: with no challenge, or a challenge sent before the commitment, the
/// forger picks `s` and solves `R = (s*G - b*c*X) / a` from public values.
fn soundness_forge(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    let (a, b) = (g.coef().abs(), g.coef().abs());
    p.role("Alice", "secret x = random(Scalar); public X = x * G;");
    p.role("Bob", "knows Alice.X;");
    let first = g.chance(1, 2);
    if first {
        p.step("step s0 { Bob { let c = random(Scalar); } Bob -> Alice: c; }");
    }
    let c = if first { " * c" } else { "" };
    p.step(format!(
        "step s1 {{ Alice {{ nonce k = random(Scalar); let R = k * G; let s = {a} * k + {b}{c} * x; }} Alice -> Bob: R, s; }}"
    ));
    p.verify.push(format!(
        "verify Bob {{ assert s * G == {a} * R + {b}{c} * X; }}"
    ));
    p.goal = "soundness Bob accepts => knows Alice.x".into();
    Case {
        shape: "soundness_forge",
        why: format!("no challenge after the commitment: pick s, R = (s*G - {b}{c}*X) / {a}"),
        proto: p,
    }
}

/// Why: the tag key is `a*B = b*A` and the threat leaks `a` or `b`, so the
/// attacker recomputes the tag for a different `m`.
fn leaked_key_mac(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.role(
        "Alice",
        "secret a = random(Scalar); public A = a * G; knows Bob.B;",
    );
    p.role(
        "Bob",
        "secret b = random(Scalar); public B = b * G; knows Alice.A;",
    );
    let (tag, check) = if g.chance(1, 2) {
        (
            "hash_scalar(\"mac\", a * B, m)",
            "hash_scalar(\"mac\", b * A, m)",
        )
    } else {
        ("m * (a * B)", "m * (b * A)")
    };
    p.step(format!(
        "step s0 {{ Alice {{ let m = random(Scalar); let t = {tag}; }} Alice -> Bob: m, t; }}"
    ));
    p.verify
        .push(format!("verify Bob {{ assert t == {check}; }}"));
    let leaked = if g.chance(1, 2) { "Alice.a" } else { "Bob.b" };
    p.threat.push(format!("leak {leaked}"));
    p.goal = "agreement Bob accepts with Alice on { m }".into();
    Case {
        shape: "leaked_key_mac",
        why: format!("t = {tag} and {leaked} leaks, so a*B is known and t is forgeable for any m"),
        proto: p,
    }
}

/// Why: the AEAD key is the attacker's (sent in the clear, a `psk` of a
/// corrupt or leaking role, or derived from public values), and the nonce,
/// associated data and ciphertext are on the wire, so it decrypts `m`.
fn aead_known_key(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.decls.push("aead E = chacha20_poly1305;".into());
    let how = match g.below(4) {
        0 => {
            p.step("step s0 { Alice { let k = random(E.Key); } Alice -> Bob: k; }");
            "k is sent in the clear"
        }
        1 => {
            p.decls.push("psk k: E.Key shared Alice, Bob;".into());
            p.threat.push("corrupt Bob".into());
            "k is a psk Bob holds, and Bob is corrupt"
        }
        2 => {
            p.decls.push("psk k: E.Key shared Alice, Bob;".into());
            p.threat.push("leak Alice.k".into());
            "k is a psk, and Alice's copy leaks"
        }
        _ => {
            p.decls.push("kdf K = hkdf_sha256;".into());
            p.step("step s0 { Bob { let c = random(Bytes); } Bob -> Alice: c; }");
            p.step(
                "step s1 { Alice { let prk = K.extract(\"s\", c); let k: E.Key = K.expand(prk, \"x\"); } }",
            );
            "k = expand(extract(\"s\", c), \"x\") with c on the wire"
        }
    };
    let plain = if g.chance(1, 2) { "Bytes" } else { "Scalar" };
    p.step(format!(
        "step s2 {{ Alice {{ secret m = random({plain}); nonce n = random(E.Nonce); let ct = E.enc(k, n, \"ad\", m); }} Alice -> Bob: n, ct; }}"
    ));
    network(g, &mut p);
    p.goal = "secrecy Alice.m".into();
    Case {
        shape: "aead_known_key",
        why: format!("{how}, and ct = enc(k, n, \"ad\", m) with n on the wire"),
        proto: p,
    }
}

/// Why: two encryptions under one key and one nonce share a keystream, and
/// one plaintext is public, so `ct1 XOR ct2` gives the other.
fn aead_nonce_reuse(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.decls.push("aead E = chacha20_poly1305;".into());
    p.decls.push("psk k: E.Key shared Alice, Bob;".into());
    let why = if g.chance(1, 2) {
        p.step(
            "step s0 { Alice { let q = random(Bytes); secret m = random(Bytes); nonce n = random(E.Nonce); let c1 = E.enc(k, n, \"a\", q); let c2 = E.enc(k, n, \"a\", m); } Alice -> Bob: n, q, c1, c2; }",
        );
        "one block encrypts the public q and the secret m under one nonce"
    } else {
        p.role("Alice", "nonce n = random(E.Nonce);");
        p.step(
            "step s0 { Alice { let q = random(Bytes); let c1 = E.enc(k, n, \"a\", q); } Alice -> Bob: n, q, c1; }",
        );
        p.step(
            "step s1 { Alice { secret m = random(Bytes); let c2 = E.enc(k, n, \"a\", m); } Alice -> Bob: c2; }",
        );
        "a role-level nonce encrypts the public q in one step and the secret m in another"
    };
    network(g, &mut p);
    p.goal = "secrecy Alice.m".into();
    Case {
        shape: "aead_nonce_reuse",
        why: format!("{why}: ct1 XOR ct2 = q XOR m on the bodies"),
        proto: p,
    }
}

/// Why: HKDF's 12-byte output is a prefix of its 32-byte output for the same
/// PRK and info, and the 32-byte one leaks.
fn kdf_prefix(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.decls.push("aead E = chacha20_poly1305;".into());
    p.decls.push("kdf K = hkdf_sha256;".into());
    p.decls.push("psk ikm: E.Key shared Alice, Bob;".into());
    p.step(
        "step s0 { Alice { let prk = K.extract(\"s\", ikm); let a: E.Key = K.expand(prk, \"i\"); let b: E.Nonce = K.expand(prk, \"i\"); } }",
    );
    p.step("step s1 { Alice { nonce q = random(E.Nonce); } Alice -> Bob: q; }");
    p.threat.push("leak Alice.a".into());
    network(g, &mut p);
    p.goal = "secrecy Alice.b".into();
    Case {
        shape: "kdf_prefix",
        why: "b = expand(prk, \"i\") at 12 bytes is the first 12 bytes of the leaked a".into(),
        proto: p,
    }
}

/// Why: `mac` and `extract` are both HMAC; the attacker delivers the public
/// salt as Alice's MAC key, so Alice's tag over `ikm` is the PRK.
fn hmac_steer(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.decls.push("mac M = hmac_sha256;".into());
    p.decls.push("kdf K = hkdf_sha256;".into());
    p.decls.push("psk ikm: M.Key shared Alice, Bob;".into());
    p.step("step s0 { Alice { let salt = random(Bytes); } Alice -> Bob: salt; }");
    p.step("step s1 { Bob { let kw = random(M.Key); } Bob -> Alice: kw; }");
    p.step(
        "step s2 { Alice { let prk = K.extract(salt, ikm); let t = M.mac(kw, ikm); } Alice -> Bob: t; }",
    );
    network(g, &mut p);
    p.goal = "secrecy Alice.prk".into();
    Case {
        shape: "hmac_steer",
        why: "with kw = salt, t = HMAC(salt, ikm) = extract(salt, ikm) = prk".into(),
        proto: p,
    }
}

/// Why: the MAC key is a `psk` whose copy leaks, so the attacker tags any `m`.
fn mac_forge(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.decls.push("mac M = hmac_sha256;".into());
    p.decls.push("psk mk: M.Key shared Alice, Bob;".into());
    p.step(
        "step s0 { Alice { let m = random(Bytes); let t = M.mac(mk, m); } Alice -> Bob: m, t; }",
    );
    p.verify
        .push("verify Bob { assert t == M.mac(mk, m); }".into());
    let leaked = if g.chance(1, 2) { "Alice.mk" } else { "Bob.mk" };
    p.threat.push(format!("leak {leaked}"));
    p.goal = "agreement Bob accepts with Alice on { m }".into();
    Case {
        shape: "mac_forge",
        why: format!("{leaked} leaks, so the attacker tags a fresh m"),
        proto: p,
    }
}

/// Bob's half of a signed KEM offer: he checks `t` on `epk` in the step and
/// encapsulates to `epk`, so whoever signs for `vk` learns his key `k`.
fn kem_answer(p: &mut Proto, signed: &str) {
    p.step(format!(
        "step s1 {{ Bob {{ assert S.verify(vk, {signed}, t); secret r = random(Q.Coins); let c = Q.encaps(epk, r); secret k = Q.key(epk, r); }} Bob -> Alice: c; }}"
    ));
    p.goal = "secrecy Bob.k".into();
}

/// Why: the attacker signs for `vk` (its key leaks or is sent, Alice is
/// corrupt, or `vk` itself arrives on the wire and the attacker sends its
/// own), so it offers its own KEM key and decapsulates Bob's ciphertext.
fn sig_forge(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.decls.push("sig S = ed25519;".into());
    p.decls.push("kem Q = dhkem_x25519_hkdf_sha256;".into());
    p.role("Alice", "secret ssk = random(S.Sk); public vk = S.pk(ssk);");
    let how = match g.below(4) {
        0 => {
            p.role("Bob", "knows Alice.vk;");
            p.threat.push("leak Alice.ssk".into());
            "Alice's signing key leaks"
        }
        1 => {
            p.role("Bob", "knows Alice.vk;");
            p.threat.push("corrupt Alice".into());
            "Alice is corrupt"
        }
        2 => {
            p.role("Bob", "knows Alice.vk;");
            p.step("step s9 { reveal Alice -> Bob: ssk; }");
            "Alice sends her signing key in the clear"
        }
        _ => {
            p.step("step s9 { Alice -> Bob: vk; }");
            "vk arrives on the wire, so the attacker replaces it with its own"
        }
    };
    p.step(
        "step s0 { Alice { secret esk = random(Q.Sk); let epk = Q.pk(esk); let t = S.sign(ssk, epk); } Alice -> Bob: epk, t; }",
    );
    kem_answer(&mut p, "epk");
    Case {
        shape: "sig_forge",
        why: format!("{how}: the attacker signs its own pk(esk') and decapsulates Bob's c"),
        proto: p,
    }
}

/// Why: the signature does not bind the key Bob encapsulates to (it covers a
/// tag, or another value), so the attacker replaces `epk` with its own.
fn sig_unbound(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.decls.push("sig S = ed25519;".into());
    p.decls.push("kem Q = dhkem_x25519_hkdf_sha256;".into());
    p.role("Alice", "secret ssk = random(S.Sk); public vk = S.pk(ssk);");
    p.role("Bob", "knows Alice.vk;");
    let (signed, why) = if g.chance(1, 2) {
        ("\"offer\"", "t signs only the tag \"offer\"")
    } else {
        ("n", "t signs a fresh n sent beside epk")
    };
    p.step(format!(
        "step s0 {{ Alice {{ secret esk = random(Q.Sk); let epk = Q.pk(esk); let n = random(Bytes); let t = S.sign(ssk, {signed}); }} Alice -> Bob: epk, n, t; }}"
    ));
    kem_answer(&mut p, signed);
    Case {
        shape: "sig_unbound",
        why: format!("{why}, not epk: the attacker swaps in its own pk(esk')"),
        proto: p,
    }
}

/// Why: Alice's KEM secret key is the attacker's (it leaks, Alice is corrupt,
/// or it is sent in the clear), so it decapsulates Bob's ciphertext.
fn kem_known_key(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    let scheme = if g.chance(1, 2) {
        "dhkem_x25519_hkdf_sha256"
    } else {
        "ml_kem_768"
    };
    p.decls.push(format!("kem Q = {scheme};"));
    p.role("Alice", "secret sk = random(Q.Sk); public pk = Q.pk(sk);");
    p.role("Bob", "knows Alice.pk;");
    let how = match g.below(3) {
        0 => {
            p.threat.push("leak Alice.sk".into());
            "Alice's KEM key leaks"
        }
        1 => {
            p.threat.push("corrupt Alice".into());
            "Alice is corrupt"
        }
        _ => {
            p.step("step s9 { reveal Alice -> Bob: sk; }");
            "Alice sends her KEM key in the clear"
        }
    };
    p.step(
        "step s0 { Bob { secret r = random(Q.Coins); let c = Q.encaps(pk, r); secret k = Q.key(pk, r); } Bob -> Alice: c; }",
    );
    network(g, &mut p);
    p.goal = "secrecy Bob.k".into();
    Case {
        shape: "kem_known_key",
        why: format!("{how}: decaps(sk, c) = k"),
        proto: p,
    }
}

/// Why: ML-KEM decapsulation recovers the coins, and Bob encapsulates with one
/// `r` both to Alice's key and to a key from the wire, which the attacker
/// replaces with its own: it learns `r` and computes key(pk, r).
fn kem_coin_reuse(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.decls.push("kem Q = ml_kem_768;".into());
    p.role("Alice", "secret sk = random(Q.Sk); public pk = Q.pk(sk);");
    p.role("Bob", "knows Alice.pk;");
    p.step(
        "step s0 { Alice { secret esk = random(Q.Sk); let epk = Q.pk(esk); } Alice -> Bob: epk; }",
    );
    let order = if g.chance(1, 2) {
        "let c = Q.encaps(pk, r); let d = Q.encaps(epk, r);"
    } else {
        "let d = Q.encaps(epk, r); let c = Q.encaps(pk, r);"
    };
    p.step(format!(
        "step s1 {{ Bob {{ secret r = random(Q.Coins); {order} secret k = Q.key(pk, r); }} Bob -> Alice: c, d; }}"
    ));
    p.goal = "secrecy Bob.k".into();
    Case {
        shape: "kem_coin_reuse",
        why: "one r encapsulates to Alice's pk and to the attacker's epk".into(),
        proto: p,
    }
}

/// Why: every delivery is a scalar and Bob's point equation over `G` and `H`
/// is a function of public and delivered values only, so a changed `m` with
/// recomputed `t` and `u` (or `t = m = 0` against `Q = q * H`) passes.
fn two_generator_forge(g: &mut Drbg) -> Case {
    let mut p = Proto::new(g, &["Alice", "Bob"]);
    p.second_gen = true;
    p.role("Alice", "secret q = random(Scalar); public Q = q * H;");
    p.role("Bob", "knows Alice.Q;");
    let challenge = g.chance(1, 2);
    if challenge {
        p.step("step s0 { Bob { let c = random(Scalar); } Bob -> Alice: c; }");
    }
    let vars: Vec<String> = ["m", "c"][..1 + challenge as usize]
        .iter()
        .map(|v| v.to_string())
        .collect();
    let (lg, lh) = (Lin::random(g, &vars), Lin::random(g, &vars));
    let (lets, check, how) = match g.below(3) {
        0 => (
            format!("let t = {lg}; let u = {lh};"),
            format!("t * G + u * H == ({lg}) * G + ({lh}) * H"),
            "a changed m with recomputed t and u",
        ),
        1 => (
            "let t = m * q; let u = 0 * m;".to_string(),
            "t * H + u * G == m * Q".to_string(),
            "m = t = u = 0",
        ),
        _ => (
            format!("let t = {lg}; let u = m;"),
            format!("t * G + u * H == ({lg}) * G + m * H"),
            "a changed m with recomputed t, the H terms cancelling",
        ),
    };
    p.step(format!(
        "step s1 {{ Alice {{ let m = random(Scalar); {lets} }} Alice -> Bob: m, t, u; }}"
    ));
    p.verify.push(format!("verify Bob {{ assert {check}; }}"));
    let inj = if g.chance(1, 2) { "" } else { " non_injective" };
    p.goal = format!("agreement Bob accepts with Alice on {{ m }}{inj}");
    Case {
        shape: "two_generator_forge",
        why: format!("Bob checks {check} over public and delivered scalars, so {how} passes"),
        proto: p,
    }
}

const SHAPES: &[fn(&mut Drbg) -> Case] = &[
    soundness_forge,
    leaked_key_mac,
    linear_wire,
    nonlinear,
    point_target,
    reveal_leak,
    cancel,
    mitm_dh,
    corrupt_dh,
    hash_known,
    agreement_forge,
    two_generator_forge,
    replay,
    multi_session_nonce,
    aead_known_key,
    aead_nonce_reuse,
    kdf_prefix,
    hmac_steer,
    mac_forge,
    sig_forge,
    sig_unbound,
    kem_known_key,
    kem_coin_reuse,
];

fn generate(seed: [u8; 32]) -> Case {
    let mut g = Drbg::new(seed);
    let mut case = SHAPES[g.below(SHAPES.len())](&mut g);
    let peer = case.proto.roles[1].0.clone();
    for _ in 0..g.below(3) {
        case.proto.add_noise(&mut g, "Alice", &peer);
    }
    case
}

/// The verdict's kind, or a panic message naming a generator bug.
fn verdict(src: &str, seed: [u8; 32]) -> &'static str {
    let proto = parse_str(src).unwrap_or_else(|e| panic!("generator bug: {e:?}\n{src}"));
    let report = attack(&proto, &AttackOptions::default(), &mut Drbg::new(seed))
        .unwrap_or_else(|e| panic!("generator bug: {e:?}\n{src}"));
    assert_eq!(report.results.len(), 1, "one goal per protocol\n{src}");
    match report.results[0].verdict {
        Verdict::Holds(_) => "HOLDS",
        Verdict::Attack { .. } => "ATTACK",
        Verdict::Unknown(_) => "UNKNOWN",
        Verdict::Unsupported(_) => "UNSUPPORTED",
        Verdict::Vacuous(_) => "VACUOUS",
    }
}

/// Drop noise groups one at a time while the verdict stays `bad`.
fn minimise(case: &Case, seed: [u8; 32], bad: &str) -> String {
    let mut drop = Vec::new();
    for id in 0..case.proto.noise {
        drop.push(id);
        if verdict(&case.proto.render(&drop), seed) != bad {
            drop.pop();
        }
    }
    case.proto.render(&drop)
}

fn env_seed() -> [u8; 32] {
    let Ok(hex) = std::env::var("MILKYBAR_FALSE_HOLDS_SEED") else {
        return DEFAULT_SEED;
    };
    let hex = hex.trim();
    assert!(
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "MILKYBAR_FALSE_HOLDS_SEED must be 64 hex digits"
    );
    let mut seed = [0; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    seed
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn derivable_targets_never_hold() {
    let seed = env_seed();
    let cases = std::env::var("MILKYBAR_FALSE_HOLDS_CASES")
        .map_or(DEFAULT_CASES, |n| n.trim().parse().expect("a case count"));
    let mut master = Drbg::new(seed);
    let mut tally: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for i in 0..cases {
        let case_seed = master.sub_seed();
        let case = generate(case_seed);
        let src = case.proto.render(&[]);
        let v = verdict(&src, case_seed);
        *tally.entry((case.shape, v)).or_default() += 1;
        if !matches!(v, "ATTACK" | "UNKNOWN") {
            failures.push(format!(
                "case {i} ({}), case seed {}: {v}\nwhy the target is derivable: {}\n{}",
                case.shape,
                hex(&case_seed),
                case.why,
                minimise(&case, case_seed, v)
            ));
        }
    }
    eprintln!("false-holds seed {} cases {cases}", hex(&seed));
    for ((shape, v), n) in &tally {
        eprintln!("  {shape:20} {v:8} {n}");
    }
    assert!(
        failures.is_empty(),
        "seed {}: {} of {cases} derivable targets not ATTACK/UNKNOWN\n\n{}",
        hex(&seed),
        failures.len(),
        failures.join("\n\n")
    );
}
