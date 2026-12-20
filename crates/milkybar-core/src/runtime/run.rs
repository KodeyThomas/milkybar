//! `run`: one randomized session with optional faults, the oracle `milkybar run` on the VM is
//! checked against. Test-only, behind the `oracle` feature (`milkybar-oracle`).

use super::*;
use crate::group::Elem;

#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub faults: Vec<Fault>,
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub scope: String,
    pub span: Span,
    pub passed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RunReport {
    pub wire: Vec<WireMessage>,
    pub checks: Vec<CheckResult>,
    pub roles: BTreeMap<String, BTreeMap<String, Value>>,
}

impl RunReport {
    pub fn all_passed(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }
}

pub fn run<R: RngCore + CryptoRng>(
    proto: &Protocol,
    options: &RunOptions,
    rng: &mut R,
) -> Result<RunReport, Diagnostic> {
    let mut rt = Runtime::new(proto, rng)?;
    let mut report = RunReport::default();
    let setup = rt.init_roles(proto).map_err(unwrap_fatal)?;
    // As a send: a `knows` import the encoding cannot carry is an error.
    let unencodable_import = setup
        .imports
        .iter()
        .find(|(_, owner, var, ..)| !encodable_in(&rt.envs, owner, var));
    if let Some((_, _, var, _, span)) = unencodable_import {
        let msg = unencodable(rt.profile, &format!("the `knows` import `{var}`"));
        return Err(Diagnostic::error(codes::UNENCODABLE, msg, *span));
    }

    for step in &proto.steps {
        for item in &step.items {
            match item {
                StepItem::RoleBlock(rb) => {
                    for stmt in &rb.stmts {
                        match stmt {
                            LocalStmt::Binding(b) => {
                                rt.bind(&rb.role.name, b).map_err(unwrap_fatal)?
                            }
                            LocalStmt::Set(st) => {
                                rt.set(&rb.role.name, st).map_err(unwrap_fatal)?
                            }
                            LocalStmt::Assert(a) => {
                                let passed = rt
                                    .eval_assert(Some(&rb.role.name), &a.expr)
                                    .map_err(unwrap_fatal)?;
                                report.checks.push(CheckResult {
                                    scope: format!("{}::{}", step.name.name, rb.role.name),
                                    span: a.span,
                                    passed,
                                });
                            }
                        }
                    }
                }
                StepItem::Send(s) => rt.send(&step.name.name, s, options, &mut report)?,
            }
        }
    }

    for v in &proto.verifies {
        let scope = v.role.as_ref().map(|r| r.name.clone());
        for a in &v.asserts {
            let passed = rt
                .eval_assert(scope.as_deref(), &a.expr)
                .map_err(unwrap_fatal)?;
            report.checks.push(CheckResult {
                scope: scope
                    .clone()
                    .map_or("verify".to_string(), |r| format!("verify {r}")),
                span: a.span,
                passed,
            });
        }
    }

    for (role, env) in rt.envs {
        report.roles.insert(role, env.into_iter().collect());
    }
    Ok(report)
}

impl<R: RngCore + CryptoRng> Runtime<'_, R> {
    fn send(
        &mut self,
        step: &str,
        s: &SendStmt,
        options: &RunOptions,
        report: &mut RunReport,
    ) -> Result<(), Diagnostic> {
        for var in &s.vars {
            let sent = self
                .envs
                .get(&s.from.name)
                .and_then(|e| e.get(&var.name))
                .cloned()
                .ok_or_else(|| {
                    Diagnostic::error(
                        codes::UNAVAILABLE,
                        format!(
                            "`{}` is not available to `{}` at send time",
                            var.name, s.from.name
                        ),
                        var.span,
                    )
                })?;
            if sent.transmit(None).is_none() {
                let msg = unencodable(self.profile, &format!("`{}`", var.name));
                return Err(Diagnostic::error(codes::UNENCODABLE, msg, var.span));
            }
            let dropped = options.faults.contains(&Fault::Drop(var.name.clone()));
            let tampered = options.faults.contains(&Fault::Tamper(var.name.clone()));
            // Every delivery goes through the codec; one it cannot carry is lost.
            let delivered = if dropped {
                None
            } else if tampered {
                self.corrupt(&sent).transmit(sent.width())
            } else {
                sent.transmit(sent.width())
            };
            if let Some(d) = &delivered
                && let Some(env) = self.envs.get_mut(&s.to.name)
            {
                env.insert(var.name.clone(), d.clone());
            }
            report.wire.push(WireMessage {
                step: step.to_string(),
                from: s.from.name.clone(),
                to: s.to.name.clone(),
                var: var.name.clone(),
                revealed: s.is_reveal,
                sent,
                delivered,
            });
        }
        Ok(())
    }

    fn corrupt(&mut self, v: &Value) -> Value {
        match v {
            Value::Scalar(s) => Value::Scalar(*s + Fq::one(s.group())),
            Value::Point(p) => Value::Point(*p + Elem::generator(p.group())),
            Value::Bytes(b) => {
                let mut b = b.clone();
                if b.is_empty() {
                    b.push(1);
                } else {
                    b[0] ^= 1;
                }
                Value::Bytes(b)
            }
            Value::Bool(b) => Value::Bool(!b),
            Value::Counter(c) => Value::Counter(c ^ 1),
            Value::Str(s) => Value::Str(format!("{s}!")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_str;
    use rand_core::OsRng;

    fn exec(src: &str, faults: Vec<Fault>) -> Result<RunReport, Diagnostic> {
        let ast = parse_str(src).expect("parse");
        run(&ast, &RunOptions { faults }, &mut OsRng)
    }

    fn example(name: &str) -> String {
        let p = format!("{}/../../examples/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn schnorr_verifies() {
        let r = exec(&example("schnorr.mb"), vec![]).unwrap();
        assert_eq!(r.checks.len(), 1);
        assert!(r.all_passed());
        assert_eq!(r.wire.len(), 3);
    }

    #[test]
    fn schnorr_tampered_response_fails() {
        let r = exec(&example("schnorr.mb"), vec![Fault::Tamper("s".into())]).unwrap();
        assert!(!r.all_passed());
    }

    #[test]
    fn schnorr_tampered_commit_fails() {
        let r = exec(&example("schnorr.mb"), vec![Fault::Tamper("R".into())]).unwrap();
        assert!(!r.all_passed());
    }

    #[test]
    fn schnorr_dropped_message_errors() {
        assert!(exec(&example("schnorr.mb"), vec![Fault::Drop("s".into())]).is_err());
    }

    #[test]
    fn commit_reveal_verifies() {
        assert!(
            exec(&example("commit_reveal.mb"), vec![])
                .unwrap()
                .all_passed()
        );
    }

    #[test]
    fn commit_reveal_tampered_opening_fails() {
        let r = exec(
            &example("commit_reveal.mb"),
            vec![Fault::Tamper("choice".into())],
        )
        .unwrap();
        assert!(!r.all_passed());
    }

    #[test]
    fn diffie_hellman_agrees() {
        let r = exec(&example("diffie_hellman.mb"), vec![]).unwrap();
        assert!(r.all_passed());
        assert_eq!(r.checks.len(), 1);
    }

    #[test]
    fn diffie_hellman_mitm_disagrees() {
        let r = exec(
            &example("diffie_hellman.mb"),
            vec![Fault::Tamper("B".into())],
        )
        .unwrap();
        assert!(!r.all_passed());
    }

    #[test]
    fn hash_is_domain_separated() {
        let src = r#"protocol T { role A { let x = hash("a", "bc"); let y = hash("ab", "c"); } verify A { assert x != y; } }"#;
        assert!(exec(src, vec![]).unwrap().all_passed());
    }

    #[test]
    fn int_literals_are_scalars() {
        let src = r#"protocol T { group G = Ristretto255; role A { let p = 2 * G; let q = G + G; } verify A { assert p == q; } }"#;
        assert!(exec(src, vec![]).unwrap().all_passed());
    }

    #[test]
    fn inverse_cancels() {
        let src = r#"protocol T { role A { secret a = random(Scalar); let one = a * inv(a); } verify A { assert one == 1; } }"#;
        assert!(exec(src, vec![]).unwrap().all_passed());
    }

    #[test]
    fn knows_resolved_independent_of_role_order() {
        let src = r#"protocol T { group G = Ristretto255;
            role V { knows P.X; let Y = X; }
            role P { secret x = random(Scalar); public X = x * G; }
            verify V { assert Y == X; } }"#;
        assert!(exec(src, vec![]).unwrap().all_passed());
    }
}
