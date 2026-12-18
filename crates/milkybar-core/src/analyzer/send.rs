use std::collections::BTreeSet;

use super::{BaseLabel, Binding, Ctx, Flow, NonceId, NonceState, SyntheticTag, Ty};
use crate::ast::{self, BindingKind};
use crate::span::Span;

impl Ctx<'_> {
    pub(super) fn process_send(&mut self, s: &ast::SendStmt) {
        let sender_idx = match self.roles_by_name.get(s.from.name.as_str()) {
            Some(&id) => id,
            None => {
                self.error(
                    format!("unknown role `{}` in send", s.from.name),
                    s.from.span,
                );
                return;
            }
        };
        let receiver_idx = match self.roles_by_name.get(s.to.name.as_str()) {
            Some(&id) => id,
            None => {
                self.error(format!("unknown role `{}` in send", s.to.name), s.to.span);
                return;
            }
        };
        if sender_idx == receiver_idx {
            self.error("self-send `A -> A` is not allowed", s.span);
            return;
        }

        let mut seen = BTreeSet::new();
        for v in &s.vars {
            if !seen.insert(v.name.clone()) {
                self.error(
                    format!("duplicate variable `{}` in a single `SendStmt`", v.name),
                    v.span,
                );
                return;
            }
        }

        for v in &s.vars {
            let sender_binding_id = self.roles[sender_idx].scope.get(&v.name).copied();
            let receiver_had_binding = self.roles[receiver_idx].scope.contains_key(&v.name);
            self.process_send_var(sender_idx, receiver_idx, s, v);
            if !receiver_had_binding && !self.roles[receiver_idx].scope.contains_key(&v.name) {
                // Register a poison receiver binding so later uses do not cascade `unknown identifier`.
                self.poison_receiver_binding(
                    sender_idx,
                    receiver_idx,
                    sender_binding_id,
                    &v.name,
                    v.span,
                );
            }
        }
    }

    fn poison_receiver_binding(
        &mut self,
        sender_idx: usize,
        receiver_idx: usize,
        sender_binding_id: Option<usize>,
        var_name: &str,
        span: Span,
    ) {
        if self.group_generator_by_name.contains_key(var_name)
            || self.roles[receiver_idx].scope.contains_key(var_name)
        {
            return;
        }
        let synthetic = match sender_binding_id {
            Some(source_binding) => SyntheticTag::Received {
                sender_role: sender_idx,
                source_binding,
            },
            None => SyntheticTag::Normal,
        };
        let id = self.bindings.len();
        self.bindings.push(Binding {
            id,
            name: var_name.to_string(),
            role: receiver_idx,
            kind: BindingKind::Let,
            synthetic,
            flow: Some(Flow::poison()),
            derived_from_random: false,
            span,
            source: None,
        });
        self.roles[receiver_idx]
            .scope
            .insert(var_name.to_string(), id);
    }

    fn process_send_var(
        &mut self,
        sender_idx: usize,
        receiver_idx: usize,
        s: &ast::SendStmt,
        v: &ast::Ident,
    ) {
        let name = v.name.clone();

        if self.group_generator_by_name.contains_key(&name) {
            self.error(
                format!("sending the global group generator `{name}` is not allowed"),
                v.span,
            );
            return;
        }

        let binding_id = match self.roles[sender_idx].scope.get(&name).copied() {
            Some(id) => id,
            None => {
                self.error(
                    format!(
                        "unknown identifier `{name}` in role `{}`",
                        self.roles[sender_idx].name
                    ),
                    v.span,
                );
                return;
            }
        };

        let is_reveal = s.is_reveal;

        if self.sent.contains(&(binding_id, receiver_idx)) {
            let prior_reveal = self.send_reveals.get(&(binding_id, receiver_idx)).copied();
            let flow = self.bindings[binding_id].flow.clone();
            // Only unmasked Secret/Nonce flows must keep their reveal mode on re-send.
            let requires_reveal = flow
                .as_ref()
                .map(|f| {
                    (f.base == BaseLabel::Secret || f.base == BaseLabel::Nonce)
                        && f.is_affine_masked().is_none()
                        && f.is_hash_masked().is_none()
                })
                .unwrap_or(false);
            if requires_reveal && prior_reveal.is_some() && prior_reveal != Some(is_reveal) {
                self.error(
                    format!(
                        "re-send of `{name}` to `{}` must use the same reveal mode (previously {})",
                        self.roles[receiver_idx].name,
                        if prior_reveal.unwrap() {
                            "revealed"
                        } else {
                            "non-reveal"
                        }
                    ),
                    v.span,
                );
            }
            if !requires_reveal && is_reveal {
                let msg = if flow.as_ref().map(|f| f.is_public()).unwrap_or(false) {
                    "redundant `reveal` of a public value (nothing to reveal)"
                } else {
                    "redundant `reveal` of a masked value"
                };
                self.warning(msg, v.span);
            }
            return;
        }
        self.send_reveals
            .insert((binding_id, receiver_idx), is_reveal);

        let existing = self.roles[receiver_idx].scope.get(&name).copied();
        let idempotent = match existing {
            Some(existing_id) => match self.bindings[existing_id].synthetic {
                SyntheticTag::Received {
                    sender_role: s2,
                    source_binding: src,
                } => s2 == sender_idx && src == binding_id,
                _ => false,
            },
            None => false,
        };
        if !idempotent && existing.is_some() {
            self.error(
                    format!(
                        "receiver `{}` already has a binding named `{}` — sending `{}` would overwrite it",
                        self.roles[receiver_idx].name, name, name
                    ),
                    v.span,
                );
            return;
        }

        let flow = self.ensure_flow(binding_id);

        if flow.ty == Ty::String {
            self.error(
                format!("`{name}` is `String`-typed — String values are not sendable in v1"),
                v.span,
            );
            return;
        }

        if flow.is_public() {
            if is_reveal {
                self.warning(
                    "redundant `reveal` of a public value (nothing to reveal)",
                    v.span,
                );
            }
        } else if let Some(nonce_id) = flow.is_affine_masked() {
            if is_reveal {
                self.warning("redundant `reveal` of a masked value", v.span);
            }
            match self.nonces[nonce_id].clone() {
                NonceState::Unused => {
                    self.nonces[nonce_id] = NonceState::LinearlyConsumed { binding_id };
                }
                NonceState::LinearlyConsumed { binding_id: prev } => {
                    if prev != binding_id {
                        let nonce_name = self.nonce_binding_name(nonce_id);
                        self.error(
                            format!(
                                "nonce `{nonce_name}` is already linearly consumed by a different binding (key-recovery risk)"
                            ),
                            v.span,
                        );
                        return;
                    }
                }
                NonceState::HashBlinded { .. } => {
                    let nonce_name = self.nonce_binding_name(nonce_id);
                    self.error(
                        format!(
                            "nonce `{nonce_name}` is already hash-blinded — can't also linearly consume it (key-recovery risk)"
                        ),
                        v.span,
                    );
                    return;
                }
                NonceState::Revealed => {
                    let nonce_name = self.nonce_binding_name(nonce_id);
                    self.error(
                        format!("nonce `{nonce_name}` has already been revealed — can't linearly consume it"),
                        v.span,
                    );
                    return;
                }
            }
        } else if let Some(hash_ids) = flow.is_hash_masked() {
            if is_reveal {
                self.warning("redundant `reveal` of a masked value", v.span);
            }
            // Validate every blinding nonce before mutating any state.
            let mut precheck_failed = false;
            for nonce_id in hash_ids.iter() {
                match self.nonces[*nonce_id].clone() {
                    NonceState::Unused => {}
                    NonceState::HashBlinded {
                        commitment_binding: prev_binding,
                        ..
                    } => {
                        if prev_binding != binding_id {
                            let nonce_name = self.nonce_binding_name(*nonce_id);
                            let prev_name = self.bindings[prev_binding].name.clone();
                            self.error(
                                format!(
                                    "nonce `{nonce_name}` is already hash-blinded in a different commitment (`{prev_name}`)"
                                ),
                                v.span,
                            );
                            precheck_failed = true;
                            break;
                        }
                    }
                    NonceState::LinearlyConsumed { .. } => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        self.error(
                            format!(
                                "nonce `{nonce_name}` is already linearly consumed — can't also hash-blind it (key-recovery risk)"
                            ),
                            v.span,
                        );
                        precheck_failed = true;
                        break;
                    }
                    NonceState::Revealed => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        self.error(
                            format!("nonce `{nonce_name}` has already been revealed — can't hash-blind it"),
                            v.span,
                        );
                        precheck_failed = true;
                        break;
                    }
                }
            }
            if precheck_failed {
                return;
            }
            for nonce_id in hash_ids.iter() {
                let committed_secrets = flow.hash_committed_secrets.clone();
                self.nonces[*nonce_id] = NonceState::HashBlinded {
                    commitment_binding: binding_id,
                    committed_secrets,
                };
            }
        } else if flow.base == BaseLabel::Nonce {
            if !is_reveal {
                self.error(
                    format!("nonce `{name}` can never be sent without `reveal`"),
                    v.span,
                );
                return;
            }
            let Some(&nonce_id) = flow.affine.keys().next() else {
                self.error(format!("cannot classify nonce-base value `{name}`"), v.span);
                return;
            };
            match self.nonces[nonce_id].clone() {
                NonceState::Unused => {
                    self.nonces[nonce_id] = NonceState::Revealed;
                    self.mark_revealed(binding_id);
                }
                NonceState::HashBlinded {
                    commitment_binding,
                    committed_secrets,
                } => {
                    // The commitment may not hold other Unused or LinearlyConsumed nonces.
                    let commitment_flow = self.bindings[commitment_binding]
                        .flow
                        .clone()
                        .unwrap_or_else(Flow::poison);
                    for other_id in commitment_flow.all_nonce_deps() {
                        if other_id == nonce_id {
                            continue;
                        }
                        match self.nonces[other_id] {
                            NonceState::Unused => {
                                let other_name = self.nonce_binding_name(other_id);
                                self.error(
                                    format!(
                                        "nonce `{name}` is blinded alongside unused nonce `{other_name}` — revealing it would de-blind a commitment containing unrevealed nonce material"
                                    ),
                                    v.span,
                                );
                                return;
                            }
                            NonceState::LinearlyConsumed { .. } => {
                                let other_name = self.nonce_binding_name(other_id);
                                self.error(
                                    format!(
                                        "nonce `{name}` is blinded alongside linearly consumed nonce `{other_name}` — revealing it would de-blind a commitment containing linearly consumed nonce material"
                                    ),
                                    v.span,
                                );
                                return;
                            }
                            _ => {}
                        }
                    }
                    self.pending_hash_blinded_warnings.push((
                        v.span,
                        format!(
                            "nonce `{name}` is blinded alongside secrets that are never revealed in this protocol — revealing it weakens the commitment (A-2/B-11)"
                        ),
                        committed_secrets.clone(),
                    ));
                    self.nonces[nonce_id] = NonceState::Revealed;
                    self.mark_revealed(binding_id);
                }
                NonceState::LinearlyConsumed { .. } => {
                    self.error(
                        format!(
                            "nonce `{name}` is already linearly consumed and can never be revealed (key-recovery!)"
                        ),
                        v.span,
                    );
                    return;
                }
                NonceState::Revealed => {
                    self.mark_revealed(binding_id);
                }
            }
        } else if flow.base == BaseLabel::Secret {
            if flow.has_unblinded_secret_hash {
                self.warning(
                    "sending a deterministic hash of a secret without nonce blinding — dictionary/brute-force risk (A-2)",
                    v.span,
                );
            }
            if !is_reveal {
                self.error(
                    format!("secret `{name}` cannot be sent without `reveal`"),
                    v.span,
                );
                return;
            }

            // Validate every nonce before mutating state; HashBlinded nonces then become Revealed.
            let all = flow.all_nonce_deps();
            let mut to_reveal: Vec<(NonceId, String, Vec<usize>)> = Vec::new();
            for nonce_id in all.iter() {
                match self.nonces[*nonce_id].clone() {
                    NonceState::Unused => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        self.error(
                            format!(
                                "secret `{name}` contains nonce `{nonce_name}` which has not been used — revealing it is unsafe"
                            ),
                            v.span,
                        );
                        return;
                    }
                    NonceState::LinearlyConsumed { .. } => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        self.error(
                            format!(
                                "secret `{name}` contains nonce `{nonce_name}` (LinearlyConsumed) — revealing it compounds key-recovery"
                            ),
                            v.span,
                        );
                        return;
                    }
                    NonceState::HashBlinded {
                        commitment_binding,
                        committed_secrets,
                    } => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        let commitment_flow = self.bindings[commitment_binding]
                            .flow
                            .clone()
                            .unwrap_or_else(Flow::poison);
                        for other_id in commitment_flow.all_nonce_deps() {
                            if other_id == *nonce_id {
                                continue;
                            }
                            match self.nonces[other_id] {
                                NonceState::Unused => {
                                    let other_name = self.nonce_binding_name(other_id);
                                    self.error(
                                        format!(
                                            "secret `{name}` reveals nonce `{nonce_name}` whose commitment contains unused nonce `{other_name}` — revealing it would de-blind the commitment"
                                        ),
                                        v.span,
                                    );
                                    return;
                                }
                                NonceState::LinearlyConsumed { .. } => {
                                    let other_name = self.nonce_binding_name(other_id);
                                    self.error(
                                        format!(
                                            "secret `{name}` reveals nonce `{nonce_name}` whose commitment contains linearly consumed nonce `{other_name}` — revealing it would de-blind the commitment"
                                        ),
                                        v.span,
                                    );
                                    return;
                                }
                                _ => {}
                            }
                        }
                        to_reveal.push((*nonce_id, nonce_name, committed_secrets));
                    }
                    NonceState::Revealed => {}
                }
            }
            for (nonce_id, nonce_name, committed_secrets) in to_reveal {
                self.pending_hash_blinded_warnings.push((
                    v.span,
                    format!(
                        "nonce `{nonce_name}` is blinded alongside secrets that are never revealed in this protocol — revealing it weakens the commitment (A-2/B-11)"
                    ),
                    committed_secrets,
                ));
                self.nonces[nonce_id] = NonceState::Revealed;
            }

            self.mark_revealed(binding_id);
        } else if flow.base == BaseLabel::Error {
        } else {
            if !is_reveal {
                self.error(format!("cannot send `{name}` without `reveal`"), v.span);
                return;
            }
            let all = flow.all_nonce_deps();
            for nonce_id in all.iter() {
                match self.nonces[*nonce_id] {
                    NonceState::Unused | NonceState::LinearlyConsumed { .. } => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        self.error(
                            format!(
                                "secret `{name}` contains nonce `{nonce_name}` — revealing it is unsafe"
                            ),
                            v.span,
                        );
                        return;
                    }
                    _ => {}
                }
            }
            self.mark_revealed(binding_id);
        }

        let final_flow = self.bindings[binding_id]
            .flow
            .clone()
            .unwrap_or_else(Flow::poison);
        if self.is_poison(&final_flow) {
            return;
        }
        self.register_receiver_binding(sender_idx, receiver_idx, binding_id, &name);
        self.sent.insert((binding_id, receiver_idx));
    }

    fn register_receiver_binding(
        &mut self,
        sender_idx: usize,
        receiver_idx: usize,
        sender_binding_id: usize,
        var_name: &str,
    ) {
        let src_flow = self.ensure_flow(sender_binding_id);
        let recv_flow = Flow::public(src_flow.ty);
        let id = self.bindings.len();
        self.bindings.push(Binding {
            id,
            name: var_name.to_string(),
            role: receiver_idx,
            kind: BindingKind::Let,
            synthetic: SyntheticTag::Received {
                sender_role: sender_idx,
                source_binding: sender_binding_id,
            },
            flow: Some(recv_flow),
            derived_from_random: false,
            span: self.bindings[sender_binding_id].span,
            source: None,
        });
        self.roles[receiver_idx]
            .scope
            .insert(var_name.to_string(), id);
    }

    pub(super) fn check_local_assert(&mut self, role_idx: usize, assert_stmt: &ast::AssertStmt) {
        if self.contains_random(&assert_stmt.expr) {
            self.error(
                "`random(...)` is not allowed inside assertions",
                assert_stmt.expr.span,
            );
            return;
        }
        if self.contains_qualified(&assert_stmt.expr) {
            self.error(
                "qualified `Role.var` references are not allowed in a local `verify` block or a role block",
                assert_stmt.expr.span,
            );
            return;
        }
        // Asserts never transmit, so the low-entropy DLog advisory is suppressed.
        let prev_dlog_warnings_disabled = self.dlog_warnings_disabled;
        self.dlog_warnings_disabled = true;
        let mut flow = self.expr_flow(&assert_stmt.expr, role_idx);
        self.dlog_warnings_disabled = prev_dlog_warnings_disabled;
        if self.is_poison(&flow) {
            return;
        }
        if flow.ty != Ty::Bool {
            self.error(
                format!(
                    "`assert` requires a Bool expression, found `{}`",
                    flow.ty.name()
                ),
                assert_stmt.expr.span,
            );
        }
        flow.ty = Ty::Bool;
    }
}
