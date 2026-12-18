use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{
    BaseLabel, Binding, CURVE_ALLOWLIST, Ctx, Flow, Group, NonceId, RESERVED_NAMES, Role,
    SyntheticTag, Ty, collect_expr_idents,
};
use crate::ast::{self, BindingKind, Expr, ExprKind};
use crate::span::Span;

impl Ctx<'_> {
    pub(super) fn validate_global(&mut self) {
        for g in &self.proto.groups {
            let gen_name = &g.generator.name;
            let curve_name = &g.curve.name;

            if RESERVED_NAMES.contains(&gen_name.as_str()) {
                self.error(
                    format!("group generator name `{gen_name}` is reserved"),
                    g.generator.span,
                );
                continue;
            }
            if !CURVE_ALLOWLIST.contains(&curve_name.as_str()) {
                self.error(
                    format!(
                        "unknown curve `{curve_name}` (v1 allowlist: {:?})",
                        CURVE_ALLOWLIST
                    ),
                    g.curve.span,
                );
                continue;
            }
            if self.groups.iter().any(|g| g.name == *gen_name) {
                self.error(
                    format!("duplicate group generator name `{gen_name}`"),
                    g.generator.span,
                );
                continue;
            }

            let group_id = self.groups.len();
            let generator_binding = self.alloc_global_generator(gen_name, group_id, g);
            self.group_generator_by_name
                .insert(gen_name.clone(), generator_binding);
            self.groups.push(Group {
                name: gen_name.clone(),
            });
        }

        let mut role_names = HashMap::new();
        for role in &self.proto.roles {
            let name = &role.name.name;
            if RESERVED_NAMES.contains(&name.as_str()) {
                self.error(format!("role name `{name}` is reserved"), role.name.span);
                continue;
            }
            if role_names.insert(name.clone(), ()).is_some() {
                self.error(format!("duplicate role name `{name}`"), role.name.span);
                continue;
            }
            if self.group_generator_by_name.contains_key(name) {
                self.error(
                    format!("role name `{name}` collides with a group generator"),
                    role.name.span,
                );
                continue;
            }
            let role_id = self.roles.len();
            self.roles_by_name.insert(name.clone(), role_id);
            self.roles.push(Role {
                name: name.clone(),
                scope: HashMap::new(),
            });
        }

        let mut step_names = HashMap::new();
        for step in &self.proto.steps {
            let name = &step.name.name;
            if RESERVED_NAMES.contains(&name.as_str()) {
                self.error(format!("step name `{name}` is reserved"), step.name.span);
                continue;
            }
            if step_names.insert(name.clone(), ()).is_some() {
                self.error(format!("duplicate step name `{name}`"), step.name.span);
                continue;
            }
            if self.group_generator_by_name.contains_key(name) {
                self.error(
                    format!("step name `{name}` collides with a group generator"),
                    step.name.span,
                );
                continue;
            }
            if self.roles_by_name.contains_key(name) {
                self.error(
                    format!("step name `{name}` collides with a role name"),
                    step.name.span,
                );
                continue;
            }
        }
    }

    fn check_binding_name(&mut self, role_idx: usize, stmt: &ast::BindingStmt, site: &str) -> bool {
        let name = stmt.name.name.as_str();
        if RESERVED_NAMES.contains(&name) {
            self.error(format!("binding name `{name}` is reserved"), stmt.name.span);
            return false;
        }
        if self.group_generator_by_name.contains_key(name) {
            self.error(
                format!("binding name `{name}` shadows a global group generator"),
                stmt.name.span,
            );
            return false;
        }
        if self.roles[role_idx].scope.contains_key(name) {
            self.error(
                format!(
                    "binding `{name}` already exists in role `{}` ({site})",
                    self.roles[role_idx].name
                ),
                stmt.name.span,
            );
            return false;
        }
        true
    }

    fn check_knows(&mut self, role_idx: usize, knows: &ast::KnowsStmt) {
        let parent_name = self.roles[role_idx].name.clone();
        let owner_name = knows.owner.name.as_str();

        if owner_name == parent_name {
            self.error(
                format!(
                    "self-knows `knows {owner_name}.{}` is not allowed",
                    knows.var.name
                ),
                knows.span,
            );
            return;
        }

        let owner_id = match self.roles_by_name.get(owner_name) {
            Some(&id) => id,
            None => {
                self.error(
                    format!("unknown role `{owner_name}` in knows"),
                    knows.owner.span,
                );
                return;
            }
        };

        let var_name = knows.var.name.clone();
        if RESERVED_NAMES.contains(&var_name.as_str()) {
            self.error(
                format!("knows target var `{var_name}` is reserved"),
                knows.var.span,
            );
            return;
        }

        let owner_binding_id = match self.roles[owner_id].scope.get(&var_name) {
            Some(&id) => id,
            None => {
                self.error(
                    format!(
                        "unknown binding `{var_name}` in role `{owner_name}` (knows target must be a binding declared by {owner_name})"
                    ),
                    knows.var.span,
                );
                return;
            }
        };

        let src = &self.bindings[owner_binding_id];
        if src.synthetic != SyntheticTag::Normal {
            self.error(
                format!(
                    "`knows {}.{var_name}` — `{var_name}` is a knows-imported binding (transitive knows are not allowed)",
                    owner_name
                ),
                knows.var.span,
            );
            return;
        }
        if src.kind != BindingKind::Public {
            self.error(
                format!(
                    "`knows {}.{var_name}` — `{var_name}` is not a public binding of `{owner_name}`",
                    owner_name
                ),
                knows.var.span,
            );
            return;
        }

        if self.roles[role_idx].scope.contains_key(&var_name) {
            self.error(
                format!(
                    "knows target name `{var_name}` collides with an existing binding in role `{parent_name}`"
                ),
                knows.var.span,
            );
            return;
        }
        if self.group_generator_by_name.contains_key(&var_name) {
            self.error(
                format!("knows target name `{var_name}` collides with a group generator"),
                knows.var.span,
            );
            return;
        }

        let id = self.bindings.len();
        self.bindings.push(Binding {
            id,
            name: var_name.clone(),
            role: role_idx,
            kind: BindingKind::Public,
            synthetic: SyntheticTag::Knows {
                owner_role: owner_id,
                owner_binding: owner_binding_id,
            },
            flow: None,
            derived_from_random: false,
            span: knows.var.span,
            source: None,
        });
        self.roles[role_idx].scope.insert(var_name.clone(), id);
    }

    fn alloc_global_generator(&mut self, name: &str, group_id: usize, g: &ast::GroupDecl) -> usize {
        let id = self.bindings.len();
        let flow = Flow {
            ty: Ty::Point,
            base: BaseLabel::Public,
            affine: BTreeMap::new(),
            residue_nonce_deps: BTreeSet::new(),
            hash_blinding: BTreeSet::new(),
            has_secret_term: false,
            has_unblinded_secret_hash: false,
            generator: Some(group_id),
            hash_committed_secrets: Vec::new(),
            derived_from_random: false,
        };
        self.bindings.push(Binding {
            id,
            name: name.to_string(),
            role: usize::MAX,
            kind: BindingKind::Let,
            synthetic: SyntheticTag::Generator(group_id),
            flow: Some(flow),
            derived_from_random: false,
            span: g.generator.span,
            source: None,
        });
        id
    }

    pub(super) fn process_roles_and_steps(&mut self) {
        // Registered roles only, so rejected duplicate role items never leak into scope.
        let registered: Vec<usize> = (0..self.roles.len()).collect();
        for role_idx in registered {
            let role_name = self.roles[role_idx].name.clone();
            let role = self
                .proto
                .roles
                .iter()
                .find(|r| r.name.name == role_name)
                .unwrap();
            for item in &role.items {
                if let ast::RoleItem::Binding(b) = item {
                    self.register_binding_skeleton(role_idx, b, "role-level");
                }
            }
        }

        let knows_list: Vec<(usize, ast::KnowsStmt)> = self
            .roles
            .iter()
            .enumerate()
            .flat_map(|(role_idx, _)| {
                let role = self
                    .proto
                    .roles
                    .iter()
                    .find(|r| r.name.name == self.roles[role_idx].name)
                    .unwrap();
                role.items.iter().filter_map(move |item| match item {
                    ast::RoleItem::Knows(k) => Some((role_idx, k.clone())),
                    _ => None,
                })
            })
            .collect();
        for (role_idx, knows) in knows_list {
            self.check_knows(role_idx, &knows);
        }

        self.check_role_level_ordering();

        // Role-level bindings see only role-level and knows bindings, never step-local ones.
        let ids: Vec<usize> = self
            .bindings
            .iter()
            .filter(|b| b.flow.is_none())
            .map(|b| b.id)
            .collect();
        for id in ids {
            self.ensure_flow(id);
        }

        for step in &self.proto.steps {
            self.process_step(step);
        }

        // Unreferenced step-local bindings still get strict checks such as public-RHS.
        let ids: Vec<usize> = self
            .bindings
            .iter()
            .filter(|b| b.flow.is_none())
            .map(|b| b.id)
            .collect();
        for id in ids {
            self.ensure_flow(id);
        }
    }

    /// Role-level bindings may only reference earlier same-role bindings or knows imports, matching runtime order.
    fn check_role_level_ordering(&mut self) {
        let mut errors: Vec<(String, Span)> = Vec::new();
        for role_idx in 0..self.roles.len() {
            let role_name = self.roles[role_idx].name.clone();
            let Some(role) = self.proto.roles.iter().find(|r| r.name.name == role_name) else {
                continue;
            };
            let mut decl_index: HashMap<String, usize> = HashMap::new();
            for (idx, item) in role.items.iter().enumerate() {
                match item {
                    ast::RoleItem::Binding(b) => {
                        if let Some(&id) = self.roles[role_idx].scope.get(&b.name.name) {
                            let binding = &self.bindings[id];
                            if binding.role == role_idx
                                && binding.synthetic == SyntheticTag::Normal
                                && binding.span == b.span
                            {
                                decl_index.insert(b.name.name.clone(), idx);
                            }
                        }
                    }
                    ast::RoleItem::Knows(k) => {
                        if let Some(&id) = self.roles[role_idx].scope.get(&k.var.name) {
                            let binding = &self.bindings[id];
                            if binding.role == role_idx
                                && matches!(binding.synthetic, SyntheticTag::Knows { .. })
                                && binding.span == k.var.span
                            {
                                decl_index.insert(k.var.name.clone(), idx);
                            }
                        }
                    }
                }
            }
            for (idx, item) in role.items.iter().enumerate() {
                let ast::RoleItem::Binding(b) = item else {
                    continue;
                };
                let Some(&id) = self.roles[role_idx].scope.get(&b.name.name) else {
                    continue;
                };
                let binding = &self.bindings[id];
                if binding.role != role_idx
                    || binding.synthetic != SyntheticTag::Normal
                    || binding.span != b.span
                {
                    continue;
                }
                let mut idents = Vec::new();
                collect_expr_idents(&b.value, &mut idents);
                for (ident_name, ident_span) in idents {
                    if let Some(&decl_idx) = decl_index.get(&ident_name)
                        && decl_idx > idx
                    {
                        errors.push((
                                format!(
                                    "forward reference: role-level binding `{}` uses `{ident_name}` before it is declared in role `{role_name}`; bindings and `knows` imports must be declared before use",
                                    b.name.name
                                ),
                                ident_span,
                            ));
                    }
                }
            }
        }
        for (message, span) in errors {
            self.error(message, span);
        }
    }

    fn process_step(&mut self, step: &ast::StepDecl) {
        for item in &step.items {
            match item {
                ast::StepItem::RoleBlock(rb) => self.process_role_block(rb),
                ast::StepItem::Send(s) => self.process_send(s),
            }
        }
    }

    fn process_role_block(&mut self, rb: &ast::RoleBlock) {
        let role_idx = match self.roles_by_name.get(rb.role.name.as_str()) {
            Some(&id) => id,
            None => {
                self.error(
                    format!("unknown role `{}` in role block", rb.role.name),
                    rb.role.span,
                );
                return;
            }
        };
        let stmts = &rb.stmts;
        let mut idx = 0;
        while idx < stmts.len() {
            match &stmts[idx] {
                ast::LocalStmt::Binding(b) => {
                    if b.kind == BindingKind::Let && b.name.name.starts_with("$fn_") {
                        let mut end = idx;
                        while end < stmts.len() {
                            match &stmts[end] {
                                ast::LocalStmt::Binding(next)
                                    if next.kind == BindingKind::Let
                                        && next.name.name.starts_with("$fn_") =>
                                {
                                    end += 1;
                                }
                                _ => break,
                            }
                        }
                        // Hoisted bindings of an assert are part of it, so DLog warnings stay suppressed.
                        if matches!(stmts.get(end), Some(ast::LocalStmt::Assert(_))) {
                            let previous = self.dlog_warnings_disabled;
                            self.dlog_warnings_disabled = true;
                            for stmt in &stmts[idx..end] {
                                if let ast::LocalStmt::Binding(next) = stmt {
                                    self.register_binding(role_idx, next, "step");
                                }
                            }
                            self.dlog_warnings_disabled = previous;
                            idx = end;
                            continue;
                        }
                    }
                    self.register_binding(role_idx, b, "step");
                    idx += 1;
                }
                ast::LocalStmt::Assert(a) => {
                    self.check_local_assert(role_idx, a);
                    idx += 1;
                }
            }
        }
    }

    fn register_binding_skeleton(
        &mut self,
        role_idx: usize,
        stmt: &ast::BindingStmt,
        site: &str,
    ) -> Option<usize> {
        if !self.check_binding_name(role_idx, stmt, site) {
            return None;
        }
        let id = self.bindings.len();
        self.bindings.push(Binding {
            id,
            name: stmt.name.name.clone(),
            role: role_idx,
            kind: stmt.kind,
            synthetic: SyntheticTag::Normal,
            flow: None,
            derived_from_random: false,
            span: stmt.span,
            source: Some(stmt.clone()),
        });
        self.roles[role_idx]
            .scope
            .insert(stmt.name.name.clone(), id);
        Some(id)
    }

    /// Lazily computes the flow; failures store `Flow::poison` so uses stay silent.
    pub(super) fn ensure_flow(&mut self, binding_id: usize) -> Flow {
        if let Some(flow) = self.bindings[binding_id].flow.clone() {
            return flow;
        }
        if !self.in_progress.insert(binding_id) {
            self.error(
                format!(
                    "cyclic or self-referential binding `{}`",
                    self.bindings[binding_id].name
                ),
                self.bindings[binding_id].span,
            );
            self.bindings[binding_id].flow = Some(Flow::poison());
            return Flow::poison();
        }
        let Binding { source, role, .. } = self.bindings[binding_id].clone();
        if let Some(stmt) = source {
            self.compute_binding_flow(binding_id, role, &stmt);
        } else if let Some(synthetic_flow) = self.compute_synthetic_flow(binding_id) {
            self.bindings[binding_id].flow = Some(synthetic_flow.clone());
        } else {
            self.bindings[binding_id].flow = Some(Flow::poison());
        }
        self.in_progress.remove(&binding_id);
        self.bindings[binding_id]
            .flow
            .clone()
            .unwrap_or_else(Flow::poison)
    }

    fn compute_synthetic_flow(&mut self, binding_id: usize) -> Option<Flow> {
        let synthetic = self.bindings[binding_id].synthetic.clone();
        match synthetic {
            SyntheticTag::Knows { owner_binding, .. } => Some(self.ensure_flow(owner_binding)),
            SyntheticTag::Received { source_binding, .. } => {
                let src_ty = self.bindings[source_binding]
                    .flow
                    .as_ref()
                    .map(|f| f.ty)
                    .unwrap_or(Ty::Error);
                Some(Flow::public(src_ty))
            }
            _ => None,
        }
    }

    /// Evaluates the RHS before the binding enters scope, so self-references are unknown.
    fn register_binding(
        &mut self,
        role_idx: usize,
        stmt: &ast::BindingStmt,
        site: &str,
    ) -> Option<usize> {
        if !self.check_binding_name(role_idx, stmt, site) {
            return None;
        }
        let id = self.bindings.len();
        self.bindings.push(Binding {
            id,
            name: stmt.name.name.clone(),
            role: role_idx,
            kind: stmt.kind,
            synthetic: SyntheticTag::Normal,
            flow: None,
            derived_from_random: false,
            span: stmt.span,
            source: Some(stmt.clone()),
        });
        self.compute_binding_flow(id, role_idx, stmt);
        self.roles[role_idx]
            .scope
            .insert(stmt.name.name.clone(), id);
        Some(id)
    }

    fn compute_binding_flow(
        &mut self,
        binding_id: usize,
        role_idx: usize,
        stmt: &ast::BindingStmt,
    ) {
        if stmt.kind == BindingKind::Nonce {
            self.compute_nonce_flow(binding_id, stmt);
            return;
        }

        if self.is_bare_random_call(&stmt.value) {
            self.compute_random_binding_flow(binding_id, stmt);
            return;
        }

        if self.contains_random(&stmt.value) {
            self.error(
                "bare `random(...)` is only allowed as the direct RHS of a binding",
                stmt.value.span,
            );
            self.bindings[binding_id].flow = Some(Flow::poison());
            return;
        }

        let mut flow = self.expr_flow(&stmt.value, role_idx);
        if self.is_poison(&flow) {
            self.bindings[binding_id].flow = Some(Flow::poison());
            return;
        }

        match stmt.kind {
            BindingKind::Secret => {
                let all_deps = flow.all_nonce_deps();
                flow.base = BaseLabel::Secret;
                flow.affine = BTreeMap::new();
                flow.hash_blinding = BTreeSet::new();
                flow.residue_nonce_deps = all_deps;
                flow.has_secret_term = true;
                flow.generator = None;
            }
            BindingKind::Public => {
                // Errors here must not modify the stored flow.
                if !flow.is_public() {
                    self.error(
                        "`public` RHS must be strictly public (literals, `x * G`, hashes of public data); nonce/secret-containing values require `let` + a send-site check, or `reveal`",
                        stmt.value.span,
                    );
                    self.bindings[binding_id].flow = Some(Flow::poison());
                    return;
                }
                flow.base = BaseLabel::Public;
                flow.derived_from_random = false;
            }
            BindingKind::Let => {}
            BindingKind::Nonce => unreachable!(),
        }

        self.check_type_annotation(&mut flow, stmt);

        self.bindings[binding_id].derived_from_random = flow.derived_from_random;
        self.bindings[binding_id].flow = Some(flow);
    }

    fn compute_nonce_flow(&mut self, binding_id: usize, stmt: &ast::BindingStmt) {
        let ty = match self.validate_direct_random(&stmt.value) {
            Some(t) => t,
            None => {
                self.error(
                    "nonce must be initialized directly from `random(Scalar)` or `random(Bytes)`",
                    stmt.span,
                );
                self.bindings[binding_id].flow = Some(Flow::poison());
                return;
            }
        };

        let nonce_id = self.alloc_nonce();
        let mut flow = Flow {
            ty,
            base: BaseLabel::Nonce,
            affine: [(nonce_id, 1i64)].into_iter().collect(),
            residue_nonce_deps: BTreeSet::new(),
            hash_blinding: BTreeSet::new(),
            has_secret_term: false,
            has_unblinded_secret_hash: false,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: true,
        };

        self.check_type_annotation(&mut flow, stmt);
        self.bindings[binding_id].derived_from_random = true;
        self.bindings[binding_id].flow = Some(flow);
    }

    fn compute_random_binding_flow(&mut self, binding_id: usize, stmt: &ast::BindingStmt) {
        let ty = match self.validate_direct_random(&stmt.value) {
            Some(t) => t,
            None => {
                self.bindings[binding_id].flow = Some(Flow::poison());
                return;
            }
        };

        let mut flow = match stmt.kind {
            BindingKind::Secret => Flow {
                ty,
                base: BaseLabel::Secret,
                has_secret_term: true,
                derived_from_random: true,
                ..Flow::public(ty)
            },
            BindingKind::Public | BindingKind::Let => {
                let mut f = Flow::public(ty);
                f.derived_from_random = true;
                f
            }
            BindingKind::Nonce => unreachable!("nonces handled by compute_nonce_flow"),
        };

        self.check_type_annotation(&mut flow, stmt);
        self.bindings[binding_id].derived_from_random = true;
        self.bindings[binding_id].flow = Some(flow);
    }

    fn validate_direct_random(&mut self, value: &Expr) -> Option<Ty> {
        if let ExprKind::Call { callee, args } = &value.kind {
            if callee.name != "random" {
                return None;
            }
            if args.len() != 1 {
                self.error(
                    "random() takes exactly one argument: the type name (`Scalar` or `Bytes`)",
                    value.span,
                );
                return None;
            }
            match &args[0].kind {
                ExprKind::Ident(s) => {
                    if s != "Scalar" && s != "Bytes" {
                        self.error(
                            format!("random() argument must be `Scalar` or `Bytes`, got `{s}`"),
                            args[0].span,
                        );
                        return None;
                    }
                    Some(if s == "Scalar" { Ty::Scalar } else { Ty::Bytes })
                }
                _ => {
                    self.error(
                        "random() argument must be the type name `Scalar` or `Bytes`",
                        args[0].span,
                    );
                    None
                }
            }
        } else {
            None
        }
    }

    fn is_bare_random_call(&self, value: &Expr) -> bool {
        matches!(
            &value.kind,
            ExprKind::Call { callee, .. } if callee.name == "random"
        )
    }

    fn check_type_annotation(&mut self, flow: &mut Flow, stmt: &ast::BindingStmt) {
        if let Some(ann) = &stmt.ty {
            let ann_ty = Ty::from_name(&ann.name).unwrap_or(Ty::Error);
            if ann_ty == Ty::Error {
                self.error(
                    format!(
                        "unknown type annotation `{}` (expected `Scalar`, `Point`, `Bytes`, or `Bool`)",
                        ann.name
                    ),
                    ann.span,
                );
                return;
            }
            if flow.ty != Ty::Error && ann_ty != flow.ty {
                self.error(
                    format!(
                        "type annotation `{}` conflicts with the inferred type `{}`",
                        ann.name,
                        flow.ty.name()
                    ),
                    ann.span,
                );
                *flow = Flow::poison();
            }
        }
    }

    pub(super) fn nonce_binding_name(&self, nonce_id: NonceId) -> String {
        for b in &self.bindings {
            if b.kind == BindingKind::Nonce
                && let Some(flow) = &b.flow
                && flow.affine.contains_key(&nonce_id)
            {
                return b.name.clone();
            }
        }
        for b in &self.bindings {
            if let Some(flow) = &b.flow
                && flow.affine.contains_key(&nonce_id)
            {
                return b.name.clone();
            }
        }
        format!("nonce#{nonce_id}")
    }
}
