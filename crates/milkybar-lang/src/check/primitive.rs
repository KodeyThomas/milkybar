use super::{Checker, ExprFlow, group::Group};
use crate::ast::Expr;
use crate::codes;
use crate::constant::Size;
use crate::ir::{self, Builtin};
use crate::preview::{Linked, Operation, Primitive, counter, group, text};
use crate::span::{Diagnostic, Span};
use crate::types::Type;

pub(super) const DRAWN: [&str; 5] = ["Key", "Nonce", "Prk", "Sk", "Coins"];

#[derive(Clone, Copy)]
enum Operand {
    /// A value of this type of the declaration.
    Own(&'static str),
    /// A value that Y3 encodes.
    Item,
    /// An item or a string literal.
    Text,
    /// An item that decryption can give back.
    Plain,
    /// Bytes without a frame, or a string literal.
    Salt,
}

/// The operands of a call with `count` of them, or none if the operation takes another number.
fn operands(operation: Operation, count: usize) -> Option<Vec<Operand>> {
    use Operand::{Item, Own, Plain, Salt, Text};
    let mut operands = match operation {
        Operation::Pk | Operation::Sign => vec![Own("Sk")],
        Operation::Verify | Operation::Encaps | Operation::Key => vec![Own("Pk")],
        Operation::Decaps => vec![Own("Sk")],
        Operation::Mac | Operation::Enc | Operation::Dec => vec![Own("Key")],
        Operation::Expand => vec![Own("Prk")],
        Operation::Extract => vec![Salt],
    };
    let takes = match operation {
        Operation::Pk => 1..=1,
        Operation::Sign => {
            operands.resize(count, Text);
            2..=usize::MAX
        }
        Operation::Verify => {
            operands.resize(count.saturating_sub(1), Text);
            operands.push(Own("Sig"));
            3..=usize::MAX
        }
        Operation::Encaps | Operation::Key => {
            operands.push(Own("Coins"));
            2..=2
        }
        Operation::Decaps => {
            operands.push(Own("Ct"));
            2..=2
        }
        Operation::Mac | Operation::Extract => {
            operands.resize(count, Item);
            2..=usize::MAX
        }
        Operation::Expand => {
            operands.push(Text);
            2..=2
        }
        Operation::Enc => {
            operands.extend([Own("Nonce"), Text, Plain]);
            4..=4
        }
        Operation::Dec => {
            operands.extend([Own("Nonce"), Text, Own("Ct")]);
            4..=4
        }
    };
    takes.contains(&count).then_some(operands)
}

fn arity(operation: Operation) -> &'static str {
    match operation {
        Operation::Pk => "1 operand",
        Operation::Encaps | Operation::Key | Operation::Decaps | Operation::Expand => "2 operands",
        Operation::Enc | Operation::Dec => "4 operands",
        Operation::Sign | Operation::Mac | Operation::Extract => "at least 2 operands",
        Operation::Verify => "at least 3 operands",
    }
}

impl<N: Size> Checker<'_, N> {
    fn declared_type(&self, call: &Linked, ty: &str) -> Option<Type<N>> {
        self.struct_ids
            .get(&call.item(ty))
            .copied()
            .map(Type::Struct)
    }

    /// The type of the result, if the operation alone fixes it.
    pub(super) fn primitive_type(&self, call: &Linked) -> Option<Type<N>> {
        let ty = match call.operation {
            Operation::Verify => return Some(Type::Bool),
            Operation::Expand | Operation::Enc | Operation::Dec => return None,
            Operation::Mac => "Tag",
            Operation::Extract => "Prk",
            Operation::Pk => "Pk",
            Operation::Sign => "Sig",
            Operation::Encaps => "Ct",
            Operation::Key | Operation::Decaps => "Key",
        };
        self.declared_type(call, ty)
    }

    /// Whether Y3 encodes a value of type `ty`.
    pub(super) fn is_encoded(&self, ty: &Type<N>) -> bool {
        let is = |name: &str, member| group::member(name) == Some(member);
        match ty {
            Type::Field(id) => is(&self.fields[*id].name, "Scalar"),
            Type::Struct(id) => {
                let def = &self.structs[*id];
                def.fixed_bytes().is_some() || def.name == counter::TYPE || is(&def.name, "Point")
            }
            _ => false,
        }
    }

    /// Whether a ciphertext can hold a value of type `ty` (Y8).
    pub(super) fn is_sealable(&self, ty: &Type<N>) -> bool {
        self.is_encoded(ty) && !self.is_counter(ty)
    }

    pub(super) fn check_encoded(
        &mut self,
        operand: &Expr,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let scalar = self.group.map(Group::scalar);
        let wanted = self.unsuffixed_type(operand, scalar.as_ref(), flow.scope);
        self.check_expr(operand, wanted, flow.scope, flow.edges)
    }

    pub(super) fn check_primitive(
        &mut self,
        call: &Linked,
        args: &[Expr],
        (span, annotation): (Span, Option<Type<N>>),
        flow: ExprFlow<'_, N>,
    ) -> Option<(Builtin, Vec<ir::Expr<N>>, Type<N>)> {
        let name = call.item(call.operation.name());
        let Some(operands) = operands(call.operation, args.len()) else {
            let (takes, found) = (arity(call.operation), args.len());
            let message = format!("`{name}` takes {takes}, found {found}");
            (self.errors).push(Diagnostic::error(codes::PRIMITIVE_CALL, message, span));
            return None;
        };
        let mut checked = Vec::with_capacity(args.len());
        for (at, (arg, operand)) in args.iter().zip(operands).enumerate() {
            let is_text = matches!(operand, Operand::Text | Operand::Salt);
            let found = match text(arg) {
                Some(value) if is_text => {
                    let (value, span) = (value.to_vec(), arg.span());
                    checked.push(ir::Expr::Bytes { value, span });
                    continue;
                }
                Some(_) => "a string literal".to_string(),
                None => {
                    let flow = ExprFlow {
                        scope: flow.scope,
                        edges: &mut *flow.edges,
                    };
                    let value = self.check_encoded(arg, flow)?;
                    let ty = ir::expr_type(&value);
                    let fits = match operand {
                        Operand::Own("Ct") if self.is_sealed_by(&ty, call) => true,
                        Operand::Own(own) => Some(&ty) == self.declared_type(call, own).as_ref(),
                        Operand::Salt => ty.fixed_bytes(&self.structs).is_some(),
                        Operand::Item | Operand::Text => self.is_encoded(&ty),
                        Operand::Plain => self.is_sealable(&ty),
                    };
                    if fits {
                        checked.push(value);
                        continue;
                    }
                    format!("`{}`", self.type_str(&ty))
                }
            };
            let wanted = match operand {
                Operand::Own(own) => format!("`{}`", call.item(own)),
                Operand::Plain => "`Scalar`, `Point`, `Bytes<N>` or a declared type".into(),
                Operand::Item => {
                    "`Scalar`, `Point`, `Bytes<N>`, `Counter` or a declared type".into()
                }
                Operand::Text => {
                    "`Scalar`, `Point`, `Bytes<N>`, `Counter` or a declared type, or a string literal".into()
                }
                Operand::Salt => "`Bytes<N>` or a declared type, or a string literal".into(),
            };
            let at = at + 1;
            let message = format!("operand {at} of `{name}` has the type {wanted}, not {found}");
            let error = Diagnostic::error(codes::PRIMITIVE_OPERAND, message, arg.span());
            self.errors.push(error);
            return None;
        }
        let (first, _) = call.kind.types()[0];
        let primitive = Primitive {
            kind: call.kind,
            operation: call.operation,
            declaration: self.struct_ids[&call.item(first)],
        };
        let ty = match self.primitive_type(call) {
            Some(ty) => ty,
            None => self.produced_type(call, &checked, annotation, span)?,
        };
        Some((Builtin::Primitive(primitive), checked, ty))
    }

    /// Refuses a draw of a declared type that is no secret input of its primitive.
    pub(super) fn refuse_derived_draw(&mut self, ty: &Type<N>, span: Span) {
        if let Type::Struct(id) = ty
            && let Some((_, name)) = self.structs[*id].declared()
            && !DRAWN.contains(&name)
        {
            let message = format!("`random` cannot draw a `{}`", self.type_str(ty));
            let error = Diagnostic::error(codes::PRIMITIVE_TYPE, message, span);
            (self.errors).push(error.with_help("compute it with an operation of its primitive"));
        }
    }
}
