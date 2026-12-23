use super::Checker;
use super::primitive::DRAWN;
use crate::constant::Size;
use crate::preview::{Linked, Operation, SEALED_WITH, group};
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, StructDef, Type};
use crate::{CONTENT, ast, codes, ir};

const CIPHERTEXT: &str = ".Ct";
const BYTES_PRODUCED: u64 = 32;

impl<N: Size> Checker<'_, N> {
    /// The declaration `E` if `ty` is `E.Ct` of an `aead`, whose width only a value has.
    pub(super) fn ciphertext_of<'t>(&self, ty: &'t ast::Type) -> Option<&'t str> {
        match ty {
            ast::Type::Named(name) => self.sealed_by(name),
            _ => None,
        }
    }

    fn sealed_by<'t>(&self, name: &'t str) -> Option<&'t str> {
        let declaration = name.strip_suffix(CIPHERTEXT)?;
        (self
            .struct_ids
            .contains_key(&format!("{declaration}.Nonce"))
            && !self.struct_ids.contains_key(name))
        .then_some(declaration)
    }

    /// The type of the ciphertexts of `width` bytes, which the typed program calls `E.Ct<width>`.
    pub(super) fn ciphertext(&mut self, declaration: &str, width: u64) -> usize {
        let name = format!("{declaration}{CIPHERTEXT}<{width}>");
        if let Some(&id) = self.struct_ids.get(&name) {
            return id;
        }
        let id = self.structs.len();
        let bytes = Type::Array(Box::new(Type::U(Bits::B8)), width.into());
        self.structs.push(StructDef {
            name: name.clone(),
            distinct: false,
            opaque: false,
            variants: Vec::new(),
            fields: vec![(CONTENT.to_string(), bytes)],
            labels: vec![None],
        });
        self.struct_ids.insert(name, id);
        id
    }

    pub(super) fn named_ciphertext(&mut self, item: &str, width: u64) -> Option<usize> {
        let declaration = self.sealed_by(item)?;
        Some(self.ciphertext(declaration, width))
    }

    pub(super) fn check_ciphertext(
        &mut self,
        declaration: &str,
        value: &ir::Expr<N>,
    ) -> Option<()> {
        let ty = ir::expr_type(value);
        if self.is_ciphertext(&ty, declaration) {
            return Some(());
        }
        let message = format!(
            "expected `{declaration}{CIPHERTEXT}`, found `{}`",
            self.type_str(&ty)
        );
        let error = Diagnostic::error(codes::TYPE_MISMATCH, message, value.span());
        self.errors.push(self.with_declarations(error, &[&ty]));
        None
    }

    fn is_ciphertext(&self, ty: &Type<N>, declaration: &str) -> bool {
        let sealed = |id: usize| self.structs[id].declared();
        matches!(ty, Type::Struct(id) if sealed(*id)
            .is_some_and(|(by, name)| by == declaration && name.starts_with("Ct<")))
    }

    /// Whether `ty` fits operand `Ct` of `E.dec`, whatever its width is.
    pub(super) fn is_sealed_by(&self, ty: &Type<N>, call: &Linked) -> bool {
        call.operation == Operation::Dec && self.is_ciphertext(ty, call.declaration)
    }

    /// How many bytes Y3 encodes a value of type `ty` as.
    fn wire_len(&self, ty: &Type<N>) -> u64 {
        let Type::Struct(id) = ty else {
            return 32;
        };
        let def = &self.structs[*id];
        match group::split_item(&def.name) {
            Some((curve, _)) => curve.point_len(),
            None => (def.fixed_bytes().and_then(Size::known))
                .expect("a role has no value of an unknown width"),
        }
    }

    /// The type of the result of `enc`, and of `expand` and `dec`, which the annotation of the
    /// binding gives.
    pub(super) fn produced_type(
        &mut self,
        call: &Linked,
        operands: &[ir::Expr<N>],
        annotation: Option<Type<N>>,
        span: Span,
    ) -> Option<Type<N>> {
        let last = ir::expr_type(operands.last()?);
        if call.operation == Operation::Enc {
            let width = self.wire_len(&last) + SEALED_WITH;
            return Some(Type::Struct(self.ciphertext(call.declaration, width)));
        }
        let name = call.item(call.operation.name());
        let at = self.annotation.unwrap_or(span);
        let refused = |code, message: String| Diagnostic::error(code, message, at);
        let Some(ty) = annotation else {
            let message = format!("the type of the binding decides what `{name}` returns");
            let error = refused(codes::PRIMITIVE_PLACEMENT, message);
            self.errors
                .push(error.with_help("write the type of a value, as in `let k: E.Key = ..;`"));
            return None;
        };
        let written = self.type_str(&ty);
        let declared = match &ty {
            Type::Struct(id) => self.structs[*id].declared().map(|(_, name)| name),
            _ => None,
        };
        let is_produced = match declared {
            Some(name) if call.operation == Operation::Expand => DRAWN.contains(&name),
            Some(name) => !name.starts_with("Ct<"),
            None if call.operation == Operation::Expand => self.is_fixed_bytes(&ty),
            None => self.is_encoded(&ty, at),
        };
        let error = if !is_produced {
            let message = format!("`{name}` cannot produce a `{written}`");
            refused(codes::PRIMITIVE_PLACEMENT, message)
        } else if (self.width_of(&ty)).is_some_and(|width| width.known() != Some(BYTES_PRODUCED)) {
            let message = format!("`{name}` into `{written}` is not supported yet");
            refused(codes::UNSUPPORTED, message)
                .with_help(format!("take `Bytes<{BYTES_PRODUCED}>` and slice it"))
        } else if call.operation == Operation::Dec
            && self.wire_len(&last) != self.wire_len(&ty) + SEALED_WITH
        {
            let message = format!("a `{}` cannot hold a `{written}`", self.type_str(&last));
            refused(codes::PRIMITIVE_PLACEMENT, message)
        } else {
            return Some(ty);
        };
        self.errors.push(error);
        None
    }
}
