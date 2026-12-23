use super::{Operation, Primitive, PrimitiveKind, WIRE};
use crate::ir::{Block, Contract, Expr, FuncDef, Labels, Stmt, StructDef, Type, expr_type};
use crate::preview::hash::{Expansion, FRAME_LEN, call, joined, wrapped};
use crate::span::Span;
use crate::types::Bits;
use crate::{CONTENT, U256};

const FAILS: &str = "$fails_";
const TEXT_TAG: u64 = 5;
/// The most that a signature scheme hashes beside the message.
const SIGNED_WITH: usize = 192;

/// The operation whose failure `function` rejects, if the expansion made it for one.
pub fn failing_operation(function: &str) -> Option<&str> {
    Some(function.strip_prefix(FAILS)?.split_once('_')?.0)
}

/// The array of bytes in a declared type.
fn content_type<'s>(ty: &Type, structs: &'s [StructDef]) -> &'s Type {
    let Type::Struct(id) = ty else {
        unreachable!("a declared type is a struct")
    };
    &structs[*id].fields[0].1
}

fn content(value: Expr, structs: &[StructDef]) -> Expr {
    let ty = content_type(&expr_type(&value), structs).clone();
    let span = value.span();
    Expr::Field {
        base: Box::new(value),
        field: 0,
        field_name: CONTENT.to_string(),
        ty,
        span,
    }
}

/// The item of a string literal, whose type tag differs from that of bytes.
fn text_item(value: Vec<u8>, span: Span) -> (Expr, usize) {
    let len = FRAME_LEN + value.len();
    let tag = Expr::Int {
        value: U256::from_u64(TEXT_TAG),
        ty: Type::U(Bits::B8),
        span,
    };
    let args = vec![tag, Expr::Bytes { value, span }];
    let name = format!("{WIRE}::mb_item");
    (call(name.into(), args, Type::Bytes, span), len)
}

impl Expansion<'_> {
    pub(in crate::preview) fn primitive(
        &mut self,
        primitive: Primitive,
        args: Vec<Expr>,
        ty: Type,
        span: Span,
    ) -> Expr {
        let declared = primitive.declared(self.structs);
        let mut lines = self.primitives.iter();
        let line = lines.find(|line| line.name.0 == declared);
        let line = line.expect("an operation of a declared primitive");
        let module = line.module().expect("a scheme that the VM runs");
        let operation = primitive.operation;
        match primitive.kind {
            PrimitiveKind::Sig => {
                let scheme = &line.scheme.0;
                let function = format!("{module}::mbs_{scheme}_{}", operation.name());
                self.signature(operation, function, args, ty, span)
            }
            PrimitiveKind::Kem => {
                let function = format!("{module}::{}", operation.name());
                self.encapsulation(operation, function, args, ty, span)
            }
            PrimitiveKind::Mac | PrimitiveKind::Kdf | PrimitiveKind::Aead => {
                unreachable!("the linker refuses this declaration")
            }
        }
    }

    /// Calls a function of the library that takes `operands` and returns the content of `ty`.
    fn returning(&self, function: String, operands: Vec<Expr>, ty: &Type, span: Span) -> Expr {
        let ret = content_type(ty, self.structs).clone();
        let value = call(function.into(), operands, ret, span);
        wrapped(value, ty, self.structs, span)
    }

    fn signature(
        &mut self,
        operation: Operation,
        function: String,
        args: Vec<Expr>,
        ty: Type,
        span: Span,
    ) -> Expr {
        let mut args = args.into_iter();
        let key = args.next().expect("a signature scheme has a key");
        let mut operands = vec![content(key, self.structs)];
        if operation == Operation::Pk {
            return self.returning(function, operands, &ty, span);
        }
        let signature = (operation == Operation::Verify)
            .then(|| args.next_back())
            .flatten();
        let (message, len) = self.message(args, span);
        self.longest_message = self.longest_message.max(len + SIGNED_WITH);
        operands.push(message);
        let Some(signature) = signature else {
            return self.returning(function, operands, &ty, span);
        };
        operands.push(content(signature, self.structs));
        call(function.into(), operands, ty, span)
    }

    fn encapsulation(
        &mut self,
        operation: Operation,
        function: String,
        args: Vec<Expr>,
        ty: Type,
        span: Span,
    ) -> Expr {
        if matches!(operation, Operation::Key | Operation::Decaps) {
            return self.fallible(operation, function, args, ty, span);
        }
        let structs = self.structs;
        let operands = args.into_iter().map(|arg| content(arg, structs)).collect();
        self.returning(function, operands, &ty, span)
    }

    /// Calls a function of the library that returns whether it succeeded and the content of `ty`,
    /// and rejects at `span` if it failed.
    fn fallible(
        &mut self,
        operation: Operation,
        function: String,
        args: Vec<Expr>,
        ty: Type,
        span: Span,
    ) -> Expr {
        let structs = self.structs;
        let result = self.returns[&function].clone();
        let Type::Struct(id) = result else {
            unreachable!("a fallible function returns a struct")
        };
        let local = |name: &str, ty: &Type| Expr::Local {
            name: name.to_string(),
            ty: ty.clone(),
            span,
        };
        let part = |field: usize| {
            let (field_name, ty) = structs[id].fields[field].clone();
            Expr::Field {
                base: Box::new(local("result", &result)),
                field,
                field_name,
                ty,
                span,
            }
        };
        let params: Vec<_> = (args.iter().enumerate())
            .map(|(i, arg)| (format!("operand_{i}"), expr_type(arg)))
            .collect();
        let operands = (params.iter())
            .map(|(name, ty)| content(local(name, ty), structs))
            .collect();
        let stmts = vec![
            Stmt::Let {
                name: "result".to_string(),
                mutable: false,
                ty: result.clone(),
                label: None,
                value: call(function.into(), operands, result.clone(), span),
                span,
            },
            Stmt::Assert {
                cond: part(0),
                blame: None,
                span,
            },
            Stmt::Return {
                value: Some(wrapped(part(1), &ty, structs, span)),
                span,
            },
        ];
        let name = format!("{FAILS}{}_{}", operation.name(), span.start);
        let symbol = name.as_str().into();
        self.made.push(FuncDef {
            name,
            args_at: None,
            params,
            ret: ty.clone(),
            labels: Labels::default(),
            contract: Contract::default(),
            body: Block { stmts, span },
            span,
        });
        call(symbol, args, ty, span)
    }

    /// The items of `operands` joined, with their length. A string literal is an operand of type
    /// `bytes`.
    fn message(&mut self, operands: impl Iterator<Item = Expr>, span: Span) -> (Expr, usize) {
        let mut len = 0;
        let items: Vec<_> = operands
            .map(|operand| {
                let (item, item_len) = match operand {
                    Expr::Bytes { value, span } => text_item(value, span),
                    operand => self.item(operand),
                };
                len += item_len;
                item
            })
            .collect();
        (joined(items, span), len)
    }
}
