use std::sync::Arc;

use super::{Operation, Primitive, PrimitiveKind, WIRE};
use crate::ast::BinOp;
use crate::ir::{
    Block, Bound, Contract, Expr, FuncDef, Labels, Place, Stmt, StructDef, Type, expr_type,
};
use crate::preview::hash::{Expansion, FRAME_LEN, buffer, call, joined, wrapped};
use crate::span::Span;
use crate::types::Bits;
use crate::{CONTENT, U256};

const FAILS: &str = "$fails_";
const COPIED: &str = "$first_";
const BYTES_TAG: u64 = 3;
const TEXT_TAG: u64 = 5;
/// The most that a signature scheme hashes beside the message.
const SIGNED_WITH: usize = 192;
/// The most that HMAC, HKDF and the tag of an `aead` add to the message.
const AUTHENTICATED_WITH: usize = 128;

pub(super) const SEALED: &str = "std/mb_sealed.mb";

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
    let tag = number(TEXT_TAG, Bits::B8, span);
    let args = vec![tag, Expr::Bytes { value, span }];
    let name = format!("{WIRE}::mb_item");
    (call(name.into(), args, Type::Bytes, span), len)
}

fn number(value: u64, bits: Bits, span: Span) -> Expr {
    Expr::Int {
        value: U256::from_u64(value),
        ty: Type::U(bits),
        span,
    }
}

fn operand_name(at: usize) -> String {
    format!("operand_{at}")
}

fn local(name: &str, ty: &Type, span: Span) -> Expr {
    Expr::Local {
        name: name.to_string(),
        ty: ty.clone(),
        span,
    }
}

fn bound(name: &str, value: Expr, span: Span) -> Stmt {
    Stmt::Let {
        name: name.to_string(),
        mutable: false,
        ty: expr_type(&value),
        label: None,
        value,
        span,
    }
}

/// A function that copies the first `len` bytes of its operand.
fn copying(name: String, len: u64, span: Span) -> FuncDef {
    let byte = Type::U(Bits::B8);
    let index = Type::U(Bits::B64);
    let ret = Type::Array(Box::new(byte.clone()), len);
    let out = Stmt::Let {
        name: "out".to_string(),
        mutable: true,
        ty: ret.clone(),
        label: None,
        value: Expr::ArrayRepeat {
            element: Box::new(number(0, Bits::B8, span)),
            count: len,
            elem_ty: byte.clone(),
            span,
        },
        span,
    };
    let copy = Stmt::Assign {
        place: Place::Index {
            base: Box::new(Place::Local {
                name: "out".to_string(),
            }),
            index: local("i", &index, span),
        },
        value: Expr::Index {
            base: Box::new(local("from", &Type::Bytes, span)),
            index: Box::new(local("i", &index, span)),
            ty: byte,
            span,
        },
        span,
    };
    let each = Stmt::For {
        var: "i".to_string(),
        ty: index,
        start: number(0, Bits::B64, span),
        end: number(len, Bits::B64, span),
        body: Block {
            stmts: vec![copy],
            span,
        },
        span,
    };
    let copied = Stmt::Return {
        value: Some(local("out", &ret, span)),
        span,
    };
    FuncDef {
        name,
        args_at: None,
        params: vec![("from".to_string(), Type::Bytes)],
        ret,
        labels: Labels::default(),
        contract: Contract::default(),
        body: Block {
            stmts: vec![out, each, copied],
            span,
        },
        span,
    }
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
            PrimitiveKind::Mac | PrimitiveKind::Kdf => {
                let function = format!("{module}::{}", operation.name());
                self.keyed(operation, function, args, ty, span)
            }
            PrimitiveKind::Aead => self.sealed(operation, args, ty, span),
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

    fn keyed(
        &mut self,
        operation: Operation,
        function: String,
        args: Vec<Expr>,
        ty: Type,
        span: Span,
    ) -> Expr {
        let mut args = args.into_iter();
        let key = match args.next().expect("an operation has a key or a salt") {
            text @ Expr::Bytes { .. } => text,
            key => buffer(key),
        };
        let (message, len) = self.message(args, span);
        self.longest_message = self.longest_message.max(len + AUTHENTICATED_WITH);
        if operation != Operation::Expand {
            return self.returning(function, vec![key, message], &ty, span);
        }
        let width = *(ty.fixed_bytes(self.structs)).expect("an expansion has a fixed width");
        let operands = vec![key, message, number(width, Bits::B64, span)];
        let derived = call(function.into(), operands, Type::Bytes, span);
        self.fixed(derived, width, &ty, span)
    }

    fn sealed(&mut self, operation: Operation, args: Vec<Expr>, ty: Type, span: Span) -> Expr {
        let structs = self.structs;
        let mut args = args.into_iter();
        let mut next = || args.next().expect("an `aead` operation has four operands");
        let [key, nonce, data, last] = [next(), next(), next(), next()];
        let (data, data_len) = self.message([data].into_iter(), span);
        if operation == Operation::Enc {
            let (item, _) = self.item(last);
            let width = *(ty.fixed_bytes(structs)).expect("a ciphertext has a fixed width");
            self.authenticates(data_len, width);
            let operands = vec![content(key, structs), content(nonce, structs), data, item];
            let sealed = call(
                format!("{SEALED}::seal").into(),
                operands,
                Type::Bytes,
                span,
            );
            return self.fixed(sealed, width, &ty, span);
        }
        let held = *(expr_type(&last).fixed_bytes(structs)).expect("a ciphertext");
        self.authenticates(data_len, held);
        let args = vec![key, nonce, data, last];
        let operand = |at: usize| local(&operand_name(at), &expr_type(&args[at]), span);
        let decoder = match &ty {
            _ if ty.fixed_bytes(structs).is_some() => None,
            Type::Struct(_) => Some((2, "opened_point")),
            _ => Some((1, "opened_scalar")),
        };
        let (sort, _) = decoder.unwrap_or((BYTES_TAG, ""));
        let operands = vec![
            content(operand(0), structs),
            content(operand(1), structs),
            operand(2),
            buffer(operand(3)),
            number(sort, Bits::B8, span),
        ];
        let plain = call(
            format!("{SEALED}::open").into(),
            operands,
            Type::Bytes,
            span,
        );
        let read = local("plain", &Type::Bytes, span);
        let mut stmts = vec![bound("plain", plain, span)];
        if let Some((_, decoder)) = decoder {
            let function = self.suite.function(decoder);
            self.unless_ok(&mut stmts, function, vec![read], |value| value, span);
        } else {
            let end = *(ty.fixed_bytes(structs)).expect("a plaintext of bytes") + 1;
            let len = Expr::Len {
                target: Box::new(read.clone()),
                span,
            };
            stmts.push(Stmt::Assert {
                cond: Expr::Binary {
                    op: BinOp::Eq,
                    lhs: Box::new(len),
                    rhs: Box::new(number(end, Bits::B64, span)),
                    ty: Type::Bool,
                    bound: Bound::UNKNOWN,
                    span,
                },
                blame: None,
                span,
            });
            let value = Expr::Slice {
                target: Box::new(read),
                lo: Box::new(number(1, Bits::B64, span)),
                hi: Box::new(number(end, Bits::B64, span)),
                span,
            };
            stmts.push(Stmt::Return {
                value: Some(self.fixed(value, end - 1, &ty, span)),
                span,
            });
        }
        self.rejecting(operation, args, ty, stmts, span)
    }

    fn authenticates(&mut self, data: usize, ciphertext: u64) {
        let len = data + ciphertext as usize + AUTHENTICATED_WITH;
        self.longest_message = self.longest_message.max(len);
    }

    /// The first `len` bytes of `value` as a `ty`.
    fn fixed(&mut self, value: Expr, len: u64, ty: &Type, span: Span) -> Expr {
        let name = format!("{COPIED}{len}");
        if self.made.iter().all(|function| function.name != name) {
            self.made.push(copying(name.clone(), len, span));
        }
        self.returning(name, vec![value], ty, span)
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
        let operands = (args.iter().enumerate())
            .map(|(at, arg)| {
                let operand = local(&operand_name(at), &expr_type(arg), span);
                content(operand, structs)
            })
            .collect();
        let mut stmts = Vec::new();
        let value = |value| wrapped(value, &ty, structs, span);
        self.unless_ok(&mut stmts, function.into(), operands, value, span);
        self.rejecting(operation, args, ty, stmts, span)
    }

    /// Returns the second field of what `function` returns, if the first one is true.
    fn unless_ok(
        &self,
        stmts: &mut Vec<Stmt>,
        function: Arc<str>,
        operands: Vec<Expr>,
        value: impl FnOnce(Expr) -> Expr,
        span: Span,
    ) {
        let result = self.returns[&*function].clone();
        let Type::Struct(id) = result else {
            unreachable!("a fallible function returns a struct")
        };
        let part = |field: usize| {
            let (field_name, ty) = self.structs[id].fields[field].clone();
            Expr::Field {
                base: Box::new(local("result", &result, span)),
                field,
                field_name,
                ty,
                span,
            }
        };
        let called = call(function, operands, result.clone(), span);
        stmts.extend([
            bound("result", called, span),
            Stmt::Assert {
                cond: part(0),
                blame: None,
                span,
            },
            Stmt::Return {
                value: Some(value(part(1))),
                span,
            },
        ]);
    }

    /// Calls a new function with this body, whose assertion rejects at `span`.
    fn rejecting(
        &mut self,
        operation: Operation,
        args: Vec<Expr>,
        ty: Type,
        stmts: Vec<Stmt>,
        span: Span,
    ) -> Expr {
        let params = (args.iter().enumerate())
            .map(|(at, arg)| (operand_name(at), expr_type(arg)))
            .collect();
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
