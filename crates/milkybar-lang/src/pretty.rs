use std::fmt::Write;

use crate::draws::drawn;
use crate::ir::{self, BinOp, ConstValue, Modulus, UnOp};
use crate::types::{Label, Type};
use crate::u256::U256;

pub fn pretty_program(p: &ir::Program) -> String {
    let mut out = String::new();
    let mut w = Writer {
        out: &mut out,
        indent: 0,
        structs: &p.structs,
        fields: &p.fields,
    };

    for f in &p.fields {
        let encoding = match f.encoding {
            ir::ByteOrder::Big => "",
            ir::ByteOrder::Little => " encoding little_endian",
        };
        let _ = write!(w.out, "field {} = ", f.name);
        let _ = match &f.modulus {
            Modulus::Word(word) => {
                writeln!(w.out, "{}{encoding}; // z = {}", word.m.to_hex(), word.z)
            }
            Modulus::Wide { m, z } => writeln!(w.out, "{}{encoding}; // z = {z}", m.to_hex()),
        };
    }
    if !p.fields.is_empty() {
        w.out.push('\n');
    }

    for s in p.structs.iter().filter(|s| !s.is_checked()) {
        if s.is_enum() {
            let variants: Vec<String> = (s.variants.iter())
                .map(|v| {
                    let payload = s.fields[v.fields.clone()].iter().map(|(_, t)| w.ty(t));
                    format!("{}{}", v.name, payload_str(payload))
                })
                .collect();
            let _ = writeln!(w.out, "enum {} {{ {} }}", s.name, variants.join(", "));
            continue;
        }
        let fields: Vec<String> = s
            .fields
            .iter()
            .zip(&s.labels)
            .map(|((n, t), l)| format!("{n}: {}", w.labeled(*l, t)))
            .collect();
        let _ = writeln!(w.out, "struct {} {{ {} }}", s.name, fields.join(", "));
    }
    if !p.structs.is_empty() {
        w.out.push('\n');
    }

    for c in &p.consts {
        let _ = writeln!(w.out, "{};", pretty_const(p, c));
    }
    if !p.consts.is_empty() {
        w.out.push('\n');
    }

    for f in &p.funcs {
        let params: Vec<String> = f
            .params
            .iter()
            .enumerate()
            .map(|(i, (n, t))| {
                let label = f.labels.params.get(i).copied().flatten();
                format!("{n}: {}", w.labeled(label, t))
            })
            .collect();
        let _ = write!(
            w.out,
            "fn {}({}) -> {}",
            f.name,
            params.join(", "),
            w.labeled(f.labels.ret, &f.ret)
        );
        for clause in &f.contract.requires {
            let _ = write!(w.out, " requires {}", w.expr(&clause.cond));
        }
        for clause in &f.contract.ensures {
            let _ = write!(w.out, " ensures {}", w.expr(&clause.cond));
        }
        w.out.push_str(" {\n");
        w.indent += 1;
        w.block(&f.body);
        w.indent -= 1;
        w.out.push_str("}\n\n");
    }

    for t in &p.tests {
        let _ = writeln!(w.out, "test {:?} {{", t.name);
        w.indent += 1;
        w.block(&t.body);
        w.indent -= 1;
        w.out.push_str("}\n\n");
    }

    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

pub fn pretty_const(p: &ir::Program, c: &ir::ConstDef) -> String {
    let value = const_str(&c.value, &c.ty, &p.structs);
    format!("const {}: {} = {value}", c.name, pretty_type(p, &c.ty))
}

pub fn pretty_expr(p: &ir::Program, e: &ir::Expr) -> String {
    Writer {
        out: &mut String::new(),
        indent: 0,
        structs: &p.structs,
        fields: &p.fields,
    }
    .expr(e)
}

pub fn pretty_place(p: &ir::Program, place: &ir::Place) -> String {
    Writer {
        out: &mut String::new(),
        indent: 0,
        structs: &p.structs,
        fields: &p.fields,
    }
    .place(place)
}

pub fn pretty_type(p: &ir::Program, t: &Type) -> String {
    match t {
        Type::Struct(id) => p.structs[*id].name.clone(),
        Type::Field(id) => p.fields[*id].name.clone(),
        Type::Array(elem, n) => format!("[{}; {n}]", pretty_type(p, elem)),
        other => other.to_string(),
    }
}

pub fn pretty_labelled_type(p: &ir::Program, t: &Type, label: Option<Label>) -> String {
    let ty = pretty_type(p, t);
    if let Some(label) = label {
        format!("{label} {ty}")
    } else {
        ty
    }
}

fn int_str(x: U256, ty: &Type) -> String {
    if ty.int().is_some_and(|int| int.is_negative(x)) {
        format!("-{}", x.wrapping_neg().to_hex())
    } else {
        x.to_hex()
    }
}

fn const_str(v: &ConstValue, ty: &Type, structs: &[ir::StructDef]) -> String {
    match (v, ty) {
        (ConstValue::Int(x, _) | ConstValue::Field(x, _), _) => int_str(*x, ty),
        (ConstValue::Wide(x, _) | ConstValue::WideField(x, _), _) => x.value.to_hex(),
        (ConstValue::Bool(b), _) => b.to_string(),
        (ConstValue::Bytes(b), _) => bytes_str(b),
        (ConstValue::Unit, _) => "()".to_string(),
        (ConstValue::Array(items), Type::Array(elem, _)) => {
            let items: Vec<String> = items.iter().map(|i| const_str(i, elem, structs)).collect();
            format!("[{}]", items.join(", "))
        }
        (ConstValue::Struct(_, items), Type::Struct(id)) => {
            let def = &structs[*id];
            if let Some(value) = v.fixed_bytes(structs) {
                return bytes_str(&value);
            }
            if let Some(ConstValue::Int(tag, _)) = items.first()
                && let Some(variant) = variant_of(def, *tag)
            {
                let payload = (variant.fields.clone())
                    .map(|slot| const_str(&items[slot], &def.fields[slot].1, structs));
                return format!("{}::{}{}", def.name, variant.name, payload_str(payload));
            }
            let fields: Vec<String> = items
                .iter()
                .zip(&def.fields)
                .map(|(i, (n, t))| format!("{n}: {}", const_str(i, t, structs)))
                .collect();
            format!("{} {{ {} }}", def.name, fields.join(", "))
        }
        _ => "<?>".to_string(),
    }
}

fn variant_of(def: &ir::StructDef, tag: U256) -> Option<&ir::Variant> {
    def.variants.get(usize::try_from(tag.to_u64()?).ok()?)
}

fn payload_str(payload: impl ExactSizeIterator<Item = String>) -> String {
    if payload.len() == 0 {
        String::new()
    } else {
        format!("({})", payload.collect::<Vec<_>>().join(", "))
    }
}

pub(crate) fn bytes_str(b: &[u8]) -> String {
    let mut s = String::from("b\"");
    for &byte in b {
        match byte {
            b'\\' => s.push_str("\\\\"),
            b'"' => s.push_str("\\\""),
            b'\n' => s.push_str("\\n"),
            b'\t' => s.push_str("\\t"),
            b'\r' => s.push_str("\\r"),
            0x20..=0x7e => s.push(byte as char),
            _ => s.push_str(&format!("\\x{byte:02x}")),
        }
    }
    s.push('"');
    s
}

struct Writer<'a> {
    out: &'a mut String,
    indent: usize,
    structs: &'a [ir::StructDef],
    fields: &'a [ir::FieldDef],
}

impl Writer<'_> {
    fn pad(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
    }

    fn ty(&self, t: &Type) -> String {
        match t {
            Type::Struct(id) => self.structs[*id].name.clone(),
            Type::Field(id) => self.fields[*id].name.clone(),
            other => other.to_string(),
        }
    }

    fn labeled(&self, label: Option<Label>, t: &Type) -> String {
        match label {
            Some(l) => format!("{l} {}", self.ty(t)),
            None => self.ty(t),
        }
    }

    fn block(&mut self, b: &ir::Block) {
        for s in &b.stmts {
            self.stmt(s);
        }
    }

    fn stmt(&mut self, s: &ir::Stmt) {
        self.pad();
        match s {
            ir::Stmt::Let {
                name,
                mutable,
                ty,
                label,
                value,
                span,
            } => {
                let m = if *mutable { "mut " } else { "" };
                let _ = writeln!(
                    self.out,
                    "let {m}{name}: {} = {};{}",
                    self.labeled(*label, ty),
                    self.expr(value),
                    self.span(span)
                );
            }
            ir::Stmt::Assign { place, value, span } => {
                let _ = writeln!(
                    self.out,
                    "{} = {};{}",
                    self.place(place),
                    self.expr(value),
                    self.span(span)
                );
            }
            ir::Stmt::Call(e) => {
                let _ = writeln!(self.out, "{};{}", self.expr(e), self.span(&e.span()));
            }
            ir::Stmt::Block(b) => {
                self.out.push_str("{\n");
                self.indent += 1;
                self.block(b);
                self.indent -= 1;
                self.pad();
                self.out.push_str("}\n");
            }
            ir::Stmt::If {
                cond,
                then,
                els,
                span,
            } => {
                let _ = writeln!(self.out, "if {} {{{}", self.expr(cond), self.span(span));
                self.indent += 1;
                self.block(then);
                self.indent -= 1;
                self.pad();
                if let Some(els) = els {
                    self.out.push_str("} else ");
                    if matches!(**els, ir::Stmt::If { .. }) {
                        self.else_if(els);
                    } else {
                        self.out.push_str("{\n");
                        self.indent += 1;
                        match &**els {
                            ir::Stmt::Block(b) => self.block(b),
                            other => self.stmt(other),
                        }
                        self.indent -= 1;
                        self.pad();
                        self.out.push_str("}\n");
                    }
                } else {
                    self.out.push_str("}\n");
                }
            }
            ir::Stmt::For {
                var,
                ty,
                start,
                end,
                body,
                span,
            } => {
                let _ = writeln!(
                    self.out,
                    "for {var}: {} in {}..{} {{{}",
                    self.ty(ty),
                    self.expr(start),
                    self.expr(end),
                    self.span(span)
                );
                self.indent += 1;
                self.block(body);
                self.indent -= 1;
                self.pad();
                self.out.push_str("}\n");
            }
            ir::Stmt::Return { value, span } => match value {
                Some(v) => {
                    let _ = writeln!(self.out, "return {};{}", self.expr(v), self.span(span));
                }
                None => {
                    let _ = writeln!(self.out, "return;{}", self.span(span));
                }
            },
            ir::Stmt::Assert { cond, span, .. } => {
                let _ = writeln!(self.out, "assert({});{}", self.expr(cond), self.span(span));
            }
        }
    }

    fn else_if(&mut self, s: &ir::Stmt) {
        if let ir::Stmt::If {
            cond, then, els, ..
        } = s
        {
            self.out.push_str(&format!("if {} {{\n", self.expr(cond)));
            self.indent += 1;
            self.block(then);
            self.indent -= 1;
            self.pad();
            if let Some(els) = els {
                self.out.push_str("} else ");
                if matches!(**els, ir::Stmt::If { .. }) {
                    self.else_if(els);
                } else {
                    self.out.push_str("{\n");
                    self.indent += 1;
                    match &**els {
                        ir::Stmt::Block(b) => self.block(b),
                        other => self.stmt(other),
                    }
                    self.indent -= 1;
                    self.pad();
                    self.out.push_str("}\n");
                }
            } else {
                self.out.push_str("}\n");
            }
        }
    }

    fn place(&self, p: &ir::Place) -> String {
        match p {
            ir::Place::Local { name } => name.clone(),
            ir::Place::Index { base, index } => {
                format!("{}[{}]", self.place(base), self.expr(index))
            }
            ir::Place::Field {
                base, field_name, ..
            } => {
                format!("{}.{}", self.place(base), field_name)
            }
        }
    }

    fn expr(&self, e: &ir::Expr) -> String {
        match e {
            ir::Expr::Int { value, ty, .. } => int_str(*value, ty),
            ir::Expr::Wide { value, .. } => value.to_hex(),
            ir::Expr::Bool { value, .. } => value.to_string(),
            ir::Expr::Bytes { value, .. } => bytes_str(value),
            ir::Expr::Unit { .. } => "()".to_string(),
            ir::Expr::Local { name, .. } => name.clone(),
            ir::Expr::Const { name, .. } => name.clone(),
            ir::Expr::Unary { op, operand, .. } => {
                format!("{}{}", unop_str(*op), self.expr(operand))
            }
            ir::Expr::Binary { op, lhs, rhs, .. } => {
                format!("({} {} {})", self.expr(lhs), binop_str(*op), self.expr(rhs))
            }
            ir::Expr::Call { ret, .. } if drawn(e).is_some() => format!("random({})", self.ty(ret)),
            ir::Expr::Call { name, args, .. } => {
                let args: Vec<String> = args.iter().map(|a| self.expr(a)).collect();
                format!("{name}({})", args.join(", "))
            }
            ir::Expr::Field {
                base, field_name, ..
            } => {
                format!("{}.{}", self.expr(base), field_name)
            }
            ir::Expr::Index { base, index, .. } => {
                format!("{}[{}]", self.expr(base), self.expr(index))
            }
            ir::Expr::Len { target, .. } => format!("len({})", self.expr(target)),
            ir::Expr::Cast { value, ty, .. } => {
                format!("({} as {})", self.expr(value), self.ty(ty))
            }
            ir::Expr::StructLit {
                name, id, fields, ..
            } => {
                if let Some(value) = e.fixed_bytes(self.structs) {
                    return bytes_str(&value);
                }
                let value = |slot| fields.iter().find(|(at, ..)| *at == slot).map(|f| &f.2);
                if let Some(ir::Expr::Int { value: tag, .. }) = value(0)
                    && let Some(variant) = variant_of(&self.structs[*id], *tag)
                {
                    let payload = (variant.fields.clone())
                        .map(|slot| value(slot).map_or_else(String::new, |v| self.expr(v)));
                    return format!("{name}::{}{}", variant.name, payload_str(payload));
                }
                let fields: Vec<String> = fields
                    .iter()
                    .map(|(_, n, v)| format!("{n}: {}", self.expr(v)))
                    .collect();
                format!("{name} {{ {} }}", fields.join(", "))
            }
            ir::Expr::ArrayLit { elements, .. } => {
                let elems: Vec<String> = elements.iter().map(|el| self.expr(el)).collect();
                format!("[{}]", elems.join(", "))
            }
            ir::Expr::ArrayRepeat { element, count, .. } => {
                format!("[{}; {}]", self.expr(element), count)
            }
            ir::Expr::Builtin {
                builtin: builtin @ (ir::Builtin::Hash | ir::Builtin::Primitive(_)),
                args,
                ty,
                ..
            } => {
                let name = match builtin {
                    ir::Builtin::Primitive(primitive) => primitive.written_name(self.structs),
                    _ if ty.is_field() => "hash_scalar".to_string(),
                    _ => "hash".to_string(),
                };
                let args = args.iter().map(|arg| match arg {
                    ir::Expr::Bytes { value, .. } => {
                        format!("{:?}", String::from_utf8_lossy(value))
                    }
                    _ => self.expr(arg),
                });
                format!("{name}({})", args.collect::<Vec<_>>().join(", "))
            }
            ir::Expr::Builtin { builtin, args, .. } => {
                let args: Vec<String> = args.iter().map(|a| self.expr(a)).collect();
                let name = match builtin {
                    ir::Builtin::Join => return format!("({})", args.join(" ++ ")),
                    ir::Builtin::Slice => return format!("{}[{}]", args[0], args[1..].join("..")),
                    ir::Builtin::Field(id, f) if f.is_associated() => {
                        format!("{}::{}", self.fields[*id].name, f.name())
                    }
                    b => b.name().to_string(),
                };
                format!("{name}({})", args.join(", "))
            }
            ir::Expr::Declassify { value, reason, .. } => {
                format!("declassify({}, {reason:?})", self.expr(value))
            }
            ir::Expr::Match { subject, arms, .. } => {
                let Type::Struct(id) = ir::expr_type(subject) else {
                    return "<?>".to_string();
                };
                let def = &self.structs[id];
                let arms: Vec<String> = (arms.iter())
                    .map(|arm| {
                        let bindings = arm.bindings.iter().map(|(name, _)| name.clone());
                        format!(
                            "{}::{}{} => {}",
                            def.name,
                            def.variants[arm.variant].name,
                            payload_str(bindings),
                            self.expr(&arm.value)
                        )
                    })
                    .collect();
                format!("match {} {{ {} }}", self.expr(subject), arms.join(", "))
            }
            ir::Expr::Slice { target, lo, hi, .. } => {
                format!(
                    "{}[{}..{}]",
                    self.expr(target),
                    self.expr(lo),
                    self.expr(hi)
                )
            }
        }
    }

    fn span(&self, span: &crate::span::Span) -> String {
        format!(" /* @{}:{} */", span.start, span.end)
    }
}

fn unop_str(op: UnOp) -> &'static str {
    match op {
        UnOp::Not => "!",
        UnOp::BitNot => "~",
        UnOp::Neg => "-",
    }
}

pub(crate) fn binop_str(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::WrapAdd => "+%",
        BinOp::WrapSub => "-%",
        BinOp::WrapMul => "*%",
        BinOp::Div => "/",
        BinOp::Rem => "%",
        BinOp::Shl => "<<",
        BinOp::Shr => ">>",
        BinOp::BitAnd => "&",
        BinOp::BitOr => "|",
        BinOp::BitXor => "^",
        BinOp::And => "&&",
        BinOp::Or => "||",
        BinOp::Eq => "==",
        BinOp::Ne => "!=",
        BinOp::Lt => "<",
        BinOp::Le => "<=",
        BinOp::Gt => ">",
        BinOp::Ge => ">=",
    }
}
