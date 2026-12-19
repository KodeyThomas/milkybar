//! Source text for a planned protocol: per role a state struct and its entries; shared helpers
//! last. No internal call carries a whole state or message block: an internal signature costs one
//! stack word per byte of a `[u8; N]`, so entries read and write those buffers inline.

use std::collections::HashMap;

use milkybar_core::span::{Diagnostic, Span};

use crate::generate::{Gen, Op, field};
use crate::*;

/// Source text with line tracking, so each `assert` and statement maps back to its protocol span.
#[derive(Default)]
struct Out {
    text: String,
    lines: usize,
    asserts: Vec<AssertSite>,
    tmp: usize,
    /// The protocol span of the lines being written.
    span: Option<Span>,
    source_map: Vec<SourceRange>,
}

impl Out {
    fn line(&mut self, s: impl AsRef<str>) {
        self.text.push_str(s.as_ref());
        self.text.push('\n');
        self.lines += 1;
        let Some(span) = self.span else { return };
        match self.source_map.last_mut() {
            Some(r) if r.span == span && r.last + 1 == self.lines => r.last = self.lines,
            _ => self.source_map.push(SourceRange {
                first: self.lines,
                last: self.lines,
                span,
            }),
        }
    }

    /// Write the lines of `f` as coming from the protocol at `span`.
    fn spanned(&mut self, span: Span, f: impl FnOnce(&mut Self)) {
        let outer = self.span.replace(span);
        f(self);
        self.span = outer;
    }

    fn assert(&mut self, cond: &str, span: Span, kind: AssertKind) {
        self.spanned(span, |out| out.line(format!("    assert({cond});")));
        self.asserts.push(AssertSite {
            line: self.lines,
            span,
            kind,
            secret: false,
        });
    }

    fn fresh(&mut self, prefix: &str) -> String {
        self.tmp += 1;
        format!("{prefix}{}", self.tmp)
    }

    /// `let mut {dst}` holding `arr[off..off + width]`.
    fn copy(&mut self, dst: &str, width: usize, arr: &str, off: usize) {
        self.line(format!(
            "    let mut {dst}: [u8; {width}] = [0u8; {width}];"
        ));
        self.line(format!(
            "    for i in 0..{width}u64 {{ {dst}[i] = {arr}[{off}u64 + i]; }}"
        ));
    }

    /// A fresh local holding `arr[off..off + width]`.
    fn get(&mut self, arr: &str, off: usize, width: usize) -> String {
        let r = self.fresh("r");
        self.copy(&r, width, arr, off);
        r
    }

    /// Copy the `width` bytes of `value` into `arr[off..off + width]`.
    fn put(&mut self, arr: &str, off: usize, value: String, width: usize) {
        let w = self.fresh("w");
        self.line(format!("    let {w} = {value};"));
        self.line(format!(
            "    for i in 0..{width}u64 {{ {arr}[{off}u64 + i] = {w}[i]; }}"
        ));
    }

    /// Store `value` of type `ty` at `arr[off..]`, in its state (`state`) or wire encoding.
    fn store(&mut self, b: &Backend, arr: &str, off: usize, value: &str, ty: Ty, state: bool) {
        match ty {
            Ty::Scalar => self.put(arr, off, format!("mbg_scalar_encode({value})"), 32),
            Ty::Point if state => {
                for (i, c) in b.coords.iter().enumerate() {
                    self.put(arr, off + 32 * i, format!("{}({value}.{c})", b.word.0), 32);
                }
                if let Some(f) = b.flag {
                    let at = off + 32 * b.coords.len();
                    self.line(format!("    if {value}.{f} {{ {arr}[{at}u64] = 1u8; }}"));
                }
            }
            Ty::Point => self.put(arr, off, format!("mbg_encode({value})"), b.point_len),
            Ty::Bytes => self.put(arr, off, value.to_string(), 32),
            Ty::Bool => self.line(format!("    if {value} {{ {arr}[{off}u64] = 1u8; }}")),
        }
    }

    /// `let mut {dst}` holding the role state serialised in `arr` (all zero when `arr` is
    /// `None`). State is trusted, so nothing is checked.
    fn load(&mut self, b: &Backend, dst: &str, role: &str, state: &[Var], arr: Option<&str>) {
        let zero = |ty| match ty {
            Ty::Scalar => "0u256",
            Ty::Point => b.identity,
            Ty::Bytes => "[0u8; 32]",
            Ty::Bool => "false",
        };
        let fields: Vec<String> = state
            .iter()
            .map(|v| format!("{}: {}", field(&v.name), zero(v.ty)))
            .collect();
        self.line(format!(
            "    let mut {dst} = {role}_State {{ {} }};",
            fields.join(", ")
        ));
        let Some(arr) = arr else { return };
        let w = format!("{dst}_w");
        self.line(format!("    let mut {w}: [u8; 32] = [0u8; 32];"));
        let read = |out: &mut Out, off: usize, to: String| {
            out.line(format!(
                "    for i in 0..32u64 {{ {w}[i] = {arr}[{off}u64 + i]; }}"
            ));
            out.line(format!("    {to};"));
        };
        for v in state {
            let f = format!("{dst}.{}", field(&v.name));
            match v.ty {
                Ty::Point => {
                    for (i, c) in b.coords.iter().enumerate() {
                        let to = format!("{f}.{c} = {}({w})", b.word.1);
                        read(self, v.offset + 32 * i, to);
                    }
                    if let Some(flag) = b.flag {
                        let at = v.offset + 32 * b.coords.len();
                        self.line(format!("    {f}.{flag} = {arr}[{at}u64] == 1u8;"));
                    }
                }
                Ty::Scalar => read(self, v.offset, format!("{f} = mbg_scalar_from32({w})")),
                Ty::Bytes => read(self, v.offset, format!("{f} = {w}")),
                Ty::Bool => self.line(format!("    {f} = {arr}[{}u64] == 1u8;", v.offset)),
            }
        }
    }
}

impl Gen<'_> {
    pub(crate) fn emit(
        self,
        consts: String,
        global: Option<Vec<(String, Span, AssertKind)>>,
        curve: Curve,
    ) -> Result<Generated, Diagnostic> {
        let mut out = Out::default();
        for l in [
            format!("// ---- generated by milkybar-proto from protocol `{}` ----", self.proto_name()),
            "// Entries are pure: (state, msgs, rand) -> state ++ outbox. See crates/milkybar-proto/README.md.".into(),
        ] {
            out.line(l);
        }
        for l in consts.lines() {
            out.line(l);
        }
        let mut roles = Vec::new();
        for (ri, r) in self.roles.iter().enumerate() {
            let mut state = Vec::new();
            let mut offset = 0;
            for (name, ty) in &r.fields {
                state.push(Var {
                    name: name.clone(),
                    ty: *ty,
                    offset,
                });
                offset += self.backend.state_len(*ty);
            }
            if offset == 0 && !r.entries.is_empty() {
                return Err(Diagnostic::error(
                    format!("role `{}` acts but holds no state", r.name),
                    self.role_span(ri),
                ));
            }
            if !r.entries.is_empty() {
                self.emit_role(&mut out, ri, &state, offset);
            }
            roles.push(Role {
                name: r.name.clone(),
                state,
                state_len: offset,
                labels: Vec::new(),
                entries: r.entries.iter().map(|b| b.entry.clone()).collect(),
            });
        }
        let global_verify = global.map(|asserts| {
            let symbol = "verify_global".to_string();
            let params: Vec<String> = self
                .referenced
                .iter()
                .map(|&r| format!("state_{}: [u8; {}]", roles[r].name, roles[r].state_len))
                .collect();
            out.line("");
            out.line(format!("fn {symbol}({}) -> () {{", params.join(", ")));
            for &r in &self.referenced {
                let (n, state) = (&roles[r].name, &roles[r].state);
                let arr = format!("state_{n}");
                out.load(self.backend, &format!("st_{n}"), n, state, Some(&arr));
            }
            for (code, span, kind) in &asserts {
                out.assert(code, *span, *kind);
            }
            out.line("}");
            GlobalVerify {
                symbol,
                roles: self.referenced.iter().copied().collect(),
            }
        });
        emit_helpers(&mut out, self.backend, &self.invs);
        self.unique_names(&out.text)?;

        let mut schedule: Vec<(_, Call)> = self
            .roles
            .iter()
            .enumerate()
            .flat_map(|(role, r)| {
                r.entries
                    .iter()
                    .enumerate()
                    .map(move |(entry, b)| (b.key, Call { role, entry }))
            })
            .collect();
        schedule.sort_by_key(|(k, _)| *k);
        Ok(Generated {
            protocol: self.proto_name().to_string(),
            roles,
            messages: self.messages,
            draws: self.draws,
            schedule: schedule.into_iter().map(|(_, c)| c).collect(),
            global_verify,
            asserts: out.asserts,
            source: out.text,
            source_map: out.source_map,
            bytes_capacity: self.hash_input.div_ceil(32).max(1) as u64,
            backend: self.backend,
            curve,
            threat: crate::generate::threat(self.proto),
            goals: crate::generate::goals(self.proto),
        })
    }

    /// Every top-level name of the program is defined once: a generated name can meet another
    /// role's (role `P_step_a` with setup entry 1 and role `P` with step `a_setup`), a helper's or a
    /// library's.
    fn unique_names(&self, source: &str) -> Result<(), Diagnostic> {
        let mut count = HashMap::new();
        for line in self.backend.prelude().lines().chain(source.lines()) {
            if let Some(rest) = ["fn ", "struct ", "const "]
                .iter()
                .find_map(|k| line.strip_prefix(k))
            {
                let end = rest
                    .find(|c: char| !c.is_alphanumeric() && c != '_')
                    .unwrap_or(rest.len());
                *count.entry(&rest[..end]).or_insert(0) += 1;
            }
        }
        let clash = self.roles.iter().enumerate().rev().find_map(|(ri, r)| {
            r.entries
                .iter()
                .map(|b| b.entry.symbol.clone())
                .chain([format!("{}_State", r.name)])
                .find(|name| count.get(name.as_str()) > Some(&1))
                .map(|name| (ri, name))
        });
        match clash {
            Some((ri, name)) => Err(Diagnostic::error(
                format!(
                    "role `{}` generates the name `{name}`, which another role or a library also defines; rename the role or the step",
                    self.roles[ri].name
                ),
                self.role_span(ri),
            )),
            None => Ok(()),
        }
    }

    fn emit_role(&self, out: &mut Out, ri: usize, state: &[Var], len: usize) {
        let r = &self.roles[ri];
        let n = &r.name;
        out.line("");
        out.line(format!("// ---- role {n}: {len}-byte state ----"));
        out.line(format!("struct {n}_State {{"));
        for v in state {
            out.line(format!(
                "    {}: {},",
                field(&v.name),
                self.backend.lang(v.ty)
            ));
        }
        out.line("}");
        for b in &r.entries {
            self.emit_entry(out, n, state, len, &b.entry, &b.ops);
        }
    }

    fn emit_entry(
        &self,
        out: &mut Out,
        role: &str,
        state: &[Var],
        len: usize,
        e: &Entry,
        ops: &[Op],
    ) {
        let verify = e.kind == EntryKind::Verify;
        let rand_len = DRAW_LEN * e.draws.len();
        let total = len + e.outbox_len;
        let mut params = Vec::new();
        if e.takes_state {
            params.push(format!("state: [u8; {len}]"));
        }
        if e.inbox_len > 0 {
            params.push(format!("msgs: [u8; {}]", e.inbox_len));
        }
        if rand_len > 0 {
            params.push(format!("rand: [u8; {rand_len}]"));
        }
        let ret = if verify {
            "()".to_string()
        } else {
            format!("[u8; {total}]")
        };
        out.line("");
        out.line(format!(
            "fn {}({}) -> {ret} {{",
            e.symbol,
            params.join(", ")
        ));
        out.load(
            self.backend,
            "st",
            role,
            state,
            e.takes_state.then_some("state"),
        );
        if !verify {
            out.line(format!("    let mut out: [u8; {total}] = [0u8; {total}];"));
        }
        for k in 0..e.draws.len() {
            out.copy(&format!("rnd_{k}"), DRAW_LEN, "rand", DRAW_LEN * k);
        }
        let (mut inbox, mut outbox) = (e.inbox.iter(), e.outbox.iter());
        for op in ops {
            match op {
                Op::Code(c, span) => out.spanned(*span, |out| out.line(format!("    {c}"))),
                Op::Assert(c, span, kind) => out.assert(c, *span, *kind),
                Op::Recv(m) => {
                    let slot = inbox.next().expect("one slot per receive");
                    out.spanned(self.message_spans[*m], |out| self.emit_recv(out, slot));
                }
                Op::Send(m) => {
                    let slot = outbox.next().expect("one slot per send");
                    let msg = &self.messages[*m];
                    let value = format!("st.{}", field(&msg.var));
                    out.spanned(self.message_spans[*m], |out| {
                        if msg.ty == Ty::Point && !self.backend.encodes_identity {
                            let kind = AssertKind::Encode(Some(*m));
                            let check = format!("mbg_encodable({value})");
                            out.assert(&check, self.message_spans[*m], kind);
                        }
                        out.store(
                            self.backend,
                            "out",
                            len + slot.offset,
                            &value,
                            msg.ty,
                            false,
                        );
                    });
                }
            }
        }
        if !verify {
            for v in state {
                out.store(
                    self.backend,
                    "out",
                    v.offset,
                    &format!("st.{}", field(&v.name)),
                    v.ty,
                    true,
                );
            }
            out.line("    return out;");
        }
        out.line("}");
    }

    /// Decode one incoming wire value; a malformed encoding is a rejection, never a trap.
    fn emit_recv(&self, out: &mut Out, slot: &Slot) {
        let msg = &self.messages[slot.message];
        let (span, kind) = (
            self.message_spans[slot.message],
            AssertKind::Decode(slot.message),
        );
        let dst = format!("st.{}", field(&msg.var));
        let off = slot.offset;
        let d = out.fresh("d");
        let raw = out.get("msgs", off, self.backend.wire_len(msg.ty));
        match msg.ty {
            Ty::Scalar | Ty::Point => {
                let (bytes, part) = match msg.ty {
                    Ty::Scalar => ("mb_bytes32", "v"),
                    _ => ("mbg_wire_bytes", "p"),
                };
                let decode = msg.ty.decode().expect("scalars and points decode");
                out.line(format!("    let {d} = {decode}({bytes}({raw}));"));
                out.assert(&format!("{d}.ok"), span, kind);
                out.line(format!("    {dst} = {d}.{part};"));
            }
            Ty::Bytes => out.line(format!("    {dst} = {raw};")),
            Ty::Bool => {
                out.assert(&format!("msgs[{off}u64] <= 1u8"), span, kind);
                out.line(format!("    {dst} = msgs[{off}u64] == 1u8;"));
            }
        }
    }
}

fn emit_helpers(out: &mut Out, b: &Backend, invs: &[Span]) {
    out.line("");
    out.line("// ---- helpers ----");
    out.line(
        "// `inv(0)` is a runtime error in the protocol tier, not a rejection: trap, never `REVERT`.",
    );
    out.line("// One copy per call site, so the trap maps to the site's protocol span.");
    for (i, &span) in invs.iter().enumerate() {
        out.line(format!("fn mbp_inv_{i}(a: u256) -> u256 {{"));
        out.spanned(span, |out| {
            for l in [
                "    if a == 0u256 {",
                "        let guard: [u8; 1] = [0u8; 1];",
                "        let past = 1u64;",
                "        return guard[past] as u256;",
                "    }",
                "    return powmod(a, MBG_Q - 2u256, MBG_Q);",
            ] {
                out.line(l);
            }
        });
        out.line("}");
    }
    out.line("");
    let (state, wire, n) = (b.state_len(Ty::Point), b.point_len, b.coords.len());
    let fields: Vec<String> = b
        .coords
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{c}: c[{i}u64]"))
        .chain(b.flag.map(|f| format!("{f}: false")))
        .collect();
    let none = match b.flag {
        Some(_) => "; all zero for the identity, which has none",
        None => "",
    };
    out.line(format!(
        "// The wire encoding of a point held in state (`{}`, each 32 bytes){none}.",
        b.coords.join(", ")
    ));
    out.line(format!(
        "fn mbp_point_wire(b: [u8; {state}]) -> [u8; {wire}] {{"
    ));
    if b.flag.is_some() {
        let at = 32 * n;
        out.line(format!(
            "    if b[{at}u64] == 1u8 {{ return [0u8; {wire}]; }}"
        ));
    }
    for l in [
        format!("    let mut c: [u256; {n}] = [0u256; {n}];"),
        format!("    for j in 0..{n}u64 {{"),
        "        let mut w: [u8; 32] = [0u8; 32];".into(),
        "        for i in 0..32u64 { w[i] = b[32u64 * j + i]; }".into(),
        format!("        c[j] = {}(w);", b.word.1),
        "    }".into(),
        format!(
            "    return mbg_encode({} {{ {} }});",
            b.point,
            fields.join(", ")
        ),
        "}".into(),
    ] {
        out.line(l);
    }
    for l in [
        "",
        "// `random(Bytes)`: the first 32 bytes of a 64-byte draw.",
        "fn mbp_first32(r: [u8; 64]) -> [u8; 32] {",
        "    let mut w: [u8; 32] = [0u8; 32];",
        "    for i in 0..32u64 { w[i] = r[i]; }",
        "    return w;",
        "}",
    ] {
        out.line(l);
    }
}
