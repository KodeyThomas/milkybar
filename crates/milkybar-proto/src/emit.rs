use std::collections::{BTreeSet, HashMap};

use milkybar_core::ast::BindingKind;
use milkybar_core::span::{Diagnostic, Span};

use crate::generate::{Gen, GlobalAssert, Helper, Op, field};
use crate::labels::{Label, Labelling, Origin};
use crate::*;

pub(crate) const CHECKED: &str = "the outcome of a protocol check is public";
const IDENTITY: &str = "the identity is k = 0 mod N, which every protocol rejects";

#[derive(Default)]
struct Out {
    text: String,
    lines: usize,
    asserts: Vec<AssertSite>,
    tmp: usize,
    span: Option<Span>,
    source_map: Vec<SourceRange>,
    entry: String,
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

    fn spanned(&mut self, span: Span, f: impl FnOnce(&mut Self)) {
        let outer = self.span.replace(span);
        f(self);
        self.span = outer;
    }

    fn assert(&mut self, cond: &str, span: Span, kind: AssertKind, secret: bool) {
        let line = match (kind, secret) {
            (AssertKind::Protocol, true) => {
                format!("    assert(declassify({cond}, \"{CHECKED}\"));")
            }
            (AssertKind::Encode(_), true) => {
                format!("    assert(declassify({cond}, \"{IDENTITY}\"));")
            }
            _ => format!("    assert({cond});"),
        };
        self.spanned(span, |out| out.line(line));
        let before = self.asserts.last().filter(|site| site.entry == self.entry);
        let tag = before.map_or(1, |site| site.tag + 1);
        self.asserts.push(AssertSite {
            entry: self.entry.clone(),
            function: self.entry.clone(),
            tag,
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

    fn copy(&mut self, dst: &str, width: usize, arr: &str, off: usize) {
        self.line(format!(
            "    let mut {dst}: [u8; {width}] = [0u8; {width}];"
        ));
        self.line(format!(
            "    for i in 0..{width}u64 {{ {dst}[i] = {arr}[{off}u64 + i]; }}"
        ));
    }

    fn get(&mut self, arr: &str, off: usize, width: usize) -> String {
        let r = self.fresh("r");
        self.copy(&r, width, arr, off);
        r
    }

    fn put(&mut self, arr: &str, off: usize, value: String, width: usize) {
        let w = self.fresh("w");
        self.line(format!("    let {w} = {value};"));
        self.line(format!(
            "    for i in 0..{width}u64 {{ {arr}[{off}u64 + i] = {w}[i]; }}"
        ));
    }

    fn store(
        &mut self,
        b: &Backend,
        arr: &str,
        off: usize,
        value: &str,
        ty: Ty,
        state: Option<bool>,
    ) {
        match ty {
            Ty::Scalar => self.put(arr, off, format!("g::mbg_scalar_encode({value})"), 32),
            Ty::Point if state.is_some() => {
                let secret = state == Some(true);
                for (i, c) in b.coords.iter().enumerate() {
                    self.put(arr, off + 32 * i, format!("{}({value}.{c})", b.word.0), 32);
                }
                if let Some(f) = b.flag {
                    let at = off + 32 * b.coords.len();
                    let flag = match secret {
                        true => format!("declassify({value}.{f}, \"{IDENTITY}\")"),
                        false => format!("{value}.{f}"),
                    };
                    self.line(format!(
                        "    if {flag} {{ {arr}[{at}u64] = 1u8; }} else {{ {arr}[{at}u64] = 0u8; }}"
                    ));
                }
            }
            Ty::Point => self.put(arr, off, format!("g::mbg_encode({value})"), b.point_len),
            Ty::Bytes(n) => self.put(arr, off, value.to_string(), n),
            Ty::Bool => self.line(format!("    {arr}[{off}u64] = {value} as u8;")),
            Ty::Counter => self.put(arr, off, format!("{}({value})", Helper::Be64.name()), 8),
        }
    }

    fn load(
        &mut self,
        b: &Backend,
        dst: &str,
        role: &str,
        state: &[Var],
        from: Option<(&str, &BTreeSet<&str>)>,
        public: &[Option<String>],
    ) {
        let zero = |ty| match ty {
            Ty::Scalar => "0u256".to_string(),
            Ty::Point => b.identity.to_string(),
            Ty::Bytes(n) => format!("[0u8; {n}]"),
            Ty::Bool => "false".to_string(),
            Ty::Counter => "0u64".to_string(),
        };
        let fields: Vec<String> = state
            .iter()
            .map(|v| format!("{}: {}", field(&v.name), zero(v.ty)))
            .collect();
        self.line(format!(
            "    let mut {dst} = {role}_State {{ {} }};",
            fields.join(", ")
        ));
        let Some((arr, loaded)) = from else { return };
        let fields =
            || (state.iter().zip(public)).filter(|(v, _)| loaded.contains(v.name.as_str()));
        let w = format!("{dst}_w");
        if fields().any(|(v, _)| matches!(v.ty, Ty::Scalar | Ty::Point | Ty::BYTES)) {
            self.line(format!("    let mut {w}: [u8; 32] = [0u8; 32];"));
        }
        let read = |out: &mut Self, off: usize, to: String| {
            out.line(format!(
                "    for i in 0..32u64 {{ {w}[i] = {arr}[{off}u64 + i]; }}"
            ));
            out.line(format!("    {to};"));
        };
        for (v, public) in fields() {
            let f = format!("{dst}.{}", field(&v.name));
            let set = |lhs: String, value: String| match public {
                Some(reason) => format!("{lhs} = declassify({value}, \"{reason}\")"),
                None => format!("{lhs} = {value}"),
            };
            match v.ty {
                Ty::Point => {
                    for (i, c) in b.coords.iter().enumerate() {
                        let to = set(format!("{f}.{c}"), format!("{}({w})", b.word.1));
                        read(self, v.offset + 32 * i, to);
                    }
                    if let Some(flag) = b.flag {
                        let at = v.offset + 32 * b.coords.len();
                        let to = set(format!("{f}.{flag}"), format!("{arr}[{at}u64] == 1u8"));
                        self.line(format!("    {to};"));
                    }
                }
                Ty::Scalar => read(self, v.offset, set(f, format!("g::mbg_scalar_from32({w})"))),
                Ty::BYTES => read(self, v.offset, set(f, w.clone())),
                Ty::Bytes(n) => {
                    let r = self.get(arr, v.offset, n);
                    self.line(format!("    {};", set(f, r)));
                }
                Ty::Bool => {
                    let to = set(f, format!("{arr}[{}u64] == 1u8", v.offset));
                    self.line(format!("    {to};"));
                }
                Ty::Counter => {
                    let r = self.get(arr, v.offset, 8);
                    let to = set(f, format!("{}({r})", Helper::FromBe64.name()));
                    self.line(format!("    {to};"));
                }
            }
        }
    }
}

impl Gen<'_> {
    pub(crate) fn emit(
        self,
        consts: String,
        global: Option<Vec<GlobalAssert>>,
        curve: Curve,
        labels: &Labelling,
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
                    persistent: r.persistent.contains(name),
                });
                offset += self.backend.state_len(*ty);
            }
            if offset == 0 && !r.entries.is_empty() {
                return Err(Diagnostic::error(
                    milkybar_core::codes::NOT_COMPILABLE,
                    format!("role `{}` acts but holds no state", r.name),
                    self.role_span(ri),
                ));
            }
            if !r.entries.is_empty() {
                self.emit_role(&mut out, ri, &state, offset, labels);
            }
            roles.push(Role {
                name: r.name.clone(),
                state,
                state_len: offset,
                labels: labels.roles[ri].clone(),
                entries: r.entries.iter().map(|b| b.entry.clone()).collect(),
            });
        }
        let global_verify = global.map(|asserts| {
            let symbol = "verify_global".to_string();
            let params: Vec<String> = self
                .referenced
                .iter()
                .map(|&r| {
                    let (n, len) = (&roles[r].name, roles[r].state_len);
                    format!("state_{n}: secret [u8; {len}]")
                })
                .collect();
            out.line("");
            out.entry.clone_from(&symbol);
            out.line(format!("fn {symbol}({}) -> () {{", params.join(", ")));
            for &r in &self.referenced {
                let (n, state) = (&roles[r].name, &roles[r].state);
                let arr = format!("state_{n}");
                let loaded = (asserts.iter().flat_map(|(.., reads)| reads))
                    .filter_map(|read| read.strip_prefix(n.as_str())?.strip_prefix('.'))
                    .collect();
                let public = self.public_at_load(r, labels, usize::MAX);
                out.load(
                    self.backend,
                    &format!("st_{n}"),
                    n,
                    state,
                    Some((&arr, &loaded)),
                    &public,
                );
            }
            let live: BTreeSet<String> = self
                .referenced
                .iter()
                .flat_map(|&r| {
                    let (role, labels) = (&roles[r], &labels.roles[r]);
                    role.state
                        .iter()
                        .zip(labels)
                        .filter(|(_, l)| l.secret)
                        .map(|(v, _)| format!("{}.{}", role.name, v.name))
                })
                .collect();
            for (code, span, kind, reads) in &asserts {
                let secret = reads.iter().any(|v| live.contains(v));
                out.assert(code, *span, *kind, secret);
            }
            out.line("}");
            GlobalVerify {
                symbol,
                roles: self.referenced.iter().copied().collect(),
            }
        });
        emit_helpers(&mut out, self.backend, &self.invs);
        emit_byte_helpers(&mut out, &self.helpers);
        for a in &mut out.asserts {
            a.secret = a.kind == AssertKind::Protocol && labels.secret_check(a.span);
        }
        let (primitives, psks) = crate::generate::prims::declarations(&self);
        self.unique_names(&out.text)?;
        let backend = self.backend.imports(out.text.contains("wire::mb_"));
        let sha256 = match out.text.contains("sha256::") {
            true => "import \"std/sha256.mb\" as sha256;\n",
            false => "",
        };
        let prims = crate::generate::prims::imports(&self);
        let imports = match (sha256, prims.as_str()) {
            ("", "") => backend,
            _ => format!("{}\n{sha256}{}\n", backend.trim_end(), prims.trim_end()),
        };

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
            imports,
            libraries: String::new(),
            source: out.text,
            source_map: out.source_map,
            bytes_capacity: milkybar_lower::ceil_words(self.hash_input as u64).max(1),
            backend: self.backend,
            curve,
            threat: crate::generate::threat(self.proto),
            goals: crate::generate::goals(self.proto),
            primitives,
            psks,
        })
    }

    fn unique_names(&self, source: &str) -> Result<(), Diagnostic> {
        let mut count = HashMap::new();
        for line in source.lines() {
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
                .chain(r.entries.iter().map(|b| format!("{}_Out", b.entry.symbol)))
                .chain([format!("{}_State", r.name)])
                .find(|name| count.get(name.as_str()) > Some(&1))
                .map(|name| (ri, name))
        });
        match clash {
            Some((ri, name)) => Err(Diagnostic::error(
                milkybar_core::codes::GENERATED_NAME_CLASH,
                format!(
                    "role `{}` generates the name `{name}`, which another role or a helper also defines; rename the role or the step",
                    self.roles[ri].name
                ),
                self.role_span(ri),
            )),
            None => Ok(()),
        }
    }

    fn public_at_load(&self, ri: usize, labels: &Labelling, entry: usize) -> Vec<Option<String>> {
        let r = &self.roles[ri];
        let first_send = |var: &str| {
            r.entries.iter().position(|b| {
                b.ops.iter().any(|op| {
                    matches!(op, Op::Send(m) if self.messages[*m].var == var
                        && matches!(self.messages[*m].channel, Channel::Wire { .. }))
                })
            })
        };
        r.fields
            .iter()
            .zip(&labels.roles[ri])
            .map(|((name, _), l)| {
                let origin = l.origin.name();
                match first_send(name) {
                    _ if l.secret => None,
                    _ if !labels.tainted[ri].contains(name) => Some(format!("label:{origin}")),
                    Some(s) if s >= entry => None,
                    Some(_) => Some(format!("label:{origin}, sent")),
                    None => Some(format!("label:{origin}")),
                }
            })
            .collect()
    }

    fn loads_and_stores<'a>(&'a self, ops: &'a [Op]) -> (BTreeSet<&'a str>, BTreeSet<&'a str>) {
        let (mut loads, mut stores) = (BTreeSet::new(), BTreeSet::new());
        for op in ops {
            let (reads, write) = match op {
                Op::Bind { var, reads, .. } | Op::Set { var, reads, .. } => {
                    (reads.as_slice(), Some(var))
                }
                Op::Assert { reads, .. } => (reads.as_slice(), None),
                Op::Recv(m) => ([].as_slice(), Some(&self.messages[*m].var)),
                Op::Send(m) => (std::slice::from_ref(&self.messages[*m].var), None),
            };
            loads.extend((reads.iter().map(String::as_str)).filter(|v| !stores.contains(v)));
            stores.extend(write.map(String::as_str));
        }
        (loads, stores)
    }

    fn emit_role(&self, out: &mut Out, ri: usize, state: &[Var], len: usize, labels: &Labelling) {
        let r = &self.roles[ri];
        let n = &r.name;
        out.line("");
        out.line(format!("// ---- role {n}: {len}-byte state ----"));
        out.line(format!("struct {n}_State {{"));
        for (v, l) in state.iter().zip(&labels.roles[ri]) {
            let secret = if l.secret { "secret " } else { "" };
            let (name, ty) = (field(&v.name), self.backend.lang(v.ty));
            out.line(format!("    {name}: {secret}{ty},"));
        }
        out.line("}");
        for (ei, b) in r.entries.iter().enumerate() {
            let public = self.public_at_load(ri, labels, ei);
            let labels = &labels.roles[ri];
            self.emit_entry(out, ri, state, len, &b.entry, &b.ops, &public, labels);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_entry(
        &self,
        out: &mut Out,
        ri: usize,
        state: &[Var],
        len: usize,
        e: &Entry,
        ops: &[Op],
        public: &[Option<String>],
        labels: &[Label],
    ) {
        let role = &self.roles[ri].name;
        let verify = e.kind == EntryKind::Verify;
        let rand_len = DRAW_LEN * e.draws.len();
        let (olen, sym) = (e.outbox_len, &e.symbol);
        let mut params = Vec::new();
        if e.takes_state {
            params.push(format!("state: secret [u8; {len}]"));
        }
        if e.inbox_len > 0 {
            params.push(format!("msgs: [u8; {}]", e.inbox_len));
        }
        if rand_len > 0 {
            params.push(format!("rand: secret [u8; {rand_len}]"));
        }
        out.line("");
        let (ret, st_arr, out_arr) = match (verify, olen) {
            (true, _) => ("()".to_string(), "", ""),
            (false, 0) => (format!("secret [u8; {len}]"), "out", ""),
            (false, _) => {
                out.line(format!(
                    "struct {sym}_Out {{ state: secret [u8; {len}], outbox: public [u8; {olen}] }}"
                ));
                (format!("{sym}_Out"), "out.state", "out.outbox")
            }
        };
        out.entry.clone_from(sym);
        out.line(format!("fn {sym}({}) -> {ret} {{", params.join(", ")));
        let (loads, stores) = self.loads_and_stores(ops);
        out.load(
            self.backend,
            "st",
            role,
            state,
            e.takes_state.then_some(("state", &loads)),
            public,
        );
        let initial = if e.takes_state {
            "state".to_string()
        } else {
            format!("[0u8; {len}]")
        };
        match (verify, olen) {
            (true, _) => {}
            (false, 0) => out.line(format!("    let mut out: [u8; {len}] = {initial};")),
            (false, _) => out.line(format!(
                "    let mut out: {sym}_Out = {sym}_Out {{ state: {initial}, outbox: [0u8; {olen}] }};"
            )),
        }
        for k in 0..e.draws.len() {
            out.copy(&format!("rnd_{k}"), DRAW_LEN, "rand", DRAW_LEN * k);
        }
        let fields = &self.roles[ri].fields;
        let mut live: BTreeSet<&str> = fields
            .iter()
            .zip(public.iter().zip(labels))
            .filter(|(_, (p, l))| l.secret || e.takes_state && p.is_none())
            .map(|((n, _), _)| n.as_str())
            .collect();
        let reads_live = |live: &BTreeSet<&str>, reads: &[String]| {
            reads.iter().any(|v| live.contains(v.as_str()))
        };
        let (mut inbox, mut outbox) = (e.inbox.iter(), e.outbox.iter());
        for op in ops {
            match op {
                Op::Bind {
                    var,
                    code,
                    span,
                    kind,
                    reads,
                } => {
                    let secret = match kind {
                        BindingKind::Secret | BindingKind::Nonce => true,
                        BindingKind::Let => reads_live(&live, reads),
                        BindingKind::Public => false,
                    };
                    let labelled = fields
                        .iter()
                        .zip(labels)
                        .any(|((n, _), l)| n == var && l.secret);
                    if secret || labelled {
                        live.insert(var);
                    } else {
                        live.remove(var.as_str());
                    }
                    out.spanned(*span, |out| out.line(format!("    {code}")));
                }
                Op::Set {
                    var,
                    value,
                    span,
                    kind,
                    reads,
                } => {
                    let read = reads_live(&live, reads);
                    let value = match kind {
                        BindingKind::Public if read => {
                            format!("declassify({value}, \"public binding\")")
                        }
                        _ => value.clone(),
                    };
                    let labelled = fields
                        .iter()
                        .zip(labels)
                        .any(|((n, _), l)| n == var && l.secret);
                    if labelled || *kind == BindingKind::Secret {
                        live.insert(var);
                    } else {
                        live.remove(var.as_str());
                    }
                    let line = format!("    st.{} = {value};", field(var));
                    out.spanned(*span, |out| out.line(line));
                }
                Op::Assert {
                    code,
                    span,
                    kind,
                    reads,
                } => out.assert(code, *span, *kind, reads_live(&live, reads)),
                Op::Recv(m) => {
                    live.remove(self.messages[*m].var.as_str());
                    let slot = inbox.next().expect("one slot per receive");
                    out.spanned(self.message_spans[*m], |out| self.emit_recv(out, slot));
                }
                Op::Send(m) => {
                    let slot = outbox.next().expect("one slot per send");
                    let msg = &self.messages[*m];
                    let origin = fields
                        .iter()
                        .zip(labels)
                        .find(|((n, _), _)| *n == msg.var)
                        .map(|(_, l)| l.origin);
                    let keyed = matches!(origin, Some(Origin::Secret | Origin::Nonce));
                    let reason = match msg.channel {
                        Channel::Wire { reveal: true, .. } => Some("reveal"),
                        _ if keyed => None,
                        Channel::Wire { .. } => Some("protocol send"),
                        Channel::Known => Some("knows export"),
                    };
                    let value = match reason.filter(|_| live.contains(msg.var.as_str())) {
                        Some(r) => format!("declassify(st.{}, \"{r}\")", field(&msg.var)),
                        None => format!("st.{}", field(&msg.var)),
                    };
                    out.spanned(self.message_spans[*m], |out| {
                        if msg.ty == Ty::Point && !self.backend.encodes_identity {
                            let kind = AssertKind::Encode(Some(*m));
                            let check = format!("g::mbg_encodable({value})");
                            out.assert(&check, self.message_spans[*m], kind, false);
                        }
                        out.store(self.backend, out_arr, slot.offset, &value, msg.ty, None);
                    });
                }
            }
        }
        if !verify {
            let stored = |v: &&Var| !e.takes_state || stores.contains(v.name.as_str());
            for v in state.iter().filter(stored) {
                let value = format!("st.{}", field(&v.name));
                let secret = live.contains(v.name.as_str());
                out.store(self.backend, st_arr, v.offset, &value, v.ty, Some(secret));
            }
            out.line("    return out;");
        }
        out.line("}");
    }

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
                    Ty::Scalar => ("wire::mb_bytes32", "v"),
                    _ => ("g::mbg_wire_bytes", "p"),
                };
                let decode = msg.ty.decode().expect("scalars and points decode");
                out.line(format!("    let {d} = g::{decode}({bytes}({raw}));"));
                out.assert(&format!("{d}.ok"), span, kind, false);
                out.line(format!("    {dst} = {d}.{part};"));
            }
            Ty::Bytes(_) => out.line(format!("    {dst} = {raw};")),
            Ty::Bool => {
                out.assert(&format!("msgs[{off}u64] <= 1u8"), span, kind, false);
                out.line(format!("    {dst} = msgs[{off}u64] == 1u8;"));
            }
            Ty::Counter => out.line(format!("    {dst} = {}({raw});", Helper::FromBe64.name())),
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
    let pow = format!(
        "    return {}(a, g::MBG_Q - 2u256, g::MBG_Q);",
        b.lib("powmod")
    );
    for (i, &span) in invs.iter().enumerate() {
        out.line(format!("fn mbp_inv_{i}(a: u256) -> u256 {{"));
        out.spanned(span, |out| {
            for l in [
                "    if a == 0u256 {",
                "        let guard: [u8; 1] = [0u8; 1];",
                "        let past = 1u64;",
                "        return guard[past] as u256;",
                "    }",
                &pow,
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
            "    return g::mbg_encode({} {{ {} }});",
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

fn emit_byte_helpers(out: &mut Out, helpers: &BTreeSet<Helper>) {
    for &h in helpers {
        let name = h.name();
        out.line("");
        let lines = match h {
            Helper::First(n) => vec![
                format!("// `random(Bytes<{n}>)`: the first {n} bytes of a 64-byte draw."),
                format!("fn {name}(r: [u8; 64]) -> [u8; {n}] {{"),
                format!("    let mut w: [u8; {n}] = [0u8; {n}];"),
                format!("    for i in 0..{n}u64 {{ w[i] = r[i]; }}"),
            ],
            Helper::Cat(a, b) => vec![
                format!("// `Bytes<{a}> ++ Bytes<{b}>`."),
                format!(
                    "fn {name}(x: [u8; {a}], y: [u8; {b}]) -> [u8; {}] {{",
                    a + b
                ),
                format!("    let mut w: [u8; {0}] = [0u8; {0}];", a + b),
                format!("    for i in 0..{a}u64 {{ w[i] = x[i]; }}"),
                format!("    for i in 0..{b}u64 {{ w[{a}u64 + i] = y[i]; }}"),
            ],
            Helper::Slice(n, i, j) => vec![
                format!("// `Bytes<{n}>[{i}..{j}]`."),
                format!("fn {name}(x: [u8; {n}]) -> [u8; {}] {{", j - i),
                format!("    let mut w: [u8; {0}] = [0u8; {0}];", j - i),
                format!("    for i in 0..{}u64 {{ w[i] = x[{i}u64 + i]; }}", j - i),
            ],
            Helper::Arr(n) => vec![
                format!("// A scheme's `bytes` output as `Bytes<{n}>`; it is never shorter."),
                format!("fn {name}(b: bytes) -> [u8; {n}] {{"),
                format!("    let mut w: [u8; {n}] = [0u8; {n}];"),
                format!("    for i in 0..{n}u64 {{ w[i] = b[i]; }}"),
            ],
            Helper::Bytes(n) => vec![
                format!("// A `Bytes<{n}>` hash item's bytes."),
                format!("fn {name}(a: [u8; {n}]) -> bytes {{"),
                "    let z = wire::mb_bytes32([0u8; 32]);".into(),
                format!("    let mut w = z[0u64..{}u64];", n % 32),
                format!("    for i in 0..{}u64 {{ w = w + z; }}", n / 32),
                format!("    for i in 0..{n}u64 {{ w[i] = a[i]; }}"),
            ],
            Helper::Be64 => vec![
                "// A `Counter`'s 8 bytes, big-endian.".into(),
                format!("fn {name}(c: u64) -> [u8; 8] {{"),
                "    let mut w: [u8; 8] = [0u8; 8];".into(),
                "    for i in 0..8u64 { w[i] = ((c >> (8u64 * (7u64 - i))) & 0xFFu64) as u8; }"
                    .into(),
            ],
            Helper::FromBe64 => vec![
                "// The `Counter` of 8 big-endian bytes.".into(),
                format!("fn {name}(a: [u8; 8]) -> u64 {{"),
                "    let mut w = 0u64;".into(),
                "    for i in 0..8u64 { w = (w << 8u64) | (a[i] as u64); }".into(),
            ],
        };
        for l in lines {
            out.line(l);
        }
        out.line("    return w;");
        out.line("}");
    }
}
