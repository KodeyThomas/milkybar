//! `simulate_vm`'s summaries (README, sections 4.1 and 4.6, M9b): every entry of a protocol's
//! artifact lifted once on an honest session, validated on random inputs, and resolved
//! against the manifest into the [`Summary`] the attack engine evaluates.
//!
//! An entry's inputs are bytes; the summary names what they hold. A state field is the role's
//! variable as an earlier entry left it ([`Node::Field`]): this is how tags thread between
//! entries, by the manifest's state layout rather than by carrying nodes across calls. An
//! inbox slot is the delivered variable ([`Node::Inbox`]), and a draw is the `random(..)` of the
//! binding that consumes it ([`Node::Draw`]). Anything else the engine cannot evaluate as the
//! AST engine does, and any entry that does not lift whole or whose summary changes on a
//! random input, leaves the summary with a gap, and the engine then builds no run.

use std::collections::HashMap;

use milkybar_core::attack::summary::{
    Check, Entry, Leaf, Message, Node as Term, NodeId as TermId, Origin as SOrigin, Part, Summary,
};
use milkybar_core::group::{Elem, Fq};
use milkybar_proto::artifact::{self, Artifacts};
use milkybar_proto::drive::{self, Executor, Stop};
use milkybar_proto::{AssertKind, Channel, EntryKind, Generated, Origin, Role, Ty};
use milkybar_vm::{Outcome, Profile, U256};

use crate::pin::PINS;
use crate::{Codec, Group, Input, Intrinsic, Lift, MAX_PATHS, Node, NodeId, Tag, lift_paths};

/// The summary of every entry of `g`, lifted from `artifacts` at `profile` and each checked on
/// `checks` random inputs (README, section 4.1, asks for 16).
pub fn summarize(
    g: &Generated,
    artifacts: &Artifacts,
    profile: &Profile,
    checks: usize,
) -> Summary {
    summarize_entries(g, artifacts, profile, checks).unwrap_or_else(|gap| Summary {
        gap: Some(gap),
        ..Summary::default()
    })
}

fn summarize_entries(
    g: &Generated,
    artifacts: &Artifacts,
    profile: &Profile,
    checks: usize,
) -> Result<Summary, String> {
    let c = &g.curve;
    let generators: Vec<[U256; 2]> = (c.generators.iter())
        .map(|g| g.affine.map(|x| U256(x.limbs)))
        .collect();
    let descriptor = c.descriptor.map(|x| U256(x.limbs));
    let group = Group::new(U256(c.order.limbs), descriptor, &generators)
        .ok_or("the group has no reference meanings")?;
    // The honest session's calls, with their byte arguments.
    let mut rec = Record {
        vm: artifact::Vm::new(artifacts, profile.clone()),
        calls: Vec::new(),
    };
    let draws: Vec<[u8; 64]> = (0..g.draws.len())
        .map(|i| std::array::from_fn(|j| (i * 64 + j) as u8 ^ 0x5a))
        .collect();
    let session = drive::run(g, &mut rec, &draws, &mut |_, b| Some(b.to_vec()))?;
    if !session.all_accepted(g) {
        return Err("the honest session does not accept".into());
    }
    let mut rng = SplitMix(0x6d39_6273_7966_6d76);
    let mut entries = Vec::new();
    for role in &g.roles {
        for e in &role.entries {
            let Some((_, args)) = rec.calls.iter().find(|(s, _)| *s == e.symbol) else {
                return Err(format!("`{}` does not run in the honest session", e.symbol));
            };
            let (set, manifest) = artifacts
                .get(&e.symbol)
                .ok_or("an entry without artifact")?;
            let bound = intrinsics(set, &group);
            let inputs: Vec<Input> = args.iter().cloned().map(Input::Bytes).collect();
            let mut probes = Vec::with_capacity(checks);
            for _ in 0..checks {
                probes.push(random_inputs(g, e, args, &mut rng)?);
            }
            let (a, f) = (&set.artifact, manifest.function_index);
            let lifts = lift_paths(a, f, &inputs, &probes, &group, &bound, profile, MAX_PATHS)
                .map_err(|err| format!("{err:?}"))?
                .map_err(|u| format!("`{}` is UNKNOWN: {:?} at pc {}", e.symbol, u.reason, u.pc))?;
            let mut paths = Vec::with_capacity(lifts.len());
            for l in &lifts {
                let mut leaf = Resolve::new(g, role, e, l).leaf()?;
                prune_noop_inf_guards(
                    g,
                    role,
                    e,
                    &set.artifact,
                    manifest.function_index,
                    profile,
                    args,
                    l,
                    &mut leaf,
                );
                paths.push(leaf);
            }
            let part = match &e.kind {
                EntryKind::Setup(_) => Part::Setup,
                EntryKind::Step { step, .. } => Part::Step(step.clone()),
                EntryKind::Verify => Part::Verify,
            };
            entries.push(Entry {
                symbol: e.symbol.clone(),
                role: role.name.clone(),
                part,
                paths,
            });
        }
    }
    let messages = (g.messages.iter())
        .map(|m| Message {
            from: m.from.clone(),
            to: m.to.clone(),
            var: m.var.clone(),
            known: m.channel == Channel::Known,
        })
        .collect();
    let origins = (g.roles.iter())
        .flat_map(|r| r.state.iter().zip(&r.labels).map(move |(v, l)| (r, v, l)))
        .map(|(r, v, l)| {
            let origin = match l.origin {
                Origin::Secret => SOrigin::Secret,
                Origin::Nonce => SOrigin::Nonce,
                Origin::Public => SOrigin::Public,
                Origin::Let => SOrigin::Let,
                Origin::Received => SOrigin::Received,
                Origin::Knows => SOrigin::Knows,
            };
            (r.name.clone(), v.name.clone(), origin)
        })
        .collect();
    Ok(Summary {
        entries,
        messages,
        origins,
        gap: None,
    })
}

/// Removes a `(Eq(Field(v), Identity), false)` guard when `v` is an untouched 65-byte
/// secp256k1 point state field whose `INF` flag branch changes only `v`'s own 65 state bytes
/// (verified concretely on the VM), and `(Eq(Inbox(v), Identity), false)` when `encodes_identity`
/// is false (`mbg_decode` never yields the identity).
#[allow(clippy::too_many_arguments)]
fn prune_noop_inf_guards(
    g: &Generated,
    role: &Role,
    entry: &milkybar_proto::Entry,
    artifact: &milkybar_vm::VerifiedArtifact,
    func: usize,
    profile: &Profile,
    honest_args: &[Vec<u8>],
    lift: &Lift,
    leaf: &mut Leaf,
) {
    if Elem::identity(g.backend.profile.group).encode().is_some()
        || leaf.guards.is_empty()
        || matches!(entry.kind, EntryKind::Verify)
    {
        return;
    }
    let Outcome::Success {
        output: honest_out, ..
    } = &lift.outcome
    else {
        return;
    };
    let word = |b: &[u8]| {
        let mut out = Vec::with_capacity(b.len());
        for chunk in b.chunks(32) {
            let mut w = [0u8; 32];
            w[..chunk.len()].copy_from_slice(chunk);
            out.push(U256::from_be_bytes(&w));
        }
        out
    };
    let mut inf = [0u8; 65];
    inf[64] = 1;
    fn is_id_eq(leaf: &Leaf, n: TermId) -> Option<(&str, bool)> {
        let Term::Eq(a, b) = leaf.nodes[n as usize] else {
            return None;
        };
        let other = match (&leaf.nodes[a as usize], &leaf.nodes[b as usize]) {
            (o, Term::Identity) | (Term::Identity, o) => o,
            _ => return None,
        };
        match other {
            Term::Field(v) => Some((v.as_str(), false)),
            Term::Inbox(v) => Some((v.as_str(), true)),
            _ => None,
        }
    }
    let mut keep = Vec::with_capacity(leaf.guards.len());
    for &(n, dir) in &leaf.guards {
        let drop = !dir
            && match is_id_eq(leaf, n) {
                Some((_, true)) => true,
                Some((v, false))
                    if entry.takes_state
                        && leaf.writes.iter().all(|(w, _)| w != v)
                        && role.state.iter().any(|s| {
                            s.name == v && s.ty == Ty::Point && g.backend.state_len(s.ty) == 65
                        }) =>
                {
                    let field = role.state.iter().find(|s| s.name == v).unwrap();
                    let off = field.offset;
                    let mut mod_args = honest_args.to_vec();
                    mod_args[0][off..off + 65].copy_from_slice(&inf);
                    let words: Vec<U256> = mod_args.iter().flat_map(|a| word(a)).collect();
                    matches!(
                        artifact.execute(func, &words, profile),
                        Ok(Outcome::Success { output, .. })
                            if output.len() == honest_out.len()
                                && output[..off] == honest_out[..off]
                                && output[off..off + 65] == inf
                                && output[off + 65..] == honest_out[off + 65..]
                    )
                }
                _ => false,
            };
        if !drop {
            keep.push((n, dir));
        }
    }
    leaf.guards = keep;
}

/// The pinned rows of `group`, as the manifest names them (`tests/lift_corpus.rs`).
fn intrinsics(set: &milkybar_lower::LoweredSet, group: &Group) -> Vec<Intrinsic> {
    PINS.iter()
        .filter(|p| p.group == group.pin_group())
        .filter_map(|p| {
            let f = (set.functions.iter()).find(|f| !f.is_wrapper && f.name == p.lowered_name())?;
            Some(Intrinsic {
                function: f.vm_index,
                meaning: p.meaning,
                body_sha256: Some(set.artifact.function_hash(f.vm_index)),
            })
        })
        .collect()
}

/// Runs entries on the VM, recording each call's arguments.
struct Record<'a> {
    vm: artifact::Vm<'a>,
    calls: Vec<(String, Vec<Vec<u8>>)>,
}

impl Executor for Record<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let args_owned = args.iter().map(|a| a.to_vec()).collect();
        self.calls.push((symbol.to_string(), args_owned));
        self.vm.call(symbol, args)
    }
}

/// The honest state, with fresh valid values in every inbox slot and fresh draws.
fn random_inputs(
    g: &Generated,
    e: &milkybar_proto::Entry,
    honest: &[Vec<u8>],
    rng: &mut SplitMix,
) -> Result<Vec<Input>, String> {
    let group = g.backend.profile.group;
    let mut out = Vec::new();
    let mut args = honest.iter();
    if e.takes_state {
        out.push(Input::Bytes(
            args.next().ok_or("no state argument")?.clone(),
        ));
    }
    if e.inbox_len > 0 {
        let mut inbox = Vec::with_capacity(e.inbox_len);
        for slot in &e.inbox {
            let x = Fq::from_wide(group, &rng.bytes(64)[..group.spec().wide_len]);
            match g.messages[slot.message].ty {
                Ty::Scalar => inbox.extend(x.to_bytes()),
                Ty::Point => {
                    let p = x * Elem::generator(group);
                    inbox.extend(p.encode().ok_or("an unencodable random point")?);
                }
                Ty::Bytes(n) => inbox.extend(rng.bytes(n)),
                Ty::Bool => inbox.push(rng.bytes(1)[0] & 1),
                Ty::Counter => inbox.extend(rng.bytes(8)),
            }
        }
        out.push(Input::Bytes(inbox));
    }
    if !e.draws.is_empty() {
        out.push(Input::Bytes(rng.bytes(64 * e.draws.len())));
    }
    Ok(out)
}

/// What an entry input holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arg {
    State,
    Inbox,
    Rand,
}

/// One entry's lift resolved against the manifest.
struct Resolve<'a> {
    g: &'a Generated,
    role: &'a Role,
    entry: &'a milkybar_proto::Entry,
    lift: &'a Lift,
    args: Vec<Arg>,
    terms: Vec<Term>,
    ids: HashMap<Term, TermId>,
    memo: HashMap<NodeId, TermId>,
}

impl<'a> Resolve<'a> {
    fn new(
        g: &'a Generated,
        role: &'a Role,
        entry: &'a milkybar_proto::Entry,
        lift: &'a Lift,
    ) -> Resolve<'a> {
        let args = [
            (entry.takes_state, Arg::State),
            (entry.inbox_len > 0, Arg::Inbox),
            (!entry.draws.is_empty(), Arg::Rand),
        ];
        Resolve {
            g,
            role,
            entry,
            lift,
            args: args.into_iter().filter(|a| a.0).map(|a| a.1).collect(),
            terms: Vec::new(),
            ids: HashMap::new(),
            memo: HashMap::new(),
        }
    }

    fn leaf(mut self) -> Result<Leaf, String> {
        let e: &'a milkybar_proto::Entry = self.entry;
        let symbol = &e.symbol;
        let fail = |what: &str| format!("`{symbol}`: {what}");
        // The state variables it changes; a `verify` entry returns nothing.
        let mut writes = Vec::new();
        let state = match e.kind {
            EntryKind::Verify => &[][..],
            _ if self.lift.output.len() == self.role.state_len + e.outbox_len => &self.role.state,
            _ => return Err(fail("an output of another length")),
        };
        for v in state {
            let len = self.g.backend.state_len(v.ty);
            let tags = &self.lift.output[v.offset..v.offset + len];
            let field = self.intern(Term::Field(v.name.clone()));
            let t = if tags.iter().all(|t| t.word == Tag::Clear) {
                // A constant, or the zero state's default before the first write.
                let bytes = &self.bytes()[v.offset..v.offset + len];
                if !e.takes_state && bytes == self.default(v.ty) {
                    continue;
                }
                let constant = self.constant(v.ty, bytes);
                constant.ok_or_else(|| fail(&format!("a constant `{}`", v.name)))?
            } else {
                self.stored(v.ty, v.offset, tags).map_err(|w| fail(&w))?
            };
            if t != field {
                writes.push((v.name.clone(), t));
            }
        }
        // What it sends is the encoding of the variable it names.
        for slot in &self.entry.outbox {
            let m = &self.g.messages[slot.message];
            let at = self.role.state_len + slot.offset;
            let tags = &self.lift.output[at..at + self.g.backend.wire_len(m.ty)];
            let sent = self.sent(m.ty, at, tags).map_err(|w| fail(&w))?;
            let var = (writes.iter()).find(|(v, _)| *v == m.var).map(|w| w.1);
            if Some(sent) != var.or_else(|| self.ids.get(&Term::Field(m.var.clone())).copied()) {
                return Err(fail(&format!("sends something other than `{}`", m.var)));
            }
        }
        // Its constraints, one per generated `assert` of the entry, in order.
        let sites = self.sites();
        if sites.len() != self.lift.constraints.len() {
            return Err(fail(&format!(
                "{} constraints for {} asserts",
                self.lift.constraints.len(),
                sites.len()
            )));
        }
        let mut constraints = Vec::new();
        for (&(n, want), site) in self.lift.constraints.iter().zip(sites) {
            let check = match site.kind {
                AssertKind::Protocol => Check::Protocol(site.span),
                AssertKind::Decode(_) => Check::Decode,
                AssertKind::Encode(_) => Check::Encode,
                // A decryption check has no summary term until the AEAD rows (WS20 part a M6).
                AssertKind::Decrypt => return Err(fail("a decryption check")),
            };
            constraints.push((self.term(n).map_err(|w| fail(&w))?, want, check));
        }
        let mut guards = Vec::new();
        for &(n, dir) in &self.lift.guards {
            guards.push((self.term(n).map_err(|w| fail(&w))?, dir));
        }
        Ok(Leaf {
            nodes: self.terms,
            writes,
            constraints,
            guards,
        })
    }

    /// The generated `assert`s inside this entry's function, in line order.
    fn sites(&self) -> Vec<&'a milkybar_proto::AssertSite> {
        let head = format!("fn {}(", self.entry.symbol);
        let lines: Vec<&str> = self.g.source.lines().collect();
        let Some(start) = lines.iter().position(|l| l.starts_with(&head)) else {
            return Vec::new();
        };
        let end = (start + 1..lines.len())
            .find(|&i| lines[i].starts_with("fn "))
            .unwrap_or(lines.len());
        let mut sites: Vec<_> = (self.g.asserts.iter())
            .filter(|a| (start + 1..=end).contains(&a.line))
            .collect();
        sites.sort_by_key(|a| a.line);
        sites
    }

    fn intern(&mut self, t: Term) -> TermId {
        if let Some(&id) = self.ids.get(&t) {
            return id;
        }
        let id = self.terms.len() as TermId;
        self.terms.push(t.clone());
        self.ids.insert(t, id);
        id
    }

    /// The node whose consecutive bytes, from the one returned, a field's bytes are, as a word
    /// holds one byte.
    fn bytes_of(&self, tags: &[crate::ByteTag]) -> Option<(NodeId, u32)> {
        let Tag::Byte(n, at) = tags.first()?.word else {
            return None;
        };
        let whole = (at..)
            .zip(tags)
            .all(|(i, t)| t.word == Tag::Byte(n, i) && t.byte == 31);
        whole.then_some((n, at))
    }

    /// The bytes node a field's bytes are, whole.
    fn whole(&self, tags: &[crate::ByteTag]) -> Option<NodeId> {
        self.bytes_of(tags).filter(|b| b.1 == 0).map(|b| b.0)
    }

    fn node(&self, n: NodeId) -> &'a Node {
        &self.lift.nodes[n as usize].0
    }

    /// A byte slice of arbitrary tags: maximal `Clear` literal runs and consecutive `Tag::Byte`
    /// runs, joined with [`Term::Concat`] when more than one.
    fn bytes_term(&mut self, at: usize, tags: &[crate::ByteTag]) -> Result<TermId, String> {
        if tags.is_empty() {
            return Err("an empty bytes field".into());
        }
        let mut parts = Vec::new();
        let mut i = 0;
        while i < tags.len() {
            let start = i;
            match tags[start].word {
                Tag::Clear => {
                    i += 1;
                    while i < tags.len() && tags[i].word == Tag::Clear {
                        i += 1;
                    }
                    let slice = self
                        .bytes()
                        .get(at + start..at + i)
                        .ok_or("a bytes field out of output bounds")?;
                    parts.push(self.intern(Term::Bytes(slice.to_vec())));
                }
                Tag::Byte(b, off) if tags[start].byte == 31 => {
                    i += 1;
                    while i < tags.len()
                        && tags[i].word == Tag::Byte(b, off + (i - start) as u32)
                        && tags[i].byte == 31
                    {
                        i += 1;
                    }
                    parts.push(self.bytes_part(b, off, i - start)?);
                }
                _ => return Err("a bytes field that is no bytes node".into()),
            }
        }
        if parts.len() == 1 {
            Ok(parts[0])
        } else {
            Ok(self.intern(Term::Concat(parts)))
        }
    }

    /// Bytes `off..off + len` of lifted node `b` as a summary term.
    fn bytes_part(&mut self, b: NodeId, off: u32, len: usize) -> Result<TermId, String> {
        if let Some((arg, base, _)) = self.bytes_ref(b) {
            return self
                .input_bytes(arg, base + off as usize, len)
                .ok_or_else(|| "a bytes field of no input bytes".into());
        }
        if let Node::Bytes(data) = self.node(b) {
            let slice = data
                .get(off as usize..off as usize + len)
                .ok_or("a bytes slice out of range")?;
            return Ok(self.intern(Term::Bytes(slice.to_vec())));
        }
        let whole_len = match &self.lift.nodes[b as usize].1 {
            crate::Val::Bytes(v) => v.len(),
            _ => return Err("a bytes part of a non-bytes node".into()),
        };
        let base = self.term(b)?;
        if off == 0 && len == whole_len {
            Ok(base)
        } else {
            Ok(self.intern(Term::Slice {
                base,
                offset: off as usize,
                len,
            }))
        }
    }

    /// The value a state field of type `ty` at `offset` holds after the entry.
    fn stored(&mut self, ty: Ty, offset: usize, tags: &[crate::ByteTag]) -> Result<TermId, String> {
        match ty {
            Ty::Scalar => match self.whole(tags).map(|e| self.node(e)) {
                Some(&Node::Encode(Codec::Scalar, n, 0)) => self.term(n),
                _ => Err("a scalar field that is no scalar encoding".into()),
            },
            Ty::Bytes(_) => self.bytes_term(offset, tags),
            Ty::Point if tags.len() == 65 => {
                let mut coords = Vec::with_capacity(2);
                for k in 0..2 {
                    match self.whole(&tags[32 * k..32 * k + 32]).map(|e| self.node(e)) {
                        Some(&Node::Encode(Codec::Word(_), m, c)) => coords.push((m, c)),
                        _ => return Err("a point field that is no coordinate words".into()),
                    }
                }
                if tags[64].word != Tag::Clear {
                    return Err("a point field with a non-clear infinity flag".into());
                }
                let (p, _) = coords[0];
                if (0..).zip(&coords).all(|(k, &(m, c))| m == p && c == k) {
                    return self.term(p);
                }
                let read = |(k, &(m, _)): (usize, &(NodeId, u8))| match self.node(m) {
                    Node::Decode(Codec::Word(_), s) => {
                        self.bytes_ref(*s) == Some((Arg::State, offset + 32 * k, 32))
                    }
                    _ => false,
                };
                if coords.iter().enumerate().all(read) {
                    return Ok(self.field(offset, 65).expect("the field itself"));
                }
                let from = |(k, &(m, _)): (usize, &(NodeId, u8))| match self.node(m) {
                    Node::Decode(Codec::Word(_), s) => match self.bytes_ref(*s) {
                        Some((Arg::State, off, 32)) => off.checked_sub(32 * k),
                        _ => None,
                    },
                    _ => None,
                };
                let offs: Vec<_> = coords.iter().enumerate().map(from).collect();
                match offs[0] {
                    Some(off) if offs.iter().all(|&o| o == Some(off)) => self
                        .field(off, 65)
                        .ok_or_else(|| "a point copied from no field".into()),
                    _ => Err("a point field mixing coordinates".into()),
                }
            }
            Ty::Point if tags.len() == 128 => {
                let mut coords = Vec::new();
                for k in 0..4 {
                    match self.whole(&tags[32 * k..32 * k + 32]).map(|e| self.node(e)) {
                        Some(&Node::Encode(Codec::Word(_), m, c)) => coords.push((m, c)),
                        _ => return Err("a point field that is no coordinate words".into()),
                    }
                }
                let (p, _) = coords[0];
                if (0..).zip(&coords).all(|(k, &(m, c))| m == p && c == k) {
                    return self.term(p);
                }
                // Unchanged: each coordinate read back from the same field.
                let read = |(k, &(m, _)): (usize, &(NodeId, u8))| match self.node(m) {
                    Node::Decode(Codec::Word(_), s) => {
                        self.bytes_ref(*s) == Some((Arg::State, offset + 32 * k, 32))
                    }
                    _ => false,
                };
                if coords.iter().enumerate().all(read) {
                    return Ok(self.field(offset, 128).expect("the field itself"));
                }
                // Copied: each coordinate read from the same other field.
                let from = |(k, &(m, _)): (usize, &(NodeId, u8))| match self.node(m) {
                    Node::Decode(Codec::Word(_), s) => match self.bytes_ref(*s) {
                        Some((Arg::State, off, 32)) => off.checked_sub(32 * k),
                        _ => None,
                    },
                    _ => None,
                };
                let offs: Vec<_> = coords.iter().enumerate().map(from).collect();
                match offs[0] {
                    Some(off) if offs.iter().all(|&o| o == Some(off)) => self
                        .field(off, 128)
                        .ok_or_else(|| "a point copied from no field".into()),
                    _ => Err("a point field mixing coordinates".into()),
                }
            }
            _ => Err(format!("a {} field this summary cannot hold", ty.name())),
        }
    }

    /// The value an outbox slot of type `ty` at byte offset `at` carries.
    fn sent(&mut self, ty: Ty, at: usize, tags: &[crate::ByteTag]) -> Result<TermId, String> {
        if matches!(ty, Ty::Bytes(_)) {
            return self.bytes_term(at, tags);
        }
        if tags.iter().all(|t| t.word == Tag::Clear) {
            let bytes = &self.bytes()[at..at + tags.len()];
            let group = self.g.backend.profile.group;
            let constant = match ty {
                Ty::Point if Elem::identity(group).encode().as_deref() == Some(bytes) => {
                    Some(self.intern(Term::Identity))
                }
                Ty::Point => (self.g.curve.generators.iter())
                    .find(|g| g.encoding == bytes)
                    .map(|g| Term::Generator(g.name.clone()))
                    .map(|t| self.intern(t)),
                _ => None,
            };
            return constant.ok_or_else(|| "a constant outbox slot".into());
        }
        let e = self
            .whole(tags)
            .ok_or("an outbox slot that is no encoding")?;
        match (ty, self.node(e)) {
            (Ty::Scalar, &Node::Encode(Codec::Scalar, n, 0))
            | (Ty::Point, &Node::Encode(Codec::Point, n, 0)) => self.term(n),
            _ => Err(format!(
                "a {} outbox slot this summary cannot read",
                ty.name()
            )),
        }
    }

    /// The bytes the entry returned.
    fn bytes(&self) -> &'a [u8] {
        match &self.lift.outcome {
            Outcome::Success { output, .. } => output,
            _ => &[],
        }
    }

    /// A field's bytes in the zero state the first entry starts from.
    fn default(&self, ty: Ty) -> Vec<u8> {
        let mut b = vec![0u8; self.g.backend.state_len(ty)];
        match b.len() {
            // Ristretto255's `identity()`: (0, 1, 1, 0).
            128 if ty == Ty::Point => (b[32], b[64]) = (1, 1),
            // secp256k1's `INF`: affine (0, 0) and the flag byte set.
            n @ 65 if ty == Ty::Point => b[n - 1] = 1,
            _ => {}
        }
        b
    }

    /// The constant a point field holding `bytes` stands for: the identity or a declared
    /// generator. A constant scalar has no term: it may be a literal, or a hash or inverse of
    /// constants, which the AST engine keeps as an atom.
    fn constant(&mut self, ty: Ty, bytes: &[u8]) -> Option<TermId> {
        let term = match ty {
            Ty::Bytes(_) => Term::Bytes(bytes.to_vec()),
            Ty::Point if bytes.len() == 65 => {
                let be = |x: [u64; 4]| {
                    x.iter()
                        .rev()
                        .flat_map(|l| l.to_be_bytes())
                        .collect::<Vec<_>>()
                };
                if bytes == self.default(ty) {
                    Term::Identity
                } else {
                    if bytes[64] != 0 {
                        return None;
                    }
                    let g = (self.g.curve.generators.iter()).find(|g| {
                        let [x, y] = g.affine.map(|c| be(c.limbs));
                        bytes[..32] == x[..] && bytes[32..64] == y[..]
                    })?;
                    Term::Generator(g.name.clone())
                }
            }
            Ty::Point if bytes.len() == 128 => {
                let word = |k: usize| &bytes[32 * k..32 * k + 32];
                let le = |x: [u64; 4]| x.iter().flat_map(|l| l.to_le_bytes()).collect::<Vec<_>>();
                let one = le([1, 0, 0, 0]);
                if bytes == self.default(ty) {
                    Term::Identity
                } else {
                    let g = (self.g.curve.generators.iter()).find(|g| {
                        let [x, y] = g.affine.map(|c| le(c.limbs));
                        word(0) == x && word(1) == y && word(2) == one
                    })?;
                    Term::Generator(g.name.clone())
                }
            }
            _ => return None,
        };
        Some(self.intern(term))
    }

    /// Which input, and which bytes of it, a bytes node is.
    fn bytes_ref(&self, n: NodeId) -> Option<(Arg, usize, usize)> {
        match *self.node(n) {
            Node::Input(i) => {
                let arg = *self.args.get(i as usize)?;
                let len = match arg {
                    Arg::State => self.role.state_len,
                    Arg::Inbox => self.entry.inbox_len,
                    Arg::Rand => 64 * self.entry.draws.len(),
                };
                Some((arg, 0, len))
            }
            Node::Slice(m, off, len) => {
                let (arg, at, _) = self.bytes_ref(m)?;
                Some((arg, at + off as usize, len as usize))
            }
            _ => None,
        }
    }

    /// The state field at these bytes, if one is.
    fn field(&mut self, offset: usize, len: usize) -> Option<TermId> {
        let v = (self.role.state.iter())
            .find(|v| v.offset == offset && self.g.backend.state_len(v.ty) == len)?;
        Some(self.intern(Term::Field(v.name.clone())))
    }

    /// The input bytes `n` stands for, as a value of type `ty`: a state field, an inbox slot or
    /// (for scalars and bytes) a draw.
    fn input(&mut self, n: NodeId, ty: Ty, draw_len: usize) -> Option<TermId> {
        let (arg, off, len) = self.bytes_ref(n)?;
        self.input_at(arg, off, len, ty, draw_len)
    }

    /// A byte slice of an entry input: a whole field, inbox slot or `Bytes<N>` draw, or a
    /// slice within one.
    fn input_bytes(&mut self, arg: Arg, off: usize, len: usize) -> Option<TermId> {
        if let Some(whole) = self.input_at(arg, off, len, Ty::Bytes(len), len) {
            return Some(whole);
        }
        let end = off.checked_add(len)?;
        let (base, rel) = match arg {
            Arg::State => {
                let v = (self.role.state.iter()).find(
                    |v| matches!(v.ty, Ty::Bytes(w) if v.offset <= off && end <= v.offset + w),
                )?;
                (self.intern(Term::Field(v.name.clone())), off - v.offset)
            }
            Arg::Inbox => {
                let s = (self.entry.inbox.iter()).find(|s| {
                    matches!(self.g.messages[s.message].ty, Ty::Bytes(w) if s.offset <= off && end <= s.offset + w)
                })?;
                let m = &self.g.messages[s.message];
                (self.intern(Term::Inbox(m.var.clone())), off - s.offset)
            }
            Arg::Rand => {
                let slot = off / 64;
                let base_off = slot * 64;
                let d = &self.g.draws[*self.entry.draws.get(slot)?];
                let Ty::Bytes(w) = d.ty else {
                    return None;
                };
                if end > base_off + w {
                    return None;
                }
                (
                    self.intern(Term::Draw {
                        var: d.var.clone(),
                        bytes: Some(w),
                    }),
                    off - base_off,
                )
            }
        };
        Some(self.intern(Term::Slice {
            base,
            offset: rel,
            len,
        }))
    }

    fn input_at(
        &mut self,
        arg: Arg,
        off: usize,
        len: usize,
        ty: Ty,
        draw_len: usize,
    ) -> Option<TermId> {
        let term = match arg {
            Arg::State => {
                let v = (self.role.state.iter())
                    .find(|v| v.offset == off && self.g.backend.state_len(v.ty) == len)?;
                (v.ty == ty).then(|| Term::Field(v.name.clone()))?
            }
            Arg::Inbox => {
                let s = (self.entry.inbox.iter()).find(|s| s.offset == off)?;
                let m = &self.g.messages[s.message];
                (m.ty == ty && self.g.backend.wire_len(ty) == len)
                    .then(|| Term::Inbox(m.var.clone()))?
            }
            Arg::Rand => {
                let d = &self.g.draws[*self.entry.draws.get(off / 64)?];
                let bytes = match ty {
                    Ty::Bytes(n) => Some(n),
                    _ => None,
                };
                (off.is_multiple_of(64) && len == draw_len && d.ty == ty).then(|| Term::Draw {
                    var: d.var.clone(),
                    bytes,
                })?
            }
        };
        Some(self.intern(term))
    }

    /// The summary term of node `n`.
    fn term(&mut self, n: NodeId) -> Result<TermId, String> {
        if let Some(&t) = self.memo.get(&n) {
            return Ok(t);
        }
        let node = self.node(n);
        let none = |what: &str| format!("{what} ({node:?})");
        let t = match node {
            Node::Bytes(b) => self.intern(Term::Bytes(b.clone())),
            Node::Concat(parts) => {
                let mut ps = Vec::with_capacity(parts.len());
                for &p in parts {
                    ps.push(self.term(p)?);
                }
                self.intern(Term::Concat(ps))
            }
            Node::Input(_) | Node::Slice(..) => match self.bytes_ref(n) {
                Some((arg, off, len)) => self
                    .input_bytes(arg, off, len)
                    .ok_or_else(|| none("bytes that are no input value"))?,
                None => match node {
                    &Node::Slice(m, off, len) => self.bytes_part(m, off, len as usize)?,
                    _ => return Err(none("bytes that are no input value")),
                },
            },
            &Node::Decode(Codec::Scalar, b) => self
                .input(b, Ty::Scalar, 0)
                .ok_or_else(|| none("a scalar decoded from no input"))?,
            &Node::Decode(Codec::Coords(_), b) => match self.bytes_ref(b) {
                Some((Arg::State, off, len @ (65 | 128))) => self.field(off, len),
                _ => None,
            }
            .ok_or_else(|| none("a point read from no state field"))?,
            &Node::Decode(Codec::Point, b) => self
                .input(b, Ty::Point, 0)
                .ok_or_else(|| none("a point decoded from no inbox slot"))?,
            &Node::Valid(c, b) => {
                let ty = match c {
                    Codec::Scalar => Ty::Scalar,
                    Codec::Point => Ty::Point,
                    _ => return Err(none("a validity check of a word")),
                };
                self.input(b, ty, 0)
                    .ok_or_else(|| none("a validity check of no input"))?;
                self.intern(Term::True)
            }
            &Node::Wide(b) => self
                .input(b, Ty::Scalar, 64)
                .ok_or_else(|| none("a wide reduction of no draw"))?,
            &Node::Generator(i) => {
                let name = &self
                    .g
                    .curve
                    .generators
                    .get(i as usize)
                    .ok_or("a generator")?
                    .name;
                self.intern(Term::Generator(name.clone()))
            }
            Node::Identity => self.intern(Term::Identity),
            Node::Const(c) => {
                let le: Vec<u8> = c.0.iter().flat_map(|l| l.to_le_bytes()).collect();
                self.intern(Term::Const(le.try_into().expect("32 bytes")))
            }
            &Node::Add(a, b) => self.pair(a, b, Term::Add)?,
            &Node::Sub(a, b) => self.pair(a, b, Term::Sub)?,
            &Node::Mul(a, b) => self.pair(a, b, Term::Mul)?,
            &Node::PointAdd(a, b) => self.pair(a, b, Term::PointAdd)?,
            &Node::Eq(a, b) => match self.point_inf_eq(a, b).or_else(|| self.point_inf_eq(b, a)) {
                Some(t) => t,
                None => self.pair(a, b, Term::Eq)?,
            },
            &Node::Neg(a) => self.one(a, Term::Neg)?,
            &Node::Inv(a) => self.one(a, Term::Inv)?,
            &Node::PointDbl(a) => self.one(a, Term::PointDbl)?,
            &Node::PointNeg(a) => self.one(a, Term::PointNeg)?,
            &Node::Not(a) => self.one(a, Term::Not)?,
            &Node::NonZero(a) => self.one(a, Term::NonZero)?,
            &Node::Pow(a, k) => {
                let a = self.term(a)?;
                self.intern(Term::Pow(a, k))
            }
            Node::Msm(terms) => {
                let mut pairs = Vec::with_capacity(terms.len());
                for &(k, p) in terms {
                    pairs.push((self.term(k)?, self.term(p)?));
                }
                self.intern(Term::Msm(pairs))
            }
            Node::Hash(tag, parts) | Node::HashScalar(tag, parts) => {
                let scalar = matches!(node, Node::HashScalar(..));
                let Node::Bytes(tag) = self.node(*tag) else {
                    return Err(none("a hash whose tag is no constant"));
                };
                let tag = String::from_utf8(tag.clone()).map_err(|_| none("a tag"))?;
                let mut items = Vec::with_capacity(parts.len());
                for &p in parts {
                    let &Node::Item(kind, x) = self.node(p) else {
                        return Err(none("a hash part that is no item"));
                    };
                    items.push((kind, self.term(x)?));
                }
                self.intern(Term::Hash { scalar, tag, items })
            }
            _ => return Err(none("a node the engine does not evaluate")),
        };
        self.memo.insert(n, t);
        Ok(t)
    }

    /// `state[v.offset + 64] == 1` for a 65-byte secp256k1 point state field `v` is
    /// `v == Identity`.
    fn point_inf_eq(&mut self, slice: NodeId, lit: NodeId) -> Option<TermId> {
        let Node::Bytes(b) = self.node(lit) else {
            return None;
        };
        if b.as_slice() != [1] {
            return None;
        }
        let (Arg::State, off, 1) = self.bytes_ref(slice)? else {
            return None;
        };
        let v = (self.role.state.iter()).find(|v| {
            v.ty == Ty::Point && self.g.backend.state_len(v.ty) == 65 && v.offset + 64 == off
        })?;
        let f = self.intern(Term::Field(v.name.clone()));
        let id = self.intern(Term::Identity);
        Some(self.intern(Term::Eq(f, id)))
    }

    fn pair(
        &mut self,
        a: NodeId,
        b: NodeId,
        f: fn(TermId, TermId) -> Term,
    ) -> Result<TermId, String> {
        let (a, b) = (self.term(a)?, self.term(b)?);
        Ok(self.intern(f(a, b)))
    }

    fn one(&mut self, a: NodeId, f: fn(TermId) -> Term) -> Result<TermId, String> {
        let a = self.term(a)?;
        Ok(self.intern(f(a)))
    }
}

/// SplitMix64: the validation's inputs, the same on every run.
struct SplitMix(u64);

impl SplitMix {
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 8);
        while out.len() < n {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            out.extend((z ^ (z >> 31)).to_le_bytes());
        }
        out.truncate(n);
        out
    }
}
