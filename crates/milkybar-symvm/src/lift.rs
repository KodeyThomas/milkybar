//! The tag rules (README, sections 4.2, 4.3 and 4.5), as a [`Hook`] on the step loop: a shadow
//! stack of one [`Tag`] per word and shadow memory of one [`ByteTag`] per byte, per frame. Each
//! rule reads the concrete operands before the instruction runs; every node it makes is
//! checked against the concrete result after. Anything unmodelled is `Opaque`, and an `Opaque`
//! or symbolic word at a sink stops the lift with [`Unknown`]. A call of a pinned library
//! function lifts to its meaning's node (section 4.4, `intrinsic.rs`); other calls are stepped
//! through.

mod intrinsic;

use std::collections::HashMap;

use milkybar_vm::opcode::Op;
use milkybar_vm::precompile::{self, FIELD_256, XopOp};
use milkybar_vm::{FuncMeta, U256, VerifiedArtifact};

pub use intrinsic::Intrinsic;

use crate::cfg::Cfg;
use crate::group::{Group, Point};
use crate::pin::{self, Meaning};
use crate::step::{Frame, Hook};
use crate::term::{ByteTag, Chain, Codec, Node, NodeId, Tag, Val};
use intrinsic::{Call, Rule};

/// The largest `F_POW` exponent lifted as a power.
const MAX_POW: u64 = 16;

/// Why a lift is `UNKNOWN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// An [`Input`](crate::Input) that is not what it claims.
    BadInput,
    /// A `JUMPI` on an `Opaque` or non-Bool word.
    BranchOnUnmodelled,
    /// A `JUMPI` on a Bool node, on a cycle of its function.
    LoopOnSymbolic,
    /// A tagged memory offset, size, `XOP` operand offset or term count.
    SymbolicAddress,
    OpaqueCallArgument,
    OpaqueXopOperand,
    /// A point operand whose slots are not all the coordinates of one node.
    SplitPoint,
    /// A constant point operand that is neither a declared generator nor the identity: no
    /// discrete log is known for it.
    ConstantPoint,
    /// `Opaque` bytes in the output.
    OpaqueOutput,
    /// A node's concrete value differs from the VM's result.
    Mismatch,
    /// The shadow state lost step with the frames.
    Shadow,
    /// The step loop and `VerifiedArtifact::execute` disagreed (section 4.9, rule 3).
    Drift,
    /// A call of a function the manifest names as an intrinsic that [`pin::bind`] refuses.
    Unbound,
    /// An intrinsic argument that is not a whole node of the declared kind.
    IntrinsicArgument,
    /// More distinct guarded execution paths than `max_paths` allows.
    PathLimit,
}

/// A lift that stopped: where, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unknown {
    pub pc: u32,
    pub reason: Reason,
}

#[derive(Default)]
struct Shadow {
    stack: Vec<Tag>,
    mem: Vec<ByteTag>,
    returndata: Vec<ByteTag>,
    argdata: Vec<ByteTag>,
}

/// What an `XOP` with tagged operands writes, checked once it has run.
enum Out {
    /// Every output slot carries this tag.
    Tags(Tag),
    Scalar(NodeId),
    Point(NodeId),
}

enum Status {
    /// A hash op pushes none.
    Absent,
    /// `Clear`, and 1 when `one`.
    Clear {
        one: bool,
    },
    Node(NodeId),
    Opaque,
}

struct Xop {
    dst: Option<u64>,
    slots: usize,
    out: Out,
    status: Status,
}

impl Xop {
    fn tags(tag: Tag, status: Status) -> Xop {
        Xop {
            dst: None,
            slots: 0,
            out: Out::Tags(tag),
            status,
        }
    }

    fn node(out: Out, status: Status) -> Xop {
        Xop {
            out,
            ..Xop::tags(Tag::Clear, status)
        }
    }
}

/// The check `after` runs on what the instruction produced.
enum Check {
    None,
    /// The pushed word is this node's value.
    Word(NodeId),
    Xop(Xop),
    /// A bound call returned: its results are its meaning's.
    Intrinsic(Call),
}

/// An `XOP` operand: its slots' tags and concrete words.
type Operand = (Vec<Tag>, Vec<U256>);

pub(crate) struct Lifter<'a> {
    artifact: &'a VerifiedArtifact,
    group: &'a Group,
    /// The manifest's intrinsics by function, and each one's binding once called.
    intrinsics: HashMap<usize, (Meaning, Option<[u8; 32]>)>,
    bound: HashMap<usize, Result<Option<Rule>, pin::BindError>>,
    /// The bound call whose body is running.
    inside: Option<Call>,
    code: &'a [u8],
    funcs: &'a [FuncMeta],
    cap: u64,
    cfg: Cfg<'a>,
    shadow: Vec<Shadow>,
    pub(crate) nodes: Vec<(Node, Val)>,
    chains: Vec<Chain>,
    mixed: Vec<[ByteTag; 32]>,
    pub(crate) constraints: Vec<(NodeId, bool)>,
    pub(crate) guards: Vec<(NodeId, bool)>,
    pub(crate) output: Vec<ByteTag>,
    pub(crate) unknown: Option<Unknown>,
    check: Check,
}

impl<'a> Lifter<'a> {
    pub(crate) fn new(
        artifact: &'a VerifiedArtifact,
        group: &'a Group,
        intrinsics: &[Intrinsic],
        cap: u64,
    ) -> Lifter<'a> {
        Lifter {
            artifact,
            group,
            intrinsics: intrinsics
                .iter()
                .map(|i| (i.function, (i.meaning, i.body_sha256)))
                .collect(),
            bound: HashMap::new(),
            inside: None,
            code: artifact.code(),
            funcs: artifact.funcs(),
            cap,
            cfg: Cfg::new(artifact),
            shadow: vec![Shadow::default()],
            nodes: Vec::new(),
            chains: Vec::new(),
            mixed: Vec::new(),
            constraints: Vec::new(),
            guards: Vec::new(),
            output: Vec::new(),
            unknown: None,
            check: Check::None,
        }
    }

    pub(crate) fn fail(&mut self, pc: u32, reason: Reason) {
        self.unknown.get_or_insert(Unknown { pc, reason });
    }

    pub(crate) fn node(&mut self, node: Node, val: Val) -> NodeId {
        self.nodes.push((node, val));
        (self.nodes.len() - 1) as NodeId
    }

    fn val(&self, n: NodeId) -> &Val {
        &self.nodes[n as usize].1
    }

    /// The tags of the entry's argument words, for input `i`.
    pub(crate) fn input(&mut self, i: u32, input: &crate::Input) -> Option<Vec<(U256, Tag)>> {
        use crate::Input;
        let node = |me: &mut Self, val| me.node(Node::Input(i), val);
        Some(match input {
            Input::Clear(w) => vec![(*w, Tag::Clear)],
            Input::Scalar(w) => {
                (*w < self.group.order()).then_some(())?;
                vec![(*w, Tag::Whole(node(self, Val::Scalar(*w))))]
            }
            Input::Point(ws) => {
                let n = node(self, Val::Point(self.group.point(ws)?));
                (ws.iter().zip(0..))
                    .map(|(&w, k)| (w, Tag::Coord(n, k)))
                    .collect()
            }
            Input::Bytes(bytes) => {
                let n = node(self, Val::Bytes(bytes.clone()));
                (bytes.chunks(32).zip(0..))
                    .map(|(chunk, j)| {
                        self.mixed
                            .push(std::array::from_fn(|k| match k < chunk.len() {
                                true => ByteTag {
                                    word: Tag::Byte(n, 32 * j + k as u32),
                                    byte: 31,
                                },
                                false => ByteTag::CLEAR,
                            }));
                        let mut word = [0; 32];
                        word[..chunk.len()].copy_from_slice(chunk);
                        let tag = Tag::Mixed(self.mixed.len() as u32 - 1);
                        (U256::from_be_bytes(&word), tag)
                    })
                    .collect()
            }
        })
    }

    pub(crate) fn seed(&mut self, tags: Vec<Tag>) {
        self.shadow[0].stack = tags;
    }

    fn top(&mut self) -> &mut Shadow {
        self.shadow.last_mut().expect("a live frame")
    }

    fn pop(&mut self) -> Tag {
        self.top().stack.pop().unwrap_or(Tag::Clear)
    }

    fn push(&mut self, tag: Tag) {
        self.top().stack.push(tag);
    }

    /// Pops `k` offsets or sizes: all `Clear`, else the lift stops.
    fn addresses(&mut self, pc: u32, k: usize) -> Option<()> {
        let clear = (0..k).fold(true, |ok, _| self.pop() == Tag::Clear && ok);
        if !clear {
            self.fail(pc, Reason::SymbolicAddress);
        }
        clear.then_some(())
    }

    /// The tags of `len` bytes at `off` of the top frame: `Clear` past its end.
    fn bytes(&self, mem: &[ByteTag], off: u64, len: u64) -> Vec<ByteTag> {
        (off..off.saturating_add(len))
            .map(|i| *mem.get(i as usize).unwrap_or(&ByteTag::CLEAR))
            .collect()
    }

    fn write(&mut self, off: u64, tags: &[ByteTag]) {
        let end = off.saturating_add(tags.len() as u64);
        if tags.is_empty() || end > self.cap {
            return;
        }
        let mem = &mut self.top().mem;
        if mem.len() < end as usize {
            mem.resize(end as usize, ByteTag::CLEAR);
        }
        mem[off as usize..end as usize].copy_from_slice(tags);
    }

    /// The tag of a word of `bytes`.
    fn word(&mut self, bytes: &[ByteTag], pc: u32) -> Tag {
        let w = bytes[0].word;
        if bytes.iter().all(|b| b.word == Tag::Clear) {
            Tag::Clear
        } else if (bytes.iter().zip(0..)).all(|(b, k)| b.word == w && b.byte == k) {
            w
        } else if bytes.iter().any(|b| matches!(b.word, Tag::Opaque(_))) {
            Tag::Opaque(pc)
        } else {
            self.mixed.push(bytes.try_into().expect("a word"));
            Tag::Mixed(self.mixed.len() as u32 - 1)
        }
    }

    /// The bytes' tags of a word tagged `tag`.
    fn spread(&self, tag: Tag) -> [ByteTag; 32] {
        match tag {
            Tag::Clear => [ByteTag::CLEAR; 32],
            Tag::Mixed(id) => self.mixed[id as usize],
            _ => std::array::from_fn(|k| ByteTag {
                word: tag,
                byte: k as u8,
            }),
        }
    }

    fn read_word(&mut self, off: u64, pc: u32) -> Tag {
        let bytes = self.bytes(&self.shadow.last().expect("a frame").mem, off, 32);
        self.word(&bytes, pc)
    }

    fn load(&mut self, op: Op, pc: u32, words: &[U256]) {
        if self.addresses(pc, 1).is_none() {
            return;
        }
        let Some(off) = words.last().and_then(U256::as_u64) else {
            return self.push(Tag::Opaque(pc));
        };
        let tag = match op {
            Op::MLoad => self.read_word(off, pc),
            _ => {
                let b = self.bytes(&self.shadow.last().expect("a frame").mem, off, 1)[0];
                match b.word {
                    Tag::Clear | Tag::Opaque(_) => b.word,
                    t if t.small(&self.nodes) => [Tag::Clear, t][usize::from(b.byte == 31)],
                    _ => Tag::Opaque(pc),
                }
            }
        };
        self.push(tag);
    }

    fn store(&mut self, op: Op, pc: u32, words: &[U256]) {
        if self.addresses(pc, 1).is_none() {
            return;
        }
        let value = self.pop();
        let Some(off) = words.last().and_then(U256::as_u64) else {
            return;
        };
        match op {
            Op::MStore => self.write(off, &self.spread(value)),
            _ => {
                let byte = match value {
                    Tag::Clear => ByteTag::CLEAR,
                    Tag::Mixed(id) => self.mixed[id as usize][31],
                    t if t.small(&self.nodes) || matches!(t, Tag::Opaque(_)) => {
                        ByteTag { word: t, byte: 31 }
                    }
                    _ => ByteTag {
                        word: Tag::Opaque(pc),
                        byte: 31,
                    },
                };
                self.write(off, &[byte]);
            }
        }
    }

    /// `MCOPY`, `RETURNDATACOPY` and `ARGDATACOPY`: `dst`, `src`, `len` on the stack.
    fn copy(&mut self, op: Op, pc: u32, words: &[U256]) {
        if self.addresses(pc, 3).is_none() {
            return;
        }
        let at = |i: usize| words[words.len() - 1 - i].as_u64();
        let (Some(dst), Some(src), Some(len)) = (at(0), at(1), at(2)) else {
            return;
        };
        if len > self.cap {
            return;
        }
        let top = self.shadow.last().expect("a frame");
        let from = match op {
            Op::MCopy => &top.mem,
            Op::ArgDataCopy => &top.argdata,
            _ => &top.returndata,
        };
        let tags = self.bytes(from, src, len);
        self.write(dst, &tags);
    }

    /// `RETURN` or `REVERT`: the tags of its output range.
    fn out(&mut self, pc: u32, words: &[U256]) -> Option<Vec<ByteTag>> {
        self.addresses(pc, 2)?;
        let at = |i: usize| words[words.len() - 1 - i].as_u64();
        let (off, len) = (at(0)?, at(1)?);
        (len <= self.cap).then(|| self.bytes(&self.shadow.last().expect("a frame").mem, off, len))
    }

    /// A `MARGS` or `MRETS` buffer, its length on top of its offset: the tags of its bytes.
    fn buffer(&mut self, pc: u32, words: &[U256]) -> Option<Vec<ByteTag>> {
        self.addresses(pc, 2)?;
        let at = |i: usize| words[words.len() - 1 - i].as_u64();
        let (len, off) = (at(0)?, at(1)?);
        (len <= self.cap).then(|| self.bytes(&self.shadow.last().expect("a frame").mem, off, len))
    }

    /// The binding of a call of function `f`: `None` when the manifest names no intrinsic
    /// there, else [`pin::bind`]'s answer and the meaning's rule, if this crate has one.
    fn binding(&mut self, f: usize) -> Option<Result<Option<Rule>, pin::BindError>> {
        let &(meaning, hash) = self.intrinsics.get(&f)?;
        let group = self.group.pin_group();
        let artifact = self.artifact;
        let b = self.bound.entry(f).or_insert_with(|| {
            pin::bind(artifact, f, hash, meaning, group).map(|_| Rule::of(meaning, group))
        });
        Some(b.clone())
    }

    fn call(&mut self, pc: u32, frames: &[Frame]) {
        let top = frames.last().expect("a live frame");
        let Some(index) = self.cfg.callee(top.func, pc) else {
            return;
        };
        let f = self.funcs[index];
        // A `MARGS` buffer's offset and length are on top of the arguments.
        let argdata = match f.margs() {
            true => match self.buffer(pc, &top.stack) {
                Some(tags) => tags,
                None => return,
            },
            false => Vec::new(),
        };
        let stack = &mut self.top().stack;
        let Some(split) = stack.len().checked_sub(f.nargs.into()) else {
            return;
        };
        let args = stack.split_off(split);
        if args.iter().any(|t| matches!(t, Tag::Opaque(_))) {
            self.fail(pc, Reason::OpaqueCallArgument);
        }
        self.top().returndata.clear();
        let rule = match self.binding(index) {
            None => None,
            Some(Err(_)) => return self.fail(pc, Reason::Unbound),
            Some(Ok(_))
                if args
                    .iter()
                    .chain(argdata.iter().map(|b| &b.word))
                    .all(|t| *t == Tag::Clear) =>
            {
                Some(None)
            }
            Some(Ok(rule)) => rule.map(Some),
        };
        let Some(rule) = rule else {
            return self.shadow.push(Shadow {
                stack: args,
                argdata,
                ..Shadow::default()
            });
        };
        let words = &top.stack[top.stack.len() - f.call_pops() as usize..];
        let data = match f.margs() {
            true => {
                let (off, len) = (words[words.len() - 2], words[words.len() - 1]);
                let (off, len) = (
                    off.as_u64().unwrap_or(0) as usize,
                    len.as_u64().unwrap_or(0) as usize,
                );
                (off..off + argdata.len().min(len))
                    .map(|i| *top.mem.get(i).unwrap_or(&0))
                    .collect()
            }
            false => Vec::new(),
        };
        self.inside = Some(Call {
            depth: frames.len() + 1,
            pc,
            rule,
            tags: args,
            words: words[..f.nargs as usize].to_vec(),
            data_tags: argdata,
            data,
            nrets: f.nrets.into(),
        });
    }

    /// `RET` from a callee: its `nrets` result words, and under `MRETS` the result buffer
    /// whose length and offset are on top of them.
    fn ret(&mut self, pc: u32, frames: &[Frame]) {
        let top = frames.last().expect("a live frame");
        let f = self.funcs[top.func];
        let returndata = match f.mrets() {
            true => self.buffer(pc, &top.stack).unwrap_or_default(),
            false => Vec::new(),
        };
        let mut rets = std::mem::take(&mut self.top().stack);
        rets.truncate(f.nrets.into());
        self.leave(rets, returndata);
    }

    /// Pops the callee's shadow frame and gives its caller `rets`. A `vm-isa-2` call pushes no
    /// status word.
    fn leave(&mut self, rets: Vec<Tag>, returndata: Vec<ByteTag>) {
        self.shadow.pop();
        let caller = self.top();
        caller.stack.extend(rets);
        caller.returndata = returndata;
    }

    fn branch(&mut self, pc: u32, frames: &[Frame]) {
        let cond = self.pop();
        let top = frames.last().expect("a live frame");
        let taken = !top.stack.last().is_some_and(U256::is_zero);
        let n = match cond {
            Tag::Clear => return,
            Tag::Whole(n) if matches!(self.val(n), Val::Bool(_)) => n,
            Tag::Chain(c) => match self.finish_lit_chain(c, taken) {
                Some(n) => n,
                None => return self.fail(pc, Reason::BranchOnUnmodelled),
            },
            _ => return self.fail(pc, Reason::BranchOnUnmodelled),
        };
        let target = self.cfg.target(top.func, pc);
        let (next, other) = if taken {
            (target, pc + 5)
        } else {
            (pc + 5, target)
        };
        // An assert: the side that only rejects is the one the condition must avoid, whether
        // or not this run took it.
        if self.cfg.rejects(top.func, other) {
            self.constraints.push((n, taken));
        } else if self.cfg.rejects(top.func, next) {
            self.constraints.push((n, !taken));
        } else if self.cfg.on_cycle(top.func, pc) {
            self.fail(pc, Reason::LoopOnSymbolic);
        } else {
            self.guards.push((n, taken));
        }
    }

    /// A scalar operand: a scalar node whose value the word is, or a canonical constant.
    fn scalar(&mut self, tag: Tag, word: U256) -> Result<Option<NodeId>, Reason> {
        match tag {
            Tag::Clear if word < self.group.order() => {
                Ok(Some(self.node(Node::Const(word), Val::Scalar(word))))
            }
            Tag::Whole(n) => match self.val(n) {
                Val::Scalar(v) if *v == word => Ok(Some(n)),
                Val::Scalar(_) => Err(Reason::Mismatch),
                _ => Ok(None),
            },
            _ => Ok(None),
        }
    }

    fn scalar_val(&self, n: NodeId) -> U256 {
        self.val(n).word().expect("a scalar")
    }

    /// The length of a bytes node, `0` for any other.
    fn bytes_len(&self, n: NodeId) -> u32 {
        match self.val(n) {
            Val::Bytes(v) => v.len() as u32,
            _ => 0,
        }
    }

    /// Bytes `off..off + len` of bytes node `n`: `n` itself if that is all of it.
    fn window(&mut self, n: NodeId, off: u32, len: u32) -> NodeId {
        let Val::Bytes(all) = self.val(n) else {
            unreachable!("a chain compares bytes nodes")
        };
        if off == 0 && len as usize == all.len() {
            return n;
        }
        let bytes = all[off as usize..(off + len) as usize].to_vec();
        self.node(Node::Slice(n, off, len), Val::Bytes(bytes))
    }

    fn alu(&mut self, op: Op, pc: u32, words: &[U256]) {
        let arity = match op {
            Op::IsZero | Op::Not => 1,
            Op::AddMod | Op::MulMod => 3,
            _ => 2,
        };
        let tags: Vec<Tag> = (0..arity).map(|_| self.pop()).collect();
        let args: Vec<U256> = (0..arity).map(|i| words[words.len() - 1 - i]).collect();
        if tags.iter().all(|&t| t == Tag::Clear) {
            return self.push(Tag::Clear);
        }
        let tag = match self.rule(op, &tags, &args) {
            Ok(tag) => tag.unwrap_or(Tag::Opaque(pc)),
            Err(reason) => {
                self.fail(pc, reason);
                Tag::Opaque(pc)
            }
        };
        self.push(tag);
    }

    /// Finalizes a literal byte-equality chain into `Node::Eq(window(a, start, len), Bytes(lit))`
    /// when its compared indices form a single contiguous range and the concrete result matches
    /// `want`.
    fn finish_lit_chain(&mut self, id: u32, want: bool) -> Option<NodeId> {
        let Chain::Lit { a, mut bytes } = self.chains[id as usize].clone() else {
            return None;
        };
        bytes.sort_by_key(|&(i, _)| i);
        bytes.dedup();
        let &(start, _) = bytes.first()?;
        if !bytes
            .iter()
            .enumerate()
            .all(|(k, &(i, _))| i == start + k as u32)
        {
            return None;
        }
        let lit: Vec<u8> = bytes.into_iter().map(|(_, b)| b).collect();
        let len = lit.len() as u32;
        if start.checked_add(len)? > self.bytes_len(a) {
            return None;
        }
        let lhs = self.window(a, start, len);
        let rhs = self.node(Node::Bytes(lit.clone()), Val::Bytes(lit));
        let eq = self.val(lhs) == self.val(rhs);
        if eq != want {
            return None;
        }
        Some(self.node(Node::Eq(lhs, rhs), Val::Bool(eq)))
    }

    /// The `EQ`, `AND`, `ISZERO`, `MOD`, `ADDMOD` and `MULMOD` rules; `None` for `Opaque`.
    fn rule(&mut self, op: Op, tags: &[Tag], args: &[U256]) -> Result<Option<Tag>, Reason> {
        let bool_node =
            |me: &Self, t: Tag| matches!(t, Tag::Whole(n) if matches!(me.val(n), Val::Bool(_)));
        let checked = |me: &mut Self, node, val| {
            let n = me.node(node, val);
            me.check = Check::Word(n);
            Some(Tag::Whole(n))
        };
        // `tags[0]` is the top of the stack: an `EQ`'s right operand, as the lowering evaluates
        // the left one first. `Eq` nodes keep the source order.
        Ok(match (op, tags) {
            (Op::Eq, &[Tag::Whole(b), Tag::Whole(a)]) => {
                let (va, vb) = (self.val(a).clone(), self.val(b).clone());
                match (&va, &vb) {
                    (Val::Scalar(_), Val::Scalar(_)) | (Val::Bool(_), Val::Bool(_)) => {
                        checked(self, Node::Eq(a, b), Val::Bool(va == vb))
                    }
                    _ => None,
                }
            }
            // A scalar is already reduced: `a % q` is `a` (`powmod`'s `a % m` at the group order).
            // `MOD` pops the dividend first.
            (Op::Mod, &[Tag::Whole(n), Tag::Clear])
                if args[1] == self.group.order() && matches!(self.val(n), Val::Scalar(_)) =>
            {
                self.check = Check::Word(n);
                Some(Tag::Whole(n))
            }
            // A scalar against a canonical constant word (`inv`'s `a == 0` check).
            (Op::Eq, &[Tag::Whole(n), Tag::Clear] | &[Tag::Clear, Tag::Whole(n)])
                if matches!(self.val(n), Val::Scalar(_)) =>
            {
                let right = tags[0] == Tag::Whole(n);
                let word = args[usize::from(right)];
                let Some(c) = self.scalar(Tag::Clear, word)? else {
                    return Ok(None);
                };
                let eq = self.scalar_val(n) == word;
                let (a, b) = if right { (c, n) } else { (n, c) };
                checked(self, Node::Eq(a, b), Val::Bool(eq))
            }
            (Op::Eq, &[Tag::Byte(b, j), Tag::Byte(a, i)]) => {
                let (la, lb) = (self.bytes_len(a), self.bytes_len(b));
                // The shorter operand's byte, and where it sits in the longer one.
                let (short, long, (ls, ll)) = match la >= lb {
                    true => (j, i, (lb, la)),
                    false => (i, j, (la, lb)),
                };
                (short < ls && long >= short && long - short + ls <= ll).then(|| {
                    let mut covered = vec![false; ls as usize];
                    covered[short as usize] = true;
                    let off = long - short;
                    self.chains.push(Chain::Pair { a, b, off, covered });
                    Tag::Chain(self.chains.len() as u32 - 1)
                })
            }
            (Op::Eq, &[Tag::Byte(a, i), Tag::Clear] | &[Tag::Clear, Tag::Byte(a, i)]) => {
                let lit_word = args[usize::from(tags[0] != Tag::Clear)];
                let Some(b) = lit_word.as_u64().and_then(|v| u8::try_from(v).ok()) else {
                    return Ok(None);
                };
                (i < self.bytes_len(a)).then(|| {
                    self.chains.push(Chain::Lit {
                        a,
                        bytes: vec![(i, b)],
                    });
                    Tag::Chain(self.chains.len() as u32 - 1)
                })
            }
            (Op::And, &[Tag::Clear, t] | &[t, Tag::Clear]) => {
                let one = args[usize::from(tags[0] != Tag::Clear)] == U256::ONE;
                (one && (bool_node(self, t) || matches!(t, Tag::Chain(_)))).then_some(t)
            }
            (Op::And, &[Tag::Chain(x), Tag::Chain(y)]) => {
                match (&self.chains[x as usize], &self.chains[y as usize]) {
                    (
                        Chain::Pair {
                            a: ax,
                            b: bx,
                            off: ox,
                            covered: cx,
                        },
                        Chain::Pair {
                            a: ay,
                            b: by,
                            off: oy,
                            covered: cy,
                        },
                    ) => {
                        if (ax, bx, ox) != (ay, by, oy) {
                            return Ok(None);
                        }
                        let covered: Vec<bool> =
                            (cx.iter().zip(cy)).map(|(p, q)| *p || *q).collect();
                        let (a, b, off) = (*ax, *bx, *ox);
                        if covered.iter().all(|&c| c) {
                            // The bytes of the longer operand that the shorter one was compared with.
                            let ls = covered.len() as u32;
                            let (a, b) = match self.bytes_len(a) >= self.bytes_len(b) {
                                true => (self.window(a, off, ls), b),
                                false => (a, self.window(b, off, ls)),
                            };
                            let eq = self.val(a) == self.val(b);
                            checked(self, Node::Eq(a, b), Val::Bool(eq))
                        } else {
                            self.chains.push(Chain::Pair { a, b, off, covered });
                            Some(Tag::Chain(self.chains.len() as u32 - 1))
                        }
                    }
                    (Chain::Lit { a: ax, bytes: bx }, Chain::Lit { a: ay, bytes: by })
                        if ax == ay =>
                    {
                        let mut bytes = bx.clone();
                        for &(i, b) in by {
                            if bytes.iter().any(|&(j, c)| j == i && c != b) {
                                return Ok(None);
                            }
                            if !bytes.iter().any(|&(j, _)| j == i) {
                                bytes.push((i, b));
                            }
                        }
                        self.chains.push(Chain::Lit { a: *ax, bytes });
                        Some(Tag::Chain(self.chains.len() as u32 - 1))
                    }
                    _ => return Ok(None),
                }
            }
            (Op::IsZero, &[Tag::Whole(n)]) if bool_node(self, Tag::Whole(n)) => {
                let v = matches!(self.val(n), Val::Bool(false));
                checked(self, Node::Not(n), Val::Bool(v))
            }
            (Op::IsZero, &[Tag::Chain(c)]) => {
                let want = !args[0].is_zero();
                let Some(n) = self.finish_lit_chain(c, want) else {
                    return Ok(None);
                };
                checked(self, Node::Not(n), Val::Bool(!want))
            }
            (Op::AddMod | Op::MulMod, &[x, y, Tag::Clear]) if args[2] == self.group.order() => {
                let g = self.group;
                let q = g.order();
                let operand = |me: &mut Self, t, w: U256| match t {
                    Tag::Clear => me.scalar(t, w.div_rem(q).1),
                    _ => me.scalar(t, w),
                };
                let (Some(a), Some(b)) = (operand(self, x, args[0])?, operand(self, y, args[1])?)
                else {
                    return Ok(None);
                };
                let (va, vb) = (self.scalar_val(a), self.scalar_val(b));
                match op {
                    Op::AddMod => checked(self, Node::Add(a, b), Val::Scalar(g.add(va, vb))),
                    _ => checked(self, Node::Mul(a, b), Val::Scalar(g.mul(va, vb))),
                }
            }
            _ => None,
        })
    }

    fn xop(&mut self, pc: u32, frames: &[Frame]) {
        let top = frames.last().expect("a live frame");
        let (byte, mode) = (self.code[pc as usize + 1], self.code[pc as usize + 2]);
        let layout = precompile::operands(byte, mode).expect("checked in step");
        let xop = XopOp::decode(byte).expect("an assigned precompile");
        let words = &top.stack;
        let mut popped = words.iter().rev().copied();
        if self.addresses(pc, layout.pops()).is_none() {
            return;
        }
        let dst = (layout.output > 0 && !layout.in_place).then(|| popped.next());
        let k = layout.inputs.len();
        let mut offsets = Vec::with_capacity(k);
        let mut n = 1;
        for i in 0..k {
            if layout.terms && i == k - 1 {
                n = precompile::terms(popped.next().unwrap_or_default());
            }
            offsets.push(popped.next().unwrap_or_default());
        }
        let mut ops: Vec<Operand> = Vec::with_capacity(k);
        for (off, s) in offsets.iter().zip(layout.slots(n)) {
            let Some(off) = off
                .as_u64()
                .filter(|o| o.saturating_add(32 * s as u64) <= self.cap)
            else {
                return;
            };
            let tags = (0..s as u64)
                .map(|j| self.read_word(off + 32 * j, pc))
                .collect();
            let mem = &top.mem;
            let word = |j: u64| {
                let at = (off + 32 * j) as usize;
                let mut b = [0; 32];
                (0..32).for_each(|i| b[i] = *mem.get(at + i).unwrap_or(&0));
                U256::from_be_bytes(&b)
            };
            ops.push((tags, (0..s as u64).map(word).collect()));
        }
        let all = || ops.iter().flat_map(|(t, _)| t);
        let mut plan = if all().all(|&t| t == Tag::Clear) {
            let status = match layout.in_place {
                true => Status::Absent,
                false => Status::Clear { one: false },
            };
            Ok(Xop::tags(Tag::Clear, status))
        } else if all().any(|t| matches!(t, Tag::Opaque(_))) {
            Err(Reason::OpaqueXopOperand)
        } else {
            self.xop_rule(xop, mode, &ops, n, pc)
        };
        if let Ok(p) = &mut plan {
            p.dst = match layout.in_place {
                true => offsets[0].as_u64(),
                false => dst.flatten().and_then(|d| d.as_u64()),
            };
            p.slots = layout.output;
        }
        match plan {
            Ok(p) => self.check = Check::Xop(p),
            Err(reason) => self.fail(pc, reason),
        }
    }

    /// Section 4.3 for an `XOP` with tagged, non-`Opaque` operands.
    fn xop_rule(
        &mut self,
        xop: XopOp,
        mode: u8,
        ops: &[Operand],
        n: usize,
        pc: u32,
    ) -> Result<Xop, Reason> {
        let opaque = Ok(Xop::tags(Tag::Opaque(pc), Status::Opaque));
        let hash = Xop::tags(Tag::Opaque(pc), Status::Absent);
        let one = || Status::Clear { one: true };
        let g = self.group;
        let (desc_tags, desc) = ops.last().expect("a descriptor");
        match xop {
            XopOp::Sha256Block | XopOp::Sha512Block | XopOp::KeccakF1600 => return Ok(hash),
            _ if desc_tags.iter().any(|&t| t != Tag::Clear) => {
                return Err(Reason::OpaqueXopOperand);
            }
            _ => {}
        }
        let field = |me: &mut Self, i: usize| me.scalar(ops[i].0[0], ops[i].1[0]);
        let q = g.order();
        let scalar =
            |me: &mut Self, node, val| Ok(Xop::node(Out::Scalar(me.node(node, val)), one()));
        match xop {
            XopOp::Sha256Block | XopOp::Sha512Block | XopOp::KeccakF1600 => Ok(hash),
            XopOp::FAdd
            | XopOp::FSub
            | XopOp::FNeg
            | XopOp::FMul
            | XopOp::FSqr
            | XopOp::FInv
            | XopOp::FPow
            | XopOp::FSqrt => {
                if mode != FIELD_256 || desc[0] != q || xop == XopOp::FSqrt {
                    return opaque;
                }
                let Some(a) = field(self, 0)? else {
                    return opaque;
                };
                let va = self.scalar_val(a);
                match xop {
                    XopOp::FAdd | XopOp::FSub | XopOp::FMul => {
                        let Some(b) = field(self, 1)? else {
                            return opaque;
                        };
                        let vb = self.scalar_val(b);
                        match xop {
                            XopOp::FAdd => {
                                scalar(self, Node::Add(a, b), Val::Scalar(g.add(va, vb)))
                            }
                            XopOp::FSub => {
                                scalar(self, Node::Sub(a, b), Val::Scalar(g.sub(va, vb)))
                            }
                            _ => scalar(self, Node::Mul(a, b), Val::Scalar(g.mul(va, vb))),
                        }
                    }
                    XopOp::FNeg => scalar(self, Node::Neg(a), Val::Scalar(g.sub(U256::ZERO, va))),
                    XopOp::FSqr => scalar(self, Node::Mul(a, a), Val::Scalar(g.mul(va, va))),
                    XopOp::FInv => {
                        let inv = g.pow(va, q.wrapping_sub(U256::from_u64(2)));
                        let out = Out::Scalar(self.node(Node::Inv(a), Val::Scalar(inv)));
                        let nz = self.node(Node::NonZero(a), Val::Bool(!va.is_zero()));
                        Ok(Xop::node(out, Status::Node(nz)))
                    }
                    _ => {
                        let (t, e) = (ops[1].0[0], ops[1].1[0]);
                        if t != Tag::Clear {
                            return opaque;
                        }
                        let v = Val::Scalar(g.pow(va, e));
                        if e == q.wrapping_sub(U256::from_u64(2)) {
                            scalar(self, Node::Inv(a), v)
                        } else {
                            match e.as_u64().filter(|&e| e <= MAX_POW) {
                                Some(e) => scalar(self, Node::Pow(a, e as u32), v),
                                None => opaque,
                            }
                        }
                    }
                }
            }
            XopOp::EcAdd
            | XopOp::EcDbl
            | XopOp::EcNeg
            | XopOp::EcEq
            | XopOp::EcOnCurve
            | XopOp::EcToAffine
            | XopOp::EcSmul
            | XopOp::EcSmulVt
            | XopOp::EcMsm
            | XopOp::EcMsmVt => {
                if !g.is_curve(mode, desc) {
                    return opaque;
                }
                let c = g.coords();
                let point = |me: &mut Self, i: usize| me.point(&ops[i].0, &ops[i].1);
                let made = |me: &mut Self, node, p: Point| {
                    Ok(Xop::node(Out::Point(me.node(node, Val::Point(p))), one()))
                };
                match xop {
                    XopOp::EcAdd => {
                        let (a, b) = (point(self, 0)?, point(self, 1)?);
                        let p = self.point_val(a) + self.point_val(b);
                        made(self, Node::PointAdd(a, b), p)
                    }
                    XopOp::EcDbl => {
                        let a = point(self, 0)?;
                        let p = self.point_val(a) + self.point_val(a);
                        made(self, Node::PointDbl(a), p)
                    }
                    XopOp::EcNeg => {
                        let a = point(self, 0)?;
                        let p = -self.point_val(a);
                        made(self, Node::PointNeg(a), p)
                    }
                    XopOp::EcEq if g.prime_order() => {
                        let (a, b) = (point(self, 0)?, point(self, 1)?);
                        let eq = self.point_val(a) == self.point_val(b);
                        let n = self.node(Node::Eq(a, b), Val::Bool(eq));
                        Ok(Xop::tags(Tag::Clear, Status::Node(n)))
                    }
                    XopOp::EcEq => {
                        point(self, 0)?;
                        point(self, 1)?;
                        Ok(Xop::tags(Tag::Clear, Status::Opaque))
                    }
                    XopOp::EcOnCurve => {
                        point(self, 0)?;
                        Ok(Xop::tags(Tag::Clear, one()))
                    }
                    XopOp::EcToAffine => Ok(Xop::node(Out::Point(point(self, 0)?), one())),
                    _ => {
                        let (ks, ps) = (&ops[0], &ops[1]);
                        let mut terms = Vec::with_capacity(n);
                        let mut sum = g.identity();
                        for i in 0..n {
                            let (t, w) = (ks.0[i], ks.1[i]);
                            let k = match t {
                                Tag::Clear => self.scalar(t, w.div_rem(g.order()).1)?,
                                _ => self.scalar(t, w)?,
                            };
                            let Some(k) = k else {
                                return opaque;
                            };
                            let at = c * i..c * (i + 1);
                            let p = self.point(&ps.0[at.clone()], &ps.1[at])?;
                            sum = sum + self.point_val(p) * w;
                            terms.push((k, p));
                        }
                        made(self, Node::Msm(terms), sum)
                    }
                }
            }
        }
    }

    fn point_val(&self, n: NodeId) -> Point {
        match self.val(n) {
            Val::Point(p) => *p,
            _ => unreachable!("a point node"),
        }
    }

    /// A point operand: every slot a coordinate of one point node, or all `Clear` and a
    /// declared generator or the identity.
    fn point(&mut self, tags: &[Tag], words: &[U256]) -> Result<NodeId, Reason> {
        if tags.iter().all(|&t| t == Tag::Clear) {
            let p = self.group.point(words).ok_or(Reason::ConstantPoint)?;
            if p == self.group.identity() {
                return Ok(self.node(Node::Identity, Val::Point(p)));
            }
            let i = (self.group.generators().iter())
                .position(|&g| g == p)
                .ok_or(Reason::ConstantPoint)?;
            return Ok(self.node(Node::Generator(i as u32), Val::Point(p)));
        }
        match tags[0] {
            Tag::Coord(n, 0)
                if (tags.iter().zip(0..)).all(|(&t, k)| t == Tag::Coord(n, k))
                    && matches!(self.val(n), Val::Point(_)) =>
            {
                Ok(n)
            }
            _ => self.stored(tags, words).ok_or(Reason::SplitPoint),
        }
    }

    /// A point whose coordinates were each decoded from the next 32 bytes of one bytes node,
    /// as a role reads a point from its state: that point, decoded from those bytes. On
    /// secp256k1, the third slot is the 1-byte `inf` flag at offset `+64`.
    fn stored(&mut self, tags: &[Tag], words: &[U256]) -> Option<NodeId> {
        let mut at: Option<(Codec, NodeId, u32)> = None;
        let coord_count = if self.group.prime_order() && tags.len() == 3 {
            2
        } else {
            tags.len()
        };
        for (k, &t) in (0..).zip(&tags[..coord_count]) {
            let Tag::Whole(d) = t else { return None };
            let Node::Decode(c @ Codec::Word(_), b) = self.nodes[d as usize].0 else {
                return None;
            };
            let (base, off) = match self.nodes[b as usize].0 {
                Node::Slice(base, off, 32) => (base, off),
                _ => (b, 0),
            };
            let first = *at.get_or_insert((c, base, off));
            if (c, base, off) != (first.0, first.1, first.2 + 32 * k) {
                return None;
            }
        }
        let (Codec::Word(e), base, off) = at? else {
            return None;
        };
        let (p, len) = if self.group.prime_order() && tags.len() == 3 {
            let inf_ok = match tags[2] {
                Tag::Chain(id) => matches!(
                    &self.chains[id as usize],
                    Chain::Lit { a, bytes } if *a == base && bytes.as_slice() == [(off + 64, 1)]
                ),
                _ => false,
            };
            if !inf_ok {
                return None;
            }
            (self.group.lib_point(words)?, 65u32)
        } else {
            (self.group.point(words)?, 32 * tags.len() as u32)
        };
        let Val::Bytes(all) = self.val(base) else {
            return None;
        };
        let bytes = all.get(off as usize..(off + len) as usize)?.to_vec();
        let b = match (off, bytes.len() == all.len()) {
            (0, true) => base,
            _ => self.node(Node::Slice(base, off, len), Val::Bytes(bytes)),
        };
        Some(self.node(Node::Decode(Codec::Coords(e), b), Val::Point(p)))
    }

    /// Checks an `XOP`'s result against its plan and tags it.
    fn finish_xop(&mut self, plan: Xop, pc: u32, top: &Frame) {
        let word = |at: u64| {
            let mut b = [0; 32];
            (0..32).for_each(|i| b[i] = *top.mem.get(at as usize + i).unwrap_or(&0));
            U256::from_be_bytes(&b)
        };
        if let Some(d) = plan.dst {
            let out: Vec<U256> = (0..plan.slots as u64).map(|i| word(d + 32 * i)).collect();
            let tags: Vec<Tag> = match plan.out {
                Out::Tags(t) => vec![t; plan.slots],
                Out::Scalar(n) => {
                    if Some(out[0]) != self.val(n).word() {
                        self.fail(pc, Reason::Mismatch);
                    }
                    vec![Tag::Whole(n)]
                }
                Out::Point(n) => {
                    if self.group.point(&out) != Some(self.point_val(n)) {
                        self.fail(pc, Reason::Mismatch);
                    }
                    (0..plan.slots as u8).map(|k| Tag::Coord(n, k)).collect()
                }
            };
            for (i, t) in (0..).zip(tags) {
                self.write(d + 32 * i, &self.spread(t));
            }
        }
        let status = top.stack.last().copied().unwrap_or_default();
        let tag = match plan.status {
            Status::Absent => return,
            Status::Clear { one } => {
                if one && status != U256::ONE {
                    self.fail(pc, Reason::Mismatch);
                }
                Tag::Clear
            }
            Status::Node(n) => {
                if Some(status) != self.val(n).word() {
                    self.fail(pc, Reason::Mismatch);
                }
                Tag::Whole(n)
            }
            Status::Opaque => Tag::Opaque(pc),
        };
        self.push(tag);
    }
}

impl Hook for Lifter<'_> {
    fn before(&mut self, op: Op, pc: u32, frames: &[Frame]) {
        if self.unknown.is_some() {
            return;
        }
        if let Some(call) = &self.inside {
            // A body that ends the execution has no result for its meaning to describe.
            if matches!(op, Op::Return | Op::Stop | Op::Revert | Op::Trap) {
                return self.fail(call.pc, Reason::IntrinsicArgument);
            }
            if op == Op::Ret && frames.len() == call.depth {
                let call = self.inside.take().expect("a bound call");
                let caller = self.top();
                caller.stack.extend(vec![Tag::Clear; call.nrets]);
                self.check = Check::Intrinsic(call);
            }
            return;
        }
        let words = &frames.last().expect("a live frame").stack;
        match op {
            Op::Stop | Op::JumpDest | Op::Jump | Op::Trap => {}
            Op::Pop => {
                self.pop();
            }
            Op::Push0 | Op::Push(_) | Op::ReturnDataSize => self.push(Tag::Clear),
            Op::Dup(n) => {
                let s = &self.top().stack;
                let t = s[s.len() - n as usize];
                self.push(t);
            }
            Op::Swap(n) => {
                let s = &mut self.top().stack;
                let top = s.len() - 1;
                s.swap(top, top - n as usize);
            }
            Op::JumpI => self.branch(pc, frames),
            Op::Call => self.call(pc, frames),
            Op::Ret => {
                if self.shadow.len() > 1 {
                    self.ret(pc, frames);
                }
            }
            Op::Return => {
                let out = self.out(pc, words).unwrap_or_default();
                // A partial chain has no node to name the byte by.
                if (out.iter()).any(|b| matches!(b.word, Tag::Opaque(_) | Tag::Chain(_))) {
                    self.fail(pc, Reason::OpaqueOutput);
                }
                self.output = out;
            }
            // A `vm-isa-2` `REVERT` ends the execution from any frame.
            Op::Revert => {}
            Op::ArgDataSize => self.push(Tag::Clear),
            Op::CSelect => {
                let (c, a, b) = (self.pop(), self.pop(), self.pop());
                let tag = match c {
                    Tag::Clear if words[words.len() - 1].is_zero() => b,
                    Tag::Clear => a,
                    _ => Tag::Opaque(pc),
                };
                self.push(tag);
            }
            Op::ReturnDataCopy | Op::MCopy | Op::ArgDataCopy => self.copy(op, pc, words),
            Op::MLoad | Op::MLoad8 => self.load(op, pc, words),
            Op::MStore | Op::MStore8 => self.store(op, pc, words),
            Op::MExpand => {
                self.addresses(pc, 1);
            }
            Op::Add
            | Op::Mul
            | Op::Sub
            | Op::Div
            | Op::SDiv
            | Op::Mod
            | Op::SMod
            | Op::AddMod
            | Op::MulMod
            | Op::Exp
            | Op::MulHi
            | Op::Lt
            | Op::Gt
            | Op::SLt
            | Op::SGt
            | Op::Eq
            | Op::IsZero
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Not
            | Op::Shl
            | Op::Shr
            | Op::Sar
            | Op::Rol
            | Op::Ror => self.alu(op, pc, words),
            Op::Xop => self.xop(pc, frames),
        }
    }

    fn after(&mut self, _: Op, pc: u32, frames: &[Frame]) {
        if self.unknown.is_some() || self.inside.is_some() {
            return;
        }
        let top = frames.last().expect("a live frame");
        match std::mem::replace(&mut self.check, Check::None) {
            Check::None => {}
            Check::Word(n) => {
                if top.stack.last().copied() != self.val(n).word() {
                    self.fail(pc, Reason::Mismatch);
                }
            }
            Check::Xop(plan) => self.finish_xop(plan, pc, top),
            Check::Intrinsic(call) => {
                let rets = &top.stack[top.stack.len() - call.nrets..];
                match self.intrinsic(&call, rets, &top.returndata) {
                    Ok((tags, returndata)) => {
                        let stack = &mut self.top().stack;
                        let at = stack.len() - call.nrets;
                        stack[at..].copy_from_slice(&tags);
                        self.top().returndata = returndata;
                    }
                    Err(reason) => self.fail(call.pc, reason),
                }
            }
        }
        if self.shadow.len() != frames.len() || self.top().stack.len() != top.stack.len() {
            self.fail(pc, Reason::Shadow);
        }
    }
}

#[cfg(test)]
mod tests {
    use milkybar_vm::asm::Program;
    use milkybar_vm::opcode::{Isa, STOP};
    use milkybar_vm::profile::Profile;

    use super::*;

    /// No precompile disagrees with its reference on any input the fixtures reach, so the
    /// mismatch rule is driven here: a result word that is not the node's value.
    #[test]
    fn a_result_that_differs_from_its_node_is_a_mismatch() {
        let p = Profile {
            gas_schedule_id: 2,
            ..Profile::researcher(1_000_000)
        };
        let mut prog = Program::with_isa(Isa::V2);
        prog.func(0, 0).op(STOP);
        let artifact = prog.build(&p, Some(0)).expect("verifies");
        let g = crate::group::ristretto();
        let mut l = Lifter::new(&artifact, &g, &[], 1 << 20);
        let five = U256::from_u64(5);
        let n = l.node(Node::Const(five), Val::Scalar(five));
        let mut frame = Frame::new(0, 0, vec![U256::ONE]);
        frame.mem = U256::from_u64(6).to_be_bytes().to_vec();
        let plan = Xop {
            dst: Some(0),
            slots: 1,
            ..Xop::node(Out::Scalar(n), Status::Clear { one: true })
        };
        l.finish_xop(plan, 7, &frame);
        assert_eq!(
            l.unknown,
            Some(Unknown {
                pc: 7,
                reason: Reason::Mismatch
            })
        );
    }
}
