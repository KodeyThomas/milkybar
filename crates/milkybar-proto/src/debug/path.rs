use std::collections::HashMap;
use std::sync::Arc;

use milkybar_lang::Span;
use milkybar_lower::LoweredSet;
use milkybar_vm::opcode::{CALL, Op, PUSH0, RET};
use milkybar_vm::precompile::{self, XopOp};
use milkybar_vm::{Event, Observer, U256};

use crate::EntryKind;
use crate::artifact::Artifacts;
use crate::plan::{Action, Plan, edge};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Enter,
    Load,
    Save,
    Draw,
    Encode,
    Decode,
    Compute,
    Check,
    Other,
}

/// What the code of a place in the source does in an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Site {
    pub part: Part,
    pub span: Span,
    pub binding: Option<usize>,
    /// The assertion that it evaluates.
    pub check: Option<usize>,
}

/// The sites of each entry, by its symbol.
pub type Sites = HashMap<String, Vec<Site>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Push(U256),
    Dup(usize),
    Swap(usize),
    Call(usize),
    Return,
    Other { pops: usize, gives: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub pc: u32,
    pub effect: Effect,
    pub gas: u64,
    pub routine: usize,
    /// None for code that the compiler made.
    pub span: Option<Span>,
    next: u32,
    site: Option<Site>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routine {
    pub name: String,
    pub pops: usize,
    pub takes: usize,
    pub gives: usize,
    pub span: Option<Span>,
    is_entry: bool,
}

/// The code of an artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    pub bytes: Vec<u8>,
    pub routines: Vec<Routine>,
    pub instructions: Vec<Instruction>,
    /// By offset, one more than the instruction there, or 0.
    at: Vec<u32>,
}

/// How an entry ran. What it has not follows from the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    pub code: Arc<Code>,
    pub args: Vec<U256>,
    /// Instructions that ran in a row: the first one and how many.
    pub runs: Vec<(usize, usize)>,
    pub steps: usize,
    pub words: Vec<U256>,
    /// What each `Effect::Other` that gives a word gave, by its number in `words`.
    pub results: Vec<u32>,
    /// The gas that a step took beyond the fixed cost of its instruction.
    pub extra: Vec<(usize, u64)>,
    pub writes: Vec<Write>,
}

/// The memory that the precompile at a step wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Write {
    pub step: usize,
    pub offset: u64,
    pub words: Vec<U256>,
}

/// Steps that belong together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub site: Site,
    pub start: usize,
    pub steps: usize,
    pub gas: u64,
}

/// Where the stack of a path is not that of another one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Difference {
    /// Half-open ranges of steps.
    pub ranges: Vec<(usize, usize)>,
    /// The first step at which they run different code.
    pub parts: Option<usize>,
}

/// The code before the body of an entry that starts at `first` loads the state, and that after it
/// saves the state.
fn state(first: Span, saves: bool) -> Site {
    Site {
        part: if saves { Part::Save } else { Part::Other },
        span: edge(first),
        binding: None,
        check: None,
    }
}

/// `global` is the symbol of the `verify` without a role.
pub fn sites(plan: &Plan, global: Option<&str>) -> Sites {
    let s = &plan.sequence;
    let checks = plan.assertions();
    let of = |transition: Option<usize>| -> Vec<Site> {
        (checks.iter().enumerate())
            .filter(|(_, check)| check.transition == transition)
            .map(|(id, check)| Site {
                part: Part::Check,
                span: check.span,
                binding: None,
                check: Some(id),
            })
            .collect()
    };
    let mut sites = Sites::new();
    if let Some(symbol) = global {
        let mut own = of(None);
        own.extend(own.first().map(|first| state(first.span, false)));
        sites.insert(symbol.to_string(), own);
    }
    for (id, transition) in s.transitions.iter().enumerate() {
        let mut own = of(Some(id));
        own.extend(transition.receives.iter().map(|&message| Site {
            part: Part::Decode,
            span: s.messages[message].span,
            binding: Some(s.messages[message].target),
            check: None,
        }));
        own.extend(transition.draws.iter().filter_map(|&draw| {
            let binding = s.draws[draw].binding()?;
            Some(Site {
                part: Part::Draw,
                span: s.bindings[binding].span,
                binding: Some(binding),
                check: None,
            })
        }));
        own.extend(transition.body.iter().filter_map(|action| match action {
            Action::Send(message) => Some(Site {
                part: Part::Encode,
                span: s.messages[*message].span,
                binding: Some(s.messages[*message].source),
                check: None,
            }),
            Action::Compute(computation) => {
                let span = s.computations[*computation].span();
                let within = |a: Span, b: Span| b.start <= a.start && a.end <= b.end;
                let binding = transition.writes.iter().copied().find(|&binding| {
                    let at = s.bindings[binding].span;
                    within(at, span) || within(span, at)
                });
                Some(Site {
                    part: Part::Compute,
                    span,
                    binding,
                    check: None,
                })
            }
            Action::Draw(_) => None,
        }));
        own.push(state(transition.span, transition.kind != EntryKind::Verify));
        sites.insert(s.symbol(transition), own);
    }
    sites
}

impl Code {
    pub fn new(set: &LoweredSet, sites: &Sites) -> Self {
        let artifact = &set.artifact;
        let bytes = artifact.code().to_vec();
        let routines: Vec<_> = (set.functions.iter())
            .map(|function| {
                let meta = &artifact.funcs()[function.vm_index];
                Routine {
                    name: function.name.clone(),
                    pops: meta.call_pops() as usize,
                    takes: usize::from(meta.nargs),
                    gives: usize::from(meta.nrets),
                    span: function.declared(),
                    is_entry: !function.is_wrapper
                        && set.entries.iter().any(|m| m.symbol == function.name),
                }
            })
            .collect();
        let mut positions = set.source_map.clone();
        positions.sort_by_key(|at| (at.function, at.pc, at.span.start));
        let mut instructions = Vec::new();
        let mut at = vec![0; bytes.len()];
        for (routine, function) in set.functions.iter().enumerate() {
            let id = function.vm_index;
            let own = positions.partition_point(|at| at.function < id);
            let mut own = positions[own..]
                .iter()
                .take_while(|at| at.function == id)
                .peekable();
            let named = sites
                .get(&function.name)
                .filter(|_| routines[routine].is_entry);
            let mut span = None;
            let mut pc = artifact.funcs()[id].entry_pc;
            while pc < artifact.region_end(id) {
                while let Some(position) = own.next_if(|at| at.pc <= pc) {
                    span = Some(position.span);
                }
                let Some((next, gas, effect)) = decode(set, id, pc) else {
                    break;
                };
                let site = span.zip(named).and_then(|(span, sites)| {
                    let around =
                        |site: &&Site| site.span.start <= span.start && span.end <= site.span.end;
                    let around = sites.iter().filter(around);
                    around
                        .min_by_key(|site| site.span.end - site.span.start)
                        .copied()
                });
                instructions.push(Instruction {
                    pc,
                    effect,
                    gas,
                    routine,
                    span: span.filter(|_| function.declared().is_some()),
                    next,
                    site,
                });
                at[pc as usize] = instructions.len() as u32;
                pc = next;
            }
        }
        Self {
            bytes,
            routines,
            instructions,
            at,
        }
    }

    pub fn find(&self, pc: u32) -> Option<usize> {
        (self.at.get(pc as usize)?.checked_sub(1)).map(|index| index as usize)
    }

    /// The name that the assembler has for an instruction.
    pub fn name(&self, instruction: usize) -> String {
        let pc = self.instructions[instruction].pc as usize;
        match Op::decode(self.bytes[pc]) {
            Some(Op::Xop) => {
                let op = XopOp::decode(self.bytes[pc + 1]);
                op.map_or_else(|| "XOP".into(), |op| op.to_string())
            }
            Some(op) => op.to_string(),
            None => "INVALID".into(),
        }
    }

    /// The precompile of an instruction, with its mode.
    pub fn precompile(&self, instruction: usize) -> Option<(u8, u8)> {
        let pc = self.instructions[instruction].pc as usize;
        let is_precompile = Op::decode(self.bytes[pc]) == Some(Op::Xop);
        is_precompile.then(|| (self.bytes[pc + 1], self.bytes[pc + 2]))
    }

    pub fn opcode(&self, instruction: usize) -> u8 {
        self.bytes[self.instructions[instruction].pc as usize]
    }
}

/// The next offset, the fixed gas and the effect of an instruction.
fn decode(set: &LoweredSet, function: usize, pc: u32) -> Option<(u32, u64, Effect)> {
    let artifact = &set.artifact;
    let (code, at) = (artifact.code(), pc as usize);
    let op = *code.get(at)?;
    let info = match Op::decode(op)? {
        Op::Xop => precompile::info(*code.get(at + 1)?, *code.get(at + 2)?)?,
        _ => artifact.isa().info(op)?,
    };
    let argument = code.get(at + 1..at + info.len)?;
    let effect = match Op::decode(op)? {
        Op::Push(_) => Effect::Push(U256::from_be_slice(argument)),
        _ if op == PUSH0 => Effect::Push(U256::ZERO),
        Op::Dup(n) => Effect::Dup(n.into()),
        Op::Swap(n) => Effect::Swap(n.into()),
        _ if op == CALL => {
            let index = u32::from_be_bytes(argument.try_into().ok()?);
            let target = (artifact.isa()).call_target(artifact.imports(function), index)?;
            let target = target as usize;
            Effect::Call(set.functions.iter().position(|f| f.vm_index == target)?)
        }
        _ if op == RET => Effect::Return,
        _ => {
            let (pops, gives) = info.stack?;
            Effect::Other {
                pops: pops as usize,
                gives: gives as usize,
            }
        }
    };
    Some((pc + info.len as u32, info.gas, effect))
}

/// The code of each artifact, in their order.
pub fn codes(artifacts: &Artifacts, sites: &Sites) -> Vec<Arc<Code>> {
    (artifacts.all().map(|set| Arc::new(Code::new(set, sites)))).collect()
}

/// Records a path from the events of an execution.
#[derive(Debug)]
pub struct Recorder {
    path: Path,
    numbers: HashMap<U256, u32>,
    pc: u32,
    gas: u64,
    last: Option<Last>,
}

/// What is still to learn about the last instruction.
#[derive(Debug, Clone, Copy)]
struct Last {
    next: u32,
    gas_before: u64,
    fixed: u64,
    gives: bool,
    writes: Option<(u64, usize)>,
}

impl Recorder {
    pub fn new(code: Arc<Code>) -> Self {
        Self {
            path: Path {
                code,
                args: Vec::new(),
                runs: Vec::new(),
                steps: 0,
                words: Vec::new(),
                results: Vec::new(),
                extra: Vec::new(),
                writes: Vec::new(),
            },
            numbers: HashMap::new(),
            pc: 0,
            gas: 0,
            last: None,
        }
    }

    pub fn finish(mut self, gas_used: u64) -> Path {
        self.charge(gas_used);
        self.path
    }

    fn charge(&mut self, gas: u64) {
        let Some(last) = self.last else { return };
        let extra = gas.saturating_sub(last.gas_before + last.fixed);
        if extra > 0 {
            self.path.extra.push((self.path.steps - 1, extra));
        }
    }

    fn number(&mut self, word: U256) -> u32 {
        let words = &mut self.path.words;
        *self.numbers.entry(word).or_insert_with(|| {
            words.push(word);
            words.len() as u32 - 1
        })
    }
}

impl Observer for Recorder {
    fn event(&mut self, event: Event) {
        if let Event::Step { pc, gas_before, .. } = event {
            (self.pc, self.gas) = (pc, gas_before);
        }
    }

    fn state(&mut self, stack: &[U256], memory: &[u8]) {
        self.charge(self.gas);
        match self.last {
            None => self.path.args = stack.to_vec(),
            Some(last) => {
                if let Some(&word) = stack.last().filter(|_| last.gives) {
                    let number = self.number(word);
                    self.path.results.push(number);
                }
                if let Some((offset, count)) = last.writes {
                    let start = offset as usize;
                    let written = memory.get(start..start + 32 * count).unwrap_or_default();
                    self.path.writes.push(Write {
                        step: self.path.steps - 1,
                        offset,
                        words: (written.as_chunks().0.iter())
                            .map(U256::from_be_bytes)
                            .collect(),
                    });
                }
            }
        }
        let index = self.path.code.find(self.pc).expect("verified code");
        let is_next = self.last.is_some_and(|last| last.next == self.pc);
        match self.path.runs.last_mut().filter(|_| is_next) {
            Some((_, count)) => *count += 1,
            None => self.path.runs.push((index, 1)),
        }
        self.path.steps += 1;
        let instruction = &self.path.code.instructions[index];
        let layout = (self.path.code.precompile(index))
            .and_then(|(op, mode)| precompile::operands(op, mode))
            .filter(|layout| layout.output > 0);
        self.last = Some(Last {
            next: instruction.next,
            gas_before: self.gas,
            fixed: instruction.gas,
            gives: matches!(instruction.effect, Effect::Other { gives: 1.., .. }),
            // The first operand is where the result goes.
            writes: layout.and_then(|layout| Some((stack.last()?.as_u64()?, layout.output))),
        });
    }
}

/// The stacks of the open calls, the outermost first, of words that `is_marked` may count.
struct Frames<T> {
    frames: Vec<Vec<T>>,
    is_marked: fn(&T) -> bool,
    marked: usize,
}

impl<T: Copy> Frames<T> {
    fn new(args: Vec<T>, is_marked: fn(&T) -> bool) -> Self {
        Self {
            marked: args.iter().filter(|word| is_marked(word)).count(),
            frames: vec![args],
            is_marked,
        }
    }

    fn push(&mut self, word: T) {
        self.marked += usize::from((self.is_marked)(&word));
        self.top().push(word);
    }

    fn drop_last(&mut self, count: usize) -> Vec<T> {
        let top = self.top();
        let dropped = top.split_off(top.len().saturating_sub(count));
        self.marked -= dropped.iter().filter(|word| (self.is_marked)(word)).count();
        dropped
    }

    fn top(&mut self) -> &mut Vec<T> {
        self.frames.last_mut().expect("an open call")
    }

    /// Applies an instruction. `word` turns a pushed word into one of these, and `result` has what
    /// another operation gave, or none if it had no effect.
    fn apply(
        &mut self,
        code: &Code,
        instruction: &Instruction,
        word: impl Fn(U256) -> T,
        result: impl FnOnce() -> Option<T>,
    ) {
        match instruction.effect {
            Effect::Push(pushed) => self.push(word(pushed)),
            Effect::Dup(depth) => {
                let top = self.top();
                let copied = top[top.len() - depth];
                self.push(copied);
            }
            Effect::Swap(depth) => {
                let top = self.top();
                let last = top.len() - 1;
                top.swap(last, last - depth);
            }
            Effect::Call(target) => {
                let Routine { pops, takes, .. } = code.routines[target];
                let popped = self.drop_last(pops);
                self.frames.push(Vec::with_capacity(takes));
                for &word in &popped[..takes] {
                    self.push(word);
                }
            }
            Effect::Return => {
                if self.frames.len() > 1 {
                    let height = self.top().len();
                    let left = self.drop_last(height);
                    self.frames.pop();
                    for &word in &left[..code.routines[instruction.routine].gives] {
                        self.push(word);
                    }
                }
            }
            Effect::Other { pops, gives } => {
                for _ in 0..pops {
                    let dropped = self.top().pop();
                    self.marked -= usize::from(dropped.is_some_and(|word| (self.is_marked)(&word)));
                }
                if gives > 0
                    && let Some(word) = result()
                {
                    self.push(word);
                }
            }
        }
    }
}

impl Path {
    /// The instruction of each step.
    pub fn instructions(&self) -> impl Iterator<Item = usize> + '_ {
        (self.runs.iter()).flat_map(|&(first, count)| first..first + count)
    }

    /// The blocks of the path, without gaps between them.
    pub fn blocks(&self) -> Vec<Block> {
        let made = |part| Site {
            part,
            span: Span::new(0, 0),
            binding: None,
            check: None,
        };
        let mut blocks: Vec<Block> = Vec::new();
        let mut extra = self.extra.iter().peekable();
        let (mut has_entered, mut has_begun) = (false, false);
        let caller = self.instructions().next();
        let caller = caller.map(|index| self.code.instructions[index].routine);
        for (step, index) in self.instructions().enumerate() {
            let instruction = &self.code.instructions[index];
            let is_entry = self.code.routines[instruction.routine].is_entry;
            has_entered |= is_entry;
            let site = match instruction.site {
                Some(site) if matches!(site.part, Part::Save | Part::Other) && !has_begun => {
                    Some(Site {
                        part: Part::Load,
                        ..site
                    })
                }
                Some(site) => Some(site),
                None if !has_entered => Some(made(Part::Enter)),
                // The code that called the entry goes on after it.
                None if caller == Some(instruction.routine) => Some(made(Part::Other)),
                None => None,
            };
            let last = blocks.last().map(|block| block.site);
            if let Some(site) = site.filter(|&site| last != Some(site)) {
                blocks.push(Block {
                    site,
                    start: step,
                    steps: 0,
                    gas: 0,
                });
            } else if last.is_none() {
                blocks.push(Block {
                    site: made(Part::Other),
                    start: step,
                    steps: 0,
                    gas: 0,
                });
            }
            let block = blocks.last_mut().expect("pushed above");
            has_begun |= !matches!(block.site.part, Part::Enter | Part::Load);
            block.steps += 1;
            block.gas += instruction.gas;
            if let Some((_, gas)) = extra.next_if(|(at, _)| *at == step) {
                block.gas += gas;
            }
        }
        blocks
    }

    /// Shows `see` each step with its instruction, the number of results before it and the stacks.
    pub fn walk(&self, mut see: impl FnMut(usize, usize, usize, &[Vec<U256>])) {
        let mut frames = Frames::new(self.args.clone(), |_| false);
        let mut used = 0;
        for (step, index) in self.instructions().enumerate() {
            see(step, index, used, &frames.frames);
            let instruction = &self.code.instructions[index];
            frames.apply(
                &self.code,
                instruction,
                |word| word,
                || {
                    let result = self.results.get(used)?;
                    used += 1;
                    Some(self.words[*result as usize])
                },
            );
        }
    }

    /// Compares every word of all open calls with those of `other`, up to where the code parts.
    pub fn difference(&self, other: &Self) -> Option<Difference> {
        let is_same_code = Arc::ptr_eq(&self.code, &other.code) || self.code == other.code;
        if !is_same_code || self.args.len() != other.args.len() {
            return None;
        }
        let args = self.args.iter().copied().zip(other.args.iter().copied());
        let mut frames = Frames::new(args.collect(), |(a, b): &(U256, U256)| a != b);
        let mut difference = Difference::default();
        let mut used = 0;
        let mut theirs = other.instructions();
        for (step, index) in self.instructions().enumerate() {
            if theirs.next() != Some(index) {
                difference.parts = Some(step);
                return Some(difference);
            }
            if frames.marked > 0 {
                match difference.ranges.last_mut() {
                    Some((_, end)) if *end == step => *end += 1,
                    _ => difference.ranges.push((step, step + 1)),
                }
            }
            let instruction = &self.code.instructions[index];
            frames.apply(
                &self.code,
                instruction,
                |word| (word, word),
                || {
                    let word = |path: &Self| {
                        (path.results.get(used)).map(|&result| path.words[result as usize])
                    };
                    let both = word(self).zip(word(other));
                    used += 1;
                    both
                },
            );
        }
        if theirs.next().is_some() {
            difference.parts = Some(self.steps);
        }
        Some(difference)
    }
}
