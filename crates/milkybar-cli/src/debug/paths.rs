use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;

use milkybar_lang::Span;
use milkybar_proto::debug::Failure;
use milkybar_proto::debug::path::{Block, Code, Difference, Effect, Part, Path};
use milkybar_vm::U256;
use milkybar_vm::opcode::{Op, is_terminal};

use super::cases::{Case, Entry, Run, SessionRun};
use crate::json::Json;

/// The most kept instructions between two marks.
const MARKED: usize = 4_096;
/// The parts of a block of which each has its own share.
const SHARES: usize = 24;
/// A smaller word equals too much by chance to name it.
const NAMED_BITS: u32 = 64;

/// What is left out of the paths to keep the file small.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    Nothing,
    Packing,
    /// Every block keeps at most so many instructions.
    Words(usize),
}

impl Missing {
    pub const LEVELS: [Self; 5] = [
        Self::Nothing,
        Self::Packing,
        Self::Words(4_096),
        Self::Words(256),
        Self::Words(0),
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Nothing => "nothing",
            Self::Packing => "packing",
            Self::Words(_) => "words",
        }
    }

    fn keeps(self, block: &Block) -> usize {
        let is_packing = matches!(block.site.part, Part::Enter | Part::Load | Part::Save);
        match self {
            Self::Nothing => block.steps,
            _ if is_packing => 0,
            Self::Packing => block.steps,
            Self::Words(most) => block.steps.min(most),
        }
    }
}

/// A part of a value that a role holds, as a word.
pub struct Named {
    pub word: U256,
    pub binding: usize,
    pub part: Option<String>,
}

/// The parts of the encoding of a value that are words.
pub fn named(binding: usize, bytes: &[u8]) -> Vec<Named> {
    let start = bytes.len() % 32;
    if bytes.len() < 32 || start > 1 {
        return Vec::new();
    }
    let (chunks, _) = bytes[start..].as_chunks::<32>();
    let count = chunks.len();
    let mut words = Vec::new();
    for (nth, chunk) in chunks.iter().enumerate() {
        let part = match (count, start, nth) {
            (1, 0, _) => None,
            (1 | 2, 1, 0) => Some("x".to_string()),
            (2, 1, 1) => Some("y".to_string()),
            _ => Some(format!(
                "[{}..{}]",
                start + 32 * nth,
                start + 32 * (nth + 1)
            )),
        };
        let reversed: Vec<u8> = chunk.iter().rev().copied().collect();
        for bytes in [&chunk[..], &reversed] {
            let word = U256::from_be_slice(bytes);
            if word.bit_len() > NAMED_BITS {
                words.push(Named {
                    word,
                    binding,
                    part: part.clone(),
                });
            }
        }
    }
    words
}

struct Item<'a> {
    path: &'a Path,
    code: usize,
    blocks: Vec<Block>,
    stopped: bool,
    names: Vec<Named>,
}

struct Numbered<'a> {
    code: &'a Arc<Code>,
    /// By instruction, its place in the table of those that ran.
    rows: Vec<Option<usize>>,
    words: HashMap<U256, usize>,
}

/// The paths of the entries of all runs, each once.
pub struct Paths<'a> {
    codes: Vec<Numbered<'a>>,
    items: Vec<Item<'a>>,
    /// By the address of an entry, its item and how it differs from the untouched run.
    entries: HashMap<*const Entry, (usize, Option<Difference>)>,
}

impl<'a> Paths<'a> {
    /// `names` finds what a role holds after an entry.
    pub fn new(
        runs: &'a [Run],
        cases: &[Case],
        names: impl Fn(&Run, &Entry) -> Vec<Named>,
    ) -> Self {
        let mut paths = Self {
            codes: Vec::new(),
            items: Vec::new(),
            entries: HashMap::new(),
        };
        for (id, run) in runs.iter().enumerate() {
            let honest = cases.iter().find(|case| case.run == id);
            let honest = &runs[honest.map_or(id, |case| case.honest)];
            for entry in &run.setup {
                paths.add(run, entry, &honest.setup, &names);
            }
            for (nth, session) in run.sessions.iter().enumerate() {
                let same = honest.sessions.get(nth);
                let same = same.map_or(&[][..], |session: &SessionRun| &session.entries);
                for entry in &session.entries {
                    paths.add(run, entry, same, &names);
                }
            }
        }
        for code in &mut paths.codes {
            for (nth, row) in code.rows.iter_mut().flatten().enumerate() {
                *row = nth;
            }
            for (instruction, _) in
                (code.code.instructions.iter().zip(&code.rows)).filter(|(_, row)| row.is_some())
            {
                if let Effect::Push(word) = instruction.effect {
                    let next = code.words.len();
                    code.words.entry(word).or_insert(next);
                }
            }
        }
        paths
    }

    fn add(
        &mut self,
        run: &Run,
        entry: &'a Entry,
        honest: &[Entry],
        names: impl Fn(&Run, &Entry) -> Vec<Named>,
    ) {
        let Some(path) = &entry.call.path else { return };
        let stopped = matches!(
            entry.outcome,
            Err((Failure::Trapped | Failure::Exhausted, _))
        );
        let known =
            (self.items.iter()).position(|item| item.stopped == stopped && item.path == path);
        let item = known.unwrap_or_else(|| {
            let code = self.code(path);
            self.items.push(Item {
                path,
                code,
                blocks: path.blocks(),
                stopped,
                names: names(run, entry),
            });
            self.items.len() - 1
        });
        let other = honest
            .iter()
            .find(|other| other.call.symbol == entry.call.symbol);
        let other = other.and_then(|other| other.call.path.as_ref());
        let difference = other.and_then(|other| {
            if other == path {
                return Some(Difference::default());
            }
            path.difference(other)
        });
        self.entries
            .insert(std::ptr::from_ref(entry), (item, difference));
    }

    fn code(&mut self, path: &'a Path) -> usize {
        let is_same =
            |known: &Numbered| Arc::ptr_eq(known.code, &path.code) || *known.code == path.code;
        let id = self.codes.iter().position(is_same).unwrap_or_else(|| {
            self.codes.push(Numbered {
                code: &path.code,
                rows: vec![None; path.code.instructions.len()],
                words: HashMap::new(),
            });
            self.codes.len() - 1
        });
        for &(first, count) in &path.runs {
            self.codes[id].rows[first..first + count].fill(Some(0));
        }
        id
    }

    /// The code that ran. `span` writes a place in the source, or null.
    pub fn codes(&self, span: &impl Fn(Span) -> Json) -> Json {
        (self.codes.iter().enumerate())
            .map(|(id, code)| {
                let mut places = self.places(id, span);
                let routines: Vec<_> = (code.code.routines.iter())
                    .map(|routine| {
                        let place = routine.span.and_then(|span| places.index(span));
                        Json::obj([
                            ("name", routine.name.as_str().into()),
                            ("pops", num(routine.pops)),
                            ("takes", num(routine.takes)),
                            ("gives", num(routine.gives)),
                            ("place", place.map_or(Json::Null, num)),
                        ])
                    })
                    .collect();
                let mut operations = Vec::new();
                let mut known: BTreeMap<(u8, Option<(u8, u8)>), usize> = BTreeMap::new();
                let [mut pc, mut op, mut arg, mut of, mut at] = [const { Vec::new() }; 5];
                for (index, instruction) in code.code.instructions.iter().enumerate() {
                    if code.rows[index].is_none() {
                        continue;
                    }
                    let opcode = code.code.opcode(index);
                    let operation = *known
                        .entry((opcode, code.code.precompile(index)))
                        .or_insert_with(|| {
                            let (pops, gives) = match instruction.effect {
                                Effect::Push(_) | Effect::Dup(_) => (0, 1),
                                Effect::Swap(_) | Effect::Call(_) | Effect::Return => (0, 0),
                                Effect::Other { pops, gives } => (pops, gives),
                            };
                            operations.push(Json::obj([
                                ("name", code.code.name(index).into()),
                                ("kind", kind(opcode).into()),
                                ("pops", num(pops)),
                                ("gives", num(gives)),
                                ("gas", Json::Num(instruction.gas)),
                            ]));
                            operations.len() - 1
                        });
                    pc.push(num(instruction.pc as usize));
                    op.push(num(operation));
                    arg.push(num(match instruction.effect {
                        Effect::Push(word) => code.words[&word],
                        Effect::Dup(depth) | Effect::Swap(depth) => depth,
                        Effect::Call(target) => target,
                        Effect::Return | Effect::Other { .. } => 0,
                    }));
                    of.push(num(instruction.routine));
                    let place = instruction.span.and_then(|span| places.index(span));
                    at.push(num(place.map_or(0, |place| place + 1)));
                }
                let mut words: Vec<_> = code.words.iter().collect();
                words.sort_by_key(|(_, index)| **index);
                Json::obj([
                    ("words", words.iter().map(|(word, _)| hex(word)).collect()),
                    ("routines", Json::Arr(routines)),
                    ("operations", Json::Arr(operations)),
                    ("places", Json::Arr(places.written)),
                    ("pc", Json::Arr(pc)),
                    ("op", Json::Arr(op)),
                    ("arg", Json::Arr(arg)),
                    ("of", Json::Arr(of)),
                    ("at", Json::Arr(at)),
                ])
            })
            .collect()
    }

    /// The places of a code and of the blocks of its paths.
    fn places<F: Fn(Span) -> Json>(&self, id: usize, span: F) -> Places<F> {
        let mut places = Places::new(span);
        let code = &self.codes[id];
        let routines = code.code.routines.iter().filter_map(|routine| routine.span);
        let ran = code.code.instructions.iter().zip(&code.rows);
        let ran = ran.filter(|(_, row)| row.is_some());
        let own = self.items.iter().filter(|item| item.code == id);
        let blocks = own
            .flat_map(|item| &item.blocks)
            .map(|block| block.site.span);
        for span in routines
            .chain(ran.filter_map(|(instruction, _)| instruction.span))
            .chain(blocks)
        {
            places.index(span);
        }
        places
    }

    /// Each path as the JSON of its own. `span` is that of `codes`.
    pub fn paths(&self, missing: Missing, span: &impl Fn(Span) -> Json) -> Vec<String> {
        let places: Vec<_> = (0..self.codes.len())
            .map(|code| self.places(code, span))
            .collect();
        (self.items.iter())
            .map(|item| item.json(&self.codes[item.code], &places[item.code], missing))
            .collect()
    }

    pub fn detail(&self, entry: &Entry, missing: Missing) -> Json {
        let Some((item, difference)) = self.entries.get(&std::ptr::from_ref(entry)) else {
            return Json::Null;
        };
        let found = &self.items[*item];
        let against = difference.as_ref().map(|difference| {
            let parts = difference
                .parts
                .map(|step| kept_before(&found.blocks, missing, step));
            Json::obj([
                ("parts", parts.map_or(Json::Null, num)),
                ("differs", differs(&found.blocks, &difference.ranges)),
            ])
        });
        Json::obj([
            ("code", num(found.code)),
            ("path", num(*item)),
            ("against", against.unwrap_or(Json::Null)),
        ])
    }
}

/// The places of a code, each once, as `span` writes them.
struct Places<F> {
    span: F,
    written: Vec<Json>,
    known: HashMap<Span, Option<usize>>,
}

impl<F: Fn(Span) -> Json> Places<F> {
    fn new(span: F) -> Self {
        Self {
            span,
            written: Vec::new(),
            known: HashMap::new(),
        }
    }

    fn index(&mut self, span: Span) -> Option<usize> {
        let (written, write) = (&mut self.written, &self.span);
        *self.known.entry(span).or_insert_with(|| {
            let place = write(span);
            if place == Json::Null {
                return None;
            }
            written.push(place);
            Some(written.len() - 1)
        })
    }
}

impl Item<'_> {
    fn json<F>(&self, code: &Numbered, places: &Places<F>, missing: Missing) -> String {
        let path = self.path;
        let mut words = Vec::new();
        let mut numbers: HashMap<U256, usize> = HashMap::new();
        let mut number = |word: U256| {
            if let Some(index) = code.words.get(&word) {
                return *index;
            }
            *numbers.entry(word).or_insert_with(|| {
                words.push(word);
                code.words.len() + words.len() - 1
            })
        };
        let mut runs: Vec<(usize, usize)> = Vec::new();
        let (mut results, mut marks) = (Vec::new(), Vec::new());
        let (mut kept, mut kept_results) = (0, 0);
        let mut block = 0;
        let mut marked = None;
        let mut last_kept = None;
        path.walk(|step, index, used, frames| {
            while self.blocks[block].start + self.blocks[block].steps <= step {
                block += 1;
                marked = None;
            }
            let own = &self.blocks[block];
            if step - own.start >= missing.keeps(own) {
                return;
            }
            if marked.is_none_or(|at| kept - at >= MARKED) {
                let frames = frames.iter().map(|frame| {
                    let words = frame.iter().map(|&word| num(number(word)));
                    words.collect::<Json>()
                });
                marks.push(Json::obj([
                    ("at", num(kept)),
                    ("results", num(kept_results)),
                    ("frames", frames.collect()),
                ]));
                marked = Some(kept);
            }
            let row = code.rows[index].expect("an instruction that ran");
            let is_next = last_kept == Some(step.wrapping_sub(1));
            match runs
                .last_mut()
                .filter(|(first, count)| is_next && first + count == row)
            {
                Some((_, count)) => *count += 1,
                None => runs.push((row, 1)),
            }
            let effect = &path.code.instructions[index].effect;
            if matches!(effect, Effect::Other { gives: 1.., .. })
                && let Some(&result) = path.results.get(used)
            {
                results.push(number(path.words[result as usize]));
                kept_results += 1;
            }
            last_kept = Some(step);
            kept += 1;
        });
        let position = |step: usize| {
            let own = self.blocks.partition_point(|block| block.start <= step) - 1;
            let own = &self.blocks[own];
            (step - own.start < missing.keeps(own))
                .then(|| kept_before(&self.blocks, missing, step))
        };
        let extra: Vec<_> = (path.extra.iter())
            .filter_map(|&(step, gas)| Some([position(step)?, gas as usize]))
            .flatten()
            .collect();
        let writes: Json = (path.writes.iter())
            .filter_map(|write| {
                let words = write.words.iter().map(|&word| num(number(word)));
                Some(Json::obj([
                    ("at", num(position(write.step)?)),
                    ("offset", Json::Num(write.offset)),
                    ("words", words.collect()),
                ]))
            })
            .collect();
        let names: Json = (self.names.iter())
            .filter(|name| {
                let mut same = self.names.iter().filter(|other| other.word == name.word);
                same.all(|other| (other.binding, &other.part) == (name.binding, &name.part))
            })
            .filter_map(|name| {
                let known = code
                    .words
                    .get(&name.word)
                    .or_else(|| numbers.get(&name.word))?;
                Some(Json::obj([
                    ("word", num(*known)),
                    ("binding", num(name.binding)),
                    ("part", name.part.as_deref().map_or(Json::Null, Into::into)),
                ]))
            })
            .collect();
        let blocks: Json = (self.blocks.iter())
            .map(|block| {
                let place = places.known.get(&block.site.span).copied().flatten();
                Json::obj([
                    ("kind", part(block.site.part).into()),
                    ("place", place.map_or(Json::Null, num)),
                    ("binding", block.site.binding.map_or(Json::Null, num)),
                    ("check", block.site.check.map_or(Json::Null, num)),
                    ("ran", num(block.steps)),
                    ("kept", num(missing.keeps(block))),
                    ("gas", Json::Num(block.gas)),
                ])
            })
            .collect();
        let mut words_out = String::from("[");
        for (nth, word) in words.iter().enumerate() {
            let separator = if nth > 0 { "," } else { "" };
            let _ = write!(words_out, "{separator}\"{}\"", hex(word));
        }
        words_out.push(']');
        let runs = runs.into_iter().flat_map(|(first, count)| [first, count]);
        let has_last = last_kept.is_some_and(|step| step + 1 == path.steps);
        format!(
            "{{\"runs\":{},\"words\":{words_out},\"results\":{},\"marks\":{},\"blocks\":{blocks},\
             \"extra\":{},\"stopped\":{},\"writes\":{writes},\"names\":{names}}}",
            numbers_json(runs),
            numbers_json(results),
            Json::Arr(marks),
            numbers_json(extra),
            self.stopped && has_last,
        )
    }
}

fn numbers_json(all: impl IntoIterator<Item = usize>) -> String {
    let mut out = String::from("[");
    for (nth, n) in all.into_iter().enumerate() {
        let separator = if nth > 0 { "," } else { "" };
        let _ = write!(out, "{separator}{n}");
    }
    out.push(']');
    out
}

fn num(n: usize) -> Json {
    Json::Num(n as u64)
}

/// The number of kept instructions before a step.
fn kept_before(blocks: &[Block], missing: Missing, step: usize) -> usize {
    (blocks.iter().take_while(|block| block.start < step))
        .map(|block| missing.keeps(block).min(step - block.start))
        .sum()
}

/// In which blocks the steps of `ranges` are, and in what share of each part of the block.
fn differs(blocks: &[Block], ranges: &[(usize, usize)]) -> Json {
    let within = |start: usize, end: usize| -> usize {
        let first = ranges.partition_point(|(_, to)| *to <= start);
        (ranges[first..].iter())
            .take_while(|(from, _)| *from < end)
            .map(|(from, to)| (*to).min(end) - (*from).max(start))
            .sum()
    };
    (blocks.iter().enumerate())
        .filter_map(|(id, block)| {
            let instructions = within(block.start, block.start + block.steps);
            if instructions == 0 {
                return None;
            }
            let share = (0..SHARES).map(|nth| {
                let start = block.steps * nth / SHARES;
                let end = (block.steps * (nth + 1) / SHARES).max(start + 1);
                let count = within(block.start + start, block.start + end);
                num((100 * count).div_ceil(end - start))
            });
            Some(Json::obj([
                ("block", num(id)),
                ("instructions", num(instructions)),
                ("share", share.collect()),
            ]))
        })
        .collect()
}

fn hex(word: &U256) -> String {
    let digits: String = (word.to_be_bytes().iter())
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() { "0" } else { digits }.to_string()
}

fn part(part: Part) -> &'static str {
    match part {
        Part::Enter => "enter",
        Part::Load => "load",
        Part::Save => "save",
        Part::Draw => "draw",
        Part::Encode => "encode",
        Part::Decode => "decode",
        Part::Compute => "compute",
        Part::Check => "check",
        Part::Other => "other",
    }
}

fn kind(opcode: u8) -> &'static str {
    match Op::decode(opcode) {
        Some(Op::Push(_) | Op::Push0) => "push",
        Some(Op::Dup(_)) => "dup",
        Some(Op::Swap(_)) => "swap",
        Some(Op::Call) => "call",
        Some(Op::Ret) => "return",
        Some(Op::Jump) => "jump",
        Some(Op::JumpI) => "branch",
        Some(Op::Xop) => "crypto",
        Some(
            Op::MLoad
            | Op::MStore
            | Op::MLoad8
            | Op::MStore8
            | Op::MExpand
            | Op::MCopy
            | Op::ReturnDataCopy
            | Op::ArgDataCopy,
        ) => "memory",
        _ if (0x01..0x20).contains(&opcode) => "arithmetic",
        _ if is_terminal(opcode) => "end",
        _ => "other",
    }
}
