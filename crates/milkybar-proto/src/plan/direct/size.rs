use milkybar_lang::Span;
use milkybar_lang::preview::group;
use milkybar_lower::{LowerError, LowerErrorKind, ceil_words};
use milkybar_vm::verifier::RejectReason;

use super::{Direct, GIVEN_LEN, Repr};
use crate::{Entry, EntryKind, Role, Slot, slots_len};

/// An entry over a limit on stack words, and the binding or message that takes the most of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Oversized {
    pub entry: String,
    pub words: u64,
    pub value: String,
    pub ty: String,
    pub value_words: u64,
    pub span: Span,
}

struct Stored<'a> {
    name: &'a str,
    repr: &'a Repr,
    len: usize,
    span: Span,
}

type Buffers<'a> = Vec<Vec<Stored<'a>>>;

fn stack_words(buffers: &Buffers) -> u64 {
    let len = |values: &Vec<Stored>| values.iter().map(|v| v.len as u64).sum();
    buffers.iter().map(|values| ceil_words(len(values))).sum()
}

impl Direct<'_> {
    /// The entry that `error` reports as over a limit on stack words.
    pub fn oversized(&self, error: &LowerError) -> Option<Oversized> {
        for (role, Role { entries, .. }) in self.roles.iter().enumerate() {
            for entry in entries {
                let (takes, returns) = (self.takes(role, entry), self.returns(role, entry));
                let oversized = exceeded(&entry.symbol, &takes, &returns, error);
                if oversized.is_some() {
                    return oversized;
                }
            }
        }
        let verify = self.global_verify.as_ref()?;
        let takes = verify.roles.iter().map(|&role| self.held(role).collect());
        exceeded(&verify.symbol, &takes.collect(), &Vec::new(), error)
    }

    fn held(&self, role: usize) -> impl Iterator<Item = Stored<'_>> {
        let state = &self.roles[role].state;
        (state.iter().zip(&self.state[role]).zip(&self.bound[role])).map(|((var, repr), &span)| {
            Stored {
                name: &var.name,
                repr,
                len: self.backend.state_len(var.ty),
                span,
            }
        })
    }

    fn carried<'a>(&'a self, slots: &'a [Slot]) -> impl Iterator<Item = Stored<'a>> {
        slots.iter().map(|slot| Stored {
            name: &self.messages[slot.message].var,
            repr: &self.wire[slot.message],
            len: self.backend.wire_len(self.messages[slot.message].ty),
            span: self.receives[slot.message],
        })
    }

    fn takes<'a>(&'a self, role: usize, entry: &'a Entry) -> Buffers<'a> {
        let state = entry.takes_state.then(|| self.held(role).collect());
        let drawn = if let Some(most) = entry.on_demand {
            self.on_demand(entry, most)
        } else {
            let drawn = entry.draws.iter().filter_map(|&draw| {
                let drawn = self.held(role).find(|v| v.name == self.draws[draw].var)?;
                Some(Stored {
                    len: slots_len(self.draws[draw].len),
                    ..drawn
                })
            });
            vec![drawn.collect()]
        };
        let inbox = self.carried(&entry.inbox).collect();
        (state.into_iter().chain([inbox]).chain(drawn)).collect()
    }

    fn on_demand<'a>(&'a self, entry: &Entry, most: usize) -> Buffers<'a> {
        let draw = entry.draws.iter().find(|&&draw| self.nested[draw]);
        [most, GIVEN_LEN]
            .map(|len| {
                draw.map(|&draw| Stored {
                    name: &self.draws[draw].var,
                    repr: &self.drawn[draw],
                    len,
                    span: self.draw_spans[draw],
                })
            })
            .map(|stored| stored.into_iter().collect())
            .into()
    }

    fn returns<'a>(&'a self, role: usize, entry: &'a Entry) -> Buffers<'a> {
        if entry.kind == EntryKind::Verify {
            return Vec::new();
        }
        vec![
            (self.held(role))
                .chain(self.carried(&entry.outbox))
                .collect(),
        ]
    }
}

fn exceeded(
    symbol: &str,
    takes: &Buffers,
    returns: &Buffers,
    error: &LowerError,
) -> Option<Oversized> {
    let (args, result) = (stack_words(takes), stack_words(returns));
    let larger = if args > result { takes } else { returns };
    let (buffers, words, over) = match &error.kind {
        LowerErrorKind::Verification(reason) => match *reason {
            RejectReason::NargsTooLarge { nargs, .. } => (takes, args, args == u64::from(nargs)),
            RejectReason::NretsTooLarge { nrets, .. } => {
                (returns, result, result == u64::from(nrets))
            }
            RejectReason::DeclaredMaxStackTooLarge { value, .. } => {
                let value = u64::from(value);
                (larger, value, args.max(result) + 1 == value)
            }
            _ => return None,
        },
        LowerErrorKind::EntryWordsTooLarge {
            what: "result",
            words,
        } => (returns, result, result == *words),
        LowerErrorKind::EntryWordsTooLarge { words, .. } => (takes, args, args >= *words),
        _ => return None,
    };
    let values = buffers.iter().flatten().filter(|_| over);
    let largest = values.reduce(|a, b| if b.len > a.len { b } else { a })?;
    Some(Oversized {
        entry: symbol.into(),
        words,
        value: largest.name.into(),
        ty: group::without_module(&largest.repr.source_name()),
        value_words: ceil_words(largest.len as u64),
        span: largest.span,
    })
}
