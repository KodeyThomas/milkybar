use std::collections::BTreeMap;

use milkybar_core::span::Span;
use milkybar_core::token::Token;

#[derive(Default)]
pub struct Comments(BTreeMap<usize, Vec<String>>);

impl Comments {
    pub fn of(source: &str, tokens: &[Token]) -> Self {
        let mut found: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        let mut previous = Span::new(0, 0);
        for token in tokens {
            let gap = &source[previous.end..token.span.start];
            for (row, line) in gap.lines().enumerate() {
                let line = line.trim();
                if !line.starts_with("//") {
                    continue;
                }
                let trails = row == 0 && previous.end > 0;
                let owner = if trails { previous } else { token.span };
                found.entry(owner.start).or_default().push(line.into());
            }
            previous = token.span;
        }
        Self(found)
    }

    pub fn take(&mut self, span: Span) -> Vec<String> {
        let mut inside = self.0.split_off(&span.start);
        self.0.append(&mut inside.split_off(&span.end));
        inside.into_values().flatten().collect()
    }

    pub fn rest(&mut self) -> Vec<String> {
        std::mem::take(&mut self.0)
            .into_values()
            .flatten()
            .collect()
    }
}
