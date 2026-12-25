use std::ops::Range;

use milkybar_host::json::Json;

/// The unit that `character` counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    Utf16,
}

impl Encoding {
    pub fn name(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf16 => "utf-16",
        }
    }

    fn width(self, c: char) -> usize {
        match self {
            Self::Utf8 => c.len_utf8(),
            Self::Utf16 => c.len_utf16(),
        }
    }
}

/// The lines of a text by the protocol's rule, under which a lone carriage return ends one.
pub struct Lines(Vec<usize>);

impl Lines {
    pub fn new(text: &str) -> Self {
        let bytes = text.as_bytes();
        let breaks = bytes.iter().enumerate().filter(|&(at, byte)| match byte {
            b'\n' => true,
            b'\r' => bytes.get(at + 1) != Some(&b'\n'),
            _ => false,
        });
        Self(
            std::iter::once(0)
                .chain(breaks.map(|(at, _)| at + 1))
                .collect(),
        )
    }

    fn content(&self, text: &str, line: usize) -> Range<usize> {
        let start = self.0[line];
        let Some(&next) = self.0.get(line + 1) else {
            return start..text.len();
        };
        let ending = if text[start..next].ends_with("\r\n") {
            2
        } else {
            1
        };
        start..next - ending
    }

    /// A line and a character in it. An offset inside a character or a line ending is that of
    /// its start.
    fn position(&self, text: &str, offset: usize, encoding: Encoding) -> (usize, usize) {
        let line = self.0.partition_point(|&start| start <= offset) - 1;
        let content = self.content(text, line);
        let before = text[content.clone()]
            .char_indices()
            .take_while(|(at, c)| content.start + at + c.len_utf8() <= offset);
        (line, before.map(|(_, c)| encoding.width(c)).sum())
    }

    /// The offset of a position. One past the end of a line is that end, as the protocol says.
    pub fn offset(&self, text: &str, line: u64, character: u64, encoding: Encoding) -> usize {
        let Some(line) = usize::try_from(line)
            .ok()
            .filter(|line| *line < self.0.len())
        else {
            return text.len();
        };
        let content = self.content(text, line);
        let mut units = 0;
        let inside = text[content.clone()].char_indices().find(|(_, c)| {
            units += encoding.width(*c) as u64;
            units > character
        });
        inside.map_or(content.end, |(at, _)| content.start + at)
    }

    pub fn range(&self, text: &str, span: Range<usize>, encoding: Encoding) -> Json {
        let at = |offset| {
            let (line, character) = self.position(text, offset, encoding);
            Json::obj([
                ("line", (line as u64).into()),
                ("character", (character as u64).into()),
            ])
        };
        Json::obj([("start", at(span.start)), ("end", at(span.end))])
    }
}
