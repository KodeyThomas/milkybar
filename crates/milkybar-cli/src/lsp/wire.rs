use std::io::{self, ErrorKind, Read, Write};

use milkybar_host::json::Json;

const CHUNK: usize = 1 << 20;
const MAX_HEADER_LINE: usize = 1024;

/// The messages that had arrived, and how the input ended if it did.
pub struct Batch {
    pub messages: Vec<Result<Json, String>>,
    pub end: Option<Result<(), String>>,
}

pub struct Incoming<R> {
    input: R,
    buffer: Vec<u8>,
    read: usize,
}

impl<R: Read> Incoming<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            buffer: Vec::new(),
            read: 0,
        }
    }

    /// Waits for a message and takes every other one that arrived with it.
    pub fn waiting(&mut self) -> Batch {
        let mut messages = Vec::new();
        let end = loop {
            match self.message() {
                Ok(Some(message)) => {
                    messages.push(message);
                    continue;
                }
                Ok(None) => {}
                Err(malformed) => break Some(Err(malformed)),
            }
            let partial = self.read < self.buffer.len();
            if !messages.is_empty() && !partial {
                break None;
            }
            match self.fill() {
                Ok(0) if partial => break Some(Err("the input ends inside a message".into())),
                Ok(0) => break Some(Ok(())),
                Ok(_) => {}
                Err(error) => break Some(Err(format!("failed to read a message: {error}"))),
            }
        };
        Batch { messages, end }
    }

    fn fill(&mut self) -> io::Result<usize> {
        self.buffer.drain(..self.read);
        self.read = 0;
        let held = self.buffer.len();
        self.buffer.resize(held + CHUNK, 0);
        let count = loop {
            match self.input.read(&mut self.buffer[held..]) {
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                other => break other,
            }
        };
        self.buffer
            .truncate(held + count.as_ref().map_or(0, |count| *count));
        count
    }

    fn message(&mut self) -> Result<Option<Result<Json, String>>, String> {
        let Some((start, length)) = header(&self.buffer[self.read..])? else {
            return Ok(None);
        };
        let start = self.read + start;
        let Some(body) = (start.checked_add(length)).and_then(|end| self.buffer.get(start..end))
        else {
            return Ok(None);
        };
        let message = std::str::from_utf8(body)
            .map_err(|_| "the message is not UTF-8".to_string())
            .and_then(Json::parse_any);
        self.read = start + length;
        Ok(Some(message))
    }
}

/// Where the content starts and its length, or none if the header has not arrived in full.
fn header(bytes: &[u8]) -> Result<Option<(usize, usize)>, String> {
    let malformed = |line: &[u8]| {
        let line = String::from_utf8_lossy(line);
        Err(format!(
            "malformed message header `{}`",
            line.escape_debug()
        ))
    };
    let mut at = 0;
    let mut length = None;
    loop {
        let rest = &bytes[at..];
        let Some(end) = rest.windows(2).position(|pair| pair == b"\r\n") else {
            if rest.len() > MAX_HEADER_LINE {
                return malformed(&rest[..MAX_HEADER_LINE]);
            }
            return Ok(None);
        };
        let line = &rest[..end];
        at += end + 2;
        if line.is_empty() {
            return match length {
                Some(length) => Ok(Some((at, length))),
                None => Err("a message header has no `Content-Length`".into()),
            };
        }
        let field = (std::str::from_utf8(line).ok()).and_then(|line| line.split_once(':'));
        let Some((name, value)) = field else {
            return malformed(line);
        };
        if name.eq_ignore_ascii_case("Content-Length") {
            match value.trim().parse() {
                Ok(value) => length = Some(value),
                Err(_) => return malformed(line),
            }
        }
    }
}

pub fn send(output: &mut impl Write, message: &Json) -> io::Result<()> {
    let body = message.to_string();
    write!(output, "Content-Length: {}\r\n\r\n{body}", body.len())
}
