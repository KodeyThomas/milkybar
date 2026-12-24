use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Self>),
    Obj(BTreeMap<String, Self>),
    Rendered(Rc<str>),
}

impl Json {
    pub(crate) fn obj<'a>(pairs: impl IntoIterator<Item = (&'a str, Self)>) -> Self {
        Self::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    #[cfg(test)]
    pub(crate) fn rendered(&self) -> Self {
        Self::Rendered(self.to_string().into())
    }

    pub(crate) fn get(&self, key: &str) -> Result<&Self, String> {
        match self {
            Self::Obj(map) => map.get(key).ok_or_else(|| format!("missing field `{key}`")),
            _ => Err(format!("expected an object with field `{key}`")),
        }
    }

    pub(crate) fn num(&self) -> Result<u64, String> {
        match self {
            Self::Num(n) => Ok(*n),
            _ => Err(format!("expected a number, got {self}")),
        }
    }

    pub(crate) fn str(&self) -> Result<&str, String> {
        match self {
            Self::Str(s) => Ok(s),
            _ => Err(format!("expected a string, got {self}")),
        }
    }

    pub(crate) fn arr(&self) -> Result<&[Self], String> {
        match self {
            Self::Arr(items) => Ok(items),
            _ => Err(format!("expected an array, got {self}")),
        }
    }

    pub(crate) fn opt_num(&self) -> Result<Option<u64>, String> {
        match self {
            Self::Null => Ok(None),
            other => other.num().map(Some),
        }
    }

    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        Self::read(text, false)
    }

    /// Reads a file of a build. Its strings have every control character `escaped`, because a
    /// build may come from anybody and its names end up on a terminal.
    pub(crate) fn parse_escaped(text: &str) -> Result<Self, String> {
        let mut json = Self::parse(text).map_err(|e| escaped(&e))?;
        json.escape();
        Ok(json)
    }

    fn escape(&mut self) {
        match self {
            Self::Str(text) if text.contains(char::is_control) => *text = escaped(text),
            Self::Arr(items) => items.iter_mut().for_each(Self::escape),
            Self::Obj(fields) => fields.values_mut().for_each(Self::escape),
            _ => {}
        }
    }

    /// Reads any JSON. `parse` takes only what a manifest holds. A number that is not a `u64` is
    /// `Rendered` as it was written, and half a surrogate pair becomes U+FFFD.
    pub(crate) fn parse_any(text: &str) -> Result<Self, String> {
        Self::read(text, true)
    }

    fn read(text: &str, any: bool) -> Result<Self, String> {
        let mut parser = Parser {
            any,
            ..Parser::any(text)
        };
        let value = parser.value(0)?;
        parser.ws();
        if parser.pos != parser.bytes.len() {
            return parser.err("end of input");
        }
        Ok(value)
    }
}

impl From<u64> for Json {
    fn from(n: u64) -> Self {
        Self::Num(n)
    }
}

impl From<&str> for Json {
    fn from(s: &str) -> Self {
        Self::Str(s.to_string())
    }
}

impl From<String> for Json {
    fn from(s: String) -> Self {
        Self::Str(s)
    }
}

impl From<Option<u64>> for Json {
    fn from(n: Option<u64>) -> Self {
        n.map_or(Self::Null, Json::Num)
    }
}

impl<T: Into<Self>> FromIterator<T> for Json {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::Arr(iter.into_iter().map(Into::into).collect())
    }
}

/// `text` with an escape in the place of each control character.
pub(crate) fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out
}

impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Num(n) => write!(f, "{n}"),
            Self::Str(s) => {
                f.write_str("\"")?;
                for c in s.chars() {
                    match c {
                        '"' | '\\' => write!(f, "\\{c}")?,
                        c if u32::from(c) < 0x20 => write!(f, "\\u{:04x}", u32::from(c))?,
                        c => write!(f, "{c}")?,
                    }
                }
                f.write_str("\"")
            }
            Self::Arr(items) => {
                f.write_str("[")?;
                for (i, item) in items.iter().enumerate() {
                    write!(f, "{}{item}", if i > 0 { "," } else { "" })?;
                }
                f.write_str("]")
            }
            Self::Obj(map) => {
                f.write_str("{")?;
                for (i, (k, v)) in map.iter().enumerate() {
                    let sep = if i > 0 { "," } else { "" };
                    write!(f, "{sep}{}:{v}", Self::Str(k.clone()))?;
                }
                f.write_str("}")
            }
            Self::Rendered(text) => f.write_str(text),
        }
    }
}

const MAX_DEPTH: usize = 16;
const MAX_ANY_DEPTH: usize = 128;

pub(crate) struct Parser<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
    any: bool,
}

impl<'a> Parser<'a> {
    /// Reads what `Json::parse_any` does.
    pub(crate) fn any(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
            any: true,
        }
    }

    pub(crate) fn take(&mut self, literal: &str) -> bool {
        self.ws();
        let found = self.bytes[self.pos..].starts_with(literal.as_bytes());
        self.pos += if found { literal.len() } else { 0 };
        found
    }

    fn ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
    }

    pub(crate) fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.bytes.get(self.pos).copied()
    }

    pub(crate) fn err<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("expected {what} at byte {}", self.pos))
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > if self.any { MAX_ANY_DEPTH } else { MAX_DEPTH } {
            return Err("nesting too deep".into());
        }
        match self.peek() {
            Some(b'{') => {
                let mut map = BTreeMap::new();
                for (key, value) in self.seq(b'}', depth, |p, d| -> Result<_, String> {
                    let key = p.string()?;
                    if p.peek() != Some(b':') {
                        return p.err("`:`");
                    }
                    p.pos += 1;
                    Ok((key, p.value(d)?))
                })? {
                    if map.insert(key.clone(), value).is_some() {
                        return Err(format!("duplicate key `{key}`"));
                    }
                }
                Ok(Json::Obj(map))
            }
            Some(b'[') => Ok(Json::Arr(self.seq(b']', depth, Parser::value)?)),
            Some(b'"') => self.string().map(Json::Str),
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(Json::Null)
            }
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(Json::Bool(true))
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(Json::Bool(false))
            }
            Some(b'-' | b'0'..=b'9') if self.any => self.number(),
            Some(b'0'..=b'9') => {
                let start = self.pos;
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
                let digits = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ASCII");
                digits
                    .parse()
                    .map(Json::Num)
                    .map_err(|_| format!("number out of range at byte {start}"))
            }
            _ => self.err("a value"),
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        self.pos += usize::from(self.bytes[start] == b'-');
        self.digits()?;
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            self.digits()?;
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            self.pos += usize::from(matches!(self.bytes.get(self.pos), Some(b'+' | b'-')));
            self.digits()?;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ASCII");
        Ok((text.parse()).map_or_else(|_| Json::Rendered(text.into()), Json::Num))
    }

    fn digits(&mut self) -> Result<(), String> {
        let start = self.pos;
        while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
            self.pos += 1;
        }
        if self.pos == start {
            return self.err("a digit");
        }
        Ok(())
    }

    fn code_unit(&mut self) -> Result<u32, String> {
        let unit = (self.bytes.get(self.pos..self.pos + 4))
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .ok_or("bad \\u escape")?;
        self.pos += 4;
        Ok(unit)
    }

    fn paired(&mut self, first: u32) -> char {
        let start = self.pos;
        if self.bytes[start..].starts_with(b"\\u") {
            self.pos += 2;
            if let Ok(second) = self.code_unit()
                && let Some(Ok(c)) = char::decode_utf16([first as u16, second as u16]).next()
            {
                return c;
            }
        }
        self.pos = start;
        char::REPLACEMENT_CHARACTER
    }

    pub(crate) fn seq<T, E: From<String>>(
        &mut self,
        close: u8,
        depth: usize,
        mut item: impl FnMut(&mut Self, usize) -> Result<T, E>,
    ) -> Result<Vec<T>, E> {
        self.pos += 1;
        let mut items = Vec::new();
        if self.peek() == Some(close) {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(item(self, depth + 1)?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b) if b == close => {
                    self.pos += 1;
                    return Ok(items);
                }
                _ => return Ok(self.err(&format!("`,` or `{}`", close as char))?),
            }
        }
    }

    pub(crate) fn string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return self.err("a string");
        }
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let byte = *self.bytes.get(self.pos).ok_or("unterminated string")?;
            self.pos += 1;
            let c = match byte {
                b'"' => return String::from_utf8(out).map_err(|_| "invalid UTF-8".into()),
                b'\\' => {
                    let escape = *self.bytes.get(self.pos).ok_or("unterminated string")?;
                    self.pos += 1;
                    match escape {
                        b'"' | b'\\' | b'/' => char::from(escape),
                        b'n' => '\n',
                        b't' => '\t',
                        b'r' => '\r',
                        b'b' if self.any => '\u{8}',
                        b'f' if self.any => '\u{c}',
                        b'u' => {
                            let unit = self.code_unit()?;
                            match char::from_u32(unit) {
                                Some(c) => c,
                                None if self.any => self.paired(unit),
                                None => return Err("bad \\u escape".into()),
                            }
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                byte => {
                    out.push(byte);
                    continue;
                }
            };
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Json;

    #[test]
    fn rendered_values_print_like_the_values_they_replace() {
        for value in [
            Json::Null,
            Json::Arr(Vec::new()),
            Json::from("quote \" slash \\ control \u{1}"),
            Json::Arr(vec![Json::from_iter([1, 2]), Json::from_iter([3, 4])]),
        ] {
            let object = |v: Json| Json::obj([("a", 1.into()), ("k", v), ("z", Json::Null)]);
            let printed = object(value.rendered()).to_string();
            assert_eq!(printed, object(value.clone()).to_string());
            assert_eq!(Json::parse(&printed), Ok(object(value)));
        }
    }

    #[test]
    fn only_a_client_can_send_what_no_manifest_holds() {
        let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        for (text, read) in [
            ("-1", "-1"),
            ("[-20,1.5,2e-3]", "[-20,1.5,2e-3]"),
            ("99999999999999999999", "99999999999999999999"),
            (r#""\ud83d\ude00""#, "\"\u{1f600}\""),
            (r#""\ud83d!""#, "\"\u{fffd}!\""),
            (r#""\ud83d\u0041""#, "\"\u{fffd}A\""),
            (r#""\ude00""#, "\"\u{fffd}\""),
            (r#""\b\f""#, r#""\u0008\u000c""#),
            (&deep, &deep),
        ] {
            assert!(Json::parse(text).is_err(), "a manifest with {text}");
            assert_eq!(Json::parse_any(text).unwrap().to_string(), read);
        }
        for same in [
            r#"{"a":[1,null,true,{"b":"x\"y\\z\u00e9\n"}],"c":0}"#,
            "007",
        ] {
            let manifest = Json::parse(same);
            assert!(manifest.is_ok(), "{same}");
            assert_eq!(Json::parse_any(same), manifest);
        }
        for bad in [
            "-",
            "1.",
            "1e",
            "+1",
            "[1",
            r#""\u12""#,
            r#""\q""#,
            "{\"a\":1,\"a\":2}",
        ] {
            assert!(Json::parse(bad).is_err(), "{bad}");
            assert!(Json::parse_any(bad).is_err(), "{bad}");
        }
        assert!(Json::parse_any(&"[".repeat(100_000)).is_err());
    }

    #[test]
    fn round_trips_and_rejects_junk() {
        let text = r#"{"a":[1,null,true,{"b":"x\"y\\z\u0001"}],"c":false}"#;
        assert_eq!(Json::parse(text).expect("parse").to_string(), text);
        assert_eq!(
            Json::parse(" { \"k\" : [ ] } ").expect("whitespace"),
            Json::obj([("k", Json::Arr(Vec::new()))])
        );
        for bad in [
            "{",
            "{\"a\":1,}",
            "[1 2]",
            "{\"a\":1,\"a\":2}",
            "-1",
            "1x",
            "\"\\q\"",
        ] {
            assert!(Json::parse(bad).is_err(), "{bad}");
        }
    }
}
