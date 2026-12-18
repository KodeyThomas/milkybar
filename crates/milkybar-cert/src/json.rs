//! Strict canonical JSON: parser, writer, and sized limits.
//!
//! V1 documents are canonical JSON: UTF-8 with no BOM, no insignificant
//! whitespace, object keys sorted by code point, minimal string escapes, no
//! trailing bytes or newline. Integers are decimal strings in the schema; JSON
//! number tokens are parsed only so typed decoding can reject them with
//! `E_FIELD_TYPE`.

use std::collections::BTreeMap;

use crate::digest::MAX_FILE_BYTES;
use crate::error::{Error, ErrorCode, pointer_join};

pub const MAX_DEPTH: usize = 32;
pub const MAX_ARRAY_ENTRIES: usize = 4096;
pub const MAX_STRING_BYTES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn object(pairs: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            map.insert(k.to_string(), v);
        }
        Value::Object(map)
    }

    pub fn array(items: impl IntoIterator<Item = Value>) -> Value {
        Value::Array(items.into_iter().collect())
    }

    pub fn string(s: impl Into<String>) -> Value {
        Value::String(s.into())
    }

    pub fn bool(b: bool) -> Value {
        Value::Bool(b)
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// Canonical serialization of a `Value`.
pub fn to_canonical_bytes(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_value(value, &mut out);
    out.into_bytes()
}

pub fn to_canonical_string(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

pub fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(raw) => out.push_str(raw),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (key, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(val, out);
            }
            out.push('}');
        }
    }
}

pub fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let v = c as u32;
                out.push_str("\\u00");
                out.push(HEX[((v >> 4) & 0x0f) as usize] as char);
                out.push(HEX[(v & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parse canonical JSON bytes with the v1 file/depth/array/string limits.
pub fn parse_canonical_bytes(input: &[u8]) -> Result<Value, Error> {
    if input.len() > MAX_FILE_BYTES {
        return Err(Error::new(
            ErrorCode::Size,
            "",
            format!(
                "document is {} bytes, limit is {MAX_FILE_BYTES}",
                input.len()
            ),
        ));
    }
    if input.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(Error::new(ErrorCode::Utf8, "", "UTF-8 BOM is not allowed"));
    }
    let text = std::str::from_utf8(input)
        .map_err(|_| Error::new(ErrorCode::Utf8, "", "document is not valid UTF-8"))?;
    let mut parser = Parser {
        input: text,
        pos: 0,
    };
    let value = parser.parse_value("", 0)?;
    if parser.pos < parser.input.len() {
        let ptr = "";
        if is_ws(parser.peek_byte().unwrap()) {
            return Err(Error::new(
                ErrorCode::JsonWs,
                ptr,
                "insignificant whitespace before trailing bytes",
            ));
        }
        return Err(Error::new(
            ErrorCode::Json,
            ptr,
            "trailing bytes after value",
        ));
    }
    Ok(value)
}

struct Parser<'a> {
    input: &'a str,
    pos: usize,
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

impl<'a> Parser<'a> {
    fn peek_byte(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    fn err(&self, code: ErrorCode, ptr: &str, msg: impl Into<String>) -> Error {
        Error::new(code, ptr, msg)
    }

    fn parse_value(&mut self, ptr: &str, depth: usize) -> Result<Value, Error> {
        let Some(b) = self.peek_byte() else {
            return Err(self.err(ErrorCode::Json, ptr, "unexpected end of input"));
        };
        if is_ws(b) {
            return Err(self.err(ErrorCode::JsonWs, ptr, "insignificant whitespace"));
        }
        match b {
            b'{' => self.parse_object(ptr, depth),
            b'[' => self.parse_array(ptr, depth),
            b'"' => Ok(Value::String(self.parse_string(ptr)?)),
            b't' => self.parse_literal("true", Value::Bool(true), ptr),
            b'f' => self.parse_literal("false", Value::Bool(false), ptr),
            b'n' => self.parse_literal("null", Value::Null, ptr),
            b'-' | b'0'..=b'9' => self.parse_number(ptr),
            _ => Err(self.err(ErrorCode::Json, ptr, "unexpected token")),
        }
    }

    fn parse_literal(&mut self, lit: &str, value: Value, ptr: &str) -> Result<Value, Error> {
        if self.input[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(value)
        } else {
            Err(self.err(ErrorCode::Json, ptr, "invalid literal"))
        }
    }

    fn parse_number(&mut self, ptr: &str) -> Result<Value, Error> {
        let bytes = self.input.as_bytes();
        let start = self.pos;
        if bytes[self.pos] == b'-' {
            self.pos += 1;
            if self.pos >= bytes.len() {
                return Err(self.err(ErrorCode::Json, ptr, "truncated number"));
            }
        }
        match bytes[self.pos] {
            b'0' => {
                self.pos += 1;
                if matches!(bytes.get(self.pos), Some(b'0'..=b'9')) {
                    return Err(self.err(ErrorCode::Json, ptr, "leading zero in number"));
                }
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while matches!(bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err(ErrorCode::Json, ptr, "invalid number")),
        }
        if bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(self.err(ErrorCode::Json, ptr, "invalid fraction"));
            }
            while matches!(bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(self.err(ErrorCode::Json, ptr, "invalid exponent"));
            }
            while matches!(bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(Value::Number(self.input[start..self.pos].to_string()))
    }

    fn parse_string(&mut self, ptr: &str) -> Result<String, Error> {
        if self.peek_byte() != Some(b'"') {
            return Err(self.err(ErrorCode::Json, ptr, "expected string"));
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let Some(b) = self.peek_byte() else {
                return Err(self.err(ErrorCode::Json, ptr, "unterminated string"));
            };
            match b {
                b'"' => {
                    self.pos += 1;
                    if out.len() > MAX_STRING_BYTES {
                        return Err(self.err(ErrorCode::Size, ptr, "string exceeds 8192 bytes"));
                    }
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek_byte() else {
                        return Err(self.err(ErrorCode::Json, ptr, "unterminated escape"));
                    };
                    match esc {
                        b'"' => {
                            self.pos += 1;
                            out.push('"');
                        }
                        b'\\' => {
                            self.pos += 1;
                            out.push('\\');
                        }
                        b'u' => {
                            self.pos += 1;
                            if self.pos + 4 > self.input.len() {
                                return Err(self.err(
                                    ErrorCode::Json,
                                    ptr,
                                    "truncated unicode escape",
                                ));
                            }
                            let digits = &self.input.as_bytes()[self.pos..self.pos + 4];
                            if digits[0] != b'0'
                                || digits[1] != b'0'
                                || !digits[2..4].iter().all(|d| is_lower_hex(*d))
                            {
                                return Err(self.err(
                                    ErrorCode::Json,
                                    ptr,
                                    "string escape must be a lowercase \\u00xx control escape",
                                ));
                            }
                            let value = ((hex_val(digits[2]) << 4) | hex_val(digits[3])) as u32;
                            if value >= 0x20 {
                                return Err(self.err(
                                    ErrorCode::Json,
                                    ptr,
                                    "string escape is not a control character",
                                ));
                            }
                            out.push(char::from_u32(value).expect("control char"));
                            self.pos += 4;
                        }
                        _ => {
                            return Err(self.err(
                                ErrorCode::Json,
                                ptr,
                                "non-minimal or unknown string escape",
                            ));
                        }
                    }
                }
                0x00..=0x1f => {
                    return Err(self.err(
                        ErrorCode::Json,
                        ptr,
                        "unescaped control character in string",
                    ));
                }
                _ => {
                    let ch = self.input[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| self.err(ErrorCode::Json, ptr, "invalid character"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
            if out.len() > MAX_STRING_BYTES {
                return Err(self.err(ErrorCode::Size, ptr, "string exceeds 8192 bytes"));
            }
        }
    }

    fn parse_object(&mut self, ptr: &str, depth: usize) -> Result<Value, Error> {
        let new_depth = depth + 1;
        if new_depth > MAX_DEPTH {
            return Err(self.err(ErrorCode::Size, ptr, "nesting depth exceeds 32"));
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        if self.peek_byte() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        let mut prev_key: Option<String> = None;
        loop {
            let Some(b) = self.peek_byte() else {
                return Err(self.err(ErrorCode::Json, ptr, "unterminated object"));
            };
            if is_ws(b) {
                return Err(self.err(ErrorCode::JsonWs, ptr, "insignificant whitespace"));
            }
            if b != b'"' {
                return Err(self.err(ErrorCode::Json, ptr, "expected object key"));
            }
            let key = self.parse_string(ptr)?;
            let key_ptr = pointer_join(ptr, &key);
            if let Some(prev) = &prev_key {
                match key.as_str().cmp(prev.as_str()) {
                    std::cmp::Ordering::Equal => {
                        return Err(self.err(ErrorCode::JsonDup, &key_ptr, "duplicate object key"));
                    }
                    std::cmp::Ordering::Less => {
                        return Err(self.err(
                            ErrorCode::JsonOrder,
                            &key_ptr,
                            "object keys not sorted",
                        ));
                    }
                    std::cmp::Ordering::Greater => {}
                }
            }
            prev_key = Some(key.clone());
            match self.peek_byte() {
                Some(b':') => self.pos += 1,
                Some(b) if is_ws(b) => {
                    return Err(self.err(ErrorCode::JsonWs, &key_ptr, "insignificant whitespace"));
                }
                _ => return Err(self.err(ErrorCode::Json, &key_ptr, "expected ':'")),
            }
            let value = self.parse_value(&key_ptr, new_depth)?;
            map.insert(key, value);
            match self.peek_byte() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                Some(b) if is_ws(b) => {
                    return Err(self.err(ErrorCode::JsonWs, ptr, "insignificant whitespace"));
                }
                None => return Err(self.err(ErrorCode::Json, ptr, "unterminated object")),
                _ => return Err(self.err(ErrorCode::Json, ptr, "expected ',' or '}'")),
            }
        }
    }

    fn parse_array(&mut self, ptr: &str, depth: usize) -> Result<Value, Error> {
        let new_depth = depth + 1;
        if new_depth > MAX_DEPTH {
            return Err(self.err(ErrorCode::Size, ptr, "nesting depth exceeds 32"));
        }
        self.pos += 1;
        let mut items = Vec::new();
        if self.peek_byte() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            if items.len() >= MAX_ARRAY_ENTRIES {
                return Err(self.err(ErrorCode::Size, ptr, "array exceeds 4096 entries"));
            }
            let idx = items.len().to_string();
            let elem_ptr = pointer_join(ptr, &idx);
            let value = self.parse_value(&elem_ptr, new_depth)?;
            items.push(value);
            match self.peek_byte() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                Some(b) if is_ws(b) => {
                    return Err(self.err(ErrorCode::JsonWs, ptr, "insignificant whitespace"));
                }
                None => return Err(self.err(ErrorCode::Json, ptr, "unterminated array")),
                _ => return Err(self.err(ErrorCode::Json, ptr, "expected ',' or ']'")),
            }
        }
    }
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => 0,
    }
}

/// Verify that `bytes` are valid canonical JSON and equal to the canonical
/// serialization of the parsed value. Returns the parsed value.
pub fn parse_strict_canonical(bytes: &[u8]) -> Result<Value, Error> {
    let value = parse_canonical_bytes(bytes)?;
    let canonical = to_canonical_bytes(&value);
    if canonical != bytes {
        return Err(Error::new(
            ErrorCode::Json,
            "",
            "bytes are not the canonical serialization of the parsed value",
        ));
    }
    Ok(value)
}
