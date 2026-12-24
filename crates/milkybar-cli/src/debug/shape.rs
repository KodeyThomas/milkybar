use std::ops::Index;

use crate::json::{Json, Parser};

/// What a piece of JSON has to be, read from the schema of the page. Nothing is kept of a file that
/// does not fit: a list that is too long or a field that is not known ends the reading.
#[derive(Debug)]
pub enum Shape {
    Null,
    Flag,
    Count(u64),
    Text {
        least: usize,
        most: usize,
        form: Form,
    },
    One(Vec<String>),
    List {
        item: Box<Self>,
        most: usize,
    },
    Record(Vec<(String, Self)>),
    Either(Vec<Self>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Any,
    Line,
    Hex,
    Word,
}

/// JSON that has its shape.
#[derive(Debug)]
pub enum Value<'s> {
    Null,
    Flag(bool),
    Count(u64),
    Text(String),
    Counts(Vec<u64>),
    List(Vec<Self>),
    Record(&'s [(String, Shape)], Box<[Self]>),
}

/// Where a file breaks a rule, and the rule. It never quotes the file.
#[derive(Debug)]
pub struct Wrong {
    at: String,
    rule: String,
    /// Whether another choice of an `Either` may still fit.
    misfit: bool,
}

pub type Checked<T = ()> = Result<T, Wrong>;

impl Wrong {
    pub fn new(at: impl Into<String>, rule: impl Into<String>) -> Self {
        Self {
            at: at.into(),
            rule: rule.into(),
            misfit: false,
        }
    }

    pub fn within(self, place: &str) -> Self {
        Self {
            at: format!("{place}{}", self.at),
            ..self
        }
    }
}

impl From<String> for Wrong {
    fn from(syntax: String) -> Self {
        Self::new("", format!("is not JSON: {syntax}"))
    }
}

impl std::fmt::Display for Wrong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.at, self.rule)
    }
}

impl Shape {
    /// Reads a schema that `gui/src/trace/write-schema.ts` wrote, which uses little of JSON Schema.
    pub fn new(schema: &Json) -> Result<Self, String> {
        for choice in ["anyOf", "oneOf"] {
            if let Ok(choices) = schema.get(choice) {
                let choices = choices.arr()?.iter().map(Self::new);
                return Ok(Self::Either(choices.collect::<Result<_, _>>()?));
            }
        }
        if let Ok(names) = schema.get("enum") {
            let names = names
                .arr()?
                .iter()
                .map(|name| name.str().map(str::to_string));
            return Ok(Self::One(names.collect::<Result<_, _>>()?));
        }
        let limit = |key: &str| schema.get(key)?.num();
        Ok(match schema.get("type")?.str()? {
            "null" => Self::Null,
            "boolean" => Self::Flag,
            "integer" => Self::Count(limit("maximum")?),
            "string" => Self::Text {
                least: limit("minLength").unwrap_or(0) as usize,
                most: limit("maxLength").map_or(usize::MAX, |most| most as usize),
                form: match schema.get("pattern").and_then(Json::str) {
                    Err(_) => Form::Any,
                    Ok(r"^[^\u0000-\u001f\u007f-\u009f]*$") => Form::Line,
                    Ok("^(?:[0-9a-f]{2})*$") => Form::Hex,
                    Ok("^(?:0|[1-9a-f][0-9a-f]{0,63})$") => Form::Word,
                    Ok(other) => return Err(format!("unknown pattern {other}")),
                },
            },
            "array" => Self::List {
                item: Self::new(schema.get("items")?)?.into(),
                most: limit("maxItems")? as usize,
            },
            "object" => {
                let Json::Obj(fields) = schema.get("properties")? else {
                    return Err("`properties` must be an object".into());
                };
                let fields = fields
                    .iter()
                    .map(|(name, field)| Ok((name.clone(), Self::new(field)?)));
                Self::Record(fields.collect::<Result<_, String>>()?)
            }
            other => return Err(format!("unknown type {other}")),
        })
    }

    /// Reads all of `text`.
    pub fn read(&self, text: &str) -> Checked<Value<'_>> {
        let mut parser = Parser::any(text);
        let value = self.value(&mut parser)?;
        match parser.peek() {
            None => Ok(value),
            Some(_) => Err(parser.err::<()>("end of input").unwrap_err().into()),
        }
    }

    fn value(&self, parser: &mut Parser) -> Checked<Value<'_>> {
        let first = parser.peek();
        match self {
            Self::Null => literal(parser, "null", Value::Null),
            Self::Flag if first == Some(b't') => literal(parser, "true", Value::Flag(true)),
            Self::Flag if first == Some(b'f') => literal(parser, "false", Value::Flag(false)),
            Self::Flag => Err(Wrong::new("", "must be true or false")),
            Self::Count(most) => count(parser, *most).map(Value::Count),
            Self::Text { least, most, form } => {
                let rule = || Wrong::new("", form.rule(*least, *most));
                if first != Some(b'"') {
                    return Err(rule());
                }
                let text = string(parser)?;
                // UTF-16, which the page counts, never has more units than UTF-8 has bytes.
                let is_short = text.len() <= *most || text.encode_utf16().count() <= *most;
                if !is_short || text.len() < *least || !form.fits(&text) {
                    return Err(rule());
                }
                Ok(Value::Text(text))
            }
            Self::One(names) => {
                let rule = || Wrong::new("", format!("must be one of: {}", names.join(", ")));
                if first != Some(b'"') {
                    return Err(rule());
                }
                let text = string(parser)?;
                names.contains(&text).then_some(()).ok_or_else(rule)?;
                Ok(Value::Text(text))
            }
            Self::List { item, most } => {
                let rule = || Wrong::new("", format!("must be a list of at most {most}"));
                if first != Some(b'[') {
                    return Err(rule());
                }
                let mut at = 0;
                let mut next = || {
                    at += 1;
                    if at > *most { Err(rule()) } else { Ok(at - 1) }
                };
                if let Self::Count(largest) = **item {
                    let counts = parser.seq(b']', 0, |parser, _| {
                        let at = next()?;
                        count(parser, largest).map_err(|wrong| wrong.within(&format!("[{at}]")))
                    });
                    return counts.map(Value::Counts);
                }
                let items = parser.seq(b']', 0, |parser, _| {
                    let at = next()?;
                    let value = item.value(parser);
                    value.map_err(|wrong| wrong.within(&format!("[{at}]")))
                });
                items.map(Value::List)
            }
            Self::Record(fields) => record(parser, fields),
            Self::Either(choices) => either(parser, choices),
        }
    }

    /// How an error names a choice of an `Either`.
    fn name(&self) -> String {
        match self {
            Self::Null => "null".into(),
            Self::Record(fields) => {
                let fields = fields.iter().map(|(name, shape)| match shape {
                    Self::One(names) if name == "kind" => format!("kind: {}", names.join(" | ")),
                    _ => name.clone(),
                });
                format!("{{{}}}", fields.collect::<Vec<_>>().join(", "))
            }
            _ => "a value".into(),
        }
    }
}

impl Form {
    fn fits(self, text: &str) -> bool {
        let is_digit = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        match self {
            Self::Any => true,
            Self::Line => !text.contains(char::is_control),
            Self::Hex => text.len().is_multiple_of(2) && text.bytes().all(is_digit),
            Self::Word => {
                text == "0"
                    || (1..=64).contains(&text.len())
                        && !text.starts_with('0')
                        && text.bytes().all(is_digit)
            }
        }
    }

    fn rule(self, least: usize, most: usize) -> String {
        match self {
            Self::Any => format!("must be text of at most {most} characters"),
            Self::Line => {
                format!("must be text of {least} to {most} characters without control characters")
            }
            Self::Hex => {
                format!("must be at most {most} lowercase hex digits, two for each byte")
            }
            Self::Word => "must be a word in hex without leading zeros".into(),
        }
    }
}

fn literal<'s>(parser: &mut Parser, text: &str, value: Value<'s>) -> Checked<Value<'s>> {
    if parser.take(text) {
        return Ok(value);
    }
    Err(Wrong::new("", format!("must be {text}")))
}

/// JSON has no raw control character in a string, but `Parser::string` lets it pass.
fn string(parser: &mut Parser) -> Checked<String> {
    parser.peek();
    let start = parser.pos;
    let text = parser.string()?;
    if parser.bytes[start..parser.pos].iter().any(|b| *b < 0x20) {
        return Err(Wrong::new(
            "",
            "has a control character that is not escaped",
        ));
    }
    Ok(text)
}

fn count(parser: &mut Parser, most: u64) -> Checked<u64> {
    parser.peek();
    let rest = &parser.bytes[parser.pos..];
    let len = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    let is_whole = len == 1 || len > 1 && rest[0] != b'0';
    let goes_on = matches!(rest.get(len), Some(b'.' | b'e' | b'E'));
    let digits = std::str::from_utf8(&rest[..len]).expect("ASCII");
    let number = digits.parse().ok().filter(|n| *n <= most);
    let number = number.filter(|_| is_whole && !goes_on).ok_or_else(|| {
        let rule = format!("must be a whole number from 0 to {most}");
        Wrong::new("", rule)
    })?;
    parser.pos += len;
    Ok(number)
}

fn record<'s>(parser: &mut Parser, fields: &'s [(String, Shape)]) -> Checked<Value<'s>> {
    let rule = || {
        let names: Vec<_> = fields.iter().map(|(name, _)| name.as_str()).collect();
        let rule = format!("must have exactly these fields: {}", names.join(", "));
        Wrong {
            misfit: true,
            ..Wrong::new("", rule)
        }
    };
    if parser.peek() != Some(b'{') {
        return Err(rule());
    }
    let mut values: Vec<Option<Value>> = fields.iter().map(|_| None).collect();
    parser.seq(b'}', 0, |parser, _| {
        let key = string(parser)?;
        if parser.peek() != Some(b':') {
            return parser.err("`:`").map_err(Wrong::from);
        }
        parser.pos += 1;
        let at = fields.iter().position(|(name, _)| *name == key);
        let at = at.filter(|&at| values[at].is_none()).ok_or_else(rule)?;
        let value = fields[at].1.value(parser).map_err(|wrong| {
            let misfit = key == "kind" && wrong.at.is_empty();
            Wrong {
                misfit,
                ..wrong.within(&format!(".{key}"))
            }
        })?;
        values[at] = Some(value);
        Ok(())
    })?;
    let values: Option<Box<[_]>> = values.into_iter().collect();
    Ok(Value::Record(fields, values.ok_or_else(rule)?))
}

fn either<'s>(parser: &mut Parser, choices: &'s [Shape]) -> Checked<Value<'s>> {
    let is_null = parser.peek() == Some(b'n');
    let start = parser.pos;
    let choices = choices
        .iter()
        .filter(|choice| is_null || !matches!(choice, Shape::Null));
    let mut last = None;
    for choice in choices.clone() {
        parser.pos = start;
        match choice.value(parser) {
            Err(wrong) if wrong.misfit || is_null => last = Some(wrong),
            read => return read,
        }
    }
    // A choice between null and one other shape has only that one to explain.
    match last {
        Some(wrong) if choices.clone().count() == 1 => Err(Wrong {
            misfit: false,
            ..wrong
        }),
        _ => {
            let names: Vec<_> = choices.map(Shape::name).collect();
            Err(Wrong::new(
                "",
                format!("must be one of: {}", names.join(", ")),
            ))
        }
    }
}

impl Value<'_> {
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn flag(&self) -> bool {
        matches!(self, Self::Flag(true))
    }

    pub fn number(&self) -> Option<u64> {
        match self {
            Self::Count(n) => Some(*n),
            _ => None,
        }
    }

    pub fn count(&self) -> u64 {
        self.number().expect("the schema has a count here")
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn counts(&self) -> &[u64] {
        match self {
            Self::Counts(counts) => counts,
            _ => unreachable!("the schema has a list of counts here"),
        }
    }

    pub fn list(&self) -> &[Self] {
        match self {
            Self::List(items) => items,
            _ => unreachable!("the schema has a list here"),
        }
    }

    /// The field of a record that may be one of several.
    pub fn get(&self, name: &str) -> Option<&Self> {
        let Self::Record(fields, values) = self else {
            return None;
        };
        let at = fields.iter().position(|(field, _)| field == name)?;
        Some(&values[at])
    }
}

impl Index<&str> for Value<'_> {
    type Output = Self;

    fn index(&self, name: &str) -> &Self {
        (self.get(name)).unwrap_or_else(|| unreachable!("the schema has the field `{name}` here"))
    }
}
