use std::fmt;
use std::ops::RangeInclusive;

/// What one role sends to another. `Debug` leaves out the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    pub from: String,
    pub to: String,
    /// The step that sends it. A message without one belongs to the setup and can be secret.
    pub step: Option<String>,
    /// The name of the value in the program.
    pub name: String,
    pub bytes: Vec<u8>,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("step", &self.step)
            .field("name", &self.name)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// A message that an entry waits for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Expected {
    pub from: String,
    pub to: String,
    pub step: Option<String>,
    pub name: String,
    /// The fewest and the most bytes that it can have.
    pub len: RangeInclusive<usize>,
}

impl Expected {
    /// The message with these bytes.
    pub fn with_bytes(self, bytes: Vec<u8>) -> Message {
        Message {
            from: self.from,
            to: self.to,
            step: self.step,
            name: self.name,
            bytes,
        }
    }
}

fn describe(f: &mut fmt::Formatter<'_>, names: [&str; 3], step: Option<&str>) -> fmt::Result {
    let [name, from, to] = names.map(str::escape_debug);
    write!(f, "`{name}` from `{from}` to `{to}` in ")?;
    match step {
        Some(step) => write!(f, "step `{}`", step.escape_debug()),
        None => f.write_str("the setup"),
    }
}

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        describe(f, [&self.name, &self.from, &self.to], self.step.as_deref())
    }
}

impl fmt::Display for Expected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        describe(f, [&self.name, &self.from, &self.to], self.step.as_deref())
    }
}

/// What the next entry of a role needs.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    pub name: String,
    /// The step of the entry. The setup and the `verify` block of a role have none.
    pub step: Option<String>,
    /// The messages it takes, in this order.
    pub receives: Vec<Expected>,
    /// How many random bytes each draw asks for, in this order.
    pub draws: Vec<usize>,
}
