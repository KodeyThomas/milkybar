use milkybar_proto::EntryKind;
use milkybar_proto::manifest::sha256_hex;

use crate::state::Progress;
use crate::{Error, Role};

const MAGIC: &[u8] = b"milkybar-role-state-1\n";
const CHECKSUM_LEN: usize = 64;

fn put(out: &mut Vec<u8>, part: &[u8]) {
    out.extend((part.len() as u64).to_be_bytes());
    out.extend(part);
}

fn take<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = bytes.split_first_chunk()?;
    let len = usize::try_from(u64::from_be_bytes(*len)).ok()?;
    let (part, rest) = rest.split_at_checked(len)?;
    *bytes = rest;
    Some(part)
}

impl Progress {
    pub(crate) fn to_bytes(&self, role: &Role) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put(&mut out, role.build().id().as_bytes());
        put(&mut out, role.name().as_bytes());
        put(&mut out, &(self.done as u64).to_be_bytes());
        put(&mut out, &[u8::from(self.stopped)]);
        put(&mut out, &self.after_setup);
        put(&mut out, &self.current);
        let checksum = sha256_hex(&out);
        out.extend(checksum.as_bytes());
        out
    }

    pub(crate) fn read(role: &Role, bytes: &[u8]) -> Result<Self, Error> {
        let invalid = |reason: &str| Error::InvalidState(reason.to_string());
        let body = bytes
            .strip_prefix(MAGIC)
            .ok_or_else(|| invalid("these bytes are not a state of this version"))?;
        let damaged = || invalid("it is truncated or damaged");
        let end = body.len().checked_sub(CHECKSUM_LEN).ok_or_else(damaged)?;
        let (mut body, checksum) = body.split_at(end);
        if sha256_hex(&bytes[..MAGIC.len() + end]).as_bytes() != checksum {
            return Err(damaged());
        }
        let mut part = || take(&mut body).ok_or_else(damaged);
        if part()? != role.build().id().as_bytes() {
            return Err(invalid("it belongs to another build"));
        }
        if part()? != role.name().as_bytes() {
            return Err(invalid("it belongs to another role"));
        }
        let done = part()?.try_into().map(u64::from_be_bytes);
        let done = done.ok().and_then(|done| usize::try_from(done).ok());
        let stopped = match part()? {
            [0] => false,
            [1] => true,
            _ => return Err(damaged()),
        };
        let progress = Self {
            done: done.ok_or_else(damaged)?,
            stopped,
            after_setup: part()?.to_vec(),
            current: part()?.to_vec(),
        };
        if body.is_empty() && progress.fits(role) {
            Ok(progress)
        } else {
            Err(damaged())
        }
    }

    fn fits(&self, role: &Role) -> bool {
        let len_after = |entries: usize| {
            let mut done = role.entries().take(entries);
            let has_state = done.any(|entry| entry.kind != EntryKind::Verify);
            if has_state {
                role.layout().state_len
            } else {
                0
            }
        };
        let setup = role.setup_len();
        let is_set_up = self.done >= setup;
        let after_setup = if is_set_up { len_after(setup) } else { 0 };
        self.done <= role.entries().count()
            && self.current.len() == len_after(self.done)
            && self.after_setup.len() == after_setup
    }
}
