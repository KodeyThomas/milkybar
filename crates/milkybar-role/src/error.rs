use std::fmt;

use milkybar_host::build::{Invalid, Status};

/// Why a build, a state, a message or an entry was refused. No value of a role is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The build is changed, incomplete or contradicts itself.
    InvalidBuild(String),
    /// The build has a version or a construct that this crate does not run.
    Unsupported(String),
    /// The build is not the one that the caller asked for.
    OtherBuild {
        expected: String,
        found: String,
    },
    UnknownRole(String),
    /// The bytes are no state of this build and role, or are damaged.
    InvalidState(String),
    /// A message is missing, is not the expected one or has the wrong form. The entry did not
    /// start, and the state is as before.
    Message(String),
    /// The source of randomness failed. The entry did not start, and the state is as before.
    Randomness(String),
    /// An assertion or a check of a message was false. The role has stopped in this session.
    Rejected {
        entry: String,
        place: String,
    },
    /// The entry trapped or reached a limit. The role has stopped in this session. An older build
    /// can lack the place.
    Failed {
        entry: String,
        reason: String,
        place: Option<String>,
    },
    /// The schedule does not allow the call now.
    OutOfOrder(String),
    /// Another session would use a nonce again that the build does not show to be safe.
    SharedNonce {
        role: String,
        nonce: String,
    },
}

impl From<Invalid> for Error {
    fn from(invalid: Invalid) -> Self {
        match invalid.status {
            Status::Failed => Self::InvalidBuild(invalid.message),
            Status::Unsupported => Self::Unsupported(invalid.message),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBuild(reason) => write!(f, "invalid build: {reason}"),
            Self::Unsupported(reason) => write!(f, "unsupported build: {reason}"),
            Self::OtherBuild { expected, found } => {
                write!(f, "this is the build {found}, not {expected}")
            }
            Self::UnknownRole(name) => write!(f, "the build has no role `{name}`"),
            Self::InvalidState(reason) => write!(f, "invalid state: {reason}"),
            Self::Message(reason) => write!(f, "message refused: {reason}"),
            Self::Randomness(reason) => write!(f, "no randomness: {reason}"),
            Self::Rejected { entry, place } => write!(f, "`{entry}` rejected at {place}"),
            Self::Failed {
                entry,
                reason,
                place,
            } => {
                write!(f, "`{entry}` failed: {reason}")?;
                if let Some(place) = place {
                    write!(f, " at {place}")?;
                }
                Ok(())
            }
            Self::OutOfOrder(reason) => f.write_str(reason),
            Self::SharedNonce { role, nonce } => write!(
                f,
                "another session of this setup might use the nonce `{nonce}` of role `{role}` \
                 again, and the build was checked for one session only"
            ),
        }
    }
}

impl std::error::Error for Error {}
