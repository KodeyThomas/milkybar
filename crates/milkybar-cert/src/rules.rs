//! Shared validation rules used by both the checker and the recorder.

/// Verdict words the checker never prints; identifiers and paths containing one are rejected.
pub const VERDICT_TOKENS: [&str; 5] = ["HOLDS", "ATTACK", "UNKNOWN", "UNSUPPORTED", "VACUOUS"];

pub fn contains_verdict_token(s: &str) -> bool {
    VERDICT_TOKENS.iter().any(|token| s.contains(token))
}

/// A normalized printable relative POSIX path with no verdict token.
pub fn is_valid_relative_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.chars().any(char::is_control)
        || contains_verdict_token(path)
    {
        return false;
    }
    !path
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
}

pub fn is_strictly_sorted_unique(items: &[String]) -> bool {
    items
        .windows(2)
        .all(|pair| pair[0].as_bytes() < pair[1].as_bytes())
}

pub fn is_valid_ident(ident: &str) -> bool {
    let mut bytes = ident.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Strict `goal secrecy <Role>.<ident>;` with no comments, inner whitespace or verdict token.
pub fn parse_secrecy_goal_text(text: &str) -> Option<(String, String)> {
    const PREFIX: &str = "goal secrecy ";
    let inner = text.strip_prefix(PREFIX)?.strip_suffix(';')?;
    let (role, var) = inner.split_once('.')?;
    if var.contains('.') || !is_valid_ident(role) || !is_valid_ident(var) {
        return None;
    }
    if contains_verdict_token(text) {
        return None;
    }
    Some((role.to_string(), var.to_string()))
}
