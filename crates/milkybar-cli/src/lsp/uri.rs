use std::fmt::Write;

use milkybar_lang::module::normalise;

/// The path of a `file` URI in the form that imports resolve to. Any other URI names itself.
pub fn path_of(uri: &str) -> String {
    file_path(uri).unwrap_or_else(|| uri.to_string())
}

fn file_path(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file://")?;
    let path = decoded(rest.strip_prefix("localhost").unwrap_or(rest))?;
    let absolute = path.starts_with('/').then(|| normalise(&path))??;
    Some(format!("/{absolute}"))
}

fn decoded(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.bytes();
    while let Some(byte) = rest.next() {
        bytes.push(if byte == b'%' {
            let digit = |byte: Option<u8>| char::from(byte?).to_digit(16);
            (digit(rest.next())? * 16 + digit(rest.next())?) as u8
        } else {
            byte
        });
    }
    String::from_utf8(bytes).ok()
}

pub fn uri_of(path: &str) -> String {
    if !path.starts_with('/') {
        return path.to_string();
    }
    let mut uri = "file://".to_string();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri
}
