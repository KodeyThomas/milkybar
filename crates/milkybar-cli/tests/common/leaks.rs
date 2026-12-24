use milkybar_lang::integer::Integer;

pub fn bytes(hex: &str) -> Vec<u8> {
    let byte = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    hex.as_bytes().chunks(2).map(byte).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let word = (0..3).fold(0, |word, at| {
            word << 8 | u32::from(*chunk.get(at).unwrap_or(&0))
        });
        for at in 0..=chunk.len() {
            text.push(DIGITS[(word >> (18 - 6 * at)) as usize & 63].into());
        }
    }
    text
}

/// How a value of at least eight bytes could appear in a text: in hex as far as a terminal shows
/// it, reversed, as a number, in base64, as a list or by its hash.
fn forms(value: &[u8]) -> Vec<String> {
    assert!(value.len() >= 8, "too short to look for");
    let reversed: Vec<u8> = value.iter().rev().copied().collect();
    let mut forms = vec![hex(&milkybar_vm::sha256(value))];
    for order in [value, &reversed[..]] {
        let list: Vec<_> = order.iter().map(u8::to_string).collect();
        forms.extend([
            hex(&order[..4]),
            Integer::from_be_bytes(order).to_string(),
            base64(order),
            list.join(","),
            list.join(", "),
        ]);
    }
    forms
}

/// Fails if `shown` holds one of `secrets` in any form.
pub fn holds_none(shown: &str, secrets: &[Vec<u8>], what: &str) {
    let shown = shown.to_lowercase();
    for form in secrets.iter().flat_map(|secret| forms(secret)) {
        let found = shown.contains(&form.to_lowercase());
        assert!(!found, "{what} holds {form}: {shown}");
    }
}
