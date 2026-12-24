use std::io::{self, Write};

/// The debugger as one page that loads nothing. `gui/build.mjs` makes it, and CI compares the bytes.
const PAGE: &str = include_str!("../../../gui/dist/debugger.html");
const TRACE: &str = "data-from=\"run\">/*TRACE*/";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Run,
    File,
}

/// Writes the page with a trace in it, which is JSON in UTF-8.
pub fn write(out: &mut impl Write, trace: &[u8], from: Origin) -> io::Result<()> {
    let (before, after) = PAGE
        .split_once(TRACE)
        .expect("the page has a place for the trace");
    out.write_all(before.as_bytes())?;
    out.write_all(match from {
        Origin::Run => &b"data-from=\"run\">"[..],
        Origin::File => b"data-from=\"file\">",
    })?;
    // An element of a script ends at `</script`, wherever that is. JSON has `<` only in strings.
    for (n, part) in trace.split(|&byte| byte == b'<').enumerate() {
        if n > 0 {
            out.write_all(br"\u003c")?;
        }
        out.write_all(part)?;
    }
    out.write_all(after.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trace_cannot_end_its_element() {
        let mut page = Vec::new();
        write(&mut page, br#"{"a":"</script><!--"}"#, Origin::File).unwrap();
        let page = String::from_utf8(page).unwrap();
        assert!(page.contains(r#" data-from="file">{"a":"\u003c/script>\u003c!--"}</script>"#));
        assert!(!page.contains(TRACE));
    }
}
