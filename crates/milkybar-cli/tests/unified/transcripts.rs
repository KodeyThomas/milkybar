use super::Workspace;

const DIFFERENT_LISTS: &str = "import \"std/protocol/transcript.mb\" as transcript;

enum Symbol { Cut, Zero, One }

fn written(symbols: [Symbol; 4]) -> bytes {
    let mut whole = transcript::begin(b\"vote\");
    let mut part: bytes = b\"\";
    for i in 0..4 {
        let is_cut = match symbols[i] {
            Symbol::Cut => true,
            Symbol::Zero => false,
            Symbol::One => false
        };
        if is_cut {
            whole = transcript::add(whole, part);
            part = b\"\";
        } else {
            let digit: bytes = match symbols[i] {
                Symbol::Cut => b\"\",
                Symbol::Zero => b\"\\x00\",
                Symbol::One => b\"\\x01\"
            };
            part = part + digit;
        }
    }
    return transcript::add(whole, part);
}

property different_lists_give_different_bytes(first: [Symbol; 4], second: [Symbol; 4]) {
    assert (written(first) == written(second)) == (first == second);
}
";

#[test]
fn two_lists_of_parts_give_the_same_bytes_only_if_they_are_equal() {
    let ws = Workspace::new("transcripts");
    ws.write("lists.mb", DIFFERENT_LISTS);
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test lists.mb{engine}"));
        assert!(tested.contains("(all 6561 case(s) of "), "{tested}");
    }
}
