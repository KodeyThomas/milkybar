use super::{Workspace, ZERO_SEED, example};

const PRINTED: &str = "protocol Parcel
  [scan] Depot -> Printer send record: 00000000000007323130313135012e0900000c416461204c6f76656c616365
  [scan] Printer -> Depot send printed: 01
  verify Depot: PASS
  verify Printer: PASS
";

const LAWS: &str = "import \"std/bytes.mb\" as wire;

fn returns<const B: usize>(x: UInt<B>) -> bool {
    let big = wire::encode_be(x);
    let little = wire::encode_le(x);
    return wire::from_be(wire::to_be(x)) == x && wire::from_le(wire::to_le(x)) == x
        && wire::decode_be(big) == Option::Some(x) && wire::decode_le(little) == Option::Some(x)
        && wire::read::<UInt<B>>(big, 0) == Result::Ok(wire::Read { value: x, next: B / 8 })
        && wire::read_le::<B>(little, 0) == Result::Ok(wire::Read { value: x, next: B / 8 });
}
";

const LENGTH: &str = "property any_length(size: u8) {
    let body = wire::from_array([7u8; 255])[0..size];
    let record = wire::encode_prefixed_be::<8>(body);
    let end = size as u64 + 1;
    assert returns(size) && record[1..end] == body;
    assert wire::read_prefixed_be::<8>(record, 0) == Result::Ok(wire::Span { start: 1, next: end });
    assert wire::read_prefixed_be::<8>(record[0..size], 0) == Result::Err(wire::ReadError::TooShort);
}
";

const SAMPLED: &str = "property integers(a: u16, b: u32, c: u64, d: u128, e: u256) {
    assert returns(a) && returns(b) && returns(c) && returns(d) && returns(e);
}
property arrays(a: [u8; 33], b: [u8; 3]) {
    let record = wire::encode_prefixed_le::<16>(wire::from_array(a)) + wire::from_array(b);
    assert wire::read_prefixed_le::<16>(record, 0) == Result::Ok(wire::Span { start: 2, next: 35 });
    assert wire::to_array::<33>(record[2..35]) == Option::Some(a);
    assert wire::finish(record, 35, b) == Result::Err(wire::ReadError::TrailingBytes);
    assert wire::read_array::<3>(record, 35) == Result::Ok(wire::Read { value: b, next: 38 });
    assert wire::finish(record, 38, b) == Result::Ok(b);
}
property any_bytes_at_any_offset(b: [u8; 12], at: u64) {
    let near = at % 16;
    let fits = near < 12 && b[near % 12] as u64 <= 11 - near % 12;
    let record = wire::from_array(b);
    assert (wire::read_prefixed_be::<8>(record, near) != Result::Err(wire::ReadError::TooShort)) == fits;
    assert (wire::read::<bool>(record, near) == Result::Err(wire::ReadError::TooShort)) == (near >= 12);
}
";

#[test]
fn the_label_printer_passes_all_four_commands() {
    let ws = Workspace::new("parcel");
    ws.write("parcel.mb", &example("parcel.mb"));
    ws.passes("check parcel.mb --all");
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test parcel.mb{engine}"));
        assert!(tested.ends_with("\nsummary: 6 test(s) passed, 0 failed\n"));
    }
    assert_eq!(ws.passes("run parcel.mb"), PRINTED);
    ws.passes("build parcel.mb --out out");
    assert_eq!(ws.passes("run out/Parcel"), PRINTED);
}

#[test]
fn a_value_is_read_back_from_its_bytes() {
    let ws = Workspace::new("records");
    ws.write("length.mb", &format!("{LAWS}{LENGTH}"));
    ws.write("sampled.mb", &format!("{LAWS}{SAMPLED}"));
    for engine in ["", " --interpreter"] {
        let lengths = ws.passes(&format!("test length.mb{engine}"));
        assert!(lengths.contains("(all 256 case(s) of `size: u8`)"));
        let sampled = format!("test sampled.mb --samples 100 --seed {ZERO_SEED}{engine}");
        let sampled = ws.passes(&sampled);
        assert_eq!(sampled.matches("(100 sample(s) passed)").count(), 3);
    }
}
