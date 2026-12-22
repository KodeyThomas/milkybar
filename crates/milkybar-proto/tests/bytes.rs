mod common;

use common::session::{End, blocked_or_rejected, program};
use milkybar_lang::InterpOptions;
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_proto::encoding::{Defect, Encoding};
use milkybar_proto::manifest::direct_to_json;
use milkybar_vm::Profile;

fn agrees(source: &str) {
    for profile in [Profile::default_profile(), Profile::researcher(1 << 30)] {
        let program = program(source);
        let options = InterpOptions::default();
        let report = run_tests_differential(&program.checked().program, &profile, &options);
        assert!(!report.tests.is_empty(), "{source}");
        for test in &report.tests {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
            let outcome = test.interpreter.as_ref();
            assert!(
                matches!(outcome, Some(InterpTestOutcome::Ok { .. })),
                "{source}: {test:?}"
            );
        }
    }
}

#[test]
fn a_join_and_a_slice_copy_the_same_bytes_on_the_vm() {
    agrees(
        "enum Part { Head(Bytes<2>), None }
        struct Frame { tag: Bytes<2>, body: Bytes<3>, more: [Bytes<2>; 2] }
        fn pick(p: Part) -> Bytes<2> { return match p { Part::Head(x) => x, Part::None => b\"--\" }; }
        fn pack(f: Frame) -> Bytes<9> { return f.tag ++ f.body ++ f.more[0] ++ f.more[1]; }
        fn turn(x: Bytes<3>) -> Bytes<3> { return x[1..3] ++ x[0..1]; }
        fn at(rows: [Bytes<3>; 2], i: u64) -> Bytes<2> { return rows[i][1..3]; }
        fn or(o: Option<Bytes<2>>) -> Bytes<2> { return match o { Option::Some(x) => x, Option::None => b\"no\" }; }
        test \"values\" {
            let f = Frame { tag: b\"T\\x00\", body: b\"abc\", more: [b\"\\xff1\", b\"23\"] };
            let p = pack(f);
            assert p == b\"T\\x00abc\\xff123\" && p[5..7] == f.more[0] && p[5..7][1..2] == b\"1\";
            assert turn(turn(turn(f.body))) == f.body && turn(f.body) ++ turn(p[2..5]) == b\"bcabca\";
            assert pick(Part::Head(p[0..2])) ++ pick(Part::None) == b\"T\\x00--\";
            assert at([b\"abc\", f.body[1..3] ++ b\"z\"], 1) == b\"cz\";
            let mut xs: Vec<Bytes<2>, 2> = Vec::empty();
            xs = match push(xs, p[7..9]) { Result::Ok(ys) => ys, Result::Err(e) => xs };
            assert or(get(xs, 0)) == b\"23\" && or(get(xs, 1)) == b\"no\";
        }
        test \"a copy keeps its value\" {
            let mut x = b\"abcd\";
            let low = x[0..2];
            let both = x ++ low;
            for i in 0u64..3 { x = x[1..4] ++ x[0..1]; }
            assert x == b\"dabc\" && low == b\"ab\" && both == b\"abcdab\";
            x = x[2..4] ++ x[2..4];
            assert x == b\"bcbc\";
        }",
    );
    agrees(
        "const LONG: Bytes<4> = b\"0123\";
        fn twice<const N: usize>(x: Bytes<N>) -> Bytes<2 * N> { return x ++ x; }
        test \"long\" {
            let x = twice(twice(twice(twice(twice(twice(LONG))))));
            assert x[0..4] == LONG && x[252..256] == LONG && x[250..254] == b\"2301\";
            assert x[0..128] == x[128..256] && x[0..128] != x[1..129];
        }",
    );
}

const HEADER: &str = "const MAGIC: Bytes<4> = b\"MB01\";
    struct Pair { tag: Bytes<2>, on: bool }
    fn header(n: Bytes<16>) -> Bytes<22> { return MAGIC ++ n ++ b\"\\x00\\xff\"; }
    protocol Header {
        role A { public id: Bytes<32> = random(Bytes<32>); let n = random(Bytes<16>); }
        role B { knows A.id; }
        step hello {
            A { let hdr = header(n); }
            A -> B: hdr;
            B { let back = hdr[4..20]; let pair = Pair { tag: id[0..1] ++ hdr[21..22], on: true }; }
            B -> A: back;
            B -> A: pair;
            A { let same = pair.tag[1..2] == b\"\\xff\"; }
        }
        verify A { assert back == n && same; }
        verify B { assert hdr[0..4] == MAGIC && hdr[20..22] == b\"\\x00\\xff\"; }
        verify { assert A.n == B.back; assert A.id == B.id; }
    }";

#[test]
fn r6_a_message_is_its_bytes_and_no_other_width_is_delivered() {
    let program = program(HEADER);
    let direct = program.direct().unwrap().unwrap();
    let honest = on_both_drawn(&[]);
    let session = honest.session();
    let id = &RECORD[..32];
    let n = &RECORD[64..80];
    let hdr = [b"MB01", n, &[0, 0xff]].concat();
    assert_eq!(honest.sent(0), id);
    assert_eq!(honest.sent(1), hdr);
    assert_eq!(honest.sent(2), n);
    assert_eq!(honest.sent(3), [id[0], 0xff, 1]);
    assert_eq!(session.accepted, [true, true]);
    assert_eq!(session.global, Some(Ok(())));
    let kept = [id, &hdr, n, &[id[0], 0xff, 1]].concat();
    assert_eq!(session.states[1].as_deref(), Some(&kept[..]));

    let long = [&hdr[..], &[0]].concat();
    for (message, bytes, role, expected) in [
        (1, &[][..], 1, 22),
        (1, &hdr[..21], 1, 22),
        (1, &long[..], 1, 22),
        (2, &n[..15], 0, 16),
        (2, &hdr[..], 0, 16),
    ] {
        let run = on_both_drawn(&[(message, bytes)]);
        let site = blocked_or_rejected(&run, role);
        assert_eq!(site.kind, AssertKind::Decode(message), "{bytes:?}");
        let found = bytes.len();
        let defect = Defect::Length { expected, found };
        let malformed = direct.malformed(message, bytes).expect("a wrong width");
        assert_eq!(malformed.defect, defect);
    }
    let mut other = hdr.clone();
    other[0] ^= 1;
    let run = on_both_drawn(&[(1, &other)]);
    assert_eq!(run.session().accepted, [true, false]);
}

const RECORD: [u8; 128] = {
    let mut record = [0; 128];
    let mut i = 0;
    while i < record.len() {
        record[i] = i as u8 ^ 0x5a;
        i += 1;
    }
    record
};

fn on_both_drawn(script: common::session::Script) -> common::session::Run {
    let run = common::session::replayed(&program(HEADER), script, &RECORD);
    assert_eq!(run.drawn, RECORD.len());
    assert!(matches!(run.end, End::Finished(_)), "{run:?}");
    run
}

#[test]
fn a_manifest_names_the_legacy_codec() {
    let program = program(HEADER);
    let direct = program.direct().unwrap().unwrap();
    let artifacts = direct.lower(&Profile::default_profile()).unwrap();
    let json = direct_to_json(&direct, &artifacts, &Profile::default_profile()).unwrap();
    for text in [
        r#""var": "id", "type": "Bytes", "encoding": "bytes32", "len": 32"#,
        r#""var": "hdr", "type": "Bytes<22>", "encoding": "bytes22", "len": 22"#,
        r#""var": "pair", "type": "Pair", "encoding": "{tag: bytes2, on: bool-u8}", "len": 3"#,
        r#""var": "n", "step": null, "type": "Bytes<16>""#,
    ] {
        assert!(json.contains(text), "{text}: {json}");
    }
    for (encoding, name) in [("bytes32", "Bytes"), ("bytes22", "Bytes<22>")] {
        let known = Encoding::parse(encoding, None).and_then(|encoding| encoding.type_name());
        assert_eq!(known.as_deref(), Some(name));
    }
}

#[test]
fn a_role_computes_with_bytes_in_a_block() {
    let source = "protocol P {
        role A { public x: Bytes<2> = random(Bytes<2>); } role B { knows A.x; }
        step s {
            B { let mut y = x ++ x; for i in 0u64..3 { y = y[1..4] ++ y[0..1]; }
                if y[0..1] == b\"\\x00\" { y = b\"ab\" ++ y[2..4]; } }
            B -> A: y;
        } }";
    let run = common::session::replayed(
        &program(source),
        &[],
        &[[5, 6].as_slice(), &[0; 62]].concat(),
    );
    assert_eq!(run.sent(1), [6, 5, 6, 5]);
    let run = common::session::replayed(
        &program(source),
        &[],
        &[[5, 0].as_slice(), &[0; 62]].concat(),
    );
    assert_eq!(run.sent(1), [b'a', b'b', 0, 5]);
}
