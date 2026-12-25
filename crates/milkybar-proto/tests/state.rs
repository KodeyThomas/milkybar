mod common;

use std::collections::BTreeMap;

use common::session::{End, load, on_both, program, replayed, sessions, text};
use milkybar_lang::{Diagnostic, codes};
use milkybar_proto::AssertKind;
use milkybar_proto::drive::{Abort, Session};
use milkybar_proto::plan::{Program, Site};

const QUOTA: &str = include_str!("../../../examples/unified/quota.mb");
const THERMOMETER: &str = include_str!("../../../examples/unified/thermometer.mb");

fn honest(_: usize, _: usize, sent: &[u8]) -> Vec<u8> {
    sent.to_vec()
}

fn field<'s>(program: &Program, session: &'s Session<Site>, role: &str, name: &str) -> &'s [u8] {
    let direct = program.direct().unwrap().unwrap();
    let at = direct.roles.iter().position(|r| r.name == role).unwrap();
    let state = &direct.roles[at].state;
    let field = state.iter().position(|v| v.name == name).unwrap();
    let end = (state.get(field + 1)).map_or(direct.roles[at].state_len, |next| next.offset);
    &session.states[at].as_ref().unwrap()[state[field].offset..end]
}

fn refused(source: &str) -> Diagnostic {
    let mut errors = load(source).expect_err(source).diagnostics;
    assert_eq!(errors.len(), 1, "{source}: {errors:?}");
    errors.remove(0)
}

#[test]
fn c10_a_rejected_entry_keeps_the_last_commit_and_sends_nothing() {
    let source = "protocol P {
        role A { state public count: u8 = 0; } role B {}
        step first { A { set count = count + 1; let one = count; } A -> B: one; }
        step second { B { let ack = one != 1; } B -> A: ack;
            A { set count = count + 1; let two = count; assert ack; } A -> B: two; }
    }";
    let program = program(source);
    let run = on_both(&program, &[]);
    let session = run.session();
    assert_eq!(field(&program, session, "A", "count"), [1]);
    assert_eq!(session.sent[0].as_deref(), Some(&[1][..]));
    assert_eq!(session.sent[2], None);
    let Some(Abort::Rejected(site)) = &session.aborted[0] else {
        panic!("{session:?}")
    };
    assert_eq!(text(source, site.span), "assert ack");

    let ran = sessions(&program, 2, &honest);
    assert_eq!(field(&program, &ran[1], "A", "count"), [3]);
    assert_eq!(ran[1].sent[0].as_deref(), Some(&[2][..]));
    assert_eq!(ran[1].sent[2].as_deref(), Some(&[3][..]));
    assert!(ran[1].aborted[0].is_none());
}

#[test]
fn c17_the_third_session_of_quota_gets_nothing() {
    let observed = |source: &str| -> Vec<_> {
        let program = program(source);
        (sessions(&program, 3, &honest).iter())
            .map(|s| {
                let sent = s.sent[0].as_ref().map(|sent| sent[0]);
                (sent, field(&program, s, "Desk", "used")[0], s.accepted[1])
            })
            .collect()
    };
    let traced = [(Some(1), 1, true), (Some(1), 2, true), (Some(0), 2, false)];
    assert_eq!(observed(QUOTA), traced);
    assert_eq!(observed(QUOTA), traced, "a new run starts from zero");

    let set = "set used = used + 1;";
    let rejecting = QUOTA.replace(set, &format!("{set} assert false;"));
    assert_eq!(observed(&rejecting), [(None, 0, false); 3]);
    let fresh = QUOTA
        .replace("state public used: u8 = 0;", "")
        .replace("let granted", "let mut used = 0u8; let granted")
        .replace(set, "used = used + 1;");
    assert_eq!(observed(&fresh), [(Some(1), 1, true); 3]);
}

#[test]
fn c145_a_counter_at_its_maximum_rejects_the_entry() {
    let source = "protocol P {
        role A { state public n: Counter = 18446744073709551614; state public runs: u8 = 0; }
        role B { state public last: Counter = 0; }
        step s { A { set runs = runs + 1; set n = n + 1; } A -> B: n; B { assert n > last; set last = n; } }
    }";
    let program = program(source);
    let ran = sessions(&program, 2, &honest);
    let last = [255; 8];
    assert_eq!(ran[0].sent[0].as_deref(), Some(&last[..]));
    for session in &ran {
        assert_eq!(field(&program, session, "A", "n"), last);
        assert_eq!(field(&program, session, "A", "runs"), [1]);
        assert_eq!(field(&program, session, "B", "last"), last);
    }
    let Some(Abort::Rejected(site)) = &ran[1].aborted[0] else {
        panic!("{:?}", ran[1])
    };
    assert_eq!(text(source, site.span), "n + 1");
    assert_eq!(site.kind, AssertKind::Protocol);
    assert_eq!(ran[1].sent[0], None);
}

#[test]
fn c145_a_forged_message_leaves_the_counter_for_a_genuine_one() {
    let program = program(
        "protocol P { group G = Ristretto255;
            role Client { secret x = random(Scalar); public X = x * G; state public seq: Counter = 0; }
            role Server { knows Client.X; state public last: Counter = 0; }
            step send {
                Client { set seq = seq + 1; nonce r = random(Scalar); let R = r * G;
                    let s = r + hash_scalar(\"seq\", X, R, seq) * x; }
                Client -> Server: seq; Client -> Server: R; Client -> Server: s;
                Server { let before = last; set last = seq;
                    assert seq > before; assert s * G == R + hash_scalar(\"seq\", X, R, seq) * X; }
            }
            verify Server { assert last == seq; } }",
    );
    let forged = |session: usize, message: usize, sent: &[u8]| {
        let mut bytes = sent.to_vec();
        if session == 0 && message == 1 {
            bytes[0] = 9;
        }
        bytes
    };
    let ran = sessions(&program, 2, &forged);
    assert_eq!(field(&program, &ran[0], "Server", "last"), [0; 8]);
    assert_eq!(
        field(&program, &ran[1], "Server", "last"),
        2u64.to_be_bytes()
    );
    assert_eq!([ran[0].accepted[1], ran[1].accepted[1]], [false, true]);

    let first = std::cell::RefCell::new(BTreeMap::new());
    let replaying = |session: usize, message: usize, sent: &[u8]| {
        let mut first = first.borrow_mut();
        if session == 0 {
            first.insert(message, sent.to_vec());
        }
        first[&message].clone()
    };
    let ran = sessions(&program, 2, &replaying);
    assert_eq!([ran[0].accepted[1], ran[1].accepted[1]], [true, false]);
    assert_eq!(
        field(&program, &ran[1], "Server", "last"),
        1u64.to_be_bytes()
    );
}

#[test]
fn c145_a_forged_ciphertext_leaves_the_counter_for_a_genuine_one() {
    let source = r#"protocol P {
        aead E = chacha20_poly1305;
        psk key: E.Key shared Sender, Receiver;
        role Sender {}
        role Receiver { state public seen: Counter = 0; }
        step open {
            Sender { nonce n = random(E.Nonce); let ct = E.enc(key, n, "msg", b"0123456789abcdef0123456789abcdef"); }
            Sender -> Receiver: n; Sender -> Receiver: ct;
            Receiver { set seen = seen + 1; let text: Bytes<32> = E.dec(key, n, "msg", ct); }
            Receiver -> Sender: seen;
        }
    }"#;
    let program = program(source);
    let forged = |session: usize, message: usize, sent: &[u8]| {
        let mut bytes = sent.to_vec();
        if session == 0 && message == 2 {
            bytes[0] ^= 1;
        }
        bytes
    };
    let ran = sessions(&program, 2, &forged);
    assert_eq!(field(&program, &ran[0], "Receiver", "seen"), [0; 8]);
    assert_eq!(ran[0].sent[3], None);
    let Some(Abort::Rejected(site)) = &ran[0].aborted[1] else {
        panic!("{:?}", ran[0])
    };
    assert_eq!(site.kind, AssertKind::Decrypt);
    assert_eq!(text(source, site.span), r#"E.dec(key, n, "msg", ct)"#);
    let one = 1u64.to_be_bytes();
    assert_eq!(field(&program, &ran[1], "Receiver", "seen"), one);
    assert_eq!(ran[1].sent[3].as_deref(), Some(&one[..]));
}

#[test]
fn c144_a_counter_is_eight_bytes_with_its_own_tag_in_a_hash() {
    let program = program(
        "protocol P { group G = Ristretto255; role A { state public n: Counter = 257; } role B {}
            step s { A { set n = n + 1; let b = be_bytes(n); let h = hash(\"vector-v1\", n);
                    let k = hash(\"vector-v1\", be_bytes(n)); }
                A -> B: n; A -> B: b; A -> B: h; A -> B: k; } }",
    );
    let run = on_both(&program, &[]);
    assert_eq!(run.sent(0), 258u64.to_be_bytes());
    assert_eq!(run.sent(1), 258u64.to_be_bytes());
    assert_eq!(run.sent(2)[..4], [0xf3, 0x4e, 0xd0, 0x9e]);
    assert_eq!(run.sent(3)[..4], [0xf2, 0x58, 0x68, 0xc2]);
}

#[test]
fn a_field_of_any_type_starts_the_next_session_as_the_last_one_left_it() {
    let program = program(
        "field F = 97; enum Mode { Idle, Busy(u16) } struct Pair { left: i16, right: bool }
        protocol P { group G = Secp256k1 encoding sec1_compressed hash sha256;
            role A {
                state public pair = Pair { left: -1, right: true };
                state public mode = Mode::Idle;
                state public f: F = 90;
                state public wide: UInt<512> = 1;
                state public P: Point = G;
                state public Q: Point = G - G;
                state secret k: Scalar = 2;
                state public id: Bytes<4> = b\"\\x01\\x02\\x03\\x04\";
                state secret seed = random([u8; 4]);
                public start = 7u8;
            }
            role B {}
            step s {
                A {
                    let left = pair.left; let f_was = f; let same = P == G;
                    let busy = match mode { Mode::Idle => 0u16, Mode::Busy(n) => n };
                    let wide_was = wide; let k_was = k * G == 2 * G; let id_was = id;
                    set pair = Pair { left: pair.left - 1, right: !pair.right };
                    set mode = Mode::Busy(busy + 5);
                    set f = f + 5;
                    set wide = wide << 1u64;
                    let R = P; set P = Q; set Q = R;
                    set k = k + 1;
                    set id = id[1..4] ++ id[0..1];
                    set seed = seed;
                }
                A -> B: left; A -> B: f_was; A -> B: same; A -> B: busy; A -> B: wide_was;
                A -> B: id_was; A -> B: start; reveal A -> B: seed; reveal A -> B: k_was;
            }
        }",
    );
    let ran = sessions(&program, 3, &honest);
    let sent = |message: usize| -> Vec<Vec<u8>> {
        (ran.iter())
            .map(|s| s.sent[message].clone().unwrap())
            .collect()
    };
    assert_eq!(sent(0), [[255, 255], [255, 254], [255, 253]]);
    assert_eq!(sent(1), [[90], [95], [3]]);
    assert_eq!(sent(2), [[1], [0], [1]]);
    assert_eq!(sent(3), [[0, 0], [0, 5], [0, 10]]);
    assert_eq!(sent(4).map_last(), [1, 2, 4]);
    assert_eq!(sent(5), [[1, 2, 3, 4], [2, 3, 4, 1], [3, 4, 1, 2]]);
    assert_eq!(sent(6), [[7]; 3]);
    assert!(sent(7).windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(sent(8), [[1], [0], [0]]);
}

trait Last {
    fn map_last(self) -> Vec<u8>;
}

impl Last for Vec<Vec<u8>> {
    fn map_last(self) -> Vec<u8> {
        self.iter().map(|bytes| *bytes.last().unwrap()).collect()
    }
}

#[test]
fn c83_a_persistent_slot_is_set_by_its_index() {
    let collect = |guard: &str| {
        program(&format!(
            "protocol P {{ role A {{ state public value: u8 = 6; }}
                role B {{ state public slots: [Option<u8>; 3] = [Option::None; 3]; }}
                step s {{ A {{ set value = value + 1; let at = 1u64; }} A -> B: at; A -> B: value;
                    B {{ let empty = match slots[at] {{ Option::None => true, Option::Some(v) => false }};
                        {guard} }} }} }}"
        ))
    };
    let seven = [0, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 0, 0];
    let asserting = collect("assert empty; set slots[at] = Option::Some(value);");
    let ran = sessions(&asserting, 2, &honest);
    assert!(matches!(ran[1].aborted[1], Some(Abort::Rejected(_))));
    let tolerating = collect("if empty { set slots[at] = Option::Some(value); }");
    let tolerated = sessions(&tolerating, 2, &honest);
    assert!(tolerated[1].aborted[1].is_none());
    for (program, ran) in [(&asserting, &ran), (&tolerating, &tolerated)] {
        for session in ran {
            assert_eq!(field(program, session, "B", "slots"), seven);
        }
    }
}

#[test]
fn e6_an_entry_sets_a_field_at_most_once_on_every_path() {
    let source = |body: &str| {
        format!(
            "const ONE: u64 = 1; protocol P {{ role A {{ state public n: u64 = 0; public on = true; }}
                role B {{ public ack = true; }} step s {{ {body} }} }}"
        )
    };
    for (body, second) in [
        ("A { set n = 1; set n = 2; }", "set n = 2;"),
        ("A { if on { set n = 1; } set n = 2; }", "set n = 2;"),
        (
            "A { set n = 1; if on { } else { set n = 2; } }",
            "set n = 2;",
        ),
        (
            "A { if on { set n = 1; } if !on { set n = 2; } }",
            "set n = 2;",
        ),
        ("A { for i in 0..n { set n = 2; } }", "set n = 2;"),
        ("A { for i in 0..2u64 { set n = 2; } }", "set n = 2;"),
        ("A { set n = 1; } A -> B: n; A { set n = 2; }", "set n = 2;"),
    ] {
        let source = source(body);
        let error = refused(&source);
        assert_eq!(error.code, codes::BAD_SET, "{body}: {error:?}");
        assert_eq!(text(&source, error.span), second, "{body}");
    }
    for body in [
        "A { if on { set n = 1; } else if n == 2 { set n = 2; } else { set n = 3; } let m = n; }",
        "A { for i in 0..ONE { set n = 2; } let m = n; }",
        "A { set n = 1; } B -> A: ack; A { set n = 2; }",
        "A { if on { let mut n = 0u64; n = 1; n = 2; } set n = 3; }",
    ] {
        let program = program(&source(body));
        assert!(program.direct().is_ok(), "{body}");
        on_both(&program, &[]);
    }
}

#[test]
fn a_public_field_takes_public_values_and_no_field_keeps_a_nonce() {
    let source = |body: &str| {
        format!(
            "fn plus(a: u8, b: u8) -> u8 {{ return a +% b; }}
            protocol P {{ group G = Ristretto255; hash H = sha256;
                role A {{ secret x = random(Scalar); secret bit = random(bool);
                    secret byte = random(u8); state public P: Point = G; state public seen: u8 = 0;
                    state secret key: Scalar = 0; state secret small: u8 = 0; }}
                role B {{}}
                step s {{ A {{ nonce k = random(Scalar); nonce b = random(u8); {body} }} }} }}"
        )
    };
    for (body, code, site) in [
        ("set seen = byte;", codes::BAD_SET, "set seen = byte;"),
        (
            "set seen = plus(seen, byte);",
            codes::BAD_SET,
            "set seen = plus(seen, byte);",
        ),
        ("if bit { set seen = 1; }", codes::BAD_SET, "set seen = 1;"),
        ("set key = k;", "M0502", "k"),
        ("set key = k + x;", "M0502", "k + x"),
        ("let copy = k; set key = copy;", "M0502", "copy"),
        ("set small = b;", "M0502", "set small = b;"),
        (
            "if bit { set small = plus(b, byte); }",
            "M0502",
            "set small = plus(b, byte);",
        ),
    ] {
        let source = source(body);
        let errors = load(&source).expect_err(body).diagnostics;
        assert_eq!(errors[0].code, code, "{body}: {errors:?}");
        assert_eq!(text(&source, errors[0].span), site, "{body}");
    }
    for body in [
        "set P = k * G; set key = x; set small = plus(byte, small);",
        "set key = hash_scalar(\"next\", k, key);",
        "let h = hash_scalar(\"next\", k, key); set key = h;",
        "if seen == 0 { set small = byte; } else { set small = 1; }",
    ] {
        let program = program(&source(body));
        assert!(program.direct().is_ok(), "{body}: {:?}", program.direct());
    }
}

#[test]
fn a_secret_field_needs_a_release_to_be_sent() {
    let source = "protocol P { role A { state secret n: Counter = 0; state secret s: u8 = 0; } role B {}
        step t { A { set n = n + 1; set s = 7; assert n != 0; } reveal A -> B: n; reveal A -> B: s; } }";
    let run = on_both(&program(source), &[]);
    assert_eq!(run.sent(0), 1u64.to_be_bytes());
    assert_eq!(run.sent(1), [7]);
    for name in ["n", "s"] {
        let source = source.replace(
            &format!("reveal A -> B: {name}"),
            &format!("A -> B: {name}"),
        );
        let error = refused(&source);
        assert_eq!((error.code, text(&source, error.span)), ("M0501", name));
    }
}

#[test]
fn a_field_set_through_a_function_over_scalars_is_judged_as_its_body() {
    let source = |body: &str| {
        format!(
            "fn id(a: Scalar) -> Scalar {{ return a; }}
            fn mask(a: Scalar, m: Scalar) -> Scalar {{ let twice = a * m; return twice + a; }}
            fn next(a: Scalar, m: Scalar) -> Scalar {{
                let n = product(a, m); return n; }}
            fn product(a: Scalar, m: Scalar) -> Scalar {{ return a * m + m; }}
            fn pk(a: Scalar) -> Point {{ return a * G; }}
            fn lift(a: Scalar) -> Point {{ let P = a * G; return P; }}
            protocol P {{ group G = Ristretto255;
                role A {{ secret x = random(Scalar);
                    state public P: Point = G; state secret key: Scalar = 3; }}
                role B {{}}
                step s {{ A {{ nonce k = random(Scalar); {body} }} }} }}"
        )
    };
    for (body, code, site) in [
        ("set key = id(k);", "M0502", "id(k)"),
        ("set key = mask(k, x);", "M0502", "mask(k, x)"),
        ("set P = lift(x);", codes::BAD_SET, "lift(x)"),
    ] {
        let source = source(body);
        let errors = load(&source).expect_err(body).diagnostics;
        assert_eq!(errors[0].code, code, "{body}: {errors:?}");
        assert_eq!(text(&source, errors[0].span), site, "{body}");
    }
    let program = program(&source(
        "set P = pk(x); set key = next(key, x); assert key == 3 * x + x; assert P == x * G;",
    ));
    let run = replayed(&program, &[], &[7; 128]);
    let End::Finished(session) = run.end else {
        panic!("{run:?}");
    };
    assert!(session.aborted.iter().all(Option::is_none), "{session:?}");
}

fn rejected<'s>(source: &'s str, session: &Session<Site>, role: usize) -> &'s str {
    match &session.aborted[role] {
        Some(Abort::Rejected(site)) => text(source, site.span),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_thermometer_reading_with_an_old_counter_is_refused_after_a_restart() {
    let source = THERMOMETER
        .replace("let tenths = 215i16;", "state public tenths: i16 = 214;")
        .replace(
            "set sent = number;",
            "set sent = number; set tenths = tenths + 1;",
        );
    let program = program(&source);
    let recorded = std::cell::RefCell::new(BTreeMap::new());
    let network = |session: usize, message: usize, sent: &[u8]| {
        let mut recorded = recorded.borrow_mut();
        recorded.insert((session, message), sent.to_vec());
        match (session, message) {
            (2, _) => recorded[&(0, message)].clone(),
            (3, _) => recorded[&(1, message)].clone(),
            (4, 1) => vec![0; sent.len()],
            _ => sent.to_vec(),
        }
    };
    let ran = sessions(&program, 6, &network);
    let program = &program;
    let of = |role, name| ran.iter().map(move |s| field(program, s, role, name));
    let count = |bytes: &[u8]| u64::from_be_bytes(bytes.try_into().unwrap());
    assert!(of("Sensor", "sent").map(count).eq(1..=6));
    assert!(of("Display", "last").map(count).eq([1, 2, 2, 2, 2, 6]));
    let shown = |bytes: &[u8]| i16::from_be_bytes(*bytes.last_chunk().unwrap());
    assert!(of("Sensor", "tenths").map(shown).eq(215..=220));
    assert!(
        of("Display", "shown")
            .map(shown)
            .eq([215, 216, 216, 216, 216, 220])
    );
    let accepted: Vec<_> = ran.iter().map(|session| session.accepted[1]).collect();
    assert_eq!(accepted, [true, true, false, false, false, true]);
    let old = "assert option::is_some(counter::accept(last, reading.number))";
    for session in &ran[2..4] {
        assert_eq!(rejected(&source, session, 1), old);
    }
    let forged = "assert tag == M.mac(key, packed(reading))";
    assert_eq!(rejected(&source, &ran[4], 1), forged);
}

#[test]
fn a_thermometer_at_its_highest_number_sends_nothing_more() {
    let source = THERMOMETER.replace("sent: u64 = 0", "sent: u64 = 18446744073709551614");
    let program = program(&source);
    let ran = sessions(&program, 2, &honest);
    for session in &ran {
        assert_eq!(field(&program, session, "Sensor", "sent"), [255; 8]);
        assert_eq!(field(&program, session, "Display", "last"), [255; 8]);
    }
    assert_eq!([ran[0].accepted[1], ran[1].accepted[1]], [true, false]);
    assert_eq!(
        rejected(&source, &ran[1], 0),
        "assert option::is_some(next)"
    );
    assert_eq!(ran[1].sent[1..], [None, None]);
}

#[test]
fn a_refused_number_or_amount_leaves_the_window_and_the_quota() {
    let source = "import \"std/option.mb\" as option;
        import \"std/result.mb\" as result;
        import \"std/state/quota.mb\" as quota;
        import \"std/state/window.mb\" as window;
        protocol P {
            role A { let number = 0u64; let amount = 0u8; }
            role Gate { state public seen: window::Window<8> = window::empty(); state public used: u8 = 0; }
            step s { A -> Gate: number; A -> Gate: amount;
                Gate {
                    let moved = window::accept(seen, number);
                    let taken = quota::take(used, amount, 10);
                    set seen = result::unwrap_or(moved, seen);
                    set used = option::unwrap_or(taken, used);
                    assert result::is_ok(moved);
                    assert option::is_some(taken);
                } } }";
    let program = program(source);
    let old = Some("assert result::is_ok(moved)");
    let empty = Some("assert option::is_some(taken)");
    let script = [
        (5u64, 4u8, None),
        (5, 1, old),
        (9, 7, empty),
        (9, 3, None),
        (4, 0, None),
        (1, 0, old),
        (2, 0, None),
        (2, 0, old),
        (100, 255, empty),
        (10, 3, None),
        (17, 1, empty),
        (17, 0, None),
        (9, 0, old),
        (u64::MAX, 0, None),
        (17, 0, old),
        (u64::MAX, 0, old),
        (0, 0, old),
    ];
    let network = |session: usize, message: usize, _: &[u8]| {
        let (number, amount, _) = script[session];
        [number.to_be_bytes().to_vec(), vec![amount]][message].clone()
    };
    let ran = sessions(&program, script.len(), &network);
    let mut used = 0;
    let mut seen = [0; 9].to_vec();
    for (session, (number, amount, refused)) in ran.iter().zip(script) {
        let window = field(&program, session, "Gate", "seen");
        if let Some(refused) = refused {
            assert_eq!(rejected(source, session, 1), refused, "{number}");
            assert_eq!(window, seen, "{number}");
        } else {
            assert!(session.aborted[1].is_none(), "{number}: {session:?}");
            assert_ne!(window, seen, "{number}");
            used += amount;
        }
        seen = window.to_vec();
        assert_eq!(field(&program, session, "Gate", "used"), [used]);
    }
    assert_eq!(used, 10);
}
