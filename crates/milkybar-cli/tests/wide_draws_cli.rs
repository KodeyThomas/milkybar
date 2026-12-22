mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use common::{run_in, temp_path, text};
use milkybar_proto::manifest::sha256_hex;

const SOURCE: &str = "field F = 6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057151
    by { 145295143558111: 3, 108140989558681: 3, 65427463921: 3, 2400573761: 3, 308761441: 3,
         34110701: 3, 7623851: 3, 5746001: 3, 858001: 3 };
field Bool = 3329u256 encoding little_endian;
type Key = distinct F;
struct Quote { price: Int<512>, share: F, count: UInt<1024> }
protocol Wide {
    role A { let odd = random(Bool); public x = random(F); secret s = random(Key); secret k = random(UInt<512>); }
    role B { knows A.x; }
    step s {
        A { let quote = Quote { price: -5, share: 258, count: 7 }; let same = odd - odd + 1; }
        A -> B: quote;
        B { let paid = quote.price * 2; let next = quote.share + x - x; }
        B -> A: paid;
    }
    verify A { assert paid == -10 && same == 1; }
    verify B { assert next == 258 && quote.count == 7; }
    verify { assert A.quote.share == B.quote.share && A.x == B.x; assert A.k == A.k; }
}
";

const DRAWS: &str = "protocol Draws {
    role A { public x = random(F); public n = random(u64); secret y = random(F); }
    step s { A { let on = true; } }
    verify A {
        assert x == 3519488418111963895359863668647634184961676258991464503749738434848179009225008749092874842894485992650709793091364132697748598845748047498485142854600892178;
        assert n == 6849037974305303559;
        assert y == 782082888524604222749546072326525218020141975675031464812832265067927314451622437478349073484742420721060385318513150767171343125385750718256100701543154646;
    }
}
";

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn milkybar(dir: &Path, command: &str) -> Output {
    run_in(dir, &command.split(' ').collect::<Vec<_>>())
}

#[test]
fn c148_a_seeded_run_gives_each_draw_the_next_bytes_that_it_reads() {
    let dir = Workspace(temp_path("wide-draws", "stream"));
    let dir = dir.0.as_path();
    fs::create_dir_all(dir).unwrap();
    let (field, _) = SOURCE.split_once("field Bool").unwrap();
    fs::write(dir.join("draws.mb"), format!("{field}{DRAWS}")).unwrap();
    let out = milkybar(dir, "build draws.mb --unified --out o");
    assert!(out.status.success(), "{}", text(&out));
    let seed = format!("--unified --seed 0x{}", "00".repeat(32));
    for root in ["draws.mb", "o/Draws"] {
        let out = milkybar(dir, &format!("run {root} {seed}"));
        assert!(out.status.success(), "{root}: {}", text(&out));
        let transcript = String::from_utf8(out.stdout).unwrap();
        assert_eq!(transcript, "protocol Draws\n  verify A: PASS\n", "{root}");
    }
}

#[test]
fn a_build_knows_the_length_of_each_field_draw() {
    let dir = Workspace(temp_path("wide-draws", "bundle"));
    let dir = dir.0.as_path();
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("wide.mb"), SOURCE).unwrap();
    let out = milkybar(dir, "check wide.mb --unified --all");
    assert!(out.status.success(), "{}", text(&out));
    let out = milkybar(dir, "build wide.mb --unified --out o");
    assert!(out.status.success(), "{}", text(&out));

    let sent = |byte: u8, last: &str| format!("{}{last}", format!("{byte:02x}").repeat(63));
    let transcript = format!(
        "protocol Wide\n  [s] A -> B send quote: {}{}0102{}07\n  [s] B -> A send paid: {}\n  verify A: PASS\n  verify B: PASS\n  verify: PASS\n",
        sent(0xff, "fb"),
        "00".repeat(64),
        "00".repeat(127),
        sent(0xff, "f6"),
    );
    let seed = format!("--unified --seed 0x{}", "00".repeat(32));
    for root in ["wide.mb", "o/Wide"] {
        let out = milkybar(dir, &format!("run {root} {seed}"));
        assert!(out.status.success(), "{root}: {}", text(&out));
        assert_eq!(String::from_utf8(out.stdout).unwrap(), transcript, "{root}");
    }

    let id = fs::read_to_string(dir.join("o/Wide/current")).unwrap();
    let build = dir.join("o/Wide/builds").join(id.trim_end());
    let read = |name: &str| fs::read_to_string(build.join(name)).unwrap();
    let (manifest, nested) = (read("build.json"), read("Wide.manifest.json"));
    let copy = dir.join("copy");
    fs::create_dir(&copy).unwrap();
    for entry in fs::read_dir(&build).unwrap() {
        let path = entry.unwrap().path();
        fs::copy(&path, copy.join(path.file_name().unwrap())).unwrap();
    }
    let refused = |edits: &[(&str, &str)], reason: &str| {
        let changed = edits.iter().fold(nested.clone(), |text, (from, to)| {
            assert!(text.contains(from), "{from}\n{nested}");
            text.replacen(from, to, 1)
        });
        fs::write(copy.join("Wide.manifest.json"), &changed).unwrap();
        let digest = |text: &str| sha256_hex(text.as_bytes());
        let outer = manifest.replace(&digest(&nested), &digest(&changed));
        fs::write(copy.join("build.json"), outer).unwrap();
        let out = milkybar(dir, "run copy --unified");
        assert!(!out.status.success(), "{edits:?}");
        assert!(out.stdout.is_empty(), "{edits:?}: {}", text(&out));
        assert!(text(&out).contains(reason), "{edits:?}: {}", text(&out));
    };
    for (from, to, reason) in [
        ("\"len\": 82 }", "\"len\": 66 }", "a draw of type `F`"),
        ("\"len\": 82 }", "\"len\": 64 }", "a draw of type `F`"),
        ("\"len\": 82 }", "\"length\": 82 }", "missing field `len`"),
        ("\"len\": 18 }", "\"len\": 2 }", "a draw of type `Bool`"),
        (
            "\"type\": \"Bool\", \"encoding\": \"field-0xd01-le\", \"len\": 18",
            "\"type\": \"Bool\", \"encoding\": \"bool-u8\", \"len\": 1",
            "a draw of type `Bool`",
        ),
        (
            "\"step\": null, \"type\": \"UInt<512>\"",
            "\"step\": null, \"type\": \"UInt<768>\"",
            "a draw of type `UInt<768>`",
        ),
        ("\"rand_len\": 384", "\"rand_len\": 320", "has bad `draws`"),
    ] {
        refused(&[(from, to)], reason);
    }

    let wide_draw = format!(
        "\"encoding\": \"field-0x1{}-be\", \"len\": 82 }}",
        "f".repeat(130)
    );
    let short_draw = format!(
        "\"encoding\": \"field-0x{}-be\", \"len\": 64 }}",
        "f".repeat(96)
    );
    for (edits, entry) in [
        (
            &[
                (&*wide_draw, &*short_draw),
                ("\"rand_len\": 384", "\"rand_len\": 320"),
            ][..],
            "A_setup",
        ),
        (
            &[
                (
                    "\"type\": \"Int<512>\", \"encoding\": \"Int<512>-be\", \"len\": 64",
                    "\"type\": \"Int<768>\", \"encoding\": \"Int<768>-be\", \"len\": 96",
                ),
                ("\"outbox_len\": 64", "\"outbox_len\": 96"),
                ("\"inbox_len\": 64", "\"inbox_len\": 96"),
            ],
            "A_step_s_1",
        ),
        (
            &[("\"takes_state\": true", "\"takes_state\": false")],
            "A_step_s_0",
        ),
        (&[("\"state_len\": ", "\"state_len\": 1")], "A_setup"),
    ] {
        let reason =
            format!("the manifests of `{entry}` disagree on the bytes it takes or returns");
        refused(edits, &reason);
    }
}
