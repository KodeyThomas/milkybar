use milkybar_cert::digest::{
    hex_of_digest, parse_hex32, sha256_bytes, sha256_hex, source_bundle_digest,
};
use milkybar_cert::error::ErrorCode;
use milkybar_cert::json::{
    Value, parse_canonical_bytes, parse_strict_canonical, to_canonical_bytes, to_canonical_string,
};
use milkybar_cert::model::{legacy_v1_canonical_bytes, legacy_v1_sha256};

#[test]
fn writer_sorts_keys_and_escapes_minimally() {
    let value = Value::object([
        ("b", Value::string("line\nquote\"slash\\")),
        ("a", Value::array([Value::bool(true), Value::Null])),
    ]);
    assert_eq!(
        to_canonical_string(&value),
        r#"{"a":[true,null],"b":"line\u000aquote\"slash\\"}"#
    );
}

#[test]
fn parser_accepts_canonical_and_rejects_duplicates_order_whitespace() {
    let ok = parse_strict_canonical(br#"{"a":[true,"x"],"b":"y"}"#).unwrap();
    assert!(ok.as_object().is_some());

    let dup = parse_canonical_bytes(br#"{"a":true,"a":false}"#).unwrap_err();
    assert_eq!(dup.code, ErrorCode::JsonDup);
    let order = parse_canonical_bytes(br#"{"b":true,"a":false}"#).unwrap_err();
    assert_eq!(order.code, ErrorCode::JsonOrder);
    let ws = parse_canonical_bytes(br#"{"a": true}"#).unwrap_err();
    assert_eq!(ws.code, ErrorCode::JsonWs);
    let trailing = parse_canonical_bytes(br#"{"a":true} "#).unwrap_err();
    assert_eq!(trailing.code, ErrorCode::JsonWs);
    let trailing_byte = parse_canonical_bytes(br#"{"a":true}x"#).unwrap_err();
    assert_eq!(trailing_byte.code, ErrorCode::Json);
}

#[test]
fn parser_rejects_bom_utf8_and_sloppy_escapes() {
    let bom = parse_canonical_bytes(b"\xEF\xBB\xBF{}").unwrap_err();
    assert_eq!(bom.code, ErrorCode::Utf8);
    let invalid = parse_canonical_bytes(&[0x7b, 0xff, 0x7d]).unwrap_err();
    assert_eq!(invalid.code, ErrorCode::Utf8);
    let slash = parse_canonical_bytes(br#"{"a":"\/"}"#).unwrap_err();
    assert_eq!(slash.code, ErrorCode::Json);
    let short = parse_canonical_bytes(br#"{"a":"\n"}"#).unwrap_err();
    assert_eq!(short.code, ErrorCode::Json);
    let upper = parse_canonical_bytes(br#"{"a":"\u000A"}"#).unwrap_err();
    assert_eq!(upper.code, ErrorCode::Json);
    let non_control = parse_canonical_bytes(br#"{"a":"\u0020"}"#).unwrap_err();
    assert_eq!(non_control.code, ErrorCode::Json);
    let control = parse_strict_canonical(br#"{"a":"\u001f"}"#).unwrap();
    assert_eq!(
        control.as_object().unwrap()["a"].as_str().unwrap(),
        "\u{1f}"
    );
}

#[test]
fn parser_enforces_size_depth_array_and_string_limits() {
    let deep = format!("{}0{}", "[".repeat(33), "]".repeat(33));
    let err = parse_canonical_bytes(deep.as_bytes()).unwrap_err();
    assert_eq!(err.code, ErrorCode::Size);
    let mut array = String::from("[");
    for i in 0..4097 {
        if i > 0 {
            array.push(',');
        }
        array.push('0');
    }
    array.push(']');
    let err = parse_canonical_bytes(array.as_bytes()).unwrap_err();
    assert_eq!(err.code, ErrorCode::Size);
    let big_string = format!("\"{}\"", "a".repeat(8193));
    let err = parse_canonical_bytes(big_string.as_bytes()).unwrap_err();
    assert_eq!(err.code, ErrorCode::Size);
    let big_file = vec![b' '; 1024 * 1024 + 1];
    let err = parse_canonical_bytes(&big_file).unwrap_err();
    assert_eq!(err.code, ErrorCode::Size);
}

#[test]
fn digest_vectors_match_plan() {
    let empty = sha256_bytes(b"");
    assert_eq!(
        hex_of_digest(&empty),
        "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let bundle = source_bundle_digest(&[("a.mb".to_string(), empty)]);
    assert_eq!(
        hex_of_digest(&bundle),
        "0x5d2d268ac2c0e43e14f07f1f3d199446de614a3a5c45a86a0a7b7ab2c1b5f920"
    );
    assert_eq!(
        sha256_hex(b"goal secrecy Initiator.n;"),
        "0xe098f897c84c6d400c84c4f5a57c5e5f3ba74a47b04c38e96bc107b04ce08589"
    );
    assert_eq!(
        legacy_v1_sha256(),
        "0xafd0276a95549733bd1d9c10a2b1c80d89f17035d77e9a9523c71f76d8147fe9"
    );
    assert!(
        parse_hex32("0xE2F2AE0A6ABC4E71A884A961C500515F58E30B6AA582DD8DB6A65945E08D2D76").is_none()
    );
    assert!(
        parse_hex32("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76").is_none()
    );
}

#[test]
fn model_declaration_canonical_bytes_match_committed_file() {
    let committed = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models/legacy-v1.json"),
    )
    .unwrap();
    assert_eq!(committed, legacy_v1_canonical_bytes());
}

#[test]
fn writer_round_trips_canonical_bytes() {
    let cert = {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../certs/paired_echo.cert.json"),
        )
        .unwrap();
        parse_strict_canonical(&bytes).unwrap()
    };
    let first = to_canonical_bytes(&cert);
    let second = to_canonical_bytes(&cert);
    assert_eq!(first, second);
    assert_eq!(parse_strict_canonical(&first).unwrap(), cert);
}
