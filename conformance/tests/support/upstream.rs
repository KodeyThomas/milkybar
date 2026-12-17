//! Adapters for the committed public vector suites and the declared
//! Wycheproof/Ed25519 verification policies.

use std::fs;
use std::path::Path;

use milkybar_conformance::{ConformanceOracle, Curve, SigScheme};
use serde_json::Value;

use super::SuiteReport;
use super::hex;
use super::oracle::ReferenceOracle;

const SECP256K1_N_HEX: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
const SECP256K1_EC_PUBLIC_KEY_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const SECP256K1_CURVE_OID: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x0a];

fn read_vectors(vectors_dir: &Path, relative: &str) -> String {
    let path = vectors_dir.join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

fn parse_nist_hash_rsp(
    oracle: &ReferenceOracle,
    text: &str,
    suite_name: &'static str,
) -> SuiteReport {
    let mut report = SuiteReport::new(suite_name);
    report.files = vec![
        "upstream/nist/SHA3_256ShortMsg.rsp".to_string(),
        "upstream/nist/SHA3_256LongMsg.rsp".to_string(),
    ];
    report.policy = Some("FIPS 202 SHA3-256, byte-oriented CAVP vectors");
    let mut len_bits: Option<usize> = None;
    let mut msg_hex: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("Len = ") {
            len_bits = Some(rest.trim().parse().expect("NIST Len bits"));
            msg_hex = None;
        } else if let Some(rest) = line.strip_prefix("Msg = ") {
            msg_hex = Some(rest.trim().to_ascii_lowercase());
        } else if let Some(rest) = line.strip_prefix("MD = ") {
            let bits = len_bits.take().expect("Len before MD");
            let msg_hex = msg_hex.take().expect("Msg before MD");
            report.vectors += 1;
            let expected = rest.trim().to_ascii_lowercase();
            if !bits.is_multiple_of(8) {
                report.check(false, || format!("Len {bits} is not byte-aligned"));
                continue;
            }
            let msg_bytes = match hex::decode(&msg_hex) {
                Ok(v) => v,
                Err(err) => {
                    report.check(false, || format!("invalid Msg hex: {err}"));
                    continue;
                }
            };
            let byte_len = bits / 8;
            if msg_bytes.len() < byte_len {
                report.check(false, || {
                    format!(
                        "Msg has {} bytes but Len requires {byte_len}",
                        msg_bytes.len()
                    )
                });
                continue;
            }
            let digest = oracle.sha3_256(&msg_bytes[..byte_len]);
            report.check(hex::encode(digest) == expected, || {
                format!(
                    "SHA3-256 Len={bits}: got {} want {expected}",
                    hex::encode(digest)
                )
            });
        }
    }
    report
}

fn parse_nist_shake_rsp(
    oracle: &ReferenceOracle,
    text: &str,
    suite_name: &'static str,
) -> SuiteReport {
    let mut report = SuiteReport::new(suite_name);
    report.files = vec![
        "upstream/nist/SHAKE256ShortMsg.rsp".to_string(),
        "upstream/nist/SHAKE256LongMsg.rsp".to_string(),
        "upstream/nist/SHAKE256VariableOut.rsp".to_string(),
    ];
    report.policy = Some("FIPS 202 SHAKE256, fixed and variable output lengths");
    let mut header_out_bits: Option<usize> = None;
    let mut len_bits: Option<usize> = None;
    let mut msg_hex: Option<String> = None;
    let mut per_test_out_bits: Option<usize> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("[Outputlen = ") {
            let bits = rest
                .trim_end_matches(']')
                .trim()
                .parse::<usize>()
                .expect("Outputlen bits");
            header_out_bits = Some(bits);
        } else if let Some(rest) = line.strip_prefix("Len = ") {
            len_bits = Some(rest.trim().parse().expect("Len bits"));
            msg_hex = None;
        } else if let Some(rest) = line.strip_prefix("Outputlen = ") {
            per_test_out_bits = Some(rest.trim().parse().expect("Outputlen bits"));
        } else if let Some(rest) = line.strip_prefix("Msg = ") {
            msg_hex = Some(rest.trim().to_ascii_lowercase());
        } else if let Some(rest) = line.strip_prefix("Output = ") {
            let out_hex = rest.trim().to_ascii_lowercase();
            let msg_hex = msg_hex.take().expect("Msg before Output");
            let out_bits = per_test_out_bits
                .take()
                .or(header_out_bits)
                .expect("Outputlen before Output");
            report.vectors += 1;
            if !out_bits.is_multiple_of(8) {
                report.check(false, || format!("Outputlen {out_bits} not byte-aligned"));
                continue;
            }
            let expected = match hex::decode(&out_hex) {
                Ok(v) => v,
                Err(err) => {
                    report.check(false, || format!("invalid Output hex: {err}"));
                    continue;
                }
            };
            let out_len = out_bits / 8;
            if expected.len() != out_len {
                report.check(false, || {
                    format!(
                        "Output has {} bytes but Outputlen requires {out_len}",
                        expected.len()
                    )
                });
                continue;
            }
            let msg_bytes = match hex::decode(&msg_hex) {
                Ok(v) => v,
                Err(err) => {
                    report.check(false, || format!("invalid Msg hex: {err}"));
                    continue;
                }
            };
            let byte_len = if let Some(bits) = len_bits.take() {
                if !bits.is_multiple_of(8) {
                    report.check(false, || format!("Len {bits} not byte-aligned"));
                    continue;
                }
                bits / 8
            } else {
                msg_bytes.len()
            };
            if msg_bytes.len() < byte_len {
                report.check(false, || {
                    format!(
                        "Msg has {} bytes but Len requires {byte_len}",
                        msg_bytes.len()
                    )
                });
                continue;
            }
            let got = oracle.shake256(&msg_bytes[..byte_len], out_len);
            report.check(got == expected, || {
                format!(
                    "SHAKE256 Len={} out_len={out_len}: got {} want {}",
                    byte_len * 8,
                    hex::encode(&got),
                    hex::encode(&expected)
                )
            });
        }
    }
    report
}

fn parse_xkcp_keccakf(oracle: &ReferenceOracle, text: &str) -> SuiteReport {
    let mut report = SuiteReport::new("xkcp-keccak-f-1600");
    report.files = vec!["upstream/xkcp/KeccakF-1600-IntermediateValues.txt".to_string()];
    report.policy = Some("Keccak-f[1600] permutation, lane order x + 5y little-endian");
    let mut pairs: Vec<([u8; 200], [u8; 200])> = Vec::new();
    let mut pending_input: Option<[u8; 200]> = None;
    let mut mode: Option<u8> = None;
    let mut buf: Vec<u8> = Vec::with_capacity(200);

    for raw in text.lines() {
        let line = raw.trim();
        if line == "Input of permutation:" {
            mode = Some(1);
            buf.clear();
            continue;
        }
        if line == "State after permutation:" {
            mode = Some(2);
            buf.clear();
            continue;
        }
        let Some(which) = mode else { continue };
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let all_bytes = !tokens.is_empty()
            && tokens
                .iter()
                .all(|tok| tok.len() == 2 && tok.chars().all(|c| c.is_ascii_hexdigit()));
        if !all_bytes {
            continue;
        }
        for token in tokens {
            buf.push(u8::from_str_radix(token, 16).expect("hex byte"));
        }
        if buf.len() == 200 {
            let state: [u8; 200] = buf.as_slice().try_into().expect("200-byte state");
            if which == 1 {
                pending_input = Some(state);
            } else {
                let input = pending_input.take().expect("input before output");
                pairs.push((input, state));
            }
            mode = None;
        } else if buf.len() > 200 {
            panic!("XKCP state exceeds 200 bytes");
        }
    }

    for (input, expected) in pairs {
        report.vectors += 1;
        let mut got = input;
        oracle.keccak_f(&mut got);
        report.check(got == expected, || {
            format!(
                "Keccak-f state mismatch: got {} want {}",
                hex::encode(got),
                hex::encode(expected)
            )
        });
    }
    report
}

fn parse_keccak_kat(oracle: &ReferenceOracle, text: &str) -> SuiteReport {
    let mut report = SuiteReport::new("keccak-team-keccak256-kat");
    report.files = vec!["upstream/keccak/ShortMsgKAT_256.txt".to_string()];
    report.policy = Some("original Keccak-256 padding (suffix 0x01), rate 136 bytes");
    let mut len_bits: Option<usize> = None;
    let mut msg: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("Len = ") {
            len_bits = Some(rest.trim().parse().expect("KAT Len bits"));
            msg = None;
        } else if let Some(rest) = line.strip_prefix("Msg = ") {
            msg = Some(rest.trim().to_ascii_lowercase());
        } else if let Some(rest) = line.strip_prefix("MD = ") {
            let bits = len_bits.take().expect("Len before MD");
            let msg_hex = msg.take().expect("Msg before MD");
            report.vectors += 1;
            if !bits.is_multiple_of(8) {
                report.check(false, || format!("KAT Len {bits} not byte-aligned"));
                continue;
            }
            let msg_bytes = match hex::decode(&msg_hex) {
                Ok(v) => v,
                Err(err) => {
                    report.check(false, || format!("invalid Msg hex: {err}"));
                    continue;
                }
            };
            let byte_len = bits / 8;
            if msg_bytes.len() < byte_len {
                report.check(false, || {
                    format!("KAT Msg shorter than Len: {} < {byte_len}", msg_bytes.len())
                });
                continue;
            }
            let expected = rest.trim().to_ascii_lowercase();
            let got = oracle.keccak_256(&msg_bytes[..byte_len]);
            report.check(hex::encode(got) == expected, || {
                format!(
                    "Keccak-256 Len={bits}: got {} want {expected}",
                    hex::encode(got)
                )
            });
        }
    }
    report
}

fn parse_hash_json(vectors_dir: &Path, relative: &str) -> Value {
    let text = read_vectors(vectors_dir, relative);
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("invalid JSON in {relative}: {err}"))
}

fn check_ecdsa_wycheproof(oracle: &ReferenceOracle, vectors_dir: &Path) -> SuiteReport {
    let mut report = SuiteReport::new("wycheproof-secp256k1-ecdsa-sha256");
    report.files = vec!["upstream/wycheproof/ecdsa_secp256k1_sha256_test.json".to_string()];
    report.policy = Some(
        "strict DER; canonical SEC1 keys; low-S RFC 6979 signing; low-S and high-S verification accepted",
    );
    let root = parse_hash_json(
        vectors_dir,
        "upstream/wycheproof/ecdsa_secp256k1_sha256_test.json",
    );
    let mut acceptable = 0usize;
    for group in root["testGroups"].as_array().expect("groups") {
        let pk_hex = group["publicKey"]["uncompressed"]
            .as_str()
            .expect("uncompressed public key");
        let pk = hex::decode(pk_hex).expect("public key hex");
        for test in group["tests"].as_array().expect("tests") {
            report.vectors += 1;
            let tc_id = test["tcId"].as_u64().unwrap_or(0);
            let msg = hex::decode(test["msg"].as_str().expect("msg")).expect("msg hex");
            let sig = hex::decode(test["sig"].as_str().expect("sig")).expect("sig hex");
            let result = test["result"].as_str().expect("result");
            let expected = match result {
                "valid" => true,
                "invalid" => false,
                "acceptable" => {
                    acceptable += 1;
                    // Policy: strict DER + valid ECDSA (high-S accepted).
                    // No acceptable cases exist in this pinned Wycheproof file.
                    false
                }
                other => panic!("unknown Wycheproof result {other}"),
            };
            let got = oracle.verify(SigScheme::Secp256k1EcdsaSha256, &pk, &msg, &sig);
            report.check(got == expected, || {
                format!(
                    "tcId {tc_id} result={result} expected={expected} got={got} comment={}",
                    test["comment"].as_str().unwrap_or("")
                )
            });
        }
    }
    if acceptable == 0 {
        report.note = Some("valid high-S signatures included; invalid rows rejected".to_string());
    }
    report
}

fn parse_der_tlv<'a>(data: &'a [u8], pos: &mut usize, tag: u8) -> Result<&'a [u8], ()> {
    if data.get(*pos) != Some(&tag) {
        return Err(());
    }
    *pos += 1;
    let first = *data.get(*pos).ok_or(())?;
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return Err(());
        }
        let mut value = 0usize;
        for index in 0..n {
            let byte = *data.get(*pos).ok_or(())?;
            *pos += 1;
            if index == 0 && byte == 0 {
                return Err(());
            }
            value = (value << 8) | usize::from(byte);
        }
        if value < 0x80 {
            return Err(());
        }
        value
    };
    let end = pos.checked_add(len).ok_or(())?;
    if end > data.len() {
        return Err(());
    }
    let value = &data[*pos..end];
    *pos = end;
    Ok(value)
}

/// Strict DER SubjectPublicKeyInfo parser for secp256k1:
/// SEQUENCE { SEQUENCE { id-ecPublicKey, secp256k1 }, BIT STRING (0 unused) }.
fn parse_secp256k1_spki(der: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let outer = parse_der_tlv(der, &mut pos, 0x30).ok()?;
    if pos != der.len() {
        return None;
    }
    let mut inner = 0usize;
    let algorithm = parse_der_tlv(outer, &mut inner, 0x30).ok()?;
    let mut alg_pos = 0usize;
    let ec_oid = parse_der_tlv(algorithm, &mut alg_pos, 0x06).ok()?;
    if ec_oid != SECP256K1_EC_PUBLIC_KEY_OID {
        return None;
    }
    let curve_oid = parse_der_tlv(algorithm, &mut alg_pos, 0x06).ok()?;
    if curve_oid != SECP256K1_CURVE_OID || alg_pos != algorithm.len() {
        return None;
    }
    let bit_string = parse_der_tlv(outer, &mut inner, 0x03).ok()?;
    if inner != outer.len() || bit_string.first() != Some(&0) || bit_string.len() < 2 {
        return None;
    }
    Some(bit_string[1..].to_vec())
}

fn parse_secp256k1_scalar_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(text).ok()?;
    let first = bytes.iter().position(|&b| b != 0)?;
    let significant = &bytes[first..];
    if significant.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - significant.len()..].copy_from_slice(significant);
    Some(out)
}

fn check_ecdh_wycheproof(oracle: &ReferenceOracle, vectors_dir: &Path) -> SuiteReport {
    let mut report = SuiteReport::new("wycheproof-secp256k1-ecdh");
    report.files = vec!["upstream/wycheproof/ecdh_secp256k1_test.json".to_string()];
    report.policy = Some(
        "strict SPKI (id-ecPublicKey + secp256k1); canonical SEC1; compressed flag pair acceptable only",
    );
    let root = parse_hash_json(vectors_dir, "upstream/wycheproof/ecdh_secp256k1_test.json");
    let n_bytes = hex::decode(SECP256K1_N_HEX).expect("n");
    let n_array: [u8; 32] = n_bytes.as_slice().try_into().expect("32-byte n");
    let mut accepted = 0usize;
    let mut rejected = 0usize;

    for group in root["testGroups"].as_array().expect("groups") {
        for test in group["tests"].as_array().expect("tests") {
            report.vectors += 1;
            let tc_id = test["tcId"].as_u64().unwrap_or(0);
            let result = test["result"].as_str().expect("result");
            let flags: Vec<&str> = test["flags"]
                .as_array()
                .expect("flags")
                .iter()
                .map(|v| v.as_str().expect("flag"))
                .collect();
            // Explicit Wycheproof acceptable policy for this suite:
            // accept only a canonical compressed SEC1 point in a strict
            // secp256k1 SPKI; malformed ASN.1 and non-secp256k1/unnamed-curve
            // parameter sets are declared rejections.
            let expect_accept = match result {
                "valid" => true,
                "invalid" => false,
                "acceptable" => {
                    !flags.is_empty()
                        && flags
                            .iter()
                            .all(|f| *f == "CompressedPoint" || *f == "CompressedPublic")
                }
                other => panic!("unknown Wycheproof result {other}"),
            };

            let outcome = (|| -> Option<Vec<u8>> {
                let der = hex::decode(test["public"].as_str()?).ok()?;
                let point_bytes = parse_secp256k1_spki(&der)?;
                let canonical = oracle.point_decode(Curve::Secp256k1, &point_bytes).ok()?;
                if canonical == [0u8] || canonical.len() != 65 {
                    return None;
                }
                let private = parse_secp256k1_scalar_hex(test["private"].as_str()?)?;
                if private == [0u8; 32] || private >= n_array {
                    return None;
                }
                let product = oracle
                    .point_mul(Curve::Secp256k1, &private, &canonical)
                    .ok()?;
                if product.len() != 65 || product[0] != 0x04 {
                    return None;
                }
                Some(product[1..33].to_vec())
            })();
            let expected_shared = hex::decode(test["shared"].as_str().expect("shared")).ok();

            if expect_accept {
                accepted += 1;
                let ok =
                    outcome.is_some() && expected_shared.is_some() && outcome == expected_shared;
                report.check(ok, || {
                    format!(
                        "tcId {tc_id} result={result} flags={} expected accept shared={} got={:?} comment={}",
                        flags.join("|"),
                        test["shared"].as_str().unwrap_or(""),
                        outcome.as_ref().map(hex::encode),
                        test["comment"].as_str().unwrap_or("")
                    )
                });
            } else {
                rejected += 1;
                let ok = outcome.is_none();
                report.check(ok, || {
                    format!(
                        "tcId {tc_id} result={result} flags={} expected reject, got shared={:?} comment={}",
                        flags.join("|"),
                        outcome.as_ref().map(hex::encode),
                        test["comment"].as_str().unwrap_or("")
                    )
                });
            }
        }
    }
    report.note = Some(format!(
        "accepted={accepted}, rejected={rejected} (incl. malformed ASN.1)"
    ));
    report
}

fn check_ed25519_wycheproof(oracle: &ReferenceOracle, vectors_dir: &Path) -> SuiteReport {
    let mut report = SuiteReport::new("wycheproof-ed25519");
    report.files = vec!["upstream/wycheproof/ed25519_test.json".to_string()];
    report.policy = Some("strict canonical encodings, S < L, prime-order non-identity pk and R");
    let root = parse_hash_json(vectors_dir, "upstream/wycheproof/ed25519_test.json");
    let mut acceptable = 0usize;
    for group in root["testGroups"].as_array().expect("groups") {
        let pk = hex::decode(group["publicKey"]["pk"].as_str().expect("pk")).expect("pk hex");
        for test in group["tests"].as_array().expect("tests") {
            report.vectors += 1;
            let tc_id = test["tcId"].as_u64().unwrap_or(0);
            let msg = hex::decode(test["msg"].as_str().expect("msg")).expect("msg hex");
            let sig = hex::decode(test["sig"].as_str().expect("sig")).expect("sig hex");
            let result = test["result"].as_str().expect("result");
            let flags: Vec<&str> = test["flags"]
                .as_array()
                .expect("flags")
                .iter()
                .map(|v| v.as_str().expect("flag"))
                .collect();
            // Explicit strict policy (documented in design/conformance-tiers.md):
            // valid vectors pass; invalid vectors and acceptable small/mixed
            // torsion public-key vectors are rejected.
            let expected = match result {
                "valid" => true,
                "invalid" => false,
                "acceptable" => {
                    acceptable += 1;
                    false
                }
                other => panic!("unknown Wycheproof result {other}"),
            };
            let got = oracle.verify(SigScheme::Ed25519, &pk, &msg, &sig);
            report.check(got == expected, || {
                format!(
                    "tcId {tc_id} result={result} flags={} expected={expected} got={got} comment={}",
                    flags.join("|"),
                    test["comment"].as_str().unwrap_or("")
                )
            });
        }
    }
    report.note = Some(format!(
        "Wycheproof acceptable={acceptable}, all expected rejected under the strict policy"
    ));
    report
}

fn check_bip340(oracle: &ReferenceOracle, vectors_dir: &Path) -> SuiteReport {
    let mut report = SuiteReport::new("bip340-schnorr");
    report.files = vec!["upstream/bip340/test-vectors.csv".to_string()];
    report.policy =
        Some("x-only keys, 64-byte r||s, 32-byte aux randomness, variable-length messages");
    let text = read_vectors(vectors_dir, "upstream/bip340/test-vectors.csv");
    let mut sign_checks = 0usize;
    for (line_no, raw) in text.lines().enumerate() {
        if line_no == 0 || raw.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = raw.split(',').collect();
        assert_eq!(cols.len(), 8, "BIP-340 CSV row {line_no} columns");
        report.vectors += 1;
        let index = cols[0];
        let sk_hex = cols[1];
        let pk_hex = cols[2];
        let aux_hex = cols[3];
        let msg_hex = cols[4];
        let sig_hex = cols[5];
        let expected_verify = cols[6] == "TRUE";
        let comment = cols[7];

        let pk = hex::decode(pk_hex).expect("BIP-340 pk hex");
        let msg = hex::decode(msg_hex).expect("BIP-340 msg hex");
        let sig = hex::decode(sig_hex).expect("BIP-340 sig hex");
        let got = oracle.verify(SigScheme::Secp256k1Bip340, &pk, &msg, &sig);
        report.check(got == expected_verify, || {
            format!(
                "BIP-340 index {index} verify: expected {expected_verify} got {got} comment={comment}"
            )
        });

        if !sk_hex.is_empty() {
            sign_checks += 1;
            let sk = hex::decode(sk_hex).expect("BIP-340 sk hex");
            let aux = hex::decode(aux_hex).expect("BIP-340 aux hex");
            let derived = oracle
                .public_key(SigScheme::Secp256k1Bip340, &sk)
                .expect("BIP-340 public key");
            report.check(derived == pk, || {
                format!(
                    "BIP-340 index {index} pubkey: got {} want {pk_hex}",
                    hex::encode(derived)
                )
            });
            let signed = oracle
                .sign(SigScheme::Secp256k1Bip340, &sk, &msg, Some(&aux))
                .expect("BIP-340 sign");
            report.check(signed == sig, || {
                format!(
                    "BIP-340 index {index} sign: got {} want {sig_hex}",
                    hex::encode(signed)
                )
            });
        }
    }
    report.note = Some(format!(
        "sign+key checks={sign_checks}; verify results are the CSV TRUE/FALSE column"
    ));
    report
}

fn check_rfc8032(oracle: &ReferenceOracle, vectors_dir: &Path) -> SuiteReport {
    let mut report = SuiteReport::new("rfc8032-ed25519-sign-verify");
    report.files = vec!["upstream/rfc8032/ed25519.json".to_string()];
    report.policy = Some("RFC 8032 section 7.1 Ed25519 sign/verify, exact signatures");
    let root = parse_hash_json(vectors_dir, "upstream/rfc8032/ed25519.json");
    for vector in root["vectors"].as_array().expect("vectors") {
        report.vectors += 1;
        let name = vector["name"].as_str().expect("name");
        let seed = hex::decode(vector["secret_key"].as_str().expect("sk")).expect("sk hex");
        let pk = hex::decode(vector["public_key"].as_str().expect("pk")).expect("pk hex");
        let msg = hex::decode(vector["message"].as_str().expect("msg")).expect("msg hex");
        let sig = hex::decode(vector["signature"].as_str().expect("sig")).expect("sig hex");

        let derived = oracle
            .public_key(SigScheme::Ed25519, &seed)
            .expect("Ed25519 public key");
        report.check(derived == pk, || {
            format!("RFC 8032 TEST {name} public key mismatch")
        });
        let signed = oracle
            .sign(SigScheme::Ed25519, &seed, &msg, None)
            .expect("Ed25519 sign");
        report.check(signed == sig, || {
            format!("RFC 8032 TEST {name} signature mismatch")
        });
        let verified = oracle.verify(SigScheme::Ed25519, &pk, &msg, &sig);
        report.check(verified, || format!("RFC 8032 TEST {name} verify failed"));
    }
    report
}

fn check_manifest(vectors_dir: &Path) -> SuiteReport {
    let mut report = SuiteReport::new("vector-manifest-sha256");
    report.files = vec!["MANIFEST.sha256".to_string()];
    report.policy = Some("sha256 pin for every committed upstream and generated vector file");
    let manifest = read_vectors(vectors_dir, "MANIFEST.sha256");
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, ' ');
        let expected = parts.next().unwrap_or("").trim();
        let relative = parts.next().unwrap_or("").trim();
        report.vectors += 1;
        let path = vectors_dir.join(relative);
        let bytes =
            fs::read(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
        use sha2::{Digest, Sha256};
        let got = hex::encode(Sha256::digest(&bytes));
        report.check(got == expected, || {
            format!("{relative}: sha256 got {got} want {expected}")
        });
    }
    report
}

pub fn check_upstream_vectors(vectors_dir: &Path) -> Vec<SuiteReport> {
    let oracle = ReferenceOracle;
    let sha3_short = read_vectors(vectors_dir, "upstream/nist/SHA3_256ShortMsg.rsp");
    let sha3_long = read_vectors(vectors_dir, "upstream/nist/SHA3_256LongMsg.rsp");
    let mut sha3 = parse_nist_hash_rsp(&oracle, &sha3_short, "nist-cavp-sha3-256");
    // Fold the long-message file into the same suite report so the printed
    // suite count is unambiguous.
    let sha3_long_report = parse_nist_hash_rsp(&oracle, &sha3_long, "nist-cavp-sha3-256-long");
    sha3.vectors += sha3_long_report.vectors;
    sha3.checks += sha3_long_report.checks;
    sha3.mismatches += sha3_long_report.mismatches;
    sha3.failures.extend(sha3_long_report.failures);
    sha3.note = Some("NIST CAVP SHA3-256 ShortMsg + LongMsg (byte-oriented)".to_string());

    let shake_short = read_vectors(vectors_dir, "upstream/nist/SHAKE256ShortMsg.rsp");
    let shake_long = read_vectors(vectors_dir, "upstream/nist/SHAKE256LongMsg.rsp");
    let shake_var = read_vectors(vectors_dir, "upstream/nist/SHAKE256VariableOut.rsp");
    let mut shake = parse_nist_shake_rsp(&oracle, &shake_short, "nist-cavp-shake256");
    for (label, text) in [
        ("nist-cavp-shake256-long", shake_long.as_str()),
        ("nist-cavp-shake256-variableout", shake_var.as_str()),
    ] {
        let part = parse_nist_shake_rsp(&oracle, text, label);
        shake.vectors += part.vectors;
        shake.checks += part.checks;
        shake.mismatches += part.mismatches;
        shake.failures.extend(part.failures);
    }
    shake.note = Some(
        "NIST CAVP SHAKE256 ShortMsg + LongMsg + VariableOut (byte-oriented; boundary/multi-block lengths)"
            .to_string(),
    );

    let xkcp = read_vectors(
        vectors_dir,
        "upstream/xkcp/KeccakF-1600-IntermediateValues.txt",
    );
    let keccak_kat = read_vectors(vectors_dir, "upstream/keccak/ShortMsgKAT_256.txt");

    vec![
        check_manifest(vectors_dir),
        parse_xkcp_keccakf(&oracle, &xkcp),
        sha3,
        shake,
        parse_keccak_kat(&oracle, &keccak_kat),
        check_ecdsa_wycheproof(&oracle, vectors_dir),
        check_ecdh_wycheproof(&oracle, vectors_dir),
        check_ed25519_wycheproof(&oracle, vectors_dir),
        check_bip340(&oracle, vectors_dir),
        check_rfc8032(&oracle, vectors_dir),
    ]
}
