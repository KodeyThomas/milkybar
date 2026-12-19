//! The `lib/lang` scalar multiplications (`emul`, `pmul`, by the generator's table and by the
//! generic window), Ristretto255 encoding and ECDH run in constant time on the VM: for scalars
//! such as 1, order - 1 and a random one, the whole observed trace (every executed pc and
//! opcode with its gas, every branch direction and memory access) digests to the same value,
//! so gas is equal too, on `vm-isa-1` and on `vm-isa-2`, where the field arithmetic is the
//! precompiles.

use milkybar_lang::u256::U256;
use milkybar_lang::value::Value;
use milkybar_lang::{module, stdlib};
use milkybar_lower::lower_program;
use milkybar_vm::{Outcome, Profile, TraceDigest};

/// Lowers the `lib/lang/bundles.txt` bundle `bundle` and `entry_src`, whose `secret_mul(k: u256)`
/// multiplies a fixed point by `k`, and asserts identical traces for every scalar, on
/// `vm-isa-1` (bytecode field arithmetic) and `vm-isa-2` (the field precompiles).
fn assert_constant_time(bundle: &str, entry_src: &str, scalars: &[&str]) {
    for isa in [1, 2] {
        assert_constant_time_on(isa, bundle, entry_src, scalars);
    }
}

fn assert_constant_time_on(isa: u32, bundle: &str, entry_src: &str, scalars: &[&str]) {
    let lib = format!("isa {isa}: {bundle}");
    let line: Vec<String> = stdlib::bundle(bundle)
        .expect("bundle in lib/lang/bundles.txt")
        .into_iter()
        .map(|f| format!("std/{f}"))
        .collect();
    let line: Vec<&str> = line.iter().map(String::as_str).collect();
    let program = milkybar_lang::compile_bundle(&line, "entry.mb", |p| match p {
        "entry.mb" => Some(entry_src.to_string()),
        _ => module::std_file(p),
    })
    .program
    .expect("library compiles");
    let profile = Profile {
        gas_schedule_id: isa,
        ..Profile::researcher(1_000_000_000)
    };
    let lowered = lower_program(&program, "secret_mul", &profile).expect("entry lowers");
    let runs: Vec<_> = scalars
        .iter()
        .map(|hex| {
            let k = U256::parse(hex, 16).expect("hex scalar");
            let args = lowered
                .manifest
                .encode_args(&[Value::Int(k)])
                .expect("args");
            let mut digest = TraceDigest::new();
            let outcome = lowered
                .artifact
                .execute_observed(lowered.entry, &args, &profile, &mut digest)
                .expect("entry runs");
            let Outcome::Success { output, gas_used } = outcome else {
                panic!("{lib}: k = {hex} did not succeed: {outcome:?}");
            };
            (digest.finish(), gas_used, output)
        })
        .collect();
    for (hex, run) in scalars.iter().zip(&runs).skip(1) {
        assert_eq!(run.1, runs[0].1, "{lib}: gas for k = {hex}");
        assert_eq!(run.0, runs[0].0, "{lib}: trace for k = {hex}");
        assert_ne!(run.2, runs[0].2, "{lib}: k = {hex} gave the same point");
    }
}

#[test]
fn ed25519_emul_trace_is_independent_of_the_scalar() {
    assert_constant_time(
        "Curve25519",
        "fn secret_mul(k: u256) -> u256 { return emul(k, B).x; }",
        &[
            "1",
            "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EC",
            "07B2D1E6A0C35F4A95D8E7C3B1A2F6E9D0C4B8A7F6E5D4C3B2A1F0E9D8C7B6A5",
        ],
    );
}

#[test]
fn ed25519_emul_generic_window_trace_is_independent_of_the_scalar() {
    // B scaled to Z = 2: other coordinates than `B`, so `emul` takes the generic window.
    assert_constant_time(
        "Curve25519",
        "fn secret_mul(k: u256) -> u256 {
            return emul(k, b_generic()).x;
        }",
        &[
            "1",
            "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EC",
            "07B2D1E6A0C35F4A95D8E7C3B1A2F6E9D0C4B8A7F6E5D4C3B2A1F0E9D8C7B6A5",
        ],
    );
}

#[test]
fn secp256k1_pmul_generic_window_trace_is_independent_of_the_scalar() {
    // A point other than G, so `pmul` takes the generic window, not `pmul_base`.
    assert_constant_time(
        "secp256k1",
        "fn secret_mul(k: u256) -> u256 { return pmul(k, pmul(2u256, G)).y; }",
        &[
            "1",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140",
            "07B2D1E6A0C35F4A95D8E7C3B1A2F6E9D0C4B8A7F6E5D4C3B2A1F0E9D8C7B6A5",
        ],
    );
}

#[test]
fn secp256k1_pmul_trace_is_independent_of_the_scalar() {
    assert_constant_time(
        "secp256k1",
        "fn secret_mul(k: u256) -> u256 { return pmul(k, G).y; }",
        &[
            "1",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140",
            "07B2D1E6A0C35F4A95D8E7C3B1A2F6E9D0C4B8A7F6E5D4C3B2A1F0E9D8C7B6A5",
        ],
    );
}

#[test]
fn ristretto255_encode_of_a_secret_multiple_is_constant_time() {
    assert_constant_time(
        "Ristretto255",
        "import \"std/ed25519.mb\" as ed;
        import \"std/ristretto255.mb\" as rist;
        fn secret_mul(k: u256) -> [u8; 32] { return rist::rist_encode(ed::emul(k, ed::B)); }",
        &[
            "1",
            "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EC",
            "07B2D1E6A0C35F4A95D8E7C3B1A2F6E9D0C4B8A7F6E5D4C3B2A1F0E9D8C7B6A5",
        ],
    );
}

#[test]
fn secp256k1_ecdh_is_constant_time_in_the_scalar() {
    // The ECDH Wycheproof entry with a fixed public key; scalar 0 is rejected without a
    // different trace.
    assert_constant_time(
        "ECDH",
        r#"
fn secret_mul(k: u256) -> [u8; 32] {
    let pk = b"\x30\x56\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x0a\x03\x42\x00\x04\xd8\x09\x6a\xf8\xa1\x1e\x0b\x80\x03\x7e\x1e\xe6\x82\x46\xb5\xdc\xbb\x0a\xeb\x1c\xf1\x24\x4f\xd7\x67\xdb\x80\xf3\xfa\x27\xda\x2b\x39\x68\x12\xea\x16\x86\xe7\x47\x2e\x96\x92\xea\xf3\xe9\x58\xe5\x0e\x95\x00\xd3\xb4\xc7\x72\x43\xdb\x1f\x2a\xcd\x67\xba\x9c\xc4";
    let mut sk = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    for i in 0..32u64 {
        sk[i] = ((k >> (8u64 * (31u64 - i))) & 0xFFu256) as u8;
    }
    return ecdh_shared(pk, sk).b;
}"#,
        &[
            "1",
            "0",
            "07B2D1E6A0C35F4A95D8E7C3B1A2F6E9D0C4B8A7F6E5D4C3B2A1F0E9D8C7B6A5",
        ],
    );
}
