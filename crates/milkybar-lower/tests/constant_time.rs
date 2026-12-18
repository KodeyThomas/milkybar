//! The `lib/lang` scalar multiplications (`emul`, `pmul`) and Ristretto255 encoding run in
//! constant time on the VM: for scalars 1, order - 1 and a random one, the whole observed
//! trace (every executed pc and opcode with its gas, every branch direction and memory
//! access) digests to the same value, so gas is equal too.

use milkybar_lang::u256::U256;
use milkybar_lang::value::Value;
use milkybar_lower::lower_program;
use milkybar_vm::{Outcome, Profile, TraceDigest};

/// Lowers the `lib/lang` files `libs` plus `entry_src`, whose `secret_mul(k: u256)`
/// multiplies a fixed point by `k`, and asserts identical traces for every scalar.
fn assert_constant_time(libs: &[&str], entry_src: &str, scalars: &[&str]) {
    let lib = libs.join(" + ");
    let source: String = libs
        .iter()
        .map(|lib| format!("{}/../../lib/lang/{lib}", env!("CARGO_MANIFEST_DIR")))
        .map(|path| std::fs::read_to_string(path).expect("library readable"))
        .chain([entry_src.to_owned()])
        .collect();
    let program = milkybar_lang::compile(&source).expect("library compiles");
    let profile = Profile::researcher(1_000_000_000);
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
        &["ed25519.mb"],
        "fn secret_mul(k: u256) -> u256 { return emul(k, B).x; }",
        &[
            "1",
            "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EC",
            "07B2D1E6A0C35F4A95D8E7C3B1A2F6E9D0C4B8A7F6E5D4C3B2A1F0E9D8C7B6A5",
        ],
    );
}

#[test]
fn secp256k1_pmul_trace_is_independent_of_the_scalar() {
    assert_constant_time(
        &["secp256k1.mb"],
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
        &["ed25519.mb", "ristretto255.mb"],
        "fn secret_mul(k: u256) -> [u8; 32] { return rist_encode(emul(k, B)); }",
        &[
            "1",
            "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EC",
            "07B2D1E6A0C35F4A95D8E7C3B1A2F6E9D0C4B8A7F6E5D4C3B2A1F0E9D8C7B6A5",
        ],
    );
}
