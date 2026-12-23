//! What the code of the legacy generator did with the library and no role of an example does: the
//! functions of the group adapters for scalars, and an inverse as a power behind a check for zero.

#![allow(dead_code)]

use milkybar_lang::value::Value;
use milkybar_lang::{module, preview};
use milkybar_lower::{EntryShape, LoweredSet, Manifest, lower_entries};
use milkybar_symvm::pin::Group;
use milkybar_vm::{Profile, U256};

const SOURCE: &str = r#"import "std/CURVE.mb" as curve;
import "std/mb_ADAPTER.mb" as g;
import "std/mb_wire.mb" as wire;

fn draws(b: [u8; 64]) -> [u8; 32] {
    return g::mbg_scalar_encode(g::mb_scalar_from_wide(b));
}

fn decodes(b: [u8; 32]) -> [u8; 32] {
    let k = g::mb_scalar_decode(wire::mb_bytes32(b));
    assert(k.ok);
    return g::mbg_scalar_encode(k.v);
}

fn adds(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let sum = curve::addmod(g::mbg_scalar_from32(a), g::mbg_scalar_from32(b), g::MBG_Q);
    return g::mbg_scalar_encode(sum);
}

fn subtracts(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let difference = curve::submod(g::mbg_scalar_from32(a), g::mbg_scalar_from32(b), g::MBG_Q);
    return g::mbg_scalar_encode(difference);
}

fn multiplies(k: [u8; 32]) -> [u8; POINT] {
    return g::mbg_encode(g::mbg_mul(g::mbg_scalar_from32(k), curve::BASE));
}

fn inverse(a: u256) -> u256 {
    if a == 0u256 {
        let guard: [u8; 1] = [0u8; 1];
        let past = 1u64;
        return guard[past] as u256;
    }
    return curve::powmod(a, g::MBG_Q - 2u256, g::MBG_Q);
}

fn inverts(b: [u8; 32]) -> [u8; 32] {
    return g::mbg_scalar_encode(inverse(g::mbg_scalar_from32(b)));
}
"#;

pub const GROUPS: [Group; 2] = [Group::Ristretto255, Group::Secp256k1];

/// A call of each function. `inverts` has no result for zero, only a trap.
pub const CALLS: [(&str, &[&[u8]]); 7] = [
    ("draws", &[&[7; 64]]),
    ("decodes", &[&[7; 32]]),
    ("adds", &[&[7; 32], &[9; 32]]),
    ("subtracts", &[&[7; 32], &[9; 32]]),
    ("multiplies", &[&[7; 32]]),
    ("inverts", &[&[7; 32]]),
    ("inverts", &[&[0; 32]]),
];

pub fn lowered(group: Group, profile: &Profile) -> LoweredSet {
    let [curve, adapter, base, point] = match group {
        Group::Ristretto255 => ["ed25519", "ristretto255", "B", "32"],
        Group::Secp256k1 => ["secp256k1", "secp256k1", "G", "33"],
    };
    let source = (SOURCE.replace("CURVE", curve))
        .replace("ADAPTER", adapter)
        .replace("BASE", base)
        .replace("POINT", point);
    let loaded = preview::check("main.mb", |path| match path {
        "main.mb" => Some(source.clone()),
        _ => module::std_file(path),
    });
    let checked = loaded
        .checked
        .unwrap_or_else(|e| panic!("{group:?}: {e:?}"));
    let mut entries: Vec<_> = (CALLS.iter())
        .map(|(name, _)| (*name, EntryShape::default()))
        .collect();
    entries.dedup_by_key(|(name, _)| *name);
    lower_entries(&checked.program, &entries, profile)
        .unwrap_or_else(|e| panic!("{group:?}: {e:?}"))
}

/// The manifest of `function` and the words of a call with `args`.
pub fn call<'a>(set: &'a LoweredSet, function: &str, args: &[&[u8]]) -> (&'a Manifest, Vec<U256>) {
    let manifest = set.entries.iter().find(|m| m.symbol == function);
    let manifest = manifest.expect("an entry");
    let byte = |b: &u8| Value::Int(milkybar_lang::U256::from_u64(u64::from(*b)));
    let values: Vec<_> = (args.iter())
        .map(|arg| Value::Array(arg.iter().map(byte).collect()))
        .collect();
    let words = manifest.encode_args(&values).expect("entry arguments");
    (manifest, words)
}
