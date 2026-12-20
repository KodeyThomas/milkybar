//! The concrete schemes for the attack engine ([`milkybar_core::attack::Schemes`]):
//! the `lib/lang` modules generated code imports, run on the reference interpreter. WS20 part a
//! decision 5 keeps the schemes in `lib/lang` only, so the engine's concrete values and the VM's
//! come from the same code; the VM replay of each attack checks the two agree.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use milkybar_core::attack::Schemes;
use milkybar_lang::value::Value;
use milkybar_lang::{InterpOptions, U256, ir, stdlib};
use milkybar_lower::{EntryShape, LoweredSet};
use milkybar_vm::{Outcome, Profile};

const SOURCE: &str = r#"import "std/hmac_sha256.mb" as hmac;
import "std/hkdf_sha256.mb" as hkdf;
import "std/chacha20_poly1305.mb" as aead;

fn s_hmac(key: bytes, msg: bytes) -> [u8; 32] { return hmac::mac(key, msg); }
fn s_expand(prk: bytes, info: bytes, l: u64) -> bytes { return hkdf::expand(prk, info, l); }
fn s_seal(key: [u8; 32], nonce: [u8; 12], ad: bytes, m: bytes) -> bytes { return aead::enc(key, nonce, ad, m); }
fn s_open(key: [u8; 32], nonce: [u8; 12], ad: bytes, c: bytes) -> bytes { return aead::dec(key, nonce, ad, c); }
"#;

/// Calls kept by [`LangSchemes`] before its cache starts over.
const CACHE: usize = 1 << 14;

/// Results by function and inputs.
type Cache = HashMap<(&'static str, Vec<Vec<u8>>), Option<Vec<u8>>>;

/// `hmac_sha256`, `hkdf_sha256` and `chacha20_poly1305` from `lib/lang`. The engine computes
/// the same operation many times (both roles of a run, and the runs that probe it again), so
/// results are cached by their inputs.
pub struct LangSchemes {
    program: &'static ir::Program,
    cache: Mutex<Cache>,
}

impl std::fmt::Debug for LangSchemes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LangSchemes(lib/lang)")
    }
}

impl LangSchemes {
    /// The modules, compiled once per process.
    pub fn new() -> Result<LangSchemes, String> {
        static PROGRAM: OnceLock<Result<ir::Program, String>> = OnceLock::new();
        let program = PROGRAM
            .get_or_init(|| milkybar_lang::compile(SOURCE).map_err(|d| d[0].message.clone()))
            .as_ref()
            .map_err(Clone::clone)?;
        Ok(LangSchemes {
            program,
            cache: Mutex::default(),
        })
    }

    /// `name` on `inputs`, through the cache; `args` are the same inputs as interpreter values.
    fn cached(
        &self,
        name: &'static str,
        inputs: &[&[u8]],
        args: impl FnOnce() -> Option<Vec<Value>>,
    ) -> Option<Vec<u8>> {
        let key = (name, inputs.iter().map(|i| i.to_vec()).collect());
        if let Some(hit) = self.cache.lock().ok()?.get(&key) {
            return hit.clone();
        }
        let out = run(self.program, name, args()?);
        self.remember(key, out.clone());
        out
    }

    fn remember(&self, key: (&'static str, Vec<Vec<u8>>), out: Option<Vec<u8>>) {
        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= CACHE {
                cache.clear();
            }
            cache.insert(key, out);
        }
    }
}

/// A signature scheme's adapter (`lib/lang/mbs_<scheme>.mb` on its `Sig-<scheme>` bundle line,
/// tests stripped: the files generated code carries) on `vm-isa-2`. The engine's signatures
/// come from the VM: the interpreter takes about a second for each, and the replay runs the
/// same bytecode. An entry's `bytes` argument has a fixed word count, so the entries are lowered
/// once for each message length in words, as the engine first needs it.
struct SigVm {
    scheme: &'static str,
    program: ir::Program,
    profile: Profile,
    sets: Mutex<HashMap<u64, Arc<LoweredSet>>>,
}

impl SigVm {
    fn of(scheme: &str) -> Option<&'static SigVm> {
        static ED25519: OnceLock<Option<SigVm>> = OnceLock::new();
        static BIP340: OnceLock<Option<SigVm>> = OnceLock::new();
        let (slot, scheme) = match scheme {
            "ed25519" => (&ED25519, "ed25519"),
            "bip340" => (&BIP340, "bip340"),
            _ => return None,
        };
        slot.get_or_init(|| {
            // A library that imports (WS17 M7) pastes in after its imports, with them blanked.
            let files = stdlib::import_closure(&stdlib::bundle(&format!("Sig-{scheme}"))?);
            let src: String = (files.iter())
                .filter_map(|f| {
                    stdlib::file(f).map(|t| stdlib::unimported(&stdlib::strip_tests(t)))
                })
                .collect::<Vec<_>>()
                .join("\n");
            Some(SigVm {
                scheme,
                program: milkybar_lang::compile(&src).ok()?,
                profile: Profile {
                    gas_schedule_id: 2,
                    ..Profile::researcher(1 << 32)
                },
                sets: Mutex::default(),
            })
        })
        .as_ref()
    }

    /// The entries `pk`, `sign` and `verify` for a message of `words` words.
    fn set(&self, words: u64) -> Option<Arc<LoweredSet>> {
        if let Some(set) = self.sets.lock().ok()?.get(&words) {
            return Some(set.clone());
        }
        let msg = EntryShape::new().with_bytes_arg("msg", words);
        let names = ["pk", "sign", "verify"].map(|op| format!("mbs_{}_{op}", self.scheme));
        let entries = [
            (names[0].as_str(), EntryShape::new()),
            (names[1].as_str(), msg.clone()),
            (names[2].as_str(), msg),
        ];
        let set =
            Arc::new(milkybar_lower::lower_entries(&self.program, &entries, &self.profile).ok()?);
        self.sets.lock().ok()?.insert(words, set.clone());
        Some(set)
    }

    /// Entry `name` on `args`, with a message of `words` words: its byte-array result, or a
    /// `bool` as one byte.
    fn call(&self, name: &str, args: Vec<Value>, words: u64) -> Option<Vec<u8>> {
        let set = self.set(words)?;
        let manifest = set.entries.iter().find(|m| m.symbol == name)?;
        let words = manifest.encode_args(&args).ok()?;
        let out = (set.artifact)
            .execute(manifest.function_index, &words, &self.profile)
            .ok()?;
        let Outcome::Success { output, .. } = out else {
            return None;
        };
        bytes_of(manifest.decode_result(&output).ok()?)
    }
}

/// `name(args)` on the reference interpreter: its byte string, byte array or `bool` (one byte).
fn run(program: &ir::Program, name: &str, args: Vec<Value>) -> Option<Vec<u8>> {
    let opts = InterpOptions {
        fuel: u64::MAX / 2,
        mem_bytes: 1 << 32,
        ..InterpOptions::default()
    };
    bytes_of(milkybar_lang::call_function(program, name, args, &opts).ok()?)
}

/// A result's bytes: a byte string, a byte array, or a `bool` as one byte.
fn bytes_of(v: Value) -> Option<Vec<u8>> {
    match v {
        Value::Bytes(b) => Some(b),
        Value::Bool(b) => Some(vec![u8::from(b)]),
        Value::Array(items) => items
            .into_iter()
            .map(|v| match v {
                Value::Int(x) => x.to_u64().and_then(|n| u8::try_from(n).ok()),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

fn array(b: &[u8], n: usize) -> Option<Value> {
    (b.len() == n).then(|| {
        Value::Array(
            b.iter()
                .map(|&x| Value::Int(U256::from_u64(x.into())))
                .collect(),
        )
    })
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

impl LangSchemes {
    /// DHKEM's `op` on the VM, through the cache: `key` and `decaps` answer empty when the
    /// scheme refuses (an all-zero Diffie-Hellman output).
    fn kem(&self, op: &str, args: &[&[u8]]) -> Option<Vec<u8>> {
        let name = match op {
            "pk" => "k_pk",
            "encaps" => "k_encaps",
            "key" => "k_key",
            "decaps" => "k_decaps",
            _ => return None,
        };
        let key = (name, args.iter().map(|a| a.to_vec()).collect());
        if let Some(hit) = self.cache.lock().ok()?.get(&key) {
            return hit.clone();
        }
        let values = args
            .iter()
            .map(|a| array(a, 32))
            .collect::<Option<Vec<_>>>()?;
        let out = KemVm::get()?.call(name, values).map(|o| match op {
            "key" | "decaps" if o.first() == Some(&1) => o[1..].to_vec(),
            "key" | "decaps" => Vec::new(),
            _ => o,
        });
        self.remember(key, out.clone());
        out
    }
}

/// `std/dhkem_x25519_hkdf_sha256.mb` behind entries of byte arrays, lowered once on `vm-isa-2`
/// (an X25519 ladder is about 5 * 10^5 gas there, and 1.3 * 10^8 bytes of interpreter memory at
/// isa 1). `key` and `decaps` put the module's `ok` in byte 0.
struct KemVm {
    set: LoweredSet,
    profile: Profile,
}

const KEM_SOURCE: &str = r#"import "std/dhkem_x25519_hkdf_sha256.mb" as q;

fn k_pk(sk: [u8; 32]) -> [u8; 32] { return q::pk(sk); }
fn k_encaps(pk: [u8; 32], r: [u8; 32]) -> [u8; 32] { return q::encaps(pk, r); }
fn k_out(s: q::Shared) -> [u8; 33] {
    let mut o: [u8; 33] = [0u8; 33];
    o[0] = select(s.ok, 1u8, 0u8);
    for i in 0..32u64 { o[i + 1u64] = s.k[i]; }
    return o;
}
fn k_key(pk: [u8; 32], r: [u8; 32]) -> [u8; 33] { return k_out(q::key(pk, r)); }
fn k_decaps(sk: [u8; 32], c: [u8; 32]) -> [u8; 33] { return k_out(q::decaps(sk, c)); }
"#;

impl KemVm {
    fn get() -> Option<&'static KemVm> {
        static KEM: OnceLock<Option<KemVm>> = OnceLock::new();
        KEM.get_or_init(|| {
            let program = milkybar_lang::compile(KEM_SOURCE).ok()?;
            let profile = Profile {
                gas_schedule_id: 2,
                ..Profile::researcher(1 << 32)
            };
            let entries = ["k_pk", "k_encaps", "k_key", "k_decaps"].map(|n| (n, EntryShape::new()));
            let set = milkybar_lower::lower_entries(&program, &entries, &profile).ok()?;
            Some(KemVm { set, profile })
        })
        .as_ref()
    }

    fn call(&self, name: &str, args: Vec<Value>) -> Option<Vec<u8>> {
        let manifest = self.set.entries.iter().find(|m| m.symbol == name)?;
        let words = manifest.encode_args(&args).ok()?;
        let out = (self.set.artifact)
            .execute(manifest.function_index, &words, &self.profile)
            .ok()?;
        let Outcome::Success { output, .. } = out else {
            return None;
        };
        bytes_of(manifest.decode_result(&output).ok()?)
    }
}

impl Schemes for LangSchemes {
    fn hmac(&self, key: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
        self.cached("s_hmac", &[key, msg], || Some(vec![bytes(key), bytes(msg)]))
    }

    fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>> {
        let l = (len as u64).to_le_bytes();
        self.cached("s_expand", &[prk, info, &l], || {
            let l = Value::Int(U256::from_u64(len as u64));
            Some(vec![bytes(prk), bytes(info), l])
        })
    }

    fn seal(&self, key: &[u8], nonce: &[u8], ad: &[u8], m: &[u8]) -> Option<Vec<u8>> {
        self.cached("s_seal", &[key, nonce, ad, m], || {
            Some(vec![
                array(key, 32)?,
                array(nonce, 12)?,
                bytes(ad),
                bytes(m),
            ])
        })
    }

    fn open(&self, key: &[u8], nonce: &[u8], ad: &[u8], c: &[u8]) -> Option<Vec<u8>> {
        self.cached("s_open", &[key, nonce, ad, c], || {
            Some(vec![
                array(key, 32)?,
                array(nonce, 12)?,
                bytes(ad),
                bytes(c),
            ])
        })
    }

    fn asym(&self, scheme: &str, op: &str, args: &[&[u8]]) -> Option<Vec<u8>> {
        if scheme == "dhkem_x25519_hkdf_sha256" {
            return self.kem(op, args);
        }
        let vm = SigVm::of(scheme)?;
        let name = match (scheme, op) {
            ("ed25519", "pk") => "mbs_ed25519_pk",
            ("ed25519", "sign") => "mbs_ed25519_sign",
            ("ed25519", "verify") => "mbs_ed25519_verify",
            ("bip340", "pk") => "mbs_bip340_pk",
            ("bip340", "sign") => "mbs_bip340_sign",
            ("bip340", "verify") => "mbs_bip340_verify",
            _ => return None,
        };
        let key = (name, args.iter().map(|a| a.to_vec()).collect());
        if let Some(hit) = self.cache.lock().ok()?.get(&key) {
            return hit.clone();
        }
        let values = match args {
            [sk] => vec![array(sk, 32)?],
            [sk, msg] => vec![array(sk, 32)?, bytes(msg)],
            [pk, msg, sig] => vec![array(pk, 32)?, bytes(msg), array(sig, 64)?],
            _ => return None,
        };
        let words = args.get(1).map_or(0, |m| m.len().div_ceil(32) as u64);
        let out = vm.call(name, values, words);
        self.remember(key, out.clone());
        out
    }
}
