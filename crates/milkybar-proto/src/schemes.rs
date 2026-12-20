//! The concrete schemes for the attack engine ([`milkybar_core::attack::Schemes`]):
//! the `lib/lang` modules generated code imports, executed on `vm-isa-2`. WS20 part a
//! decision 5 keeps the schemes in `lib/lang` only, so the engine's concrete values and the VM's
//! come from the same code and bytecode; the VM replay of each attack checks the two agree.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};

use milkybar_core::attack::Schemes;
use milkybar_lang::value::Value;
use milkybar_lang::{U256, ir, stdlib};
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

/// Calls kept by [`LangSchemes`] before evicting the oldest entry (FIFO).
const CACHE: usize = 1 << 14;

type CacheKey = (&'static str, Vec<Vec<u8>>);
type ShapeKey = (&'static str, Vec<u64>);

/// Bounded FIFO cache of scheme call results by function and inputs.
#[derive(Default)]
struct Cache {
    map: HashMap<CacheKey, Option<Vec<u8>>>,
    order: VecDeque<CacheKey>,
}

impl Cache {
    fn get(&self, key: &CacheKey) -> Option<&Option<Vec<u8>>> {
        self.map.get(key)
    }

    fn insert(&mut self, key: CacheKey, value: Option<Vec<u8>>) {
        if let Some(slot) = self.map.get_mut(&key) {
            *slot = value;
            return;
        }
        while self.map.len() >= CACHE {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, value);
    }
}

/// `hmac_sha256`, `hkdf_sha256` and `chacha20_poly1305` from `lib/lang`, lowered on demand onto
/// `vm-isa-2` per `(entry, shape)`. The engine computes the same operation many times (both roles
/// of a run, and the runs that probe it again), so both lowered sets and results are cached.
pub struct LangSchemes {
    program: &'static ir::Program,
    profile: Profile,
    sets: Mutex<HashMap<ShapeKey, Arc<LoweredSet>>>,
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
            profile: Profile {
                gas_schedule_id: 2,
                ..Profile::researcher(1 << 32)
            },
            sets: Mutex::default(),
            cache: Mutex::default(),
        })
    }

    /// Lowered artifact holding `name` with `shape`, cached per `(name, shape_key)`.
    fn sym_set(
        &self,
        name: &'static str,
        shape_key: Vec<u64>,
        shape: EntryShape,
    ) -> Option<Arc<LoweredSet>> {
        let key = (name, shape_key);
        if let Some(set) = self.sets.lock().ok()?.get(&key) {
            return Some(set.clone());
        }
        let set = Arc::new(
            milkybar_lower::lower_entries(self.program, &[(name, shape)], &self.profile).ok()?,
        );
        self.sets.lock().ok()?.insert(key, set.clone());
        Some(set)
    }

    /// `name` on `inputs`, executed on `vm-isa-2` through the cache.
    fn cached(
        &self,
        name: &'static str,
        inputs: &[&[u8]],
        shape: impl FnOnce() -> Option<(Vec<u64>, EntryShape, Vec<Value>)>,
    ) -> Option<Vec<u8>> {
        let key = (name, inputs.iter().map(|i| i.to_vec()).collect());
        if let Some(hit) = self.cache.lock().ok()?.get(&key) {
            return hit.clone();
        }
        let (shape_key, entry_shape, args) = shape()?;
        let set = self.sym_set(name, shape_key, entry_shape)?;
        let out = execute_bytes(&set, name, &args, &self.profile);
        self.remember(key, out.clone());
        out
    }

    fn remember(&self, key: CacheKey, out: Option<Vec<u8>>) {
        if let Ok(mut cache) = self.cache.lock() {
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
        execute_bytes(&set, name, &args, &self.profile)
    }
}

/// Execute entry `name` of `set` on `args` and return its byte string, byte array, or `bool`
/// (as one byte).
fn execute_bytes(
    set: &LoweredSet,
    name: &str,
    args: &[Value],
    profile: &Profile,
) -> Option<Vec<u8>> {
    let manifest = set.entries.iter().find(|m| m.symbol == name)?;
    let words = manifest.encode_args(args).ok()?;
    let out = (set.artifact)
        .execute(manifest.function_index, &words, profile)
        .ok()?;
    let Outcome::Success { output, .. } = out else {
        return None;
    };
    bytes_of(manifest.decode_result(&output).ok()?)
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
        execute_bytes(&self.set, name, &args, &self.profile)
    }
}

impl Schemes for LangSchemes {
    fn hmac(&self, key: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
        self.cached("s_hmac", &[key, msg], || {
            let kw = key.len().div_ceil(32) as u64;
            let mw = msg.len().div_ceil(32) as u64;
            let shape = EntryShape::new()
                .with_bytes_arg("key", kw)
                .with_bytes_arg("msg", mw);
            Some((vec![kw, mw], shape, vec![bytes(key), bytes(msg)]))
        })
    }

    fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>> {
        let l = (len as u64).to_le_bytes();
        self.cached("s_expand", &[prk, info, &l], || {
            if len > 8160 {
                return None;
            }
            let pw = prk.len().div_ceil(32) as u64;
            let iw = info.len().div_ceil(32) as u64;
            let rw = len.div_ceil(32) as u64;
            let shape = EntryShape::new()
                .with_bytes_arg("prk", pw)
                .with_bytes_arg("info", iw)
                .with_bytes_result(rw);
            let l = Value::Int(U256::from_u64(len as u64));
            Some((vec![pw, iw, rw], shape, vec![bytes(prk), bytes(info), l]))
        })
    }

    fn seal(&self, key: &[u8], nonce: &[u8], ad: &[u8], m: &[u8]) -> Option<Vec<u8>> {
        self.cached("s_seal", &[key, nonce, ad, m], || {
            let aw = ad.len().div_ceil(32) as u64;
            let mw = m.len().div_ceil(32) as u64;
            let rw = m.len().checked_add(16)?.div_ceil(32) as u64;
            let shape = EntryShape::new()
                .with_bytes_arg("ad", aw)
                .with_bytes_arg("m", mw)
                .with_bytes_result(rw);
            let args = vec![array(key, 32)?, array(nonce, 12)?, bytes(ad), bytes(m)];
            Some((vec![aw, mw, rw], shape, args))
        })
    }

    fn open(&self, key: &[u8], nonce: &[u8], ad: &[u8], c: &[u8]) -> Option<Vec<u8>> {
        self.cached("s_open", &[key, nonce, ad, c], || {
            let aw = ad.len().div_ceil(32) as u64;
            let cw = c.len().div_ceil(32) as u64;
            let rw = c.len().saturating_sub(16).div_ceil(32) as u64;
            let shape = EntryShape::new()
                .with_bytes_arg("ad", aw)
                .with_bytes_arg("c", cw)
                .with_bytes_result(rw);
            let args = vec![array(key, 32)?, array(nonce, 12)?, bytes(ad), bytes(c)];
            Some((vec![aw, cw, rw], shape, args))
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
