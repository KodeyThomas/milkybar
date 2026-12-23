use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex};

use milkybar_core::attack::Schemes;
use milkybar_lang::value::Value;
use milkybar_lang::{U256, ir, module, preview};
use milkybar_lower::{EntryShape, LoweredSet, ceil_words};
use milkybar_vm::{Outcome, Profile};

const SOURCE: &str = r#"import "std/hmac_sha256.mb" as hmac;
import "std/hkdf_sha256.mb" as hkdf;
import "std/chacha20_poly1305.mb" as aead;

fn s_hmac(key: bytes, msg: bytes) -> [u8; 32] { return hmac::mac(key, msg); }
fn s_expand(prk: bytes, info: bytes, l: u64) -> bytes { return hkdf::expand(prk, info, l); }
fn s_seal(key: [u8; 32], nonce: [u8; 12], ad: bytes, m: bytes) -> bytes { return aead::enc(key, nonce, ad, m); }
fn s_open(key: [u8; 32], nonce: [u8; 12], ad: bytes, c: bytes) -> bytes { return aead::dec(key, nonce, ad, c); }
"#;

const KEM: &str = "dhkem_x25519_hkdf_sha256";

pub(crate) fn compile_wrapper(name: &str, source: &str) -> Result<ir::Program, String> {
    let loaded = preview::check(name, |path| {
        if path == name {
            Some(source.to_string())
        } else {
            module::std_file(path)
        }
    });
    let program = loaded.checked.map(|checked| checked.program);
    program.map_err(|errors| {
        let errors: Vec<_> = (errors.iter())
            .map(|e| format!("{}: {}", loaded.sources.locate(e.span), e.message))
            .collect();
        invalid(name, &errors.join("; "))
    })
}

fn invalid(name: &str, why: &str) -> String {
    format!("the embedded `{name}` wrapper is invalid: {why}")
}

fn sig_source(scheme: &str) -> String {
    format!(
        "import \"std/mbs_{scheme}.mb\" as s;\n\
         fn mbs_{scheme}_pk(sk: secret [u8; 32]) -> [u8; 32] {{ return s::mbs_{scheme}_pk(sk); }}\n\
         fn mbs_{scheme}_sign(sk: secret [u8; 32], msg: bytes) -> [u8; 64] {{ return s::mbs_{scheme}_sign(sk, msg); }}\n\
         fn mbs_{scheme}_verify(pk: [u8; 32], msg: bytes, sig: [u8; 64]) -> bool {{ return s::mbs_{scheme}_verify(pk, msg, sig); }}\n"
    )
}

const CACHE: usize = 1 << 14;

type CacheKey = (&'static str, Vec<Vec<u8>>);
type ShapeKey = (&'static str, Vec<u64>);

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
    pub fn new() -> Result<Self, String> {
        static PROGRAM: LazyLock<Result<ir::Program, String>> =
            LazyLock::new(|| compile_wrapper("symmetric", SOURCE));
        let program = PROGRAM.as_ref().map_err(Clone::clone)?;
        Ok(Self {
            program,
            profile: Profile {
                gas_schedule_id: 2,
                ..Profile::researcher(1 << 32)
            },
            sets: Mutex::default(),
            cache: Mutex::default(),
        })
    }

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

struct SigVm {
    scheme: &'static str,
    program: ir::Program,
    profile: Profile,
    sets: Mutex<HashMap<u64, Arc<LoweredSet>>>,
}

impl SigVm {
    fn of(scheme: &str) -> Option<&'static Self> {
        static ED25519: LazyLock<SigVm> = LazyLock::new(|| SigVm::new("ed25519"));
        static BIP340: LazyLock<SigVm> = LazyLock::new(|| SigVm::new("bip340"));
        match scheme {
            "ed25519" => Some(&*ED25519),
            "bip340" => Some(&*BIP340),
            _ => None,
        }
    }

    fn new(scheme: &'static str) -> Self {
        Self {
            scheme,
            program: compile_wrapper(scheme, &sig_source(scheme)).unwrap_or_else(|e| panic!("{e}")),
            profile: Profile {
                gas_schedule_id: 2,
                ..Profile::researcher(1 << 32)
            },
            sets: Mutex::default(),
        }
    }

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

    fn call(&self, name: &str, args: Vec<Value>, words: u64) -> Option<Vec<u8>> {
        let set = self.set(words)?;
        execute_bytes(&set, name, &args, &self.profile)
    }
}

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
        let out = KEM_VM.call(name, values).map(|o| match op {
            "key" | "decaps" if o.first() == Some(&1) => o[1..].to_vec(),
            "key" | "decaps" => Vec::new(),
            _ => o,
        });
        self.remember(key, out.clone());
        out
    }
}

struct KemVm {
    set: LoweredSet,
    profile: Profile,
}

static KEM_VM: LazyLock<KemVm> = LazyLock::new(KemVm::new);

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
    fn new() -> Self {
        let program = compile_wrapper(KEM, KEM_SOURCE).unwrap_or_else(|e| panic!("{e}"));
        let profile = Profile {
            gas_schedule_id: 2,
            ..Profile::researcher(1 << 32)
        };
        let entries = ["k_pk", "k_encaps", "k_key", "k_decaps"].map(|n| (n, EntryShape::new()));
        let set = milkybar_lower::lower_entries(&program, &entries, &profile)
            .unwrap_or_else(|errors| panic!("{}", invalid(KEM, &errors[0].kind.to_string())));
        Self { set, profile }
    }

    fn call(&self, name: &str, args: Vec<Value>) -> Option<Vec<u8>> {
        execute_bytes(&self.set, name, &args, &self.profile)
    }
}

impl Schemes for LangSchemes {
    fn hmac(&self, key: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
        self.cached("s_hmac", &[key, msg], || {
            let kw = ceil_words(key.len() as u64);
            let mw = ceil_words(msg.len() as u64);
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
            let pw = ceil_words(prk.len() as u64);
            let iw = ceil_words(info.len() as u64);
            let rw = ceil_words(len as u64);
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
            let aw = ceil_words(ad.len() as u64);
            let mw = ceil_words(m.len() as u64);
            let rw = ceil_words(m.len().checked_add(16)? as u64);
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
            let aw = ceil_words(ad.len() as u64);
            let cw = ceil_words(c.len() as u64);
            let rw = ceil_words(c.len().saturating_sub(16) as u64);
            let shape = EntryShape::new()
                .with_bytes_arg("ad", aw)
                .with_bytes_arg("c", cw)
                .with_bytes_result(rw);
            let args = vec![array(key, 32)?, array(nonce, 12)?, bytes(ad), bytes(c)];
            Some((vec![aw, cw, rw], shape, args))
        })
    }

    fn asym(&self, scheme: &str, op: &str, args: &[&[u8]]) -> Option<Vec<u8>> {
        if scheme == KEM {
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
        let words = args.get(1).map_or(0, |m| ceil_words(m.len() as u64));
        let out = vm.call(name, values, words);
        self.remember(key, out.clone());
        out
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn without_spans(program: &ir::Program) -> String {
        let text = milkybar_lang::pretty_program(program);
        let mut parts = text.split(" /* @");
        let first = parts.next().unwrap_or_default().to_string();
        parts.fold(first, |text, part| {
            text + part.split_once(" */").expect("a span ends").1
        })
    }

    /// The program of the legacy frontend and the same program of the unified one.
    pub(crate) fn read_by_both(name: &str, source: &str) -> [ir::Program; 2] {
        let programs = [
            milkybar_lang::compile(source).unwrap(),
            compile_wrapper(name, source).unwrap(),
        ];
        let [legacy, unified] = programs.each_ref().map(without_spans);
        for (old, new) in legacy.lines().zip(unified.lines()) {
            assert_eq!(old, new, "{name}");
        }
        assert_eq!(legacy.lines().count(), unified.lines().count(), "{name}");
        programs
    }

    #[test]
    fn both_frontends_read_the_same_program_from_each_wrapper() {
        for (name, source) in [
            ("symmetric", SOURCE.to_string()),
            ("ed25519", sig_source("ed25519")),
            ("bip340", sig_source("bip340")),
            (KEM, KEM_SOURCE.to_string()),
        ] {
            read_by_both(name, &source);
        }
    }

    #[test]
    fn an_invalid_wrapper_is_named_with_the_place_of_its_error() {
        let import = "import \"std/hmac_sha256.mb\" as hmac;\n";
        for (rest, line) in [
            ("fn f() -> u8 { return hmac::absent(); }", 2),
            ("fn f() -> u8 {\n    return true;\n}", 3),
            ("fn f() -> u8 { return 0u8;", 2),
        ] {
            let error = compile_wrapper("broken", &format!("{import}{rest}")).unwrap_err();
            let place = format!("the embedded `broken` wrapper is invalid: broken:{line}:");
            assert!(error.starts_with(&place), "{error}");
        }
    }
}
