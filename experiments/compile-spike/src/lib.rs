pub mod diffgen;
pub mod edge;
pub mod lang;
pub mod native;
pub mod s1_interp;
pub mod s2_vm;
pub mod s2b_compiler;
pub mod s2b_vm;
pub mod s2b_opt;
pub mod s2r;
pub mod fair;
pub mod precompile_study;
pub mod keccak_opt_study;
pub mod s3_transpile;
#[cfg(feature = "s4")]
pub mod s4_jit;

use lang::ast::TProgram;
use lang::check::check;
use lang::parser::parse_str;

pub fn load_program(src: &str) -> Result<TProgram, String> {
    let up = parse_str(src)?;
    check(&up)
}

#[cfg(test)]
mod workload_tests {
    use super::*;
    use lang::Val;

    pub fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
    }

    pub fn limbs_from_be_hex(h: &str) -> Val {
        let b = hex(h);
        let mut limbs = vec![0u32; 8];
        for i in 0..8 {
            let off = 32 - (i + 1) * 4;
            limbs[i] = u32::from_be_bytes(b[off..off + 4].try_into().unwrap());
        }
        Val::A32(limbs)
    }

    pub fn u32_array_to_hex(limbs: &[u32]) -> String {
        let mut out = String::new();
        for i in (0..limbs.len()).rev() {
            out.push_str(&format!("{:08x}", limbs[i]));
        }
        out
    }

    pub fn val_a32_hex(v: &Val) -> String {
        match v {
            Val::A32(l) => u32_array_to_hex(l),
            _ => panic!("expected A32"),
        }
    }

    pub fn val_a8_hex(v: &Val) -> String {
        match v {
            Val::A8(b) => b.iter().map(|x| format!("{x:02x}")).collect(),
            _ => panic!("expected A8"),
        }
    }

    #[test]
    fn w1_vectors_s1() {
        let src = include_str!("../programs/w1.mbt");
        let prog = load_program(src).expect("parse/check w1");
        let cases: [(&[u8], &str); 5] = [
            (b"", concat!("a7ff", "c6f8", "bf1e", "d766", "51c1", "4756", "a061", "d662", "f580", "ff4d", "e43b", "49fa", "82d8", "0a4b", "80f8", "434a")),
            (b"abc", concat!("3a98", "5da7", "4fe2", "25b2", "045c", "172d", "6bd3", "90bd", "855f", "086e", "3e9d", "525b", "46bf", "e245", "1143", "1532")),
            (&[b'a'; 64], concat!("043d", "104b", "5480", "439c", "7acf", "f883", "1ee1", "9518", "3928", "d9b7", "f8fc", "b0c6", "55a0", "86a8", "7923", "ffee")),
            (&[b'a'; 135], concat!("8094", "bb53", "c44c", "fb1e", "67b7", "c304", "47f9", "a1c3", "3696", "d246", "3ecc", "1d9c", "9253", "8913", "3928", "43c9")),
            (&[b'a'; 136], concat!("3fc5", "559f", "14db", "8e45", "3a0a", "3091", "edbd", "2bc2", "5e11", "528d", "81c6", "6fa5", "70a4", "efdc", "c269", "5ee1")),
        ];
        let fid = prog.func_id("sha3_256").unwrap();
        for (msg, want_hex) in cases {
            let mut buf = vec![0u8; 136];
            buf[..msg.len()].copy_from_slice(msg);
            let args = vec![Val::A8(buf), Val::U64(msg.len() as u64)];
            let (out, steps) = s1_interp::run::<true>(&prog, fid, &args, 100_000_000).expect("run");
            assert_eq!(val_a8_hex(&out), want_hex, "message len {}", msg.len());
            assert!(steps > 0);
        }
        let fid32 = prog.func_id("sha3_256_32").unwrap();
        let args = vec![Val::A8(vec![0u8; 32])];
        let (out, _) = s1_interp::run::<true>(&prog, fid32, &args, 100_000_000).expect("run");
        assert_eq!(val_a8_hex(&out), concat!("9e62", "9197", "0cb4", "4dd9", "4008", "c79b", "caf9", "d86f", "18b4", "b49b", "a5b2", "a047", "81db", "7199", "ed3b", "9e4e"));
    }

    #[test]
    fn w2_field_s1() {
        let src = include_str!("../programs/w2.mbt");
        let prog = load_program(src).expect("parse/check w2");
        let pm1 = limbs_from_be_hex(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"));
        let fid = prog.func_id("w2_modmul_chain").unwrap();
        let args = vec![pm1.clone(), pm1.clone(), Val::U64(1)];
        let (out, _) = s1_interp::run::<true>(&prog, fid, &args, 100_000_000).expect("modmul");
        assert_eq!(val_a32_hex(&out), concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0001"));
        let a = limbs_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "1234", "5678"));
        let b = limbs_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "9abc", "def0"));
        let args = vec![a, b, Val::U64(1)];
        let (out, _) = s1_interp::run::<true>(&prog, fid, &args, 100_000_000).expect("modmul2");
        assert_eq!(val_a32_hex(&out), concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0b00", "ea4e", "242d", "2080"));
    }

    #[test]
    fn w2_scalarmult_vectors_s1() {
        let src = include_str!("../programs/w2.mbt");
        let prog = load_program(src).expect("parse/check w2");
        let gx = limbs_from_be_hex(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
        let gy = limbs_from_be_hex(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
        let cases = [
            ("1", concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"), concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8")),
            ("2", concat!("c604", "7f94", "41ed", "7d6d", "3045", "406e", "95c0", "7cd8", "5c77", "8e4b", "8cef", "3ca7", "abac", "09b9", "5c70", "9ee5"), concat!("1ae1", "68fe", "a63d", "c339", "a3c5", "8419", "466c", "eaee", "f7f6", "3265", "3266", "d0e1", "2364", "31a9", "50cf", "e52a")),
            ("3", concat!("f930", "8a01", "9258", "c310", "4934", "4f85", "f89d", "5229", "b531", "c845", "836f", "99b0", "8601", "f113", "bce0", "36f9"), concat!("388f", "7b0f", "632d", "e814", "0fe3", "37e6", "2a37", "f356", "6500", "a999", "34c2", "231b", "6cb9", "fd75", "84b8", "e672")),
            ("deadbeef", concat!("76d2", "fdf1", "302d", "1fa9", "556f", "4df9", "4ec8", "4cef", "ba6d", "482e", "54f4", "7c6c", "2a23", "8c1b", "aa56", "0f0e"), concat!("b754", "ac7e", "7a3e", "09c4", "4184", "cb45", "1a4f", "5fb5", "57f3", "2053", "eb01", "5dff", "ebb6", "55b5", "cfd5", "4d8a")),
        ];
        let fid = prog.func_id("w2_scalarmult").unwrap();
        for (k_hex, want_x, want_y) in cases {
            let k = limbs_from_be_hex(&format!("{:0>64}", k_hex));
            let args = vec![k, gx.clone(), gy.clone()];
            let (out, _) = s1_interp::run::<true>(&prog, fid, &args, 2_000_000_000).expect("scalarmult");
            let Val::A32(limbs) = out else { panic!() };
            assert_eq!(u32_array_to_hex(&limbs[0..8]), want_x, "x for k={k_hex}");
            assert_eq!(u32_array_to_hex(&limbs[8..16]), want_y, "y for k={k_hex}");
        }
    }

    #[test]
    fn w3_chain_s1() {
        let src = include_str!("../programs/w3.mbt");
        let prog = load_program(src).expect("parse/check w3");
        let fid = prog.func_id("w3_chain").unwrap();
        let args = vec![Val::A8(vec![0u8; 32]), Val::U64(3)];
        let (out, _) = s1_interp::run::<true>(&prog, fid, &args, 1_000_000_000).expect("chain");
        assert_eq!(val_a8_hex(&out), concat!("eb61", "fef1", "a479", "1943", "4cfb", "ddf1", "f4d9", "6d49", "2d64", "6946", "2d63", "6105", "c7c9", "c1fc", "d022", "da2c"));
    }
}

#[cfg(test)]
mod native_tests {
    use crate::native;
    use crate::lang::Val;

    #[test]
    fn native_workload_vectors() {
        // W1
        let mut buf = [0u8; 136];
        buf[..3].copy_from_slice(b"abc");
        assert_eq!(hex_str(&native::w1::sha3_256(&buf, 3)), concat!("3a98", "5da7", "4fe2", "25b2", "045c", "172d", "6bd3", "90bd", "855f", "086e", "3e9d", "525b", "46bf", "e245", "1143", "1532"));
        let mut buf = [0u8; 136];
        for b in buf.iter_mut() { *b = b'a'; }
        assert_eq!(hex_str(&native::w1::sha3_256(&buf, 136)), concat!("3fc5", "559f", "14db", "8e45", "3a0a", "3091", "edbd", "2bc2", "5e11", "528d", "81c6", "6fa5", "70a4", "efdc", "c269", "5ee1"));
        assert_eq!(hex_str(&native::w1::sha3_256_32(&[0u8; 32])), concat!("9e62", "9197", "0cb4", "4dd9", "4008", "c79b", "caf9", "d86f", "18b4", "b49b", "a5b2", "a047", "81db", "7199", "ed3b", "9e4e"));
        // W2 modmul
        let mut pm1 = [0u32; 8];
        for i in 0..8 { pm1[i] = u32::MAX; }
        pm1[1] = 0xFFFFFFFE;
        pm1[0] = 0xFFFFFC2E;
        let r = native::w2::w2_modmul_chain(pm1, pm1, 1);
        assert_eq!(r, [1, 0, 0, 0, 0, 0, 0, 0]);
        // W2 scalarmult
        let gx = limbs_to_u32(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
        let gy = limbs_to_u32(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
        let k = limbs_to_u32(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "dead", "beef"));
        let out = native::w2::w2_scalarmult(k, gx, gy);
        assert_eq!(u32s_to_hex(&out[0..8]), concat!("76d2", "fdf1", "302d", "1fa9", "556f", "4df9", "4ec8", "4cef", "ba6d", "482e", "54f4", "7c6c", "2a23", "8c1b", "aa56", "0f0e"));
        assert_eq!(u32s_to_hex(&out[8..16]), concat!("b754", "ac7e", "7a3e", "09c4", "4184", "cb45", "1a4f", "5fb5", "57f3", "2053", "eb01", "5dff", "ebb6", "55b5", "cfd5", "4d8a"));
        // W3
        let out = native::w3::w3_chain([0u8; 32], 3);
        assert_eq!(hex_str(&out), concat!("eb61", "fef1", "a479", "1943", "4cfb", "ddf1", "f4d9", "6d49", "2d64", "6946", "2d63", "6105", "c7c9", "c1fc", "d022", "da2c"));
        let _ = Val::Bool(true);
    }

    fn hex_str(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn limbs_to_u32(h: &str) -> [u32; 8] {
        let b = super::workload_tests::hex(h);
        let mut out = [0u32; 8];
        for i in 0..8 {
            let off = 32 - (i + 1) * 4;
            out[i] = u32::from_be_bytes(b[off..off + 4].try_into().unwrap());
        }
        out
    }
    fn u32s_to_hex(l: &[u32]) -> String {
        let mut s = String::new();
        for i in (0..l.len()).rev() { s.push_str(&format!("{:08x}", l[i])); }
        s
    }
}

#[cfg(test)]
mod s3_tests {
    use super::*;
    use crate::workload_tests::*;
    use lang::Val;

    #[test]
    fn s3_compile_and_vectors() {
        let prog = load_program(include_str!("../programs/w1.mbt")).unwrap();
        let (lib, info) = s3_transpile::compile_cold(&prog, 3).expect("compile w1");
        eprintln!("w1 s3: {} bytes src, {} lines, compile {:?}, dylib {} bytes", info.source_bytes, info.source_lines, info.compile_time, info.dylib_size);
        let mut buf = [0u8; 136];
        buf[..3].copy_from_slice(b"abc");
        let out = lib.call_sha3_256(buf, 3).expect("call");
        assert_eq!(out.iter().map(|b| format!("{b:02x}")).collect::<String>(), concat!("3a98", "5da7", "4fe2", "25b2", "045c", "172d", "6bd3", "90bd", "855f", "086e", "3e9d", "525b", "46bf", "e245", "1143", "1532"));
        let n = 5u64;
        let perm = lib.call_w1_perm([0u64; 25], n).expect("perm");
        let native_perm = native::w1::w1_perm([0u64; 25], n);
        assert_eq!(perm, native_perm);
        let m = [0u8; 136];
        let h = lib.call_w1_sha3_64(m, 3).expect("sha3_64");
        assert_eq!(h, native::w1::w1_sha3_64(m, 3));
        let prog2 = load_program(include_str!("../programs/w2.mbt")).unwrap();
        let (lib2, info2) = s3_transpile::compile_cached(&prog2, 3).expect("compile w2");
        eprintln!("w2 s3: {} bytes src, {} lines, compile {:?}, hit {}, dylib {} bytes", info2.source_bytes, info2.source_lines, info2.compile_time, info2.cache_hit, info2.dylib_size);
        let gx = limbs_to_u32_local(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
        let gy = limbs_to_u32_local(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
        let k = limbs_to_u32_local(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0003"));
        let out = lib2.call_w2_scalarmult(k, gx, gy).expect("scalarmult");
        let mut hexs = String::new();
        for i in (8..16).rev() { hexs.push_str(&format!("{:08x}", out[i])); }
        assert_eq!(hexs, concat!("388f", "7b0f", "632d", "e814", "0fe3", "37e6", "2a37", "f356", "6500", "a999", "34c2", "231b", "6cb9", "fd75", "84b8", "e672"));
        let pm1 = limbs_to_u32_local(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"));
        let r = lib2.call_w2_modmul_chain(pm1, pm1, 1).expect("modmul");
        assert_eq!(r, [1, 0, 0, 0, 0, 0, 0, 0]);
        let prog3 = load_program(include_str!("../programs/w3.mbt")).unwrap();
        let (lib3, _) = s3_transpile::compile_cached(&prog3, 3).expect("compile w3");
        let out = lib3.call_w3_chain([0u8; 32], 3).expect("chain");
        assert_eq!(out.iter().map(|b| format!("{b:02x}")).collect::<String>(), concat!("eb61", "fef1", "a479", "1943", "4cfb", "ddf1", "f4d9", "6d49", "2d64", "6946", "2d63", "6105", "c7c9", "c1fc", "d022", "da2c"));
        // fuel exhaustion
        let r = lib.call_w1_perm_fuel([0u64; 25], 10, 5);
        assert!(matches!(r, Err(lang::Trap::OutOfFuel)), "got {r:?}");
        let _ = Val::Bool(true);
    }

    fn limbs_to_u32_local(h: &str) -> [u32; 8] {
        let b = hex(h);
        let mut out = [0u32; 8];
        for i in 0..8 {
            let off = 32 - (i + 1) * 4;
            out[i] = u32::from_be_bytes(b[off..off + 4].try_into().unwrap());
        }
        out
    }
}

#[cfg(test)]
mod s2_tests {
    use super::*;
    use crate::native;
    use crate::workload_tests::*;
    use crate::s1_interp;
    use crate::s2_vm;
    use lang::{Trap, Val};

    fn run_s2(prog: &lang::ast::TProgram, name: &str, args: &[Val]) -> (Val, u64) {
        let cprog = s2_vm::compile(prog).expect("s2 compile");
        let fid = cprog.func_id(name).expect("entry");
        s2_vm::run::<true>(&cprog, fid, args, 10_000_000_000).expect("s2 run")
    }

    #[test]
    fn s2_workload_vectors_and_fuel() {
        let prog = load_program(include_str!("../programs/w1.mbt")).unwrap();
        let mut buf = vec![0u8; 136];
        buf[..3].copy_from_slice(b"abc");
        let (out, steps) = run_s2(&prog, "sha3_256", &[Val::A8(buf), Val::U64(3)]);
        assert_eq!(val_a8_hex(&out), concat!("3a98", "5da7", "4fe2", "25b2", "045c", "172d", "6bd3", "90bd", "855f", "086e", "3e9d", "525b", "46bf", "e245", "1143", "1532"));
        eprintln!("s2 sha3 steps {steps}");
        let perm = run_s2(&prog, "w1_perm", &[Val::A64(vec![0u64; 25]), Val::U64(2)]);
        assert_eq!(perm.0, Val::A64(native::w1::w1_perm([0u64; 25], 2).to_vec()));
        let prog2 = load_program(include_str!("../programs/w2.mbt")).unwrap();
        let pm1 = limbs_from_be_hex(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"));
        let (r, steps2) = run_s2(&prog2, "w2_modmul_chain", &[pm1.clone(), pm1.clone(), Val::U64(1)]);
        assert_eq!(val_a32_hex(&r), concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0001"));
        eprintln!("s2 modmul steps {steps2}");
        let gx = limbs_from_be_hex(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
        let gy = limbs_from_be_hex(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
        let k = limbs_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "dead", "beef"));
        let (out, _) = run_s2(&prog2, "w2_scalarmult", &[k, gx, gy]);
        let Val::A32(limbs) = out else { panic!() };
        assert_eq!(u32_array_to_hex(&limbs[8..16]), concat!("b754", "ac7e", "7a3e", "09c4", "4184", "cb45", "1a4f", "5fb5", "57f3", "2053", "eb01", "5dff", "ebb6", "55b5", "cfd5", "4d8a"));
        let prog3 = load_program(include_str!("../programs/w3.mbt")).unwrap();
        let (out3, steps3) = run_s2(&prog3, "w3_chain", &[Val::A8(vec![0u8; 32]), Val::U64(3)]);
        assert_eq!(val_a8_hex(&out3), concat!("eb61", "fef1", "a479", "1943", "4cfb", "ddf1", "f4d9", "6d49", "2d64", "6946", "2d63", "6105", "c7c9", "c1fc", "d022", "da2c"));
        eprintln!("s2 chain3 steps {steps3}");
        // fuel exhaustion deterministic
        let cprog = s2_vm::compile(&prog).unwrap();
        let fid = cprog.func_id("w1_perm").unwrap();
        let r = s2_vm::run::<true>(&cprog, fid, &[Val::A64(vec![0u64; 25]), Val::U64(1)], 10);
        assert!(matches!(r, Err(Trap::OutOfFuel)), "{r:?}");
        // no-fuel run matches
        let (a, st) = s2_vm::run::<false>(&cprog, fid, &[Val::A64(vec![0u64; 25]), Val::U64(2)], 0).unwrap();
        assert_eq!(a, Val::A64(native::w1::w1_perm([0u64; 25], 2).to_vec()));
        assert_eq!(st, 0);
        let _ = s1_interp::run::<false>(&prog, fid, &[Val::A64(vec![0u64; 25]), Val::U64(1)], 0).unwrap();
    }
}

#[cfg(test)]
mod s2b_tests {
    use super::*;
    use crate::native;
    use crate::s2b_compiler::compile_s2b;
    use crate::s2b_vm::{run, validate_module};
    use crate::workload_tests::*;
    use lang::{Trap, Val};

    #[test]
    fn s2b_pure_vectors() {
        let prog = load_program(include_str!("../programs/w1.mbt")).unwrap();
        let m = compile_s2b(&prog, false).expect("compile w1 s2b");
        validate_module(&m).expect("validate w1");
        eprintln!("w1 s2b bytecode bytes: {}, mem {}", m.bytecode_size(), m.memory_size);
        let mut buf = vec![0u8; 136];
        buf[..3].copy_from_slice(b"abc");
        let fid = m.func_id("sha3_256").unwrap();
        let args = vec![Val::A8(buf), Val::U64(3)];
        let res = run::<true>(&m, fid, &args, 1_000_000_000).expect("run sha3");
        assert_eq!(val_a8_hex(&res.val), concat!("3a98", "5da7", "4fe2", "25b2", "045c", "172d", "6bd3", "90bd", "855f", "086e", "3e9d", "525b", "46bf", "e245", "1143", "1532"));
        eprintln!("w1 s2b sha3 gas {} steps {}", res.gas_used, res.steps);
        let pfid = m.func_id("w1_perm").unwrap();
        let r = run::<true>(&m, pfid, &[Val::A64(vec![0u64; 25]), Val::U64(1)], 1_000_000_000).unwrap();
        assert_eq!(r.val, Val::A64(native::w1::w1_perm([0u64; 25], 1).to_vec()));
        eprintln!("w1 s2b perm gas {} steps {}", r.gas_used, r.steps);

        let prog2 = load_program(include_str!("../programs/w2.mbt")).unwrap();
        let m2 = compile_s2b(&prog2, false).expect("compile w2 s2b");
        validate_module(&m2).expect("validate w2");
        eprintln!("w2 s2b bytecode bytes: {}, mem {}", m2.bytecode_size(), m2.memory_size);
        let pm1 = limbs_from_be_hex(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"));
        let fid = m2.func_id("w2_modmul_chain").unwrap();
        let r = run::<true>(&m2, fid, &[pm1.clone(), pm1.clone(), Val::U64(1)], 1_000_000_000).unwrap();
        assert_eq!(val_a32_hex(&r.val), concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0001"));
        eprintln!("w2 s2b modmul gas {} steps {}", r.gas_used, r.steps);
        let gx = limbs_from_be_hex(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
        let gy = limbs_from_be_hex(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
        let k = limbs_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0002"));
        let fid = m2.func_id("w2_scalarmult").unwrap();
        let t0 = std::time::Instant::now();
        let r = run::<true>(&m2, fid, &[k, gx, gy], 10_000_000_000).unwrap();
        eprintln!("w2 s2b scalarmult gas {} steps {} in {:?}", r.gas_used, r.steps, t0.elapsed());
        let Val::A32(limbs) = r.val else { panic!() };
        assert_eq!(u32_array_to_hex(&limbs[0..8]), concat!("c604", "7f94", "41ed", "7d6d", "3045", "406e", "95c0", "7cd8", "5c77", "8e4b", "8cef", "3ca7", "abac", "09b9", "5c70", "9ee5"));
        let _ = Trap::OutOfBounds;

        let prog3 = load_program(include_str!("../programs/w3.mbt")).unwrap();
        let m3 = compile_s2b(&prog3, false).expect("compile w3 s2b");
        validate_module(&m3).expect("validate w3");
        eprintln!("w3 s2b bytecode bytes: {}, mem {}", m3.bytecode_size(), m3.memory_size);
        let fid = m3.func_id("w3_chain").unwrap();
        let r = run::<true>(&m3, fid, &[Val::A8(vec![0u8; 32]), Val::U64(3)], 10_000_000_000).unwrap();
        assert_eq!(val_a8_hex(&r.val), concat!("eb61", "fef1", "a479", "1943", "4cfb", "ddf1", "f4d9", "6d49", "2d64", "6946", "2d63", "6105", "c7c9", "c1fc", "d022", "da2c"));
        eprintln!("w3 s2b chain3 gas {} steps {}", r.gas_used, r.steps);
    }
}

#[cfg(test)]
mod s2b_precompile_tests {
    use super::*;
    use crate::native;
    use crate::s2b_compiler::compile_s2b;
    use crate::s2b_vm::{run, validate_module};
    use crate::workload_tests::*;
    use lang::Val;

    #[test]
    fn s2b_precompile_vectors() {
        let prog = load_program(include_str!("../programs/w1.mbt")).unwrap();
        let m = compile_s2b(&prog, true).expect("compile w1 pre");
        validate_module(&m).expect("validate");
        let pfid = m.func_id("w1_perm").unwrap();
        let r = run::<true>(&m, pfid, &[Val::A64(vec![0u64; 25]), Val::U64(5)], 1_000_000_000).unwrap();
        assert_eq!(r.val, Val::A64(native::w1::w1_perm([0u64; 25], 5).to_vec()));
        eprintln!("w1 precompile perm5 gas {} steps {}", r.gas_used, r.steps);
        let mut buf = vec![0u8; 136];
        buf[..3].copy_from_slice(b"abc");
        let sfid = m.func_id("sha3_256").unwrap();
        let r = run::<true>(&m, sfid, &[Val::A8(buf), Val::U64(3)], 1_000_000_000).unwrap();
        assert_eq!(val_a8_hex(&r.val), concat!("3a98", "5da7", "4fe2", "25b2", "045c", "172d", "6bd3", "90bd", "855f", "086e", "3e9d", "525b", "46bf", "e245", "1143", "1532"));
        eprintln!("w1 precompile sha3 abc gas {} steps {}", r.gas_used, r.steps);

        let prog2 = load_program(include_str!("../programs/w2.mbt")).unwrap();
        let m2 = compile_s2b(&prog2, true).expect("compile w2 pre");
        validate_module(&m2).expect("validate");
        let pm1 = limbs_from_be_hex(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"));
        let fid = m2.func_id("w2_modmul_chain").unwrap();
        let r = run::<true>(&m2, fid, &[pm1.clone(), pm1.clone(), Val::U64(1)], 1_000_000_000).unwrap();
        assert_eq!(val_a32_hex(&r.val), concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0001"));
        eprintln!("w2 precompile modmul gas {} steps {}", r.gas_used, r.steps);
        let gx = limbs_from_be_hex(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
        let gy = limbs_from_be_hex(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
        let k = limbs_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "dead", "beef"));
        let fid = m2.func_id("w2_scalarmult").unwrap();
        let t0 = std::time::Instant::now();
        let r = run::<true>(&m2, fid, &[k, gx, gy], 10_000_000_000).unwrap();
        eprintln!("w2 precompile scalarmult gas {} steps {} in {:?}", r.gas_used, r.steps, t0.elapsed());
        let Val::A32(limbs) = r.val else { panic!() };
        assert_eq!(u32_array_to_hex(&limbs[8..16]), concat!("b754", "ac7e", "7a3e", "09c4", "4184", "cb45", "1a4f", "5fb5", "57f3", "2053", "eb01", "5dff", "ebb6", "55b5", "cfd5", "4d8a"));

        let prog3 = load_program(include_str!("../programs/w3.mbt")).unwrap();
        let m3 = compile_s2b(&prog3, true).expect("compile w3 pre");
        validate_module(&m3).expect("validate");
        let fid = m3.func_id("w3_chain").unwrap();
        let r = run::<true>(&m3, fid, &[Val::A8(vec![0u8; 32]), Val::U64(3)], 10_000_000_000).unwrap();
        assert_eq!(val_a8_hex(&r.val), concat!("eb61", "fef1", "a479", "1943", "4cfb", "ddf1", "f4d9", "6d49", "2d64", "6946", "2d63", "6105", "c7c9", "c1fc", "d022", "da2c"));
        eprintln!("w3 precompile chain3 gas {} steps {}", r.gas_used, r.steps);
    }
}

#[cfg(test)]
mod u256_tests {
    use crate::lang::u256::{secp256k1_mulmod, U256, SECP256K1_P};

    #[test]
    fn parse_hex_full_width_and_limits() {
        let h = "0x0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF";
        let v = U256::parse_hex(h).expect("64 hex digits");
        assert_eq!(v.0[0], 0x8899aabbccddeeff);
        assert_eq!(v.0[1], 0x0011223344556677);
        assert_eq!(v.0[2], 0xfedcba9876543210);
        assert_eq!(v.0[3], 0x0123456789abcdef);
        assert_eq!(U256::parse_hex("0x1"), Some(U256::ONE));
        assert_eq!(U256::parse_hex("0x"), None);
        assert_eq!(U256::parse_hex("0xzz"), None);
        assert_eq!(U256::parse_hex(&format!("0x{}", "f".repeat(65))), None);
    }

    #[test]
    fn shifts_rotates_and_wrapping() {
        assert_eq!(U256::ONE.wrapping_shl(U256::from_u64(64)).0, [0, 1, 0, 0]);
        assert_eq!(U256::ONE.wrapping_shl(U256::from_u64(192)).0, [0, 0, 0, 1]);
        assert_eq!(U256::from_u64(2).wrapping_shr(U256::from_u64(64)).0, [0, 0, 0, 0]);
        let hi = U256([0, 0, 0, 1]);
        assert_eq!(hi.wrapping_shr(U256::from_u64(192)), U256::ONE);
        assert_eq!(hi.wrapping_shr(U256::from_u64(256)), hi); // low 8 bits of 256 = 0
        assert_eq!(hi.wrapping_shr(U256::from_u64(300)), hi.wrapping_shr(U256::from_u64(44)));
        assert_eq!(U256::ONE.rotl(U256::from_u64(64)).0, [0, 1, 0, 0]);
        assert_eq!(U256([0, 1, 0, 0]).rotr(U256::from_u64(64)), U256::ONE);
        assert_eq!(hi.rotl(U256::from_u64(256)), hi); // rotate by width -> unchanged
        assert_eq!(hi.rotl(U256::from_u64(64)).0, [1, 0, 0, 0]); // limb 3 wraps to limb 0
        let max = U256::MAX;
        assert_eq!(max.wrapping_add(U256::ONE), U256::ZERO);
        assert_eq!(U256::ZERO.wrapping_sub(U256::ONE), max);
        assert_eq!(max.wrapping_mul(max), U256::ONE);
    }

    #[test]
    fn secp256k1_mulmod_matches_slow_mulmod() {
        let two = U256::from_u64(2);
        let three = U256::from_u64(3);
        assert_eq!(secp256k1_mulmod(two, three), U256::from_u64(6));
        let pm1 = SECP256K1_P.wrapping_sub(U256::ONE);
        assert_eq!(secp256k1_mulmod(pm1, pm1), U256::ONE);
        let mut x = U256::from_u64(0x9e3779b97f4a7c15);
        for _ in 0..1000 {
            x = x.wrapping_mul(U256::from_u64(6364136223846793005)).wrapping_add(U256::from_u64(1442695040888963407));
            let y = x.wrapping_mul(U256::from_u64(2862933555777941757)).wrapping_add(U256::from_u64(3037000493));
            let ax = x.wrapping_mul(x);
            let aa = if ax >= SECP256K1_P { ax.wrapping_sub(SECP256K1_P) } else { ax };
            let bb = if y >= SECP256K1_P { y.wrapping_sub(SECP256K1_P) } else { y };
            assert_eq!(secp256k1_mulmod(aa, bb), crate::lang::u256::mulmod(aa, bb, SECP256K1_P));
        }
    }
}

use std::sync::Once;
static SILENCE_ONCE: Once = Once::new();

/// Suppress panic output for expected toy traps in catch_unwind'd generated code.
pub fn silence_toy_traps() {
    SILENCE_ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
                *s
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.as_str()
            } else {
                ""
            };
            if msg.contains("TOY_TRAP") {
                return;
            }
            default(info);
        }));
    });
}

#[cfg(test)]
mod s2b_opt_tests {
    use super::*;
    use crate::native;
    use crate::s2b_compiler::compile_s2b;
    use crate::s2b_opt::{compile_s2b_opt, run_opt, run_opt_with_profile};
    use crate::s2b_vm::{self, ResourceProfile};
    use crate::workload_tests::*;
    use lang::Val;

    #[test]
    fn opt_stack_matches_baseline_and_native() {
        let prog = load_program(include_str!("../programs/w1.mbt")).unwrap();
        let b = compile_s2b(&prog, false).unwrap();
        let o = compile_s2b_opt(&prog).unwrap();
        eprintln!(
            "opt w1: baseline {} bytes/{} instr -> opt {} bytes/{} instr (mem {})",
            b.bytecode_size(),
            o.orig_instructions,
            o.bytecode_size(),
            o.instruction_count(),
            o.memory_size
        );
        let mut buf = vec![0u8; 136];
        buf[..3].copy_from_slice(b"abc");
        let fid = b.func_id("sha3_256").unwrap();
        let args = vec![Val::A8(buf), Val::U64(3)];
        let rb = s2b_vm::run::<true>(&b, fid, &args, 1_000_000_000).unwrap();
        let ro = run_opt::<true>(&o, fid, &args, 1_000_000_000).unwrap();
        assert_eq!(rb.val, ro.val);
        assert_eq!(rb.gas_used, ro.gas_used, "sha3 gas mismatch");
        eprintln!("opt sha3: base steps {} gas {} -> opt steps {} gas {}", rb.steps, rb.gas_used, ro.steps, ro.gas_used);
        let pid = b.func_id("w1_perm").unwrap();
        let pargs = [Val::A64(vec![0u64; 25]), Val::U64(5)];
        let rb = s2b_vm::run::<true>(&b, pid, &pargs, 10_000_000_000).unwrap();
        let ro = run_opt::<true>(&o, pid, &pargs, 10_000_000_000).unwrap();
        assert_eq!(rb.val, Val::A64(native::w1::w1_perm([0u64; 25], 5).to_vec()));
        assert_eq!(rb.val, ro.val);
        assert_eq!(rb.gas_used, ro.gas_used, "perm gas mismatch");
        eprintln!("opt perm5: base steps {} gas {} -> opt steps {} gas {}", rb.steps, rb.gas_used, ro.steps, ro.gas_used);
        let t0 = std::time::Instant::now();
        let ro = run_opt_with_profile::<true>(&o, pid, &pargs, &ResourceProfile::default_conservative().with_gas_limit(10_000_000_000)).unwrap();
        eprintln!("opt perm5 once {:?} steps {} gas {} peaks stack {} frames {} mem {}", t0.elapsed(), ro.steps, ro.gas_used, ro.peak_stack_words, ro.peak_call_frames, ro.peak_memory_bytes);

        let prog2 = load_program(include_str!("../programs/w2.mbt")).unwrap();
        let b2 = compile_s2b(&prog2, false).unwrap();
        let o2 = compile_s2b_opt(&prog2).unwrap();
        eprintln!("opt w2: baseline {} bytes -> opt {} bytes/{} instr", b2.bytecode_size(), o2.bytecode_size(), o2.instruction_count());
        let pm1 = limbs_from_be_hex(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"));
        let fid = b2.func_id("w2_modmul_chain").unwrap();
        let args = vec![pm1.clone(), pm1.clone(), Val::U64(1)];
        let rb = s2b_vm::run::<true>(&b2, fid, &args, 1_000_000_000).unwrap();
        let ro = run_opt::<true>(&o2, fid, &args, 1_000_000_000).unwrap();
        assert_eq!(rb.val, ro.val);
        assert_eq!(rb.gas_used, ro.gas_used, "modmul gas mismatch");
        eprintln!("opt modmul: base steps {} gas {} -> opt steps {} gas {}", rb.steps, rb.gas_used, ro.steps, ro.gas_used);
        let gx = limbs_from_be_hex(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
        let gy = limbs_from_be_hex(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
        let k = limbs_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0002"));
        let fid = b2.func_id("w2_scalarmult").unwrap();
        let args = vec![k, gx, gy];
        let rb = s2b_vm::run::<true>(&b2, fid, &args, 10_000_000_000).unwrap();
        let ro = run_opt::<true>(&o2, fid, &args, 10_000_000_000).unwrap();
        assert_eq!(rb.val, ro.val);
        assert_eq!(rb.gas_used, ro.gas_used, "scalarmult gas mismatch");
        eprintln!("opt scalarmult: base steps {} gas {} -> opt steps {} gas {}", rb.steps, rb.gas_used, ro.steps, ro.gas_used);

        let prog3 = load_program(include_str!("../programs/w3.mbt")).unwrap();
        let b3 = compile_s2b(&prog3, false).unwrap();
        let o3 = compile_s2b_opt(&prog3).unwrap();
        eprintln!("opt w3: baseline {} bytes -> opt {} bytes/{} instr", b3.bytecode_size(), o3.bytecode_size(), o3.instruction_count());
        let fid = b3.func_id("w3_chain").unwrap();
        let args = [Val::A8(vec![0u8; 32]), Val::U64(3)];
        let rb = s2b_vm::run::<true>(&b3, fid, &args, 10_000_000_000).unwrap();
        let ro = run_opt::<true>(&o3, fid, &args, 10_000_000_000).unwrap();
        assert_eq!(rb.val, ro.val);
        assert_eq!(rb.gas_used, ro.gas_used, "chain3 gas mismatch");
        // Nonzero gas limit smaller than block total: slow path still matches.
        let rb = s2b_vm::run::<true>(&b3, fid, &args, 12345).unwrap_err();
        let ro = run_opt::<true>(&o3, fid, &args, 12345).unwrap_err();
        assert_eq!(std::mem::discriminant(&rb), std::mem::discriminant(&ro));
    }
}

#[cfg(test)]
mod s2r_tests {
    use super::*;
    use crate::native;
    use crate::s2b_compiler::compile_s2b;
    use crate::s2b_opt::compile_s2b_opt;
    use crate::s2b_vm::{self, ResourceProfile};
    use crate::s2r::{compile_s2r, run_s2r, run_s2r_with_profile};
    use crate::workload_tests::*;
    use lang::Val;

    #[test]
    fn register_vm_matches_baseline_and_native() {
        let prog = load_program(include_str!("../programs/w1.mbt")).unwrap();
        let b = compile_s2b(&prog, false).unwrap();
        let o = compile_s2b_opt(&prog).unwrap();
        let r = compile_s2r(&prog).unwrap();
        eprintln!(
            "register w1: stack-base {} B / stack-opt {} B ({} instr) / register {} B ({} instr, regs max {})",
            b.bytecode_size(),
            o.bytecode_size(),
            o.instruction_count(),
            r.bytecode_size(),
            r.instruction_count(),
            r.funcs.iter().map(|f| f.num_regs).max().unwrap_or(0)
        );
        let mut buf = vec![0u8; 136];
        buf[..3].copy_from_slice(b"abc");
        let fid = b.func_id("sha3_256").unwrap();
        let args = vec![Val::A8(buf), Val::U64(3)];
        let rb = s2b_vm::run::<true>(&b, fid, &args, 1_000_000_000).unwrap();
        let rr = run_s2r::<true>(&r, fid, &args, 1_000_000_000).unwrap();
        assert_eq!(rb.val, rr.val);
        eprintln!("register sha3: base steps {} gas {} -> reg steps {} gas {}", rb.steps, rb.gas_used, rr.steps, rr.gas_used);
        let pid = b.func_id("w1_perm").unwrap();
        let pargs = [Val::A64(vec![0u64; 25]), Val::U64(5)];
        let rb = s2b_vm::run::<true>(&b, pid, &pargs, 10_000_000_000).unwrap();
        let ro = crate::s2b_opt::run_opt::<true>(&o, pid, &pargs, 10_000_000_000).unwrap();
        let rr = run_s2r::<true>(&r, pid, &pargs, 10_000_000_000).unwrap();
        assert_eq!(rb.val, Val::A64(native::w1::w1_perm([0u64; 25], 5).to_vec()));
        assert_eq!(rb.val, ro.val);
        assert_eq!(rb.val, rr.val);
        eprintln!("register perm5: base steps {} gas {} -> opt steps {} gas {} -> reg steps {} gas {}", rb.steps, rb.gas_used, ro.steps, ro.gas_used, rr.steps, rr.gas_used);
        let t0 = std::time::Instant::now();
        let rr2 = run_s2r_with_profile::<true>(&r, pid, &pargs, &ResourceProfile::default_conservative().with_gas_limit(10_000_000_000)).unwrap();
        eprintln!("register perm5 once {:?} steps {} gas {} maxreg {} frames {} mem {}", t0.elapsed(), rr2.steps, rr2.gas_used, rr2.peak_stack_words, rr2.peak_call_frames, rr2.peak_memory_bytes);

        let prog2 = load_program(include_str!("../programs/w2.mbt")).unwrap();
        let b2 = compile_s2b(&prog2, false).unwrap();
        let o2 = compile_s2b_opt(&prog2).unwrap();
        let r2 = compile_s2r(&prog2).unwrap();
        eprintln!(
            "register w2: stack-base {} B / stack-opt {} B ({} instr) / register {} B ({} instr, regs max {})",
            b2.bytecode_size(),
            o2.bytecode_size(),
            o2.instruction_count(),
            r2.bytecode_size(),
            r2.instruction_count(),
            r2.funcs.iter().map(|f| f.num_regs).max().unwrap_or(0)
        );
        let pm1 = limbs_from_be_hex(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"));
        let fid = b2.func_id("w2_modmul_chain").unwrap();
        let args = vec![pm1.clone(), pm1.clone(), Val::U64(1)];
        let rb = s2b_vm::run::<true>(&b2, fid, &args, 1_000_000_000).unwrap();
        let rr = run_s2r::<true>(&r2, fid, &args, 1_000_000_000).unwrap();
        assert_eq!(rb.val, rr.val);
        eprintln!("register modmul: base steps {} gas {} -> reg steps {} gas {}", rb.steps, rb.gas_used, rr.steps, rr.gas_used);
        let gx = limbs_from_be_hex(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
        let gy = limbs_from_be_hex(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
        let k = limbs_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0002"));
        let fid = b2.func_id("w2_scalarmult").unwrap();
        let args = vec![k, gx, gy];
        let rb = s2b_vm::run::<true>(&b2, fid, &args, 10_000_000_000).unwrap();
        let rr = run_s2r::<true>(&r2, fid, &args, 10_000_000_000).unwrap();
        assert_eq!(rb.val, rr.val);
        eprintln!("register scalarmult: base steps {} gas {} -> reg steps {} gas {}", rb.steps, rb.gas_used, rr.steps, rr.gas_used);

        let prog3 = load_program(include_str!("../programs/w3.mbt")).unwrap();
        let b3 = compile_s2b(&prog3, false).unwrap();
        let o3 = compile_s2b_opt(&prog3).unwrap();
        let r3 = compile_s2r(&prog3).unwrap();
        eprintln!(
            "register w3: stack-base {} B / stack-opt {} B ({} instr) / register {} B ({} instr, regs max {})",
            b3.bytecode_size(),
            o3.bytecode_size(),
            o3.instruction_count(),
            r3.bytecode_size(),
            r3.instruction_count(),
            r3.funcs.iter().map(|f| f.num_regs).max().unwrap_or(0)
        );
        let fid = b3.func_id("w3_chain").unwrap();
        let args = [Val::A8(vec![0u8; 32]), Val::U64(3)];
        let rb = s2b_vm::run::<true>(&b3, fid, &args, 10_000_000_000).unwrap();
        let rr = run_s2r::<true>(&r3, fid, &args, 10_000_000_000).unwrap();
        assert_eq!(rb.val, rr.val);
        eprintln!("register chain3: base steps {} gas {} -> reg steps {} gas {}", rb.steps, rb.gas_used, rr.steps, rr.gas_used);
        // Low-gas trap parity spot check
        let eb = s2b_vm::run::<true>(&b3, fid, &args, 12345).unwrap_err();
        let er = run_s2r::<true>(&r3, fid, &args, 12345).unwrap_err();
        assert_eq!(std::mem::discriminant(&eb), std::mem::discriminant(&er));
    }
}

#[cfg(test)]
mod fair_extra_tests {
    use super::*;
    use crate::s2b_compiler::compile_s2b;
    use crate::s2b_opt::{compile_s2b_opt, run_opt, validate_opt_module};
    use crate::s2b_vm;
    use crate::s2r::{compile_s2r, run_s2r, validate_s2r_module, validate_s2r_module_with_profile};
    use crate::lang::Val;
    use crate::s2b_vm::ResourceProfile;

    #[test]
    fn opt_stack_low_gas_trap_parity() {
        let prog = load_program(include_str!("../programs/w3.mbt")).unwrap();
        let base = compile_s2b(&prog, false).unwrap();
        let opt = compile_s2b_opt(&prog).unwrap();
        let fid = base.func_id("w3_chain").unwrap();
        let args = [Val::A8(vec![0u8; 32]), Val::U64(3)];
        let mut limits = vec![0u64, 1, 2, 3, 4, 5, 8, 10, 20, 50, 100, 500, 1000, 5000, 20000, 100000, 500000, 1000000, 1500000, 2000000, 2251742, 2251743, 3000000];
        limits.sort_unstable();
        limits.dedup();
        for limit in limits {
            let b = s2b_vm::run::<true>(&base, fid, &args, limit);
            let o = run_opt::<true>(&opt, fid, &args, limit);
            match (b, o) {
                (Ok(b), Ok(o)) => {
                    assert_eq!(b.val, o.val, "limit {limit}");
                    assert_eq!(b.gas_used, o.gas_used, "limit {limit}");
                    assert!(o.steps <= b.steps, "sanity");
                }
                (Err(eb), Err(eo)) => {
                    assert_eq!(std::mem::discriminant(&eb), std::mem::discriminant(&eo), "limit {limit}: {eb:?} vs {eo:?}");
                }
                (b, o) => panic!("limit {limit}: outcome mismatch {b:?} vs {o:?}"),
            }
        }
    }

    #[test]
    fn register_gas_profile_and_validator_guards() {
        let prog = load_program(include_str!("../programs/w3.mbt")).unwrap();
        let reg = compile_s2r(&prog).unwrap();
        let fid = reg.func_id("w3_chain").unwrap();
        let args = [Val::A8(vec![0u8; 32]), Val::U64(3)];
        let full = run_s2r::<true>(&reg, fid, &args, 10_000_000_000).unwrap();
        assert!(full.gas_used > 0);
        let exact = run_s2r::<true>(&reg, fid, &args, full.gas_used).unwrap();
        assert_eq!(exact.val, full.val);
        assert_eq!(exact.gas_used, full.gas_used);
        let short = run_s2r::<true>(&reg, fid, &args, full.gas_used - 1).unwrap_err();
        assert!(matches!(short, lang::Trap::OutOfGas));
        // Tiny stack profile rejects the register file statically.
        let tiny = ResourceProfile { name: "tiny".into(), max_stack_words: 8, ..ResourceProfile::default_conservative() };
        assert!(validate_s2r_module_with_profile(&reg, &tiny).is_err());
        // Validator rejects out-of-range register and tampered gas metadata.
        let mut bad = compile_s2r(&prog).unwrap();
        bad.funcs[0].code[0].gas += 1;
        assert!(validate_s2r_module(&bad).is_err());
        let mut bad2 = compile_s2r(&prog).unwrap();
        for inst in &mut bad2.funcs[0].code {
            if let crate::s2r::ROp::Const { dst, .. } = &mut inst.op {
                *dst = 65000;
                break;
            }
        }
        assert!(validate_s2r_module(&bad2).is_err());
        // Optimized stack validator rejects tampered gas metadata too.
        let opt = compile_s2b_opt(&prog).unwrap();
        let mut badopt = opt.clone();
        badopt.funcs[0].code[0].gas = 0;
        assert!(validate_opt_module(&badopt).is_err());
        // Both verifiers reject out-of-range jump targets.
        let mut badjump = compile_s2r(&prog).unwrap();
        let mut mutated = false;
        for inst in &mut badjump.funcs[0].code {
            if let crate::s2r::ROp::JumpI { target, .. } | crate::s2r::ROp::Jump { target } = &mut inst.op {
                *target = 999_999;
                mutated = true;
                break;
            }
        }
        assert!(mutated);
        assert!(validate_s2r_module(&badjump).is_err());
        let mut badjump_opt = opt.clone();
        let mut mutated = false;
        for inst in &mut badjump_opt.funcs[0].code {
            if let crate::s2b_opt::OptOp::JumpI(t) | crate::s2b_opt::OptOp::Jump(t) = &mut inst.op {
                *t = 999_999;
                mutated = true;
                break;
            }
        }
        assert!(mutated);
        assert!(validate_opt_module(&badjump_opt).is_err());
    }
}
