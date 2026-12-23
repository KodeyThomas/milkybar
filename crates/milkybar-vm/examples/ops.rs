//! Prints the hash of each artifact, its size and the precompiles it runs.
use std::collections::BTreeMap;

use milkybar_vm::{Profile, opcode, verify};

fn main() {
    let profile = Profile::researcher(1_000_000_000_000);
    for path in std::env::args().skip(1) {
        let bytes = std::fs::read(&path).expect("readable");
        let artifact = verify(&bytes, &profile, None).expect("verifies");
        let (code, mut pc) = (artifact.code(), 0);
        let mut xops: BTreeMap<(u8, u8), usize> = BTreeMap::new();
        let mut mulhi = 0;
        while pc < code.len() {
            let op = code[pc];
            if op == opcode::XOP {
                *xops.entry((code[pc + 1], code[pc + 2])).or_default() += 1;
            }
            mulhi += usize::from(op == opcode::MULHI);
            pc += artifact.isa().info(op).expect("an opcode").len;
        }
        let hash: String = (artifact.artifact_hash().iter())
            .map(|b| format!("{b:02x}"))
            .collect();
        let xops: Vec<_> = (xops.iter())
            .map(|((op, mode), n)| format!("{op}/{mode}x{n}"))
            .collect();
        println!(
            "{path}\t{hash}\t{}\t{mulhi}\t{}",
            bytes.len(),
            xops.join(",")
        );
    }
}
