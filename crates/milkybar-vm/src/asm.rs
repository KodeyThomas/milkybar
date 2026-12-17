//! Host-side assembler for tests, benchmarks and future compiler output.
//!
//! This is tooling, not part of the trusted semantic surface: it emits
//! candidate bytecode, and only the verifier decides whether the result is
//! executable.

use std::collections::HashMap;

use crate::opcode::{self, PUSH0, PUSH1, PUSH32};
use crate::profile::Profile;
use crate::u256::U256;
use crate::verifier::{RejectReason, VerifiedArtifact, verify};

#[derive(Clone)]
enum Item {
    Op(u8),
    Push(Vec<u8>),
    Jump(String),
    JumpI(String),
    Call(u32),
    Trap(u8),
    Label(String),
}

#[derive(Clone, Default)]
pub struct FuncAsm {
    pub nargs: u16,
    pub nrets: u16,
    items: Vec<Item>,
}

impl FuncAsm {
    pub fn op(&mut self, op: u8) -> &mut Self {
        self.items.push(Item::Op(op));
        self
    }

    /// `PUSHn` with `bytes.len()` immediate bytes (1..=32).
    pub fn push_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        assert!(
            !bytes.is_empty() && bytes.len() <= 32,
            "PUSHn needs 1..=32 bytes"
        );
        self.items.push(Item::Push(bytes.to_vec()));
        self
    }

    /// Shortest `PUSH` for `v`, `PUSH0` for zero.
    pub fn push_u256(&mut self, v: U256) -> &mut Self {
        if v.is_zero() {
            return self.op(PUSH0);
        }
        let b = v.to_be_bytes();
        let first = b.iter().position(|x| *x != 0).unwrap();
        self.push_bytes(&b[first..])
    }

    pub fn push_u64(&mut self, v: u64) -> &mut Self {
        self.push_u256(U256::from_u64(v))
    }

    /// Emits a `JUMPDEST` and records `name` at its offset.
    pub fn label(&mut self, name: &str) -> &mut Self {
        self.items.push(Item::Label(name.to_string()));
        self.items.push(Item::Op(opcode::JUMPDEST));
        self
    }

    pub fn jump(&mut self, label: &str) -> &mut Self {
        self.items.push(Item::Jump(label.to_string()));
        self
    }

    pub fn jumpi(&mut self, label: &str) -> &mut Self {
        self.items.push(Item::JumpI(label.to_string()));
        self
    }

    pub fn call(&mut self, func: u32) -> &mut Self {
        self.items.push(Item::Call(func));
        self
    }

    pub fn trap(&mut self, reason: u8) -> &mut Self {
        self.items.push(Item::Trap(reason));
        self
    }

    fn item_len(item: &Item) -> u32 {
        match item {
            Item::Op(_) | Item::Label(_) => match item {
                Item::Label(_) => 0,
                _ => 1,
            },
            Item::Push(b) => 1 + b.len() as u32,
            Item::Jump(_) | Item::JumpI(_) | Item::Call(_) => 5,
            Item::Trap(_) => 2,
        }
    }

    fn code_len(&self) -> u32 {
        self.items.iter().map(FuncAsm::item_len).sum()
    }
}

/// A multi-function program. Functions are laid out in declaration order, so
/// `entry_pc` is strictly increasing and function 0 starts at 0.
#[derive(Clone, Default)]
pub struct Program {
    funcs: Vec<FuncAsm>,
}

impl Program {
    pub fn new() -> Program {
        Program { funcs: Vec::new() }
    }

    pub fn func(&mut self, nargs: u16, nrets: u16) -> &mut FuncAsm {
        self.funcs.push(FuncAsm {
            nargs,
            nrets,
            items: Vec::new(),
        });
        self.funcs.last_mut().unwrap()
    }

    pub fn func_mut(&mut self, index: usize) -> &mut FuncAsm {
        &mut self.funcs[index]
    }

    pub fn func_count(&self) -> usize {
        self.funcs.len()
    }

    fn bases(&self) -> Vec<u32> {
        let mut bases = Vec::with_capacity(self.funcs.len());
        let mut off = 0u32;
        for f in &self.funcs {
            bases.push(off);
            off += f.code_len();
        }
        bases
    }

    /// Emits the container with the given per-function `declared_max_stack`.
    pub fn assemble_with_declared(&self, declared: &[u32]) -> Vec<u8> {
        assert_eq!(declared.len(), self.funcs.len());
        let bases = self.bases();
        let code_len: u32 = self.funcs.iter().map(FuncAsm::code_len).sum();

        let mut code = Vec::with_capacity(code_len as usize);
        for (fi, f) in self.funcs.iter().enumerate() {
            let mut labels: HashMap<&str, u32> = HashMap::new();
            let mut off = bases[fi];
            for item in &f.items {
                if let Item::Label(name) = item {
                    labels.insert(name.as_str(), off);
                }
                off += FuncAsm::item_len(item);
            }
            for item in &f.items {
                match item {
                    Item::Op(op) => code.push(*op),
                    Item::Label(_) => {}
                    Item::Push(bytes) => {
                        code.push(PUSH1 + bytes.len() as u8 - 1);
                        code.extend_from_slice(bytes);
                    }
                    Item::Jump(label) | Item::JumpI(label) => {
                        let target = *labels
                            .get(label.as_str())
                            .unwrap_or_else(|| panic!("undefined label {label}"));
                        code.push(if matches!(item, Item::Jump(_)) {
                            opcode::JUMP
                        } else {
                            opcode::JUMPI
                        });
                        code.extend_from_slice(&target.to_be_bytes());
                    }
                    Item::Call(idx) => {
                        code.push(opcode::CALL);
                        code.extend_from_slice(&idx.to_be_bytes());
                    }
                    Item::Trap(reason) => {
                        code.push(opcode::TRAP);
                        code.push(*reason);
                    }
                }
            }
        }
        debug_assert_eq!(code.len(), code_len as usize);
        let _ = PUSH32;

        let mut out = Vec::with_capacity(24 + 16 * self.funcs.len() + code.len());
        out.extend_from_slice(&crate::verifier::MAGIC);
        out.extend_from_slice(&crate::verifier::ISA_VERSION.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&crate::gas::GAS_SCHEDULE_ID.to_be_bytes());
        out.extend_from_slice(&code_len.to_be_bytes());
        out.extend_from_slice(&(self.funcs.len() as u32).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        for (i, f) in self.funcs.iter().enumerate() {
            out.extend_from_slice(&bases[i].to_be_bytes());
            out.extend_from_slice(&f.nargs.to_be_bytes());
            out.extend_from_slice(&f.nrets.to_be_bytes());
            out.extend_from_slice(&declared[i].to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
        }
        out.extend_from_slice(&code);
        out
    }

    /// Assembles and verifies, patching `declared_max_stack` from the
    /// verifier's computed heights.
    pub fn build(
        &self,
        profile: &Profile,
        top_entry: Option<usize>,
    ) -> Result<VerifiedArtifact, RejectReason> {
        let mut declared = vec![0u32; self.funcs.len()];
        for _ in 0..=self.funcs.len() {
            let bytes = self.assemble_with_declared(&declared);
            match verify(&bytes, profile, top_entry) {
                Ok(a) => return Ok(a),
                Err(RejectReason::DeclaredMaxStackMismatch { func, computed, .. }) => {
                    declared[func] = computed as u32
                }
                Err(e) => return Err(e),
            }
        }
        Err(RejectReason::DeclaredMaxStackMismatch {
            func: 0,
            declared: declared[0],
            computed: u32::MAX as u64,
        })
    }
}
