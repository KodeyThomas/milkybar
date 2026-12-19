//! Untrusted assembler: emits candidate bytecode that only the verifier can
//! admit.

use std::collections::HashMap;

use crate::opcode::{self, Isa, PUSH0, PUSH1};
use crate::profile::Profile;
use crate::u256::U256;
use crate::verifier::{RejectReason, VerifiedArtifact, verify};

#[derive(Clone)]
enum Item {
    Op(u8),
    Push(Vec<u8>),
    Jump(u8, String),
    Call(u32),
    Trap(u8),
    Xop(u8, u8),
    Label(String),
}

impl Item {
    fn len(&self) -> u32 {
        match self {
            Item::Label(_) => 0,
            Item::Op(_) => 1,
            Item::Push(b) => 1 + b.len() as u32,
            Item::Jump(..) | Item::Call(_) => 5,
            Item::Trap(_) => 2,
            Item::Xop(..) => 3,
        }
    }
}

#[derive(Clone, Default)]
pub struct FuncAsm {
    pub nargs: u16,
    pub nrets: u16,
    /// `vm-isa-2` function flags (`FuncMeta::MARGS`, `FuncMeta::MRETS`).
    pub fflags: u8,
    items: Vec<Item>,
    len: u32,
}

impl FuncAsm {
    pub fn new(nargs: u16, nrets: u16) -> FuncAsm {
        FuncAsm {
            nargs,
            nrets,
            ..FuncAsm::default()
        }
    }

    /// Encoded length so far: the pc offset of the next instruction.
    pub fn len(&self) -> u32 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Sets the function's `fflags`.
    pub fn flags(&mut self, fflags: u8) -> &mut Self {
        self.fflags = fflags;
        self
    }

    fn add(&mut self, item: Item) -> &mut Self {
        self.len += item.len();
        self.items.push(item);
        self
    }

    pub fn op(&mut self, op: u8) -> &mut Self {
        self.add(Item::Op(op))
    }

    /// `PUSHn` with `bytes.len()` immediate bytes (1..=32).
    pub fn push_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        assert!(
            !bytes.is_empty() && bytes.len() <= 32,
            "PUSHn needs 1..=32 bytes"
        );
        self.add(Item::Push(bytes.to_vec()))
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
        self.add(Item::Label(name.to_string()));
        self.op(opcode::JUMPDEST)
    }

    pub fn jump(&mut self, label: &str) -> &mut Self {
        self.add(Item::Jump(opcode::JUMP, label.to_string()))
    }

    pub fn jumpi(&mut self, label: &str) -> &mut Self {
        self.add(Item::Jump(opcode::JUMPI, label.to_string()))
    }

    /// `CALL` the function with global index `func`. In a `vm-isa-2` program
    /// the assembler writes the slot of `func` in this function's import list.
    pub fn call(&mut self, func: u32) -> &mut Self {
        self.add(Item::Call(func))
    }

    pub fn trap(&mut self, reason: u8) -> &mut Self {
        self.add(Item::Trap(reason))
    }

    /// `XOP op mode`, valid only in a `vm-isa-2` program.
    pub fn xop(&mut self, op: u8, mode: u8) -> &mut Self {
        self.add(Item::Xop(op, mode))
    }
}

/// A multi-function program. Functions are laid out in declaration order, so
/// `entry_pc` is strictly increasing and function 0 starts at 0.
#[derive(Clone)]
pub struct Program {
    funcs: Vec<FuncAsm>,
    isa: Isa,
}

impl Default for Program {
    fn default() -> Program {
        Program::new()
    }
}

impl Program {
    /// A `vm-isa-1` program.
    pub fn new() -> Program {
        Program::with_isa(Isa::V1)
    }

    /// A program declaring `isa` and its gas schedule.
    pub fn with_isa(isa: Isa) -> Program {
        Program {
            funcs: Vec::new(),
            isa,
        }
    }

    pub fn func(&mut self, nargs: u16, nrets: u16) -> &mut FuncAsm {
        self.push_func(FuncAsm::new(nargs, nrets));
        self.funcs.last_mut().unwrap()
    }

    pub fn push_func(&mut self, func: FuncAsm) {
        self.funcs.push(func);
    }

    fn bases(&self) -> Vec<u32> {
        let mut bases = Vec::with_capacity(self.funcs.len());
        let mut off = 0u32;
        for f in &self.funcs {
            bases.push(off);
            off += f.len;
        }
        bases
    }

    /// Each function's `vm-isa-2` import list: its callees' global indices in
    /// first-use order, without duplicates, as the verifier requires. Empty in
    /// `vm-isa-1`.
    fn import_lists(&self) -> Vec<Vec<u32>> {
        self.funcs
            .iter()
            .map(|f| {
                let mut list: Vec<u32> = Vec::new();
                if self.isa == Isa::V2 {
                    for item in &f.items {
                        if let Item::Call(g) = item
                            && !list.contains(g)
                        {
                            list.push(*g);
                        }
                    }
                }
                list
            })
            .collect()
    }

    /// Emits the container with the given per-function `declared_max_stack`.
    pub fn assemble_with_declared(&self, declared: &[u32]) -> Vec<u8> {
        assert_eq!(declared.len(), self.funcs.len());
        let bases = self.bases();
        let imports = self.import_lists();
        let code_len: u32 = self.funcs.iter().map(|f| f.len).sum();

        let mut code = Vec::with_capacity(code_len as usize);
        for (fi, f) in self.funcs.iter().enumerate() {
            // Labels hold the value a jump immediate encodes.
            let mut labels: HashMap<&str, u32> = HashMap::new();
            let mut off = bases[fi] - self.isa.jump_base(bases[fi]);
            for item in &f.items {
                if let Item::Label(name) = item {
                    labels.insert(name.as_str(), off);
                }
                off += item.len();
            }
            for item in &f.items {
                match item {
                    Item::Op(op) => code.push(*op),
                    Item::Label(_) => {}
                    Item::Push(bytes) => {
                        code.push(PUSH1 + bytes.len() as u8 - 1);
                        code.extend_from_slice(bytes);
                    }
                    Item::Jump(op, label) => {
                        let target = *labels
                            .get(label.as_str())
                            .unwrap_or_else(|| panic!("undefined label {label}"));
                        code.push(*op);
                        code.extend_from_slice(&target.to_be_bytes());
                    }
                    Item::Call(g) => {
                        let imm = match self.isa {
                            Isa::V1 => *g,
                            Isa::V2 => imports[fi].iter().position(|c| c == g).unwrap() as u32,
                        };
                        code.push(opcode::CALL);
                        code.extend_from_slice(&imm.to_be_bytes());
                    }
                    Item::Trap(reason) => {
                        code.push(opcode::TRAP);
                        code.push(*reason);
                    }
                    Item::Xop(op, mode) => code.extend_from_slice(&[opcode::XOP, *op, *mode]),
                }
            }
        }
        debug_assert_eq!(code.len(), code_len as usize);

        let import_count: usize = imports.iter().map(Vec::len).sum();
        let mut out =
            Vec::with_capacity(24 + 16 * self.funcs.len() + 4 * import_count + code.len());
        out.extend_from_slice(&crate::verifier::MAGIC);
        out.extend_from_slice(&self.isa.version().to_be_bytes());
        out.extend_from_slice(&self.isa.header_flags().to_be_bytes());
        out.extend_from_slice(&self.isa.gas_schedule_id().to_be_bytes());
        out.extend_from_slice(&code_len.to_be_bytes());
        out.extend_from_slice(&(self.funcs.len() as u32).to_be_bytes());
        out.extend_from_slice(&(import_count as u32).to_be_bytes());
        for (i, f) in self.funcs.iter().enumerate() {
            out.extend_from_slice(&bases[i].to_be_bytes());
            out.extend_from_slice(&f.nargs.to_be_bytes());
            out.extend_from_slice(&f.nrets.to_be_bytes());
            out.extend_from_slice(&declared[i].to_be_bytes());
            out.extend_from_slice(&(imports[i].len() as u16).to_be_bytes());
            out.extend_from_slice(&[f.fflags, 0]); // fflags, reserved
        }
        for g in imports.iter().flatten() {
            out.extend_from_slice(&g.to_be_bytes());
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
        self.build_with_bytes(profile, top_entry).map(|(_, a)| a)
    }

    /// [`Program::build`], also returning the exact verified bytes.
    pub fn build_with_bytes(
        &self,
        profile: &Profile,
        top_entry: Option<usize>,
    ) -> Result<(Vec<u8>, VerifiedArtifact), RejectReason> {
        let mut declared = vec![0u32; self.funcs.len()];
        for _ in 0..=self.funcs.len() {
            let bytes = self.assemble_with_declared(&declared);
            match verify(&bytes, profile, top_entry) {
                Ok(a) => return Ok((bytes, a)),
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
