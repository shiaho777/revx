use anyhow::{Context, Result, bail};
use revx_analysis::ssa::{
    BinOpKind, BlockId, Operand, SsaFunction, SsaOp, UnaryOpKind, lift_arm64_to_ssa,
    lift_x64_to_ssa,
};
use revx_core::{
    Architecture, BasicBlock, Function, Instruction, Reference, ReferenceKind, Variable,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub mod fuzz;

const STACK_BASE: u64 = 0x10_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestVector {
    #[serde(default)]
    pub args: Vec<i64>,
    #[serde(default)]
    pub expected: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationMismatch {
    pub vector_index: usize,
    pub args: Vec<i64>,
    pub raw_result: Option<i64>,
    pub ssa_result: Option<i64>,
    pub expected: Option<i64>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub function: String,
    pub address: u64,
    pub architecture: String,
    pub status: String,
    pub tested_vectors: usize,
    pub mismatches: Vec<VerificationMismatch>,
    pub unsupported_reasons: Vec<String>,
    pub supported_subset: String,
    pub provenance: VerificationProvenance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationProvenance {
    pub source: String,
    pub basis: String,
    pub scope: String,
}

pub fn default_vectors(argument_count: usize) -> Vec<TestVector> {
    let make = |values: &[i64]| TestVector {
        args: values.iter().take(argument_count).copied().collect(),
        expected: None,
    };
    let mut vectors = vec![make(&[]), make(&[1]), make(&[1, 2, 3, 4]), make(&[-1, 7])];
    vectors.push(make(&[0x7fff_ffff, 1, 2, 3]));
    vectors.push(make(&[i64::MIN + 1, -3, 5, 7]));
    if argument_count > 0 {
        vectors.push(TestVector {
            args: (0..argument_count).map(|index| index as i64 + 1).collect(),
            expected: None,
        });
    }
    vectors
}

struct RawMachine {
    arch: Architecture,
    regs: HashMap<String, i64>,
    memory: HashMap<u64, i64>,
    flag_n: bool,
    flag_z: bool,
    flag_c: bool,
    flag_v: bool,
}

impl RawMachine {
    fn new(arch: Architecture, arguments: &[Variable], args: &[i64]) -> Result<Self> {
        let mut regs = HashMap::new();
        for (index, value) in args.iter().enumerate() {
            let register = arguments
                .get(index)
                .map(|argument| argument.location.trim().to_ascii_lowercase())
                .filter(|location| !location.is_empty())
                .unwrap_or_else(|| default_arg_register(arch, index).to_string());
            regs.insert(normalize_raw_register(&register), *value);
        }
        match arch {
            Architecture::Arm64 => {
                regs.insert("sp".to_string(), STACK_BASE as i64);
                regs.insert("fp".to_string(), 0);
                regs.insert("lr".to_string(), 0);
                regs.insert("xzr".to_string(), 0);
                regs.insert("wzr".to_string(), 0);
                for index in 0..=28 {
                    regs.entry(format!("x{index}")).or_insert(0);
                }
            }
            Architecture::X86_64 => {
                regs.insert("rsp".to_string(), STACK_BASE as i64);
                regs.insert("rbp".to_string(), 0);
                for register in [
                    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
                    "r13", "r14", "r15",
                ] {
                    regs.entry(register.to_string()).or_insert(0);
                }
            }
            _ => {}
        }
        Ok(Self {
            arch,
            regs,
            memory: HashMap::new(),
            flag_n: false,
            flag_z: false,
            flag_c: false,
            flag_v: false,
        })
    }

    fn get(&self, register: &str) -> Result<i64> {
        let canonical = match self.arch {
            Architecture::X86_64 => normalize_x64_register(register),
            _ => normalize_raw_register(register),
        };
        let value = self
            .regs
            .get(&canonical)
            .copied()
            .with_context(|| format!("uninitialized register {canonical}"))?;
        if self.arch == Architecture::X86_64 {
            let width = x64_register_width(register).unwrap_or(64);
            Ok(match width {
                8 => value & 0xff,
                16 => value & 0xffff,
                32 => value as u32 as i64,
                _ => value,
            })
        } else if is_w_register(register) {
            Ok(value as u32 as i64)
        } else {
            Ok(value)
        }
    }

    fn set(&mut self, register: &str, value: i64) {
        let canonical = match self.arch {
            Architecture::X86_64 => normalize_x64_register(register),
            _ => normalize_raw_register(register),
        };
        if self.arch == Architecture::X86_64 {
            let width = x64_register_width(register).unwrap_or(64);
            let old = self.regs.get(&canonical).copied().unwrap_or(0);
            let stored = match width {
                8 => (old & !0xff) | (value & 0xff),
                16 => (old & !0xffff) | (value & 0xffff),
                32 => value as u32 as i64,
                _ => value,
            };
            self.regs.insert(canonical, stored);
            return;
        }
        let value = if is_w_register(register) {
            value as u32 as i64
        } else {
            value
        };
        self.regs.insert(canonical, value);
    }

    fn load_memory(&self, address: u64) -> i64 {
        self.memory.get(&address).copied().unwrap_or(0)
    }

    fn store_memory(&mut self, address: u64, value: i64) {
        self.memory.insert(address, value);
    }

    fn set_flags_sub(&mut self, left: i64, right: i64) {
        let result = left.wrapping_sub(right);
        self.flag_n = result < 0;
        self.flag_z = result == 0;
        self.flag_c = (left as u64) >= (right as u64);
        self.flag_v = ((left ^ right) & (left ^ result)) < 0;
    }

    fn set_flags_add(&mut self, left: i64, right: i64) {
        let result = left.wrapping_add(right);
        self.flag_n = result < 0;
        self.flag_z = result == 0;
        self.flag_c = (left as u64) > u64::MAX - (right as u64);
        self.flag_v = ((left ^ result) & (right ^ result)) < 0;
    }

    fn set_flags_logic(&mut self, result: i64) {
        self.flag_n = result < 0;
        self.flag_z = result == 0;
        self.flag_c = false;
        self.flag_v = false;
    }

    fn eval_cond(&self, cond: &str) -> bool {
        match cond.trim_start_matches("b.") {
            "eq" | "z" => self.flag_z,
            "ne" | "nz" => !self.flag_z,
            "mi" => self.flag_n,
            "pl" => !self.flag_n,
            "vs" => self.flag_v,
            "vc" => !self.flag_v,
            "cs" | "hs" => self.flag_c,
            "cc" | "lo" => !self.flag_c,
            "hi" => self.flag_c && !self.flag_z,
            "ls" => !self.flag_c || self.flag_z,
            "ge" => self.flag_n == self.flag_v,
            "lt" => self.flag_n != self.flag_v,
            "gt" => !self.flag_z && self.flag_n == self.flag_v,
            "le" => self.flag_z || self.flag_n != self.flag_v,
            "al" => true,
            "nv" => false,
            _ => false,
        }
    }

    fn run(
        &mut self,
        blocks: &[BasicBlock],
        references: &[Reference],
        ret_register: &str,
        max_steps: usize,
    ) -> Result<i64> {
        let mut steps = 0usize;
        let first = blocks.first().context("function has no basic blocks")?;
        let block_by_address = blocks
            .iter()
            .map(|block| (block.address, block))
            .collect::<HashMap<_, _>>();
        let mut refs_by_from: HashMap<u64, Vec<&Reference>> = HashMap::new();
        for reference in references {
            refs_by_from
                .entry(reference.from)
                .or_default()
                .push(reference);
        }
        let mut current = first;
        'blocks: loop {
            for instruction in &current.instructions {
                steps += 1;
                if steps > max_steps {
                    bail!("instruction step limit {max_steps} exceeded");
                }
                let text = instruction.text.trim();
                if text.is_empty() || text == "nop" || text == "endbr64" {
                    continue;
                }
                if is_ret(text) {
                    return self.get(ret_register);
                }
                if self.arch == Architecture::Arm64 {
                    let refs = refs_by_from
                        .get(&instruction.address)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    if let Some(target) = self.arm64_branch_target(text, refs)? {
                        current = block_by_address.get(&target).with_context(|| {
                            format!("branch target {target:#x} is not a basic block")
                        })?;
                        continue 'blocks;
                    }
                } else if self.arch == Architecture::X86_64 {
                    let refs = refs_by_from
                        .get(&instruction.address)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    if let Some(target) = self.x64_branch_target(text, refs) {
                        current = block_by_address.get(&target).with_context(|| {
                            format!("branch target {target:#x} is not a basic block")
                        })?;
                        continue 'blocks;
                    }
                }
                match self.arch {
                    Architecture::Arm64 => self.exec_arm64(instruction, text)?,
                    Architecture::X86_64 => self.exec_x64(instruction, text)?,
                    other => bail!("unsupported architecture for raw execution: {other:?}"),
                }
            }
            current = blocks
                .iter()
                .filter(|block| block.address > current.address)
                .min_by_key(|block| block.address)
                .context("block has no fallthrough and no branch target")?;
        }
    }

    fn arm64_branch_target(&self, text: &str, references: &[&Reference]) -> Result<Option<u64>> {
        let opcode = text.split_whitespace().next().unwrap_or("");
        if opcode == "b" {
            return Ok(references
                .iter()
                .find(|reference| {
                    matches!(reference.kind, ReferenceKind::Jump | ReferenceKind::Branch)
                })
                .map(|reference| reference.to));
        }
        if opcode == "cbz" || opcode == "cbnz" {
            let register = text
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .trim_end_matches(',');
            let value = self.get(register)?;
            let taken = if opcode == "cbz" {
                value == 0
            } else {
                value != 0
            };
            return Ok(self.select_branch_target(references, taken));
        }
        if opcode == "tbz" || opcode == "tbnz" {
            let register = text
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .trim_end_matches(',');
            let bit = text
                .split(',')
                .nth(1)
                .and_then(|token| parse_immediate(token.trim()))
                .unwrap_or(0) as u32
                & 63;
            let value = self.get(register)?;
            let set = ((value as u64) >> bit) & 1 == 1;
            let taken = if opcode == "tbz" { !set } else { set };
            return Ok(self.select_branch_target(references, taken));
        }
        if let Some(condition) = opcode.strip_prefix("b.") {
            let taken = self.eval_cond(condition);
            return Ok(self.select_branch_target(references, taken));
        }
        Ok(None)
    }

    fn select_branch_target(&self, references: &[&Reference], taken: bool) -> Option<u64> {
        let primary = if taken {
            ReferenceKind::BranchTrue
        } else {
            ReferenceKind::BranchFalse
        };
        references
            .iter()
            .find(|reference| reference.kind == primary)
            .or_else(|| {
                (!taken)
                    .then(|| {
                        references
                            .iter()
                            .find(|reference| reference.kind == ReferenceKind::Fallthrough)
                    })
                    .flatten()
            })
            .map(|reference| reference.to)
    }

    fn exec_arm64(&mut self, instruction: &Instruction, text: &str) -> Result<()> {
        let first = text.split_whitespace().next().unwrap_or("");
        if matches!(
            first,
            "str"
                | "ldr"
                | "strb"
                | "strh"
                | "ldrb"
                | "ldrh"
                | "ldrsb"
                | "ldrsh"
                | "ldrsw"
                | "stur"
                | "sturb"
                | "sturh"
                | "ldur"
                | "ldurb"
                | "ldurh"
                | "ldursw"
        ) {
            let rest = text[first.len()..].trim();
            let (reg, mem) = rest
                .split_once(',')
                .with_context(|| format!("arm64 {first} missing operands"))?;
            let reg = reg.trim();
            let (base, offset, index, delta) = parse_arm64_memory_operand(mem)?;
            let base_value = self.get(&base)?;
            let mut address = (base_value as u64).wrapping_add(offset as u64);
            if let Some((index_register, shift)) = index {
                let index_value = self.get(&index_register)? as u64;
                address = address.wrapping_add(index_value.wrapping_shl(shift));
            }
            if matches!(first, "str" | "strb" | "strh" | "stur" | "sturb" | "sturh") {
                let value = self.get(reg)?;
                let stored = match first {
                    "strb" | "sturb" => value & 0xff,
                    "strh" | "sturh" => value & 0xffff,
                    _ => value,
                };
                self.store_memory(address, stored);
            } else {
                let raw = self.load_memory(address);
                let value = match first {
                    "ldrb" | "ldurb" => raw & 0xff,
                    "ldrh" | "ldurh" => raw & 0xffff,
                    "ldrsb" => (raw as i8) as i64,
                    "ldrsh" => (raw as i16) as i64,
                    "ldrsw" | "ldursw" => (raw as i32) as i64,
                    _ => raw,
                };
                self.set(reg, value);
            }
            if delta != 0 {
                self.set(&base, base_value.wrapping_add(delta));
            }
            return Ok(());
        }
        if first == "stp" || first == "ldp" {
            let rest = text[first.len()..].trim();
            let mut fields = rest.splitn(3, ',');
            let first_reg = fields
                .next()
                .context("arm64 stp/ldp missing first register")?
                .trim();
            let second_reg = fields
                .next()
                .context("arm64 stp/ldp missing second register")?
                .trim();
            let mem = fields
                .next()
                .context("arm64 stp/ldp missing memory operand")?
                .trim();
            let (Some(base), offset, writeback) = parse_arm64_pair_mem(mem) else {
                bail!("invalid arm64 stp/ldp memory operand: {mem}");
            };
            let base_value = self.get(&base)?;
            let address0 = (base_value as u64).wrapping_add(offset as u64);
            let address1 = address0.wrapping_add(8);
            if first == "stp" {
                self.store_memory(address0, self.get(first_reg)?);
                self.store_memory(address1, self.get(second_reg)?);
            } else {
                let value0 = self.load_memory(address0);
                let value1 = self.load_memory(address1);
                self.set(first_reg, value0);
                self.set(second_reg, value1);
            }
            if writeback {
                self.set(&base, base_value.wrapping_add(offset));
            }
            return Ok(());
        }
        let parts = split_operands(text);
        let Some(opcode) = parts.first() else {
            return Ok(());
        };
        let args = &parts[1..];
        match opcode.as_str() {
            "mov" | "movz" | "movn" => {
                let dst = args.first().context("mov missing dst")?;
                let src = args.get(1).context("mov missing src")?;
                let value = if let Some(imm) = parse_immediate(src) {
                    imm
                } else {
                    self.get(src)?
                };
                self.set(dst, value);
            }
            "add" | "sub" | "adds" | "subs" | "mul" | "sdiv" | "udiv" | "and" | "ands" | "orr"
            | "eor" | "lsl" | "lsr" | "asr" | "ror" => {
                if args.len() < 3 {
                    bail!(
                        "arm64 {} at {:#x} requires 3 operands",
                        opcode,
                        instruction.address
                    );
                }
                let dst = &args[0];
                let lhs = self.get(&args[1])?;
                let mut rhs = if let Some(imm) = parse_immediate(&args[2]) {
                    imm
                } else {
                    self.get(&args[2])?
                };
                if args.len() >= 5 && matches!(args[3].as_str(), "lsl" | "lsr" | "asr") {
                    let amount = parse_immediate(&args[4]).unwrap_or(0) as u32 & 63;
                    rhs = match args[3].as_str() {
                        "lsl" => ((rhs as u64) << amount) as i64,
                        "lsr" => ((rhs as u64) >> amount) as i64,
                        "asr" => rhs >> amount,
                        _ => rhs,
                    };
                }
                let value = match opcode.as_str() {
                    "add" => lhs.wrapping_add(rhs),
                    "sub" => lhs.wrapping_sub(rhs),
                    "adds" => {
                        self.set_flags_add(lhs, rhs);
                        lhs.wrapping_add(rhs)
                    }
                    "subs" => {
                        self.set_flags_sub(lhs, rhs);
                        lhs.wrapping_sub(rhs)
                    }
                    "mul" => lhs.wrapping_mul(rhs),
                    "sdiv" => {
                        if rhs == 0 {
                            0
                        } else {
                            lhs.wrapping_div(rhs)
                        }
                    }
                    "udiv" => {
                        if rhs == 0 {
                            0
                        } else {
                            ((lhs as u64) / (rhs as u64)) as i64
                        }
                    }
                    "and" => lhs & rhs,
                    "ands" => {
                        let result = lhs & rhs;
                        self.set_flags_logic(result);
                        result
                    }
                    "orr" => lhs | rhs,
                    "eor" => lhs ^ rhs,
                    "lsl" => ((lhs as u64) << (rhs as u32 & 63)) as i64,
                    "lsr" => ((lhs as u64) >> (rhs as u32 & 63)) as i64,
                    "asr" => lhs >> (rhs as u32 & 63),
                    "ror" => ((lhs as u64).rotate_right(rhs as u32 & 63)) as i64,
                    _ => unreachable!(),
                };
                self.set(dst, value);
            }
            "madd" | "msub" => {
                if args.len() < 4 {
                    bail!(
                        "arm64 {} at {:#x} requires 4 operands",
                        opcode,
                        instruction.address
                    );
                }
                let dst = &args[0];
                let left = self.get(&args[1])?;
                let right = self.get(&args[2])?;
                let addend = self.get(&args[3])?;
                let product = left.wrapping_mul(right);
                let value = if opcode == "madd" {
                    addend.wrapping_add(product)
                } else {
                    addend.wrapping_sub(product)
                };
                self.set(dst, value);
            }
            "movk" => {
                if args.len() < 2 {
                    bail!("arm64 movk at {:#x} requires operands", instruction.address);
                }
                let dst = &args[0];
                let imm = parse_immediate(&args[1]).unwrap_or(0) as u64 & 0xffff;
                let mut shift = 0u32;
                if args.len() >= 5 && args[3] == "lsl" {
                    shift = parse_immediate(&args[4]).unwrap_or(0) as u32;
                }
                let base = self.get(dst).unwrap_or(0) as u64;
                let mask = if shift >= 64 {
                    0u64
                } else {
                    !(0xffffu64 << shift)
                };
                let next = (base & mask) | (imm << shift.min(63));
                self.set(dst, next as i64);
            }
            "adrp" => {
                let dst = args.first().context("adrp missing dst")?;
                let rest = text[first.len()..].trim();
                let imm = if let Some(index) = rest.find("$+") {
                    parse_immediate(
                        rest[index + 2..]
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .trim_end_matches(','),
                    )
                    .unwrap_or(0)
                } else if let Some(index) = rest.find("$-") {
                    -parse_immediate(
                        rest[index + 2..]
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .trim_end_matches(','),
                    )
                    .unwrap_or(0)
                } else {
                    parse_immediate(&args[1]).unwrap_or(0)
                };
                let page = (instruction.address & !0xfff).wrapping_add(imm as u64) & !0xfff;
                self.set(dst, page as i64);
            }
            "neg" => {
                let dst = args.first().context("neg missing dst")?;
                let src = args.get(1).context("neg missing src")?;
                self.set(dst, self.get(src)?.wrapping_neg());
            }
            "cmp" => {
                let lhs = args.first().context("cmp missing lhs")?;
                let rhs = args.get(1).context("cmp missing rhs")?;
                let left = if let Some(imm) = parse_immediate(lhs) {
                    imm
                } else {
                    self.get(lhs)?
                };
                let right = if let Some(imm) = parse_immediate(rhs) {
                    imm
                } else {
                    self.get(rhs)?
                };
                self.set_flags_sub(left, right);
            }
            "csel" | "csinc" | "csinv" | "csneg" => {
                if args.len() < 4 {
                    bail!(
                        "arm64 {} at {:#x} requires 4 operands",
                        opcode,
                        instruction.address
                    );
                }
                let dst = &args[0];
                let true_value = self.get(&args[1])?;
                let false_source = self.get(&args[2])?;
                let condition = self.eval_cond(&args[3]);
                let false_value = match opcode.as_str() {
                    "csinc" => false_source.wrapping_add(1),
                    "csinv" => !false_source,
                    "csneg" => false_source.wrapping_neg(),
                    _ => false_source,
                };
                self.set(dst, if condition { true_value } else { false_value });
            }
            "cinc" | "cneg" => {
                if args.len() < 3 {
                    bail!(
                        "arm64 {} at {:#x} requires 3 operands",
                        opcode,
                        instruction.address
                    );
                }
                let dst = &args[0];
                let source = self.get(&args[1])?;
                let condition = self.eval_cond(&args[2]);
                let value = match opcode.as_str() {
                    "cinc" => {
                        if condition {
                            source.wrapping_add(1)
                        } else {
                            source
                        }
                    }
                    "cneg" => {
                        if condition {
                            source.wrapping_neg()
                        } else {
                            source
                        }
                    }
                    _ => unreachable!(),
                };
                self.set(dst, value);
            }
            other => bail!(
                "unsupported arm64 instruction at {:#x}: {other}",
                instruction.address
            ),
        }
        Ok(())
    }

    fn x64_branch_target(&self, text: &str, references: &[&Reference]) -> Option<u64> {
        let opcode = text.split_whitespace().next().unwrap_or("");
        if opcode == "jmp" {
            return references
                .iter()
                .find(|reference| {
                    matches!(reference.kind, ReferenceKind::Jump | ReferenceKind::Branch)
                })
                .map(|reference| reference.to);
        }
        let condition = match opcode {
            "je" | "jz" => Some("eq"),
            "jne" | "jnz" => Some("ne"),
            "jl" | "jnge" => Some("lt"),
            "jle" | "jng" => Some("le"),
            "jg" | "jnle" => Some("gt"),
            "jge" | "jnl" => Some("ge"),
            "jb" | "jnae" | "jc" => Some("lo"),
            "jbe" | "jna" => Some("ls"),
            "ja" | "jnbe" => Some("hi"),
            "jae" | "jnb" | "jnc" => Some("hs"),
            _ => None,
        }?;
        let taken = self.eval_cond(condition);
        self.select_branch_target(references, taken)
    }

    fn exec_x64(&mut self, instruction: &Instruction, text: &str) -> Result<()> {
        let trimmed = text.trim();
        let (opcode, rest) = trimmed
            .split_once(|character: char| character.is_whitespace())
            .unwrap_or((trimmed, ""));
        let args = split_x64_operands(rest);
        match opcode {
            "mov" | "movabs" => {
                let dst = args.first().context("mov missing dst")?;
                let src = args.get(1).context("mov missing src")?;
                let value = self.read_x64_operand(src)?;
                self.write_x64_operand(dst, value)?;
            }
            "movzx" | "movsx" | "movsxd" => {
                let dst = args.first().context("movzx/movsx missing dst")?;
                let src = args.get(1).context("movzx/movsx missing src")?;
                let width = x64_operand_width(src);
                let raw = self.read_x64_operand(src)?;
                let value = if opcode == "movzx" {
                    mask_width(raw, width)
                } else {
                    sign_extend_width(raw, width)
                };
                self.write_x64_operand(dst, value)?;
            }
            op if op.starts_with("cmov") => {
                if args.len() < 2 {
                    bail!(
                        "x64 {} at {:#x} requires 2 operands",
                        op,
                        instruction.address
                    );
                }
                let condition = match &op[4..] {
                    "e" | "z" => Some("eq"),
                    "ne" | "nz" => Some("ne"),
                    "l" | "nge" => Some("lt"),
                    "le" | "ng" => Some("le"),
                    "g" | "nle" => Some("gt"),
                    "ge" | "nl" => Some("ge"),
                    "b" | "nae" | "c" => Some("lo"),
                    "be" | "na" => Some("ls"),
                    "a" | "nbe" => Some("hi"),
                    "ae" | "nb" | "nc" => Some("hs"),
                    "s" => Some("mi"),
                    "ns" => Some("pl"),
                    "o" => Some("vs"),
                    "no" => Some("vc"),
                    _ => None,
                };
                if condition.is_some_and(|condition| self.eval_cond(condition)) {
                    let value = self.read_x64_operand(&args[1])?;
                    self.write_x64_operand(&args[0], value)?;
                }
            }
            op if op.starts_with("set") && op.len() > 3 => {
                let dst = args.first().context("setcc missing destination")?;
                let condition = match &op[3..] {
                    "e" | "z" => Some("eq"),
                    "ne" | "nz" => Some("ne"),
                    "l" | "nge" => Some("lt"),
                    "le" | "ng" => Some("le"),
                    "g" | "nle" => Some("gt"),
                    "ge" | "nl" => Some("ge"),
                    "b" | "nae" | "c" => Some("lo"),
                    "be" | "na" => Some("ls"),
                    "a" | "nbe" => Some("hi"),
                    "ae" | "nb" | "nc" => Some("hs"),
                    "s" => Some("mi"),
                    "ns" => Some("pl"),
                    "o" => Some("vs"),
                    "no" => Some("vc"),
                    _ => None,
                };
                let value = if condition.is_some_and(|condition| self.eval_cond(condition)) {
                    1
                } else {
                    0
                };
                self.write_x64_operand(dst, value)?;
            }
            "neg" => {
                let dst = args.first().context("neg missing dst")?;
                let old = self.read_x64_operand(dst)?;
                let value = old.wrapping_neg();
                self.set_flags_sub(0, old);
                self.write_x64_operand(dst, value)?;
            }
            "add" | "sub" | "imul" | "and" | "or" | "xor" | "shl" | "sar" | "shr" | "rol"
            | "ror" | "cmp" | "test" => {
                if args.len() < 2 {
                    bail!(
                        "x64 {} at {:#x} requires 2 operands",
                        opcode,
                        instruction.address
                    );
                }
                let dst = &args[0];
                let (lhs, rhs) = if opcode == "imul" && args.len() >= 3 {
                    (
                        self.read_x64_operand(&args[1])?,
                        self.read_x64_operand(&args[2])?,
                    )
                } else {
                    let lhs = if opcode == "xor" && args[0] == args[1] {
                        0
                    } else {
                        self.read_x64_operand(dst)?
                    };
                    (lhs, self.read_x64_operand(&args[1])?)
                };
                if opcode == "cmp" {
                    self.set_flags_sub(lhs, rhs);
                    return Ok(());
                }
                if opcode == "test" {
                    self.set_flags_logic(lhs & rhs);
                    return Ok(());
                }
                let value = match opcode {
                    "add" => lhs.wrapping_add(rhs),
                    "sub" => lhs.wrapping_sub(rhs),
                    "imul" => lhs.wrapping_mul(rhs),
                    "and" => lhs & rhs,
                    "or" => lhs | rhs,
                    "xor" => lhs ^ rhs,
                    "shl" => ((lhs as u64) << (rhs as u32 & 63)) as i64,
                    "sar" => lhs >> (rhs as u32 & 63),
                    "shr" => ((lhs as u64) >> (rhs as u32 & 63)) as i64,
                    "rol" => ((lhs as u64).rotate_left(rhs as u32 & 63)) as i64,
                    "ror" => ((lhs as u64).rotate_right(rhs as u32 & 63)) as i64,
                    _ => unreachable!(),
                };
                match opcode {
                    "add" => self.set_flags_add(lhs, rhs),
                    "sub" => self.set_flags_sub(lhs, rhs),
                    "and" | "or" | "xor" => self.set_flags_logic(value),
                    _ => {}
                }
                self.write_x64_operand(dst, value)?;
            }
            "cqo" => {
                let value = self.get("rax")?;
                self.set("rdx", if value < 0 { -1 } else { 0 });
            }
            "idiv" => {
                let divisor_operand = args.first().context("idiv missing divisor")?;
                let divisor = self.read_x64_operand(divisor_operand)?;
                if divisor == 0 {
                    bail!("division by zero in verification input");
                }
                let dividend = self.get("rax")?;
                self.set("rax", dividend.wrapping_div(divisor));
                self.set("rdx", dividend.wrapping_rem(divisor));
            }
            "inc" | "dec" => {
                let dst = args.first().context("inc/dec missing dst")?;
                let old = self.read_x64_operand(dst)?;
                let value = if opcode == "inc" {
                    old.wrapping_add(1)
                } else {
                    old.wrapping_sub(1)
                };
                self.write_x64_operand(dst, value)?;
            }
            "lea" => {
                let dst = args.first().context("lea missing dst")?;
                let src = args.get(1).context("lea missing src")?;
                let value = self.eval_lea(src)?;
                self.write_x64_operand(dst, value)?;
            }
            "push" => {
                let src = args.first().context("push missing src")?;
                let value = self.read_x64_operand(src)?;
                let stack = self.get("rsp")?.wrapping_sub(8);
                self.store_memory(stack as u64, value);
                self.set("rsp", stack);
            }
            "pop" => {
                let dst = args.first().context("pop missing dst")?;
                let stack = self.get("rsp")?;
                let value = self.load_memory(stack as u64);
                self.set("rsp", stack.wrapping_add(8));
                self.write_x64_operand(dst, value)?;
            }
            "leave" => {
                let frame = self.get("rbp")?;
                let saved = self.load_memory(frame as u64);
                self.set("rsp", frame.wrapping_add(8));
                self.set("rbp", saved);
            }
            "xchg" => {
                if args.len() < 2 {
                    bail!("x64 xchg at {:#x} requires 2 operands", instruction.address);
                }
                let left = self.read_x64_operand(&args[0])?;
                let right = self.read_x64_operand(&args[1])?;
                self.write_x64_operand(&args[0], right)?;
                self.write_x64_operand(&args[1], left)?;
            }
            "nop" | "endbr64" => {}
            other => bail!(
                "unsupported x64 instruction at {:#x}: {other}",
                instruction.address
            ),
        }
        Ok(())
    }

    fn read_x64_operand(&self, operand: &str) -> Result<i64> {
        if operand.contains('[') {
            let address = self.x64_memory_address(operand)?;
            Ok(self.load_memory(address))
        } else if let Some(imm) = parse_x64_immediate(operand) {
            Ok(imm)
        } else {
            self.get(operand)
        }
    }

    fn write_x64_operand(&mut self, operand: &str, value: i64) -> Result<()> {
        if operand.contains('[') {
            let address = self.x64_memory_address(operand)?;
            self.store_memory(address, value);
        } else {
            self.set(operand, value);
        }
        Ok(())
    }

    fn x64_memory_address(&self, mem: &str) -> Result<u64> {
        let trimmed = mem.trim();
        let start = trimmed
            .find('[')
            .with_context(|| format!("invalid x64 memory operand: {mem}"))?;
        let end = trimmed[start..]
            .find(']')
            .map(|offset| start + offset)
            .with_context(|| format!("invalid x64 memory operand: {mem}"))?;
        let inner = trimmed[start + 1..end].replace(' ', "");
        let mut terms = Vec::new();
        let mut term_start = 0usize;
        for (index, character) in inner.char_indices() {
            if index > 0 && (character == '+' || character == '-') {
                terms.push(inner[term_start..index].to_string());
                term_start = index;
            }
        }
        if term_start < inner.len() {
            terms.push(inner[term_start..].to_string());
        }
        let mut total = 0i64;
        for term in terms {
            let (sign, term) = if let Some(rest) = term.strip_prefix('-') {
                (-1i64, rest.to_string())
            } else if let Some(rest) = term.strip_prefix('+') {
                (1i64, rest.to_string())
            } else {
                (1i64, term)
            };
            let value = if let Some((register, scale)) = term.split_once('*') {
                let scale = scale
                    .parse::<i64>()
                    .with_context(|| format!("invalid x64 scale in {mem}"))?;
                self.get(register)?.wrapping_mul(scale)
            } else if let Some(imm) = parse_x64_immediate(&term) {
                imm
            } else {
                self.get(&term)?
            };
            total = total.wrapping_add(sign.wrapping_mul(value));
        }
        Ok(total as u64)
    }

    fn eval_lea(&self, src: &str) -> Result<i64> {
        let inner = src
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .replace(' ', "");
        let mut total = 0i64;
        let mut sign = 1i64;
        let mut token = String::new();
        for ch in inner.chars() {
            if ch == '+' || ch == '-' {
                total = total.wrapping_add(sign.wrapping_mul(self.lea_term(&token)?));
                token.clear();
                sign = if ch == '-' { -1 } else { 1 };
            } else {
                token.push(ch);
            }
        }
        if !token.is_empty() {
            total = total.wrapping_add(sign.wrapping_mul(self.lea_term(&token)?));
        }
        Ok(total)
    }

    fn lea_term(&self, term: &str) -> Result<i64> {
        if term.is_empty() {
            return Ok(0);
        }
        if let Some((left, right)) = term.split_once('*') {
            let scale = right
                .parse::<i64>()
                .with_context(|| format!("invalid lea scale in {term}"))?;
            return Ok(self.get(left)?.wrapping_mul(scale));
        }
        if let Some(imm) = parse_x64_immediate(term) {
            return Ok(imm);
        }
        self.get(term)
    }
}

fn split_operands(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

fn normalize_raw_register(register: &str) -> String {
    let register = register
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let lower = register.to_ascii_lowercase();
    if let Some(number) = lower.strip_prefix('w')
        && !number.is_empty()
        && number.chars().all(|character| character.is_ascii_digit())
    {
        return format!("x{number}");
    }
    match lower.as_str() {
        "x29" => "fp".to_string(),
        "x30" => "lr".to_string(),
        _ => lower,
    }
}

fn is_w_register(register: &str) -> bool {
    let lower = register
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    lower.strip_prefix('w').is_some_and(|rest| {
        !rest.is_empty() && rest.chars().all(|character| character.is_ascii_digit())
    })
}

fn normalize_x64_register(register: &str) -> String {
    let lower = register
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_start_matches('%')
        .to_ascii_lowercase();
    match lower.as_str() {
        "al" | "ah" | "ax" | "eax" => return "rax".to_string(),
        "bl" | "bh" | "bx" | "ebx" => return "rbx".to_string(),
        "cl" | "ch" | "cx" | "ecx" => return "rcx".to_string(),
        "dl" | "dh" | "dx" | "edx" => return "rdx".to_string(),
        "sil" | "si" | "esi" => return "rsi".to_string(),
        "dil" | "di" | "edi" => return "rdi".to_string(),
        "bpl" | "bp" | "ebp" => return "rbp".to_string(),
        "spl" | "sp" | "esp" => return "rsp".to_string(),
        _ => {}
    }
    if let Some(rest) = lower.strip_prefix('r')
        && rest.len() >= 2
        && let (digits, suffix) = rest.split_at(rest.len() - 1)
        && !digits.is_empty()
        && digits.chars().all(|character| character.is_ascii_digit())
        && matches!(suffix, "b" | "w" | "d")
    {
        return format!("r{digits}");
    }
    lower
}

fn x64_register_width(register: &str) -> Option<u32> {
    let lower = register
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_start_matches('%')
        .to_ascii_lowercase();
    match lower.as_str() {
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl" | "spl" => {
            return Some(8);
        }
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => return Some(16),
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" => return Some(32),
        _ => {}
    }
    if let Some(rest) = lower.strip_prefix('r')
        && rest.len() >= 2
        && let Some(suffix) = rest.chars().last()
    {
        let digits = &rest[..rest.len() - 1];
        if digits.chars().all(|character| character.is_ascii_digit()) {
            return match suffix {
                'b' => Some(8),
                'w' => Some(16),
                'd' => Some(32),
                _ => None,
            };
        }
    }
    if lower.starts_with('r') {
        Some(64)
    } else {
        None
    }
}

fn x64_operand_width(operand: &str) -> u32 {
    let lower = operand.to_ascii_lowercase();
    if lower.contains("byte ptr") {
        8
    } else if lower.contains("dword ptr") {
        32
    } else if lower.contains("qword ptr") {
        64
    } else if lower.contains("word ptr") {
        16
    } else {
        x64_register_width(operand).unwrap_or(64)
    }
}

fn mask_width(value: i64, width: u32) -> i64 {
    match width {
        8 => value & 0xff,
        16 => value & 0xffff,
        32 => value as u32 as i64,
        _ => value,
    }
}

fn sign_extend_width(value: i64, width: u32) -> i64 {
    match width {
        8 => (value as i8) as i64,
        16 => (value as i16) as i64,
        32 => (value as i32) as i64,
        _ => value,
    }
}

type Arm64MemoryOperand = (String, i64, Option<(String, u32)>, i64);

fn parse_arm64_memory_operand(mem: &str) -> Result<Arm64MemoryOperand> {
    let trimmed = mem.trim();
    let end = trimmed
        .rfind(']')
        .with_context(|| format!("invalid arm64 memory operand: {mem}"))?;
    let pre = trimmed[end..].starts_with("]!");
    let inner = trimmed[..=end]
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .with_context(|| format!("invalid arm64 memory operand: {mem}"))?;
    let mut parts = inner.split(',');
    let base = parts
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .context("arm64 memory operand missing base register")?
        .to_string();
    let mut offset = 0i64;
    let mut index = None;
    if let Some(second) = parts
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if let Some(value) = parse_immediate(second) {
            offset = value;
        } else {
            let mut shift = 0u32;
            if let Some(third) = parts.next().map(str::trim) {
                let mut tokens = third.split_whitespace();
                if tokens.next() == Some("lsl") {
                    let amount = tokens.next().unwrap_or("");
                    shift = parse_immediate(amount).unwrap_or(0) as u32 & 63;
                }
            }
            index = Some((second.to_string(), shift));
        }
    }
    let trailing = trimmed[end + 1..].trim();
    let delta = if pre {
        offset
    } else if let Some(rest) = trailing.strip_prefix(',') {
        parse_immediate(rest.trim()).context("invalid arm64 writeback offset")?
    } else {
        0
    };
    Ok((base, offset, index, delta))
}

fn parse_arm64_pair_mem(mem: &str) -> (Option<String>, i64, bool) {
    let trimmed = mem.trim();
    let pre = trimmed.contains("]!");
    let post = trimmed.contains("],");
    let writeback = pre || post;
    let inner = trimmed
        .trim_start_matches('[')
        .split(']')
        .next()
        .unwrap_or("")
        .trim();
    let mut parts = inner.split(',').map(str::trim);
    let base = parts
        .next()
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let offset = parts.next().and_then(parse_immediate).unwrap_or(0);
    (base, offset, writeback)
}

fn split_x64_operands(rest: &str) -> Vec<String> {
    let mut operands = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    for character in rest.chars() {
        match character {
            '[' => {
                depth += 1;
                current.push(character);
            }
            ']' => {
                depth = depth.saturating_sub(1);
                current.push(character);
            }
            ',' if depth == 0 => {
                let operand = current.trim();
                if !operand.is_empty() {
                    operands.push(operand.to_string());
                }
                current.clear();
            }
            _ => current.push(character),
        }
    }
    let operand = current.trim();
    if !operand.is_empty() {
        operands.push(operand.to_string());
    }
    if operands.len() == 1
        && operands[0].contains(char::is_whitespace)
        && !operands[0].contains('[')
    {
        operands
            .remove(0)
            .split_whitespace()
            .map(str::to_string)
            .collect()
    } else {
        operands
    }
}

fn default_arg_register(arch: Architecture, index: usize) -> &'static str {
    match arch {
        Architecture::Arm64 => match index {
            0 => "x0",
            1 => "x1",
            2 => "x2",
            3 => "x3",
            4 => "x4",
            5 => "x5",
            6 => "x6",
            _ => "x7",
        },
        Architecture::X86_64 => match index {
            0 => "rdi",
            1 => "rsi",
            2 => "rdx",
            3 => "rcx",
            4 => "r8",
            5 => "r9",
            _ => "r10",
        },
        _ => "arg",
    }
}

fn parse_immediate(value: &str) -> Option<i64> {
    let cleaned = value.trim().trim_start_matches('#').trim_start_matches('$');
    if cleaned.is_empty() {
        return None;
    }
    if let Some(hex) = cleaned.strip_prefix("0x") {
        return i64::from_str_radix(hex.trim_start_matches('-'), 16)
            .ok()
            .map(|value| {
                if cleaned.starts_with("-0x") {
                    -value
                } else {
                    value
                }
            });
    }
    if let Some(hex) = cleaned.strip_prefix("-0x") {
        return i64::from_str_radix(hex, 16).ok().map(|value| -value);
    }
    cleaned.parse::<i64>().ok()
}

fn parse_x64_immediate(value: &str) -> Option<i64> {
    let cleaned = value.trim().trim_start_matches('$');
    if let Some(hex) = cleaned
        .strip_suffix('h')
        .or_else(|| cleaned.strip_suffix('H'))
    {
        let negative = hex.starts_with('-');
        let digits = hex.strip_prefix('-').unwrap_or(hex);
        return u64::from_str_radix(digits, 16).ok().map(|value| {
            if negative {
                (value as i64).wrapping_neg()
            } else {
                value as i64
            }
        });
    }
    parse_immediate(cleaned)
}

fn is_ret(text: &str) -> bool {
    text == "ret"
        || text == "retn"
        || text.starts_with("ret ")
        || text == "retaa"
        || text == "retab"
}

struct SsaEvaluator<'a> {
    func: &'a SsaFunction,
    values: HashMap<u32, i64>,
    memory: HashMap<u64, i64>,
    symbols: HashMap<String, i64>,
    reg_state: HashMap<String, i64>,
    id_to_reg: HashMap<u32, String>,
    return_value: Option<i64>,
    steps: usize,
    max_steps: usize,
}

impl<'a> SsaEvaluator<'a> {
    fn new(func: &'a SsaFunction, symbols: HashMap<String, i64>, max_steps: usize) -> Self {
        let mut id_to_reg = HashMap::new();
        for defs in &func.defs {
            for (reg, id) in defs.iter_pairs() {
                id_to_reg.insert(id.0, reg.to_string());
            }
        }
        Self {
            func,
            values: HashMap::new(),
            memory: HashMap::new(),
            reg_state: symbols.clone(),
            id_to_reg,
            symbols,
            return_value: None,
            steps: 0,
            max_steps,
        }
    }

    fn eval_operand(&self, operand: &Operand) -> Result<i64> {
        match operand {
            Operand::Value(id) => self
                .values
                .get(&id.0)
                .copied()
                .with_context(|| format!("ssa value {} is not defined", id.0)),
            Operand::Constant(value) => Ok(*value),
            Operand::Symbol(name) => self
                .reg_state
                .get(name)
                .copied()
                .or_else(|| self.symbols.get(name).copied())
                .with_context(|| format!("unbound ssa symbol {name}")),
            Operand::Deref { .. } => {
                let address = self.eval_address(operand)?;
                Ok(self.memory.get(&address).copied().unwrap_or(0))
            }
        }
    }

    fn eval_address(&self, operand: &Operand) -> Result<u64> {
        match operand {
            Operand::Deref { base, offset } => {
                let base_value = self.eval_operand(base)?;
                Ok((base_value as u64).wrapping_add(*offset as u64))
            }
            other => Ok(self.eval_operand(other)? as u64),
        }
    }

    fn run(&mut self) -> Result<i64> {
        let value_map = self
            .func
            .values
            .iter()
            .map(|instruction| (instruction.id.0, instruction))
            .collect::<HashMap<_, _>>();
        let mut current = self.func.cfg.entry;
        let mut previous: Option<BlockId> = None;
        loop {
            let block = self
                .func
                .cfg
                .blocks
                .get(current.0 as usize)
                .with_context(|| format!("missing ssa block {}", current.0))?
                .clone();
            for phi_id in &block.phis {
                self.steps += 1;
                if self.steps > self.max_steps {
                    bail!("ssa step limit {} exceeded", self.max_steps);
                }
                let instruction = value_map
                    .get(&phi_id.0)
                    .with_context(|| format!("missing ssa phi {}", phi_id.0))?;
                let SsaOp::Phi { incoming } = &instruction.op else {
                    bail!("block phi id does not reference a Phi op");
                };
                let selected = previous
                    .and_then(|pred| {
                        incoming
                            .iter()
                            .find(|(block_id, _)| *block_id == pred)
                            .map(|(_, value)| *value)
                    })
                    .or_else(|| incoming.first().map(|(_, value)| *value))
                    .with_context(|| format!("phi {} has no incoming value", phi_id.0))?;
                let value = self.eval_operand(&Operand::Value(selected))?;
                self.values.insert(phi_id.0, value);
                if let Some(reg) = self.id_to_reg.get(&phi_id.0) {
                    self.reg_state.insert(reg.clone(), value);
                }
            }
            let mut next_block = None;
            for instruction in self
                .func
                .values
                .iter()
                .filter(|instruction| instruction.block == block.id)
            {
                self.steps += 1;
                if self.steps > self.max_steps {
                    bail!("ssa step limit {} exceeded", self.max_steps);
                }
                let values = match &instruction.op {
                    SsaOp::Copy { src } => Some(self.eval_operand(src)?),
                    SsaOp::BinOp { kind, lhs, rhs } => {
                        let left = self.eval_operand(lhs)?;
                        let right = self.eval_operand(rhs)?;
                        Some(eval_binop(*kind, left, right)?)
                    }
                    SsaOp::UnaryOp { kind, src } => {
                        let value = self.eval_operand(src)?;
                        Some(match kind {
                            UnaryOpKind::Neg => value.wrapping_neg(),
                            UnaryOpKind::Not => !value,
                            UnaryOpKind::Bswap => value.swap_bytes(),
                        })
                    }
                    SsaOp::Select {
                        cond,
                        true_val,
                        false_val,
                    } => {
                        let condition = self.eval_operand(cond)?;
                        Some(if condition != 0 {
                            self.eval_operand(true_val)?
                        } else {
                            self.eval_operand(false_val)?
                        })
                    }
                    SsaOp::Load { addr } => {
                        let address = self.eval_address(addr)?;
                        Some(self.memory.get(&address).copied().unwrap_or(0))
                    }
                    SsaOp::Store { addr, value } => {
                        let address = self.eval_address(addr)?;
                        let stored = self.eval_operand(value)?;
                        self.memory.insert(address, stored);
                        None
                    }
                    SsaOp::Jump { target } => {
                        next_block = Some(*target);
                        break;
                    }
                    SsaOp::Branch {
                        cond,
                        true_block,
                        false_block,
                    } => {
                        let condition = self.eval_operand(cond)?;
                        next_block = Some(if condition != 0 {
                            *true_block
                        } else {
                            *false_block
                        });
                        break;
                    }
                    SsaOp::Phi { .. } => None,
                    SsaOp::Return { value } => {
                        self.return_value = match value {
                            Some(value) => Some(self.eval_operand(value)?),
                            None => None,
                        };
                        return self
                            .return_value
                            .context("ssa evaluation produced no return value");
                    }
                    SsaOp::Call { .. } | SsaOp::Unknown => {
                        bail!(
                            "ssa op at {:#x} is outside the v1 verification subset: {:?}",
                            instruction.source_addr,
                            instruction.op
                        );
                    }
                };
                if let Some(value) = values {
                    self.values.insert(instruction.id.0, value);
                    if let Some(reg) = self.id_to_reg.get(&instruction.id.0) {
                        self.reg_state.insert(reg.clone(), value);
                    }
                }
            }
            let next = match next_block {
                Some(next) => next,
                None => self
                    .func
                    .cfg
                    .blocks
                    .iter()
                    .filter(|candidate| candidate.start_addr > block.start_addr)
                    .min_by_key(|candidate| candidate.start_addr)
                    .map(|candidate| candidate.id)
                    .context("ssa block has no fallthrough and no branch target")?,
            };
            previous = Some(current);
            current = next;
        }
    }
}

fn eval_binop(kind: BinOpKind, left: i64, right: i64) -> Result<i64> {
    Ok(match kind {
        BinOpKind::Add => left.wrapping_add(right),
        BinOpKind::Sub => left.wrapping_sub(right),
        BinOpKind::Mul => left.wrapping_mul(right),
        BinOpKind::Div => {
            if right == 0 {
                bail!("division by zero in verification input");
            }
            left.wrapping_div(right)
        }
        BinOpKind::Mod => {
            if right == 0 {
                bail!("modulo by zero in verification input");
            }
            left.wrapping_rem(right)
        }
        BinOpKind::And => left & right,
        BinOpKind::Or => left | right,
        BinOpKind::Xor => left ^ right,
        BinOpKind::Shl => ((left as u64) << (right as u32 & 63)) as i64,
        BinOpKind::Shr => ((left as u64) >> (right as u32 & 63)) as i64,
        BinOpKind::Sar => left >> (right as u32 & 63),
        BinOpKind::Eq => i64::from(left == right),
        BinOpKind::Ne => i64::from(left != right),
        BinOpKind::Lt => i64::from(left < right),
        BinOpKind::Le => i64::from(left <= right),
        BinOpKind::Gt => i64::from(left > right),
        BinOpKind::Ge => i64::from(left >= right),
        BinOpKind::ULt => i64::from((left as u64) < (right as u64)),
        BinOpKind::ULe => i64::from((left as u64) <= (right as u64)),
        BinOpKind::UGt => i64::from((left as u64) > (right as u64)),
        BinOpKind::UGe => i64::from((left as u64) >= (right as u64)),
    })
}

pub fn verify_function(
    architecture: Architecture,
    function: &Function,
    references: &[Reference],
    vectors: &[TestVector],
    max_steps: usize,
) -> VerificationResult {
    let mut result = VerificationResult {
        function: function.name.clone(),
        address: function.address,
        architecture: format!("{architecture:?}").to_ascii_lowercase(),
        status: "unsupported".to_string(),
        tested_vectors: 0,
        mismatches: Vec::new(),
        unsupported_reasons: Vec::new(),
        supported_subset: "integer register arithmetic and bitwise ops; ARM64 stack-relative ldr/str; ARM64 b/cbz/cbnz/b.cond branches and phi merges; no calls or indirect control flow".to_string(),
        provenance: VerificationProvenance {
            source: "differential_ir_verification".to_string(),
            basis: "independent raw instruction interpreter versus ReVX lifted SSA interpreter".to_string(),
            scope: "raw-vs-SSA lifting consistency, not compiled pseudocode equivalence".to_string(),
        },
    };
    if matches!(architecture, Architecture::Unknown) {
        result
            .unsupported_reasons
            .push("architecture is not identified as arm64 or x86_64".to_string());
        return result;
    }
    if function.blocks.is_empty()
        || function
            .blocks
            .iter()
            .all(|block| block.instructions.is_empty())
    {
        result
            .unsupported_reasons
            .push("function has no decoded instructions".to_string());
        return result;
    }
    if function.blocks.iter().any(|block| {
        block
            .instructions
            .iter()
            .any(|instruction| instruction.text.trim_start().starts_with("adrp "))
    }) {
        result
            .unsupported_reasons
            .push("adrp data address requires image-backed memory".to_string());
        return result;
    }
    let ssa = match architecture {
        Architecture::Arm64 => lift_arm64_to_ssa(&function.blocks, references, &function.arguments),
        Architecture::X86_64 => lift_x64_to_ssa(&function.blocks, references, &function.arguments),
        _ => unreachable!(),
    };
    let ret_register = match architecture {
        Architecture::Arm64 => "x0",
        Architecture::X86_64 => "rax",
        _ => unreachable!(),
    };
    let vectors = if vectors.is_empty() {
        default_vectors(function.arguments.len())
    } else {
        vectors.to_vec()
    };
    let mut evaluated = 0usize;
    for (index, vector) in vectors.iter().enumerate().take(256) {
        let args = if vector.args.len() == function.arguments.len() {
            vector.args.clone()
        } else {
            let mut args = vector.args.clone();
            args.resize(function.arguments.len(), 0);
            args
        };
        let raw =
            RawMachine::new(architecture, &function.arguments, &args).and_then(|mut machine| {
                machine.run(&function.blocks, references, ret_register, max_steps)
            });
        let symbols = build_ssa_symbols(architecture, &function.arguments, &args);
        let ssa_out = SsaEvaluator::new(&ssa, symbols, max_steps).run();
        match (raw, ssa_out) {
            (Ok(raw_value), Ok(ssa_value)) => {
                evaluated += 1;
                let mut reasons = Vec::new();
                if raw_value != ssa_value {
                    reasons.push(format!("raw={raw_value} ssa={ssa_value}"));
                }
                if let Some(expected) = vector.expected
                    && raw_value != expected
                {
                    reasons.push(format!("raw={raw_value} expected={expected}"));
                }
                if !reasons.is_empty() {
                    result.mismatches.push(VerificationMismatch {
                        vector_index: index,
                        args,
                        raw_result: Some(raw_value),
                        ssa_result: Some(ssa_value),
                        expected: vector.expected,
                        reason: reasons.join("; "),
                    });
                }
            }
            (Err(error), _) | (_, Err(error)) => {
                if result.unsupported_reasons.is_empty() {
                    result.unsupported_reasons.push(format!("{error:#}"));
                }
                break;
            }
        }
    }
    result.tested_vectors = evaluated;
    result.status = if !result.unsupported_reasons.is_empty() {
        "unsupported".to_string()
    } else if !result.mismatches.is_empty() {
        "mismatch".to_string()
    } else if evaluated == 0 {
        "unsupported".to_string()
    } else {
        "verified".to_string()
    };
    result
}

fn build_ssa_symbols(
    architecture: Architecture,
    arguments: &[Variable],
    args: &[i64],
) -> HashMap<String, i64> {
    let mut symbols = HashMap::new();
    for (index, value) in args.iter().enumerate() {
        if let Some(argument) = arguments.get(index) {
            symbols.insert(argument.name.clone(), *value);
            let register = if argument.location.trim().is_empty() {
                default_arg_register(architecture, index).to_string()
            } else {
                normalize_raw_register(&argument.location)
            };
            symbols.insert(register, *value);
        }
        let register = default_arg_register(architecture, index).to_string();
        symbols.entry(register).or_insert(*value);
    }
    match architecture {
        Architecture::Arm64 => {
            symbols.insert("sp".to_string(), STACK_BASE as i64);
            symbols.insert("fp".to_string(), 0);
            symbols.insert("x29".to_string(), 0);
            symbols.insert("lr".to_string(), 0);
            symbols.insert("x30".to_string(), 0);
            symbols.insert("xzr".to_string(), 0);
            symbols.insert("wzr".to_string(), 0);
            for index in 0..=28 {
                symbols.entry(format!("x{index}")).or_insert(0);
            }
        }
        Architecture::X86_64 => {
            symbols.insert("rsp".to_string(), STACK_BASE as i64);
            symbols.insert("rbp".to_string(), 0);
            for register in [
                "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
                "r14", "r15",
            ] {
                symbols.entry(register.to_string()).or_insert(0);
            }
        }
        _ => {}
    }
    symbols
}

#[cfg(test)]
mod tests {
    use super::*;
    use revx_core::{VariableRole, VariableStorage};
    use std::sync::Arc;

    fn variable(name: &str, location: &str) -> Variable {
        Variable {
            name: name.to_string(),
            role: VariableRole::Argument,
            storage: VariableStorage::Register,
            type_name: Some("int64_t".to_string()),
            confidence: 1.0,
            location: location.to_string(),
            evidence_ids: Vec::new(),
        }
    }

    fn function(name: &str, instructions: &[&str], arguments: Vec<Variable>) -> Function {
        let blocks = vec![BasicBlock {
            address: 0x1000,
            size: 0x40,
            instructions: instructions
                .iter()
                .enumerate()
                .map(|(index, text)| Instruction {
                    address: 0x1000 + index as u64 * 4,
                    bytes: Arc::from("00000000"),
                    text: Arc::from(*text),
                })
                .collect(),
        }];
        Function {
            name: name.to_string(),
            address: 0x1000,
            size: 0x40,
            blocks,
            stack_summary: None,
            arguments,
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn verifies_arm64_add_against_ssa() {
        let func = function(
            "arm_add",
            &["add x0, x0, x1", "ret"],
            vec![variable("a", "x0"), variable("b", "x1")],
        );
        let result = verify_function(Architecture::Arm64, &func, &[], &[], 256);
        assert_eq!(result.status, "verified", "{result:?}");
        assert!(result.tested_vectors >= 4);
    }

    #[test]
    fn verifies_arm64_w_register_writes_zero_extend_into_x0() {
        let positive = function("arm_w_positive", &["mov w0, #0x3", "ret"], Vec::new());
        let vectors = vec![TestVector {
            args: Vec::new(),
            expected: Some(3),
        }];
        let result = verify_function(Architecture::Arm64, &positive, &[], &vectors, 64);
        assert_eq!(result.status, "verified", "{result:?}");

        let negative = function(
            "arm_w_negative",
            &["mov w0, #0xffffffff", "ret"],
            Vec::new(),
        );
        let vectors = vec![TestVector {
            args: Vec::new(),
            expected: Some(0xffff_ffff),
        }];
        let result = verify_function(Architecture::Arm64, &negative, &[], &vectors, 64);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_shifted_register_operands() {
        let func = function(
            "arm_shifted_regs",
            &["eor x0, x0, x1, lsr #3", "add x0, x0, x1, lsl #2", "ret"],
            vec![variable("a", "x0"), variable("b", "x1")],
        );
        let vectors = vec![TestVector {
            args: vec![240, 60],
            expected: Some(487),
        }];
        let result = verify_function(Architecture::Arm64, &func, &[], &vectors, 64);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_stack_store_load_against_ssa() {
        let func = function(
            "arm_stack",
            &[
                "str x0, [sp, #8]",
                "str x1, [sp, #16]",
                "ldr x2, [sp, #8]",
                "ldr x3, [sp, #16]",
                "add x0, x2, x3",
                "ret",
            ],
            vec![variable("a", "x0"), variable("b", "x1")],
        );
        let vectors = vec![
            TestVector {
                args: vec![11, 31],
                expected: Some(42),
            },
            TestVector {
                args: vec![-5, 8],
                expected: Some(3),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_stp_ldp_pair_memory() {
        let func = function(
            "arm_stp_ldp",
            &[
                "stp x0, x1, [sp, #-16]!",
                "ldp x2, x3, [sp], #16",
                "add x0, x2, x3",
                "ret",
            ],
            vec![variable("a", "x0"), variable("b", "x1")],
        );
        let vectors = vec![TestVector {
            args: vec![11, 31],
            expected: Some(42),
        }];
        let result = verify_function(Architecture::Arm64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_byte_load_store_and_signed_load() {
        let unsigned = function(
            "arm_ldrb",
            &[
                "strb w0, [sp, #8]",
                "ldrb w1, [sp, #8]",
                "mov x0, x1",
                "ret",
            ],
            vec![variable("a", "x0")],
        );
        let vectors = vec![TestVector {
            args: vec![300],
            expected: Some(44),
        }];
        let result = verify_function(Architecture::Arm64, &unsigned, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");

        let signed = function(
            "arm_ldrsb",
            &[
                "strb w0, [sp, #8]",
                "ldrsb x1, [sp, #8]",
                "mov x0, x1",
                "ret",
            ],
            vec![variable("a", "x0")],
        );
        let vectors = vec![TestVector {
            args: vec![200],
            expected: Some(-56),
        }];
        let result = verify_function(Architecture::Arm64, &signed, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_sdiv_and_madd() {
        let div = function(
            "arm_sdiv",
            &["sdiv x0, x0, x1", "ret"],
            vec![variable("a", "x0"), variable("b", "x1")],
        );
        let vectors = vec![
            TestVector {
                args: vec![17, 5],
                expected: Some(3),
            },
            TestVector {
                args: vec![-17, 5],
                expected: Some(-3),
            },
        ];
        let result = verify_function(Architecture::Arm64, &div, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");

        let madd = function(
            "arm_madd",
            &["madd x0, x0, x1, x2", "ret"],
            vec![
                variable("a", "x0"),
                variable("b", "x1"),
                variable("c", "x2"),
            ],
        );
        let vectors = vec![TestVector {
            args: vec![7, 5, 11],
            expected: Some(46),
        }];
        let result = verify_function(Architecture::Arm64, &madd, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_rotate_right() {
        let immediate = function(
            "arm_ror_imm",
            &["ror x0, x0, #4", "ret"],
            vec![variable("a", "x0")],
        );
        let vectors = vec![TestVector {
            args: vec![0x0123_4567_89ab_cdef],
            expected: Some(0xf012_3456_789a_bcdeu64 as i64),
        }];
        let result = verify_function(Architecture::Arm64, &immediate, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");

        let register = function(
            "arm_ror_reg",
            &["ror x0, x0, x1", "ret"],
            vec![variable("a", "x0"), variable("b", "x1")],
        );
        let vectors = vec![TestVector {
            args: vec![0x0123_4567_89ab_cdef, 4],
            expected: Some(0xf012_3456_789a_bcdeu64 as i64),
        }];
        let result = verify_function(Architecture::Arm64, &register, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_gcd_self_loop_with_msub() {
        let func = Function {
            name: "arm_gcd_loop".to_string(),
            address: 0x3b8,
            size: 0x20,
            blocks: vec![
                block(0x3b8, &["cbz x1, 0x3d4"]),
                block(
                    0x3bc,
                    &[
                        "mov x8, x1",
                        "sdiv x9, x0, x1",
                        "msub x1, x9, x1, x0",
                        "mov x0, x8",
                        "cbnz x1, 0x3bc",
                    ],
                ),
                block(0x3d0, &["mov x0, x8"]),
                block(0x3d4, &["ret"]),
            ],
            stack_summary: None,
            arguments: vec![variable("a", "x0"), variable("b", "x1")],
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        let references = vec![
            Reference {
                from: 0x3b8,
                to: 0x3d4,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x3b8,
                to: 0x3bc,
                kind: ReferenceKind::BranchFalse,
            },
            Reference {
                from: 0x3cc,
                to: 0x3bc,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x3cc,
                to: 0x3d0,
                kind: ReferenceKind::BranchFalse,
            },
        ];
        let vectors = vec![
            TestVector {
                args: vec![1071, 462],
                expected: Some(21),
            },
            TestVector {
                args: vec![0, 5],
                expected: Some(5),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &references, &vectors, 512);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_tbz_branch() {
        let func = Function {
            name: "arm_tbz".to_string(),
            address: 0x1000,
            size: 0x18,
            blocks: vec![
                block(0x1000, &["tbz x0, #0, 0x1010"]),
                block(0x1004, &["mov x0, #11", "ret"]),
                block(0x1010, &["mov x0, #23", "ret"]),
            ],
            stack_summary: None,
            arguments: vec![variable("a", "x0")],
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        let references = vec![
            Reference {
                from: 0x1000,
                to: 0x1010,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x1000,
                to: 0x1004,
                kind: ReferenceKind::BranchFalse,
            },
        ];
        let vectors = vec![
            TestVector {
                args: vec![4],
                expected: Some(23),
            },
            TestVector {
                args: vec![5],
                expected: Some(11),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &references, &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_add_against_ssa() {
        let func = function(
            "x64_add",
            &["mov rax, rdi", "add rax, rsi", "ret"],
            vec![variable("a", "rdi"), variable("b", "rsi")],
        );
        let result = verify_function(Architecture::X86_64, &func, &[], &[], 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_stack_frame_push_pop_and_memory() {
        let func = function(
            "x64_stack_frame",
            &[
                "push rbp",
                "mov rbp, rsp",
                "mov [rbp - 8], rdi",
                "mov [rbp - 16], rsi",
                "mov rax, [rbp - 8]",
                "add rax, [rbp - 16]",
                "pop rbp",
                "ret",
            ],
            vec![variable("a", "rdi"), variable("b", "rsi")],
        );
        let vectors = vec![TestVector {
            args: vec![11, 31],
            expected: Some(42),
        }];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_lea_base_index_scale() {
        let func = function(
            "x64_lea_index",
            &["lea rax, [rdi + rsi*4]", "ret"],
            vec![variable("a", "rdi"), variable("b", "rsi")],
        );
        let vectors = vec![TestVector {
            args: vec![10, 3],
            expected: Some(22),
        }];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_lea_scale_without_base() {
        let func = function(
            "x64_lea_scale_only",
            &["lea rax, [rdi*2+5]", "ret"],
            vec![variable("a", "rdi")],
        );
        let vectors = vec![TestVector {
            args: vec![12],
            expected: Some(29),
        }];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_imul_memory_three_operand() {
        let func = function(
            "x64_imul_memory",
            &[
                "push rbp",
                "mov rbp, rsp",
                "mov [rbp - 8], rdi",
                "imul rax, [rbp - 8], 3",
                "pop rbp",
                "ret",
            ],
            vec![variable("a", "rdi")],
        );
        let vectors = vec![TestVector {
            args: vec![9],
            expected: Some(27),
        }];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_conditional_branch() {
        let func = Function {
            name: "x64_branch".to_string(),
            address: 0x1000,
            size: 0x18,
            blocks: vec![
                block(0x1000, &["cmp rdi, rsi", "jle 0x1010"]),
                block(0x1008, &["mov rax, 23", "ret"]),
                block(0x1010, &["mov rax, 11", "ret"]),
            ],
            stack_summary: None,
            arguments: vec![variable("a", "rdi"), variable("b", "rsi")],
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        let references = vec![
            Reference {
                from: 0x1004,
                to: 0x1010,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x1004,
                to: 0x1008,
                kind: ReferenceKind::BranchFalse,
            },
        ];
        let vectors = vec![
            TestVector {
                args: vec![5, 3],
                expected: Some(23),
            },
            TestVector {
                args: vec![3, 5],
                expected: Some(11),
            },
            TestVector {
                args: vec![5, 5],
                expected: Some(11),
            },
        ];
        let result = verify_function(Architecture::X86_64, &func, &references, &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_sub_instruction_updates_flags() {
        let func = Function {
            name: "x64_sub_flags".to_string(),
            address: 0x1000,
            size: 0x18,
            blocks: vec![
                block(0x1000, &["sub rdi, rsi", "je 0x1010"]),
                block(0x1008, &["mov rax, 23", "ret"]),
                block(0x1010, &["mov rax, 11", "ret"]),
            ],
            stack_summary: None,
            arguments: vec![variable("a", "rdi"), variable("b", "rsi")],
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        let references = vec![
            Reference {
                from: 0x1004,
                to: 0x1010,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x1004,
                to: 0x1008,
                kind: ReferenceKind::BranchFalse,
            },
        ];
        let vectors = vec![
            TestVector {
                args: vec![5, 5],
                expected: Some(11),
            },
            TestVector {
                args: vec![5, 3],
                expected: Some(23),
            },
        ];
        let result = verify_function(Architecture::X86_64, &func, &references, &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_movzx_byte_and_neg() {
        let movzx = function(
            "x64_movzx_byte",
            &["mov [rbp - 8], rdi", "movzx rax, byte ptr [rbp - 8]", "ret"],
            vec![variable("a", "rdi")],
        );
        let vectors = vec![TestVector {
            args: vec![300],
            expected: Some(44),
        }];
        let result = verify_function(Architecture::X86_64, &movzx, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");

        let neg = function(
            "x64_neg",
            &["mov rax, rdi", "neg rax", "ret"],
            vec![variable("a", "rdi")],
        );
        let vectors = vec![TestVector {
            args: vec![7],
            expected: Some(-7),
        }];
        let result = verify_function(Architecture::X86_64, &neg, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_movsx_byte_into_rax() {
        let func = function(
            "x64_movsx_byte",
            &["mov [rbp - 8], rdi", "movsx rax, byte ptr [rbp - 8]", "ret"],
            vec![variable("a", "rdi")],
        );
        let vectors = vec![TestVector {
            args: vec![200],
            expected: Some(-56),
        }];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_32_bit_destination_zero_extends() {
        let func = function(
            "x64_eax_write",
            &["mov eax, edi", "ret"],
            vec![variable("a", "rdi")],
        );
        let vectors = vec![
            TestVector {
                args: vec![-1],
                expected: Some(0xffff_ffff),
            },
            TestVector {
                args: vec![7],
                expected: Some(7),
            },
        ];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_cmov_conditional_move() {
        let func = function(
            "x64_cmov",
            &["mov rax, 23", "cmp rdi, rsi", "cmovl rax, rcx", "ret"],
            vec![
                variable("a", "rdi"),
                variable("b", "rsi"),
                variable("c", "rcx"),
            ],
        );
        let vectors = vec![
            TestVector {
                args: vec![3, 5, 10],
                expected: Some(10),
            },
            TestVector {
                args: vec![5, 3, 10],
                expected: Some(23),
            },
        ];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_scaled_index_memory_operand() {
        let func = function(
            "x64_indexed_memory",
            &[
                "push rbp",
                "mov rbp, rsp",
                "mov [rbp - 24], rdx",
                "mov [rbp - 16], rsi",
                "lea rcx, [rbp - 24]",
                "mov rax, [rcx + rdi*8]",
                "pop rbp",
                "ret",
            ],
            vec![
                variable("index", "rdi"),
                variable("slot1", "rsi"),
                variable("slot0", "rdx"),
            ],
        );
        let vectors = vec![
            TestVector {
                args: vec![0, 20, 30],
                expected: Some(30),
            },
            TestVector {
                args: vec![1, 20, 30],
                expected: Some(20),
            },
        ];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_rotate_and_signed_division() {
        let rotate = function(
            "x64_rol",
            &["mov rax, rdi", "mov rcx, rsi", "rol rax, cl", "ret"],
            vec![variable("a", "rdi"), variable("b", "rsi")],
        );
        let vectors = vec![TestVector {
            args: vec![0x0123_4567_89ab_cdef, 4],
            expected: Some(0x1234_5678_9abc_def0),
        }];
        let result = verify_function(Architecture::X86_64, &rotate, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");

        let divide = function(
            "x64_idiv",
            &["mov rax, rdi", "cqo", "idiv rsi", "ret"],
            vec![variable("a", "rdi"), variable("b", "rsi")],
        );
        let vectors = vec![
            TestVector {
                args: vec![17, 5],
                expected: Some(3),
            },
            TestVector {
                args: vec![-17, 5],
                expected: Some(-3),
            },
        ];
        let result = verify_function(Architecture::X86_64, &divide, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_setcc_condition_byte() {
        let func = function(
            "x64_setg",
            &["xor eax, eax", "cmp rdi, rsi", "setg al", "ret"],
            vec![variable("a", "rdi"), variable("b", "rsi")],
        );
        let vectors = vec![
            TestVector {
                args: vec![5, 3],
                expected: Some(1),
            },
            TestVector {
                args: vec![3, 5],
                expected: Some(0),
            },
            TestVector {
                args: vec![5, 5],
                expected: Some(0),
            },
        ];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_idiv_with_qword_pointer_operand() {
        let func = function(
            "x64_idiv_mem",
            &[
                "push rbp",
                "mov rbp, rsp",
                "mov [rbp - 8], rdi",
                "mov [rbp - 16], rsi",
                "mov rax, [rbp - 8]",
                "cqo",
                "idiv qword ptr [rbp - 16]",
                "pop rbp",
                "ret",
            ],
            vec![variable("a", "rdi"), variable("b", "rsi")],
        );
        let vectors = vec![TestVector {
            args: vec![17, 5],
            expected: Some(3),
        }];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_unsigned_hex_immediate() {
        let func = function(
            "x64_hex_imm",
            &["mov rax, 0ffffffffffffffffh", "ret"],
            Vec::new(),
        );
        let vectors = vec![TestVector {
            args: Vec::new(),
            expected: Some(-1),
        }];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 64);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_x64_inc_and_dec() {
        let func = function(
            "x64_inc_dec",
            &["mov rax, rdi", "inc rax", "inc rax", "dec rax", "ret"],
            vec![variable("a", "rdi")],
        );
        let vectors = vec![TestVector {
            args: vec![5],
            expected: Some(6),
        }];
        let result = verify_function(Architecture::X86_64, &func, &[], &vectors, 64);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn reports_mismatch_against_expected_vector() {
        let func = function(
            "arm_add",
            &["add x0, x0, x1", "ret"],
            vec![variable("a", "x0"), variable("b", "x1")],
        );
        let vectors = vec![TestVector {
            args: vec![2, 3],
            expected: Some(6),
        }];
        let result = verify_function(Architecture::Arm64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "mismatch");
        assert_eq!(result.mismatches.len(), 1);
        assert!(result.mismatches[0].reason.contains("expected=6"));
    }

    fn block(address: u64, instructions: &[&str]) -> BasicBlock {
        BasicBlock {
            address,
            size: instructions.len() as u64 * 4,
            instructions: instructions
                .iter()
                .enumerate()
                .map(|(index, text)| Instruction {
                    address: address + index as u64 * 4,
                    bytes: Arc::from("00000000"),
                    text: Arc::from(*text),
                })
                .collect(),
        }
    }

    #[test]
    fn verifies_arm64_if_else_with_join_phi() {
        let func = Function {
            name: "arm_if_else".to_string(),
            address: 0x1000,
            size: 0x20,
            blocks: vec![
                block(0x1000, &["cmp x0, x1", "b.gt 0x1010"]),
                block(0x1008, &["add x0, x2, #1", "b 0x1018"]),
                block(0x1010, &["sub x0, x2, #1", "b 0x1018"]),
                block(0x1018, &["add x0, x0, x1", "ret"]),
            ],
            stack_summary: None,
            arguments: vec![
                variable("a", "x0"),
                variable("b", "x1"),
                variable("c", "x2"),
            ],
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        let references = vec![
            Reference {
                from: 0x1004,
                to: 0x1010,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x1004,
                to: 0x1008,
                kind: ReferenceKind::BranchFalse,
            },
            Reference {
                from: 0x100c,
                to: 0x1018,
                kind: ReferenceKind::Jump,
            },
            Reference {
                from: 0x1014,
                to: 0x1018,
                kind: ReferenceKind::Jump,
            },
        ];
        let vectors = vec![
            TestVector {
                args: vec![5, 3, 10],
                expected: Some(12),
            },
            TestVector {
                args: vec![3, 5, 10],
                expected: Some(16),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &references, &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_cbz_branch() {
        let func = Function {
            name: "arm_cbz".to_string(),
            address: 0x1000,
            size: 0x18,
            blocks: vec![
                block(0x1000, &["cbz x0, 0x1010", "nop"]),
                block(0x1008, &["add x0, x1, #1", "ret"]),
                block(0x1010, &["add x0, x1, #2", "ret"]),
            ],
            stack_summary: None,
            arguments: vec![variable("a", "x0"), variable("b", "x1")],
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        let references = vec![
            Reference {
                from: 0x1000,
                to: 0x1010,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x1000,
                to: 0x1008,
                kind: ReferenceKind::BranchFalse,
            },
        ];
        let vectors = vec![
            TestVector {
                args: vec![0, 10],
                expected: Some(12),
            },
            TestVector {
                args: vec![7, 10],
                expected: Some(11),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &references, &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_subs_then_beq_branch() {
        let func = Function {
            name: "arm_subs_beq".to_string(),
            address: 0x1000,
            size: 0x1c,
            blocks: vec![
                block(0x1000, &["mov x8, x0", "subs x8, x8, #1", "b.eq 0x1014"]),
                block(0x100c, &["mov x0, #23", "ret"]),
                block(0x1014, &["mov x0, #11", "ret"]),
            ],
            stack_summary: None,
            arguments: vec![variable("a", "x0")],
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        let references = vec![
            Reference {
                from: 0x1008,
                to: 0x1014,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x1008,
                to: 0x100c,
                kind: ReferenceKind::BranchFalse,
            },
        ];
        let vectors = vec![
            TestVector {
                args: vec![1],
                expected: Some(11),
            },
            TestVector {
                args: vec![2],
                expected: Some(23),
            },
            TestVector {
                args: vec![0],
                expected: Some(23),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &references, &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_join_ret_without_local_x0_definition() {
        let func = Function {
            name: "arm_join_ret".to_string(),
            address: 0x1000,
            size: 0x1c,
            blocks: vec![
                block(0x1000, &["cmp x0, x1", "b.gt 0x1010"]),
                block(0x1008, &["add x0, x2, #1", "b 0x1018"]),
                block(0x1010, &["sub x0, x2, #3", "b 0x1018"]),
                block(0x1018, &["ret"]),
            ],
            stack_summary: None,
            arguments: vec![
                variable("a", "x0"),
                variable("b", "x1"),
                variable("c", "x2"),
            ],
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        let references = vec![
            Reference {
                from: 0x1004,
                to: 0x1010,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x1004,
                to: 0x1008,
                kind: ReferenceKind::BranchFalse,
            },
            Reference {
                from: 0x100c,
                to: 0x1018,
                kind: ReferenceKind::Jump,
            },
            Reference {
                from: 0x1014,
                to: 0x1018,
                kind: ReferenceKind::Jump,
            },
        ];
        let vectors = vec![
            TestVector {
                args: vec![5, 3, 10],
                expected: Some(7),
            },
            TestVector {
                args: vec![3, 5, 10],
                expected: Some(11),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &references, &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_join_merge_reads_and_rewrites_x0() {
        let func = Function {
            name: "arm_join_self_update".to_string(),
            address: 0x1000,
            size: 0x28,
            blocks: vec![
                block(
                    0x1000,
                    &["add x0, x1, x2", "cmp x0, x1", "b.eq 0x1018", "nop"],
                ),
                block(0x1010, &["add x0, x2, #1", "b 0x1020"]),
                block(0x1018, &["sub x0, x2, #3", "b 0x1020"]),
                block(0x1020, &["add x0, x0, x3", "ret"]),
            ],
            stack_summary: None,
            arguments: vec![
                variable("a", "x0"),
                variable("b", "x1"),
                variable("c", "x2"),
                variable("d", "x3"),
            ],
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        let references = vec![
            Reference {
                from: 0x1008,
                to: 0x1018,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x1008,
                to: 0x1010,
                kind: ReferenceKind::BranchFalse,
            },
            Reference {
                from: 0x1014,
                to: 0x1020,
                kind: ReferenceKind::Jump,
            },
            Reference {
                from: 0x101c,
                to: 0x1020,
                kind: ReferenceKind::Jump,
            },
        ];
        let vectors = vec![
            TestVector {
                args: vec![0, 0, 0, 0],
                expected: Some(-3),
            },
            TestVector {
                args: vec![1, 2, 3, 4],
                expected: Some(8),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &references, &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_counted_loop_with_phi() {
        let func = Function {
            name: "arm_loop".to_string(),
            address: 0x1000,
            size: 0x28,
            blocks: vec![
                block(0x1000, &["and x0, x0, #7", "mov x2, #0", "mov x3, #0"]),
                block(0x100c, &["cmp x3, x0", "b.ge 0x1020"]),
                block(0x1014, &["add x2, x2, x1", "add x3, x3, #1", "b 0x100c"]),
                block(0x1020, &["mov x0, x2", "ret"]),
            ],
            stack_summary: None,
            arguments: vec![
                variable("a", "x0"),
                variable("b", "x1"),
                variable("c", "x2"),
                variable("d", "x3"),
            ],
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        let references = vec![
            Reference {
                from: 0x1010,
                to: 0x1020,
                kind: ReferenceKind::BranchTrue,
            },
            Reference {
                from: 0x1010,
                to: 0x1014,
                kind: ReferenceKind::BranchFalse,
            },
            Reference {
                from: 0x101c,
                to: 0x100c,
                kind: ReferenceKind::Jump,
            },
        ];
        let vectors = vec![
            TestVector {
                args: vec![3, 5, 0, 0],
                expected: Some(15),
            },
            TestVector {
                args: vec![0, 5, 0, 0],
                expected: Some(0),
            },
            TestVector {
                args: vec![10, 3, 0, 0],
                expected: Some(6),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &references, &vectors, 512);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    fn four_args() -> Vec<Variable> {
        vec![
            variable("a", "x0"),
            variable("b", "x1"),
            variable("c", "x2"),
            variable("d", "x3"),
        ]
    }

    #[test]
    fn verifies_arm64_cinc_uses_third_operand_as_condition() {
        let func = function(
            "arm_cinc",
            &["cmp x0, x1", "cinc x0, x2, gt", "ret"],
            four_args(),
        );
        let vectors = vec![
            TestVector {
                args: vec![5, 3, 10, 0],
                expected: Some(11),
            },
            TestVector {
                args: vec![3, 5, 10, 0],
                expected: Some(10),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_cneg_uses_third_operand_as_condition() {
        let func = function(
            "arm_cneg",
            &["cmp x0, x1", "cneg x0, x2, lt", "ret"],
            four_args(),
        );
        let vectors = vec![
            TestVector {
                args: vec![3, 5, 10, 0],
                expected: Some(-10),
            },
            TestVector {
                args: vec![5, 3, 10, 0],
                expected: Some(10),
            },
        ];
        let result = verify_function(Architecture::Arm64, &func, &[], &vectors, 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }

    #[test]
    fn verifies_arm64_signed_csel_and_csneg() {
        let csel = function(
            "arm_csel",
            &["cmp x0, x1", "csel x0, x2, x3, le", "ret"],
            four_args(),
        );
        let csel_vectors = vec![
            TestVector {
                args: vec![3, 5, 10, 20],
                expected: Some(10),
            },
            TestVector {
                args: vec![5, 3, 10, 20],
                expected: Some(20),
            },
        ];
        let csel_result = verify_function(Architecture::Arm64, &csel, &[], &csel_vectors, 256);
        assert_eq!(csel_result.status, "verified", "{csel_result:?}");

        let csneg = function(
            "arm_csneg",
            &["cmp x0, x1", "csneg x0, x2, x3, ge", "ret"],
            four_args(),
        );
        let csneg_vectors = vec![
            TestVector {
                args: vec![5, 3, 10, 20],
                expected: Some(10),
            },
            TestVector {
                args: vec![3, 5, 10, 20],
                expected: Some(-20),
            },
        ];
        let csneg_result = verify_function(Architecture::Arm64, &csneg, &[], &csneg_vectors, 256);
        assert_eq!(csneg_result.status, "verified", "{csneg_result:?}");
    }

    #[test]
    fn verifies_arm64_unsigned_condition_codes() {
        let func = function(
            "arm_unsigned_cond",
            &["cmp x0, x1", "csel x0, x2, x3, hi", "ret"],
            four_args(),
        );
        let result = verify_function(Architecture::Arm64, &func, &[], &[], 256);
        assert_eq!(result.status, "verified", "{result:?}");
    }
}
