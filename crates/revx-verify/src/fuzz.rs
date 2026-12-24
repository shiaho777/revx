use crate::{TestVector, VerificationMismatch, verify_function};
use revx_core::{
    Architecture, BasicBlock, Function, Instruction, Reference, ReferenceKind, Variable,
    VariableRole, VariableStorage,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzConfig {
    pub iterations_per_arch: u64,
    pub seed: u64,
    pub max_steps: usize,
    pub max_failures: usize,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            iterations_per_arch: 500,
            seed: 0x5eed_cafe,
            max_steps: 5_000,
            max_failures: 32,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzFailure {
    pub architecture: String,
    pub iteration: u64,
    pub instructions: Vec<String>,
    #[serde(default)]
    pub blocks: Vec<Vec<String>>,
    #[serde(default)]
    pub references: Vec<Reference>,
    #[serde(default)]
    pub minimized_args: Option<Vec<i64>>,
    pub mismatches: Vec<VerificationMismatch>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArchitectureStats {
    pub generated: u64,
    pub verified: u64,
    pub mismatches: u64,
    pub unsupported: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzReport {
    pub seed: u64,
    pub iterations_per_arch: u64,
    pub generated: u64,
    pub verified: u64,
    pub mismatches: u64,
    pub unsupported: u64,
    pub stats: std::collections::BTreeMap<String, ArchitectureStats>,
    pub failures: Vec<FuzzFailure>,
    pub unsupported_examples: Vec<FuzzFailure>,
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() as usize) % bound
        }
    }
}

fn argument(name: &str, location: &str) -> Variable {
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

fn make_function(
    name: &str,
    instructions: Vec<(u64, String)>,
    arguments: Vec<Variable>,
) -> Function {
    let size = (instructions.len() as u64).saturating_mul(4).max(4);
    let address = 0x1000;
    Function {
        name: name.to_string(),
        address,
        size,
        blocks: vec![BasicBlock {
            address,
            size,
            instructions: instructions
                .into_iter()
                .map(|(address, text)| Instruction {
                    address,
                    bytes: Arc::from("00000000"),
                    text: Arc::from(text),
                })
                .collect(),
        }],
        stack_summary: None,
        arguments,
        locals: Vec::new(),
        pseudocode: None,
        evidence_ids: Vec::new(),
        warnings: Vec::new(),
    }
}

fn make_block(address: u64, instructions: Vec<(u64, String)>) -> BasicBlock {
    let size = instructions
        .last()
        .map(|(last, _)| last.saturating_add(4).saturating_sub(address))
        .unwrap_or(0);
    BasicBlock {
        address,
        size,
        instructions: instructions
            .into_iter()
            .map(|(address, text)| Instruction {
                address,
                bytes: Arc::from("00000000"),
                text: Arc::from(text),
            })
            .collect(),
    }
}

fn generate_arm64_case(iteration: u64, rng: &mut Rng) -> (Function, Vec<Reference>) {
    let arguments = vec![
        argument("a", "x0"),
        argument("b", "x1"),
        argument("c", "x2"),
        argument("d", "x3"),
    ];
    let mode = rng.below(3);
    if mode == 0 {
        let mask = [1, 3, 7, 15][rng.below(4)];
        let initial = rng.below(16);
        let blocks = vec![
            make_block(
                0x1000,
                vec![
                    (0x1000, format!("and x0, x0, #{mask}")),
                    (0x1004, format!("mov x2, #{initial}")),
                    (0x1008, "mov x3, #0".to_string()),
                ],
            ),
            make_block(
                0x100c,
                vec![
                    (0x100c, "cmp x3, x0".to_string()),
                    (0x1010, "b.ge 0x1020".to_string()),
                ],
            ),
            make_block(
                0x1014,
                vec![
                    (0x1014, "add x2, x2, x1".to_string()),
                    (0x1018, "add x3, x3, #1".to_string()),
                    (0x101c, "b 0x100c".to_string()),
                ],
            ),
            make_block(
                0x1020,
                vec![
                    (0x1020, "mov x0, x2".to_string()),
                    (0x1024, "ret".to_string()),
                ],
            ),
        ];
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
        let function = Function {
            name: format!("fuzz_arm64_loop_{iteration:06}"),
            address: 0x1000,
            size: 0x28,
            blocks,
            stack_summary: None,
            arguments,
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        return (function, references);
    }
    if mode == 1 {
        let regs = ["x0", "x1", "x2", "x3"];
        let op = ["add", "sub", "eor"][rng.below(3)];
        let dst = regs[rng.below(regs.len())];
        let lhs = regs[rng.below(regs.len())];
        let rhs = regs[rng.below(regs.len())];
        let cond = ["eq", "ne", "lt", "le", "gt", "ge"][rng.below(6)];
        let (merge_block, size) = if rng.below(2) == 0 {
            (make_block(0x1020, vec![(0x1020, "ret".to_string())]), 0x24)
        } else {
            (
                make_block(
                    0x1020,
                    vec![
                        (0x1020, "add x0, x0, x3".to_string()),
                        (0x1024, "ret".to_string()),
                    ],
                ),
                0x28,
            )
        };
        let blocks = vec![
            make_block(
                0x1000,
                vec![
                    (0x1000, format!("{op} {dst}, {lhs}, {rhs}")),
                    (0x1004, "cmp x0, x1".to_string()),
                    (0x1008, format!("b.{cond} 0x1018")),
                    (0x100c, "nop".to_string()),
                ],
            ),
            make_block(
                0x1010,
                vec![
                    (0x1010, "add x0, x2, x1".to_string()),
                    (0x1014, "b 0x1020".to_string()),
                ],
            ),
            make_block(
                0x1018,
                vec![
                    (0x1018, "sub x0, x2, x3".to_string()),
                    (0x101c, "b 0x1020".to_string()),
                ],
            ),
            merge_block,
        ];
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
        let function = Function {
            name: format!("fuzz_arm64_branch_{iteration:06}"),
            address: 0x1000,
            size,
            blocks,
            stack_summary: None,
            arguments,
            locals: Vec::new(),
            pseudocode: None,
            evidence_ids: Vec::new(),
            warnings: Vec::new(),
        };
        return (function, references);
    }
    let regs = ["x0", "x1", "x2", "x3"];
    let ops = [
        "add", "sub", "mul", "and", "orr", "eor", "lsl", "lsr", "asr",
    ];
    let op_count = 2 + rng.below(7);
    let mut instructions = Vec::new();
    let mut address = 0x1000u64;
    for _ in 0..op_count {
        let dst = regs[rng.below(regs.len())];
        let choice = rng.below(16);
        if choice == 0 {
            let src = regs[rng.below(regs.len())];
            instructions.push((address, format!("mov {dst}, {src}")));
        } else if choice == 1 {
            let src = regs[rng.below(regs.len())];
            instructions.push((address, format!("neg {dst}, {src}")));
        } else if choice >= 14 {
            let offset = rng.below(8) * 8;
            if choice == 14 {
                let src = regs[rng.below(regs.len())];
                instructions.push((address, format!("str {src}, [sp, #{offset}]")));
            } else {
                instructions.push((address, format!("ldr {dst}, [sp, #{offset}]")));
            }
        } else {
            let op = ops[rng.below(ops.len())];
            let lhs = regs[rng.below(regs.len())];
            let immediate = rng.below(2) == 0;
            if immediate && matches!(op, "lsl" | "lsr" | "asr") {
                let shift = rng.below(64);
                instructions.push((address, format!("{op} {dst}, {lhs}, #{shift}")));
            } else if immediate && matches!(op, "add" | "sub" | "and" | "orr" | "eor") {
                let value = rng.below(256);
                instructions.push((address, format!("{op} {dst}, {lhs}, #{value}")));
            } else {
                let rhs = regs[rng.below(regs.len())];
                instructions.push((address, format!("{op} {dst}, {lhs}, {rhs}")));
            }
        }
        address += 4;
    }
    if rng.below(2) == 0 {
        let cmp_lhs = regs[rng.below(regs.len())];
        let cmp_rhs = regs[rng.below(regs.len())];
        instructions.push((address, format!("cmp {cmp_lhs}, {cmp_rhs}")));
        address += 4;
        let conds = ["eq", "ne", "lt", "le", "gt", "ge"];
        let cond = conds[rng.below(conds.len())];
        let dst = regs[rng.below(regs.len())];
        match rng.below(6) {
            0 => {
                let t = regs[rng.below(regs.len())];
                let f = regs[rng.below(regs.len())];
                instructions.push((address, format!("csel {dst}, {t}, {f}, {cond}")));
            }
            1 => {
                let t = regs[rng.below(regs.len())];
                let f = regs[rng.below(regs.len())];
                instructions.push((address, format!("csinc {dst}, {t}, {f}, {cond}")));
            }
            2 => {
                let t = regs[rng.below(regs.len())];
                let f = regs[rng.below(regs.len())];
                instructions.push((address, format!("csinv {dst}, {t}, {f}, {cond}")));
            }
            3 => {
                let t = regs[rng.below(regs.len())];
                let f = regs[rng.below(regs.len())];
                instructions.push((address, format!("csneg {dst}, {t}, {f}, {cond}")));
            }
            4 => {
                let src = regs[rng.below(regs.len())];
                instructions.push((address, format!("cinc {dst}, {src}, {cond}")));
            }
            _ => {
                let src = regs[rng.below(regs.len())];
                instructions.push((address, format!("cneg {dst}, {src}, {cond}")));
            }
        }
        address += 4;
    }
    instructions.push((address, "ret".to_string()));
    let function = make_function(
        &format!("fuzz_arm64_{iteration:06}"),
        instructions,
        arguments,
    );
    (function, Vec::new())
}

fn generate_x64(iteration: u64, rng: &mut Rng) -> Function {
    let arguments = vec![
        argument("a", "rdi"),
        argument("b", "rsi"),
        argument("c", "rdx"),
        argument("d", "rcx"),
    ];
    let regs = ["rdi", "rsi", "rdx", "rcx"];
    let ops = [
        "add", "sub", "imul", "and", "or", "xor", "shl", "shr", "sar",
    ];
    let op_count = 1 + rng.below(7);
    let mut instructions = vec![(0x1000u64, "mov rax, rdi".to_string())];
    let mut address = 0x1004u64;
    for _ in 0..op_count {
        let choice = rng.below(12);
        if choice == 0 {
            let src = regs[rng.below(regs.len())];
            instructions.push((address, format!("mov rax, {src}")));
        } else if choice == 1 {
            let value = rng.below(1_000_000) as i64 - 500_000;
            instructions.push((address, format!("mov rax, {value}")));
        } else if choice == 2 {
            let value = rng.below(1_000_000) as i64 - 500_000;
            instructions.push((address, format!("add rax, {value}")));
        } else if choice == 3 {
            let shift = rng.below(64);
            let op = ["shl", "shr", "sar"][rng.below(3)];
            instructions.push((address, format!("{op} rax, {shift}")));
        } else {
            let op = ops[rng.below(ops.len())];
            let src = regs[rng.below(regs.len())];
            let value = rng.below(1_000_000) as i64 - 500_000;
            if rng.below(3) == 0 {
                instructions.push((address, format!("{op} rax, {value}")));
            } else {
                instructions.push((address, format!("{op} rax, {src}")));
            }
        }
        address += 4;
    }
    instructions.push((address, "ret".to_string()));
    make_function(&format!("fuzz_x64_{iteration:06}"), instructions, arguments)
}

fn failure_record(
    architecture: &str,
    iteration: u64,
    function: &Function,
    references: &[Reference],
    mismatches: Vec<VerificationMismatch>,
    reason: String,
) -> FuzzFailure {
    FuzzFailure {
        architecture: architecture.to_string(),
        iteration,
        instructions: function
            .blocks
            .iter()
            .flat_map(|block| block.instructions.iter())
            .map(|instruction| instruction.text.to_string())
            .collect(),
        blocks: function
            .blocks
            .iter()
            .map(|block| {
                block
                    .instructions
                    .iter()
                    .map(|instruction| instruction.text.to_string())
                    .collect()
            })
            .collect(),
        references: references.to_vec(),
        minimized_args: None,
        mismatches,
        reason,
    }
}

pub fn minimize_args<F>(initial: &[i64], is_failure: F) -> Option<Vec<i64>>
where
    F: Fn(&[i64]) -> bool,
{
    if !is_failure(initial) {
        return None;
    }
    let mut current = initial.to_vec();
    for _ in 0..8 {
        let mut changed = false;
        for index in 0..current.len() {
            let original = current[index];
            if original == 0 {
                continue;
            }
            let toward_zero = if original > 0 {
                original - 1
            } else {
                original + 1
            };
            let mut candidates = vec![0, original / 2, toward_zero];
            candidates.sort_unstable();
            candidates.dedup();
            for candidate in candidates {
                if candidate == original {
                    continue;
                }
                current[index] = candidate;
                if is_failure(&current) {
                    changed = true;
                    break;
                }
                current[index] = original;
            }
        }
        if !changed {
            break;
        }
    }
    Some(current)
}

fn record_failure(failures: &mut Vec<FuzzFailure>, max_failures: usize, record: FuzzFailure) {
    if failures.len() < max_failures {
        failures.push(record);
    }
}

pub fn run_campaign(config: &FuzzConfig) -> FuzzReport {
    let mut report = FuzzReport {
        seed: config.seed,
        iterations_per_arch: config.iterations_per_arch,
        generated: 0,
        verified: 0,
        mismatches: 0,
        unsupported: 0,
        stats: std::collections::BTreeMap::new(),
        failures: Vec::new(),
        unsupported_examples: Vec::new(),
    };
    let max_failures = config.max_failures.max(1);
    for (arch, seed_offset) in [
        (Architecture::Arm64, 0u64),
        (Architecture::X86_64, 0x9e37_79b9_7f4a_7c15),
    ] {
        let arch_key = format!("{arch:?}").to_ascii_lowercase();
        let stats = report.stats.entry(arch_key.clone()).or_default();
        let mut rng = Rng::new(config.seed.wrapping_add(seed_offset));
        for iteration in 0..config.iterations_per_arch {
            let (function, references) = match arch {
                Architecture::Arm64 => generate_arm64_case(iteration, &mut rng),
                Architecture::X86_64 => (generate_x64(iteration, &mut rng), Vec::new()),
                _ => unreachable!(),
            };
            let result = verify_function(arch, &function, &references, &[], config.max_steps);
            report.generated += 1;
            stats.generated += 1;
            match result.status.as_str() {
                "verified" => {
                    report.verified += 1;
                    stats.verified += 1;
                }
                "mismatch" => {
                    report.mismatches += 1;
                    stats.mismatches += 1;
                    let mut record = failure_record(
                        &arch_key,
                        iteration,
                        &function,
                        &references,
                        result.mismatches,
                        "raw instruction interpreter and lifted SSA interpreter disagree"
                            .to_string(),
                    );
                    if let Some(first) = record.mismatches.first() {
                        let initial = first.args.clone();
                        record.minimized_args = minimize_args(&initial, |candidate| {
                            let vector = TestVector {
                                args: candidate.to_vec(),
                                expected: None,
                            };
                            verify_function(
                                arch,
                                &function,
                                &references,
                                &[vector],
                                config.max_steps,
                            )
                            .status
                                == "mismatch"
                        });
                    }
                    record_failure(&mut report.failures, max_failures, record);
                }
                _ => {
                    report.unsupported += 1;
                    stats.unsupported += 1;
                    let record = failure_record(
                        &arch_key,
                        iteration,
                        &function,
                        &references,
                        Vec::new(),
                        result.unsupported_reasons.join("; "),
                    );
                    record_failure(&mut report.unsupported_examples, max_failures, record);
                }
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn campaign_is_deterministic_for_same_seed() {
        let config = FuzzConfig {
            iterations_per_arch: 40,
            seed: 0x1234_5678,
            max_steps: 2_000,
            max_failures: 4,
        };
        let left = run_campaign(&config);
        let right = run_campaign(&config);
        assert_eq!(left.generated, 80);
        assert_eq!(
            left.verified + left.mismatches + left.unsupported,
            left.generated
        );
        assert_eq!(
            serde_json::to_value(&left).expect("left json"),
            serde_json::to_value(&right).expect("right json")
        );
        assert!(left.stats.contains_key("arm64"));
        assert!(left.stats.contains_key("x86_64"));
    }

    #[test]
    fn seeded_generators_produce_terminating_functions() {
        let mut rng = Rng::new(99);
        for iteration in 0..20 {
            let (arm, _) = generate_arm64_case(iteration, &mut rng);
            let x64 = generate_x64(iteration, &mut rng);
            for function in [arm, x64] {
                assert!(!function.blocks.is_empty());
                let last = function
                    .blocks
                    .last()
                    .expect("block")
                    .instructions
                    .last()
                    .expect("instructions");
                assert_eq!(last.text.as_ref(), "ret");
                assert!(!function.blocks.is_empty());
            }
        }
    }

    #[test]
    fn minimizes_counterexample_arguments_toward_zero() {
        let minimized = minimize_args(&[13, 7, 9], |args| args.iter().any(|value| *value >= 5))
            .expect("initial vector is a failure");
        assert_eq!(minimized, vec![0, 0, 5]);
        assert!(
            minimize_args(&[0, 0, 5], |args| { args.iter().any(|value| *value >= 5) }).is_some()
        );
        assert!(
            minimize_args(&[0, 0, 4], |args| { args.iter().any(|value| *value >= 5) }).is_none()
        );
    }
}
