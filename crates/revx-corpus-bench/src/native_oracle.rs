use revx_verify::TestVector;
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

struct OracleCall {
    source: &'static str,
    function: &'static str,
    args: &'static [i64],
}

const ORACLE_CALLS: &[OracleCall] = &[
    OracleCall {
        source: "arithmetic",
        function: "corpus_add",
        args: &[7, -3],
    },
    OracleCall {
        source: "arithmetic",
        function: "corpus_sub",
        args: &[7, -3],
    },
    OracleCall {
        source: "arithmetic",
        function: "corpus_mul",
        args: &[-6, 7],
    },
    OracleCall {
        source: "arithmetic",
        function: "corpus_bits",
        args: &[0xf0, 0x3c],
    },
    OracleCall {
        source: "arithmetic",
        function: "corpus_clamp",
        args: &[120, 0, 100],
    },
    OracleCall {
        source: "arithmetic",
        function: "corpus_clamp",
        args: &[-5, 0, 10],
    },
    OracleCall {
        source: "control",
        function: "corpus_branch",
        args: &[7, 3, 10],
    },
    OracleCall {
        source: "control",
        function: "corpus_branch",
        args: &[2, 9, 10],
    },
    OracleCall {
        source: "control",
        function: "corpus_sum_loop",
        args: &[9, 5],
    },
    OracleCall {
        source: "control",
        function: "corpus_gcd",
        args: &[1071, 462],
    },
    OracleCall {
        source: "control",
        function: "corpus_switch",
        args: &[0],
    },
    OracleCall {
        source: "control",
        function: "corpus_switch",
        args: &[2],
    },
    OracleCall {
        source: "control",
        function: "corpus_switch",
        args: &[9],
    },
    OracleCall {
        source: "memory",
        function: "corpus_stack_sum",
        args: &[11, 31, 7],
    },
    OracleCall {
        source: "memory",
        function: "corpus_struct_field",
        args: &[9],
    },
    OracleCall {
        source: "mixed",
        function: "corpus_call_chain",
        args: &[4],
    },
    OracleCall {
        source: "mixed",
        function: "corpus_divmod",
        args: &[-17, 5],
    },
    OracleCall {
        source: "mixed",
        function: "corpus_rotate",
        args: &[0x1234_5678_9abc_def0, 4],
    },
    OracleCall {
        source: "mixed",
        function: "corpus_absdiff",
        args: &[-5, 9],
    },
];

pub fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" | "arm64" => "arm64",
        "x86_64" => "x86_64",
        _ => "unknown",
    }
}

fn driver_source(source_name: &str) -> String {
    let calls = ORACLE_CALLS
        .iter()
        .filter(|call| call.source == source_name)
        .collect::<Vec<_>>();
    let mut functions = Vec::<(&str, usize)>::new();
    for call in &calls {
        if !functions.iter().any(|(name, _)| *name == call.function) {
            functions.push((call.function, call.args.len()));
        }
    }
    let mut text = String::from("#include <stdint.h>\n#include <stdio.h>\n");
    for (name, arg_count) in &functions {
        let params = vec!["int64_t"; *arg_count].join(", ");
        text.push_str(&format!("extern int64_t {name}({params});\n"));
    }
    text.push_str("int main(void) {\n");
    for (index, call) in calls.iter().enumerate() {
        let args = call
            .args
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        text.push_str(&format!(
            "  printf(\"{}\\t{}\\t%lld\\n\", (long long){}({}));\n",
            call.function, index, call.function, args
        ));
    }
    text.push_str("  return 0;\n}\n");
    text
}

pub fn build_oracle_vectors(
    compiler: &str,
    source_name: &str,
    source_path: &Path,
    optimization: &str,
    work_dir: &Path,
) -> HashMap<String, Vec<TestVector>> {
    let mut vectors: HashMap<String, Vec<TestVector>> = HashMap::new();
    let calls = ORACLE_CALLS
        .iter()
        .filter(|call| call.source == source_name)
        .collect::<Vec<_>>();
    if calls.is_empty() {
        return vectors;
    }
    let object = work_dir.join(format!("{source_name}_oracle_O{optimization}.o"));
    let driver = work_dir.join(format!("{source_name}_oracle_O{optimization}.c"));
    let binary = work_dir.join(format!("{source_name}_oracle_O{optimization}"));
    let compiled = Command::new(compiler)
        .arg(format!("-O{}", optimization.trim_start_matches('O')))
        .arg("-std=c11")
        .arg("-Dmain=corpus_source_main")
        .arg("-c")
        .arg(source_path)
        .arg("-o")
        .arg(&object)
        .output();
    if !compiled.is_ok_and(|output| output.status.success()) {
        return vectors;
    }
    if std::fs::write(&driver, driver_source(source_name)).is_err() {
        return vectors;
    }
    let linked = Command::new(compiler)
        .arg(format!("-O{}", optimization.trim_start_matches('O')))
        .arg(&driver)
        .arg(&object)
        .arg("-o")
        .arg(&binary)
        .output();
    if !linked.is_ok_and(|output| output.status.success()) {
        return vectors;
    }
    let Ok(output) = Command::new(&binary).output() else {
        return vectors;
    };
    if !output.status.success() {
        return vectors;
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut parts = line.split('\t');
        let Some(function) = parts.next() else {
            continue;
        };
        let Some(index) = parts.next().and_then(|part| part.parse::<usize>().ok()) else {
            continue;
        };
        let Some(expected) = parts.next().and_then(|part| part.parse::<i64>().ok()) else {
            continue;
        };
        let Some(call) = calls.get(index) else {
            continue;
        };
        if function != call.function {
            continue;
        }
        let vector = TestVector {
            args: call.args.to_vec(),
            expected: Some(expected),
        };
        for name in [call.function.to_string(), format!("_{}", call.function)] {
            vectors.entry(name).or_default().push(vector.clone());
        }
    }
    vectors
}
