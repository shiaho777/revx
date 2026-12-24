# ReVX

`revx` is a standalone Rust reverse-engineering workspace whose distinguishing bet is **MCP-native, agent-driven analysis**: the same capability surface is exposed to a human CLI and to an LLM agent over MCP, so an agent can open a binary, run analysis, decompile, query xrefs, and build evidence packs as first-class tools — locally, on your machine. It is not trying to out-decompile Ghidra/IDA on raw output quality; its niche is being the reverse-engineering backend an agent can drive end to end.

It is built around three invariants:

- one cross-platform binary for Windows, macOS, and Linux hosts,
- one workspace authority in `.revx/`,
- one daemon capability surface shared by CLI and MCP.

This repository is aligned to the ReVX v1 correction plan. It does not treat ad hoc HTTP routes or direct CLI-to-analysis calls as the product contract.

> **Quality vs. memory budget.** By default, small functions (≤1 KiB) are fully structured (loops/ifs/switch, typed arguments) even with `--profile fast`, and full snapshots are persisted. Explicit lean mode (`REVX_LEAN=1` or `REVX_RSS_MB` ≤ 32) trades quality for a tiny memory budget: small CFG/decode windows, stub pseudocode. For the deepest analysis of large functions use `REVX_RSS_MB=512` (or `REVX_FULL_MEM=1`) with `--profile full`. See [Memory and analysis depth](#memory-and-analysis-depth).

## Current shape

The Rust workspace is split into:

- `revx-core`: canonical model, artifact handles, capability DTOs
- `revx-loader`: PE/ELF/Mach-O normalization, strings, relocations, debug hooks
- `revx-arch-x64`: x86_64 decode and reference extraction
- `revx-arch-arm64`: arm64 decode and reference extraction
- `revx-analysis`: cross-arch recovery pipeline (ARM64/x64 SSA lift, region-tree structuring, named pseudocode) using the canonical model; see [ROADMAP.md](ROADMAP.md) R10–R12 for delivered quality milestones
- `revx-dex`: DEX/APK lift, region-tree structuring, goto census (R1–R9)
- `revx-workspace`: SQLite authority plus content-addressed artifact store
- `revx-daemon`: transport-agnostic capability service, local IPC, stdio MCP
- `revx` binary: ultra-thin CLI (`revx-query` + system SQLite; light query/status/func/xrefs/decompile/disasm)
- `revx-engine` binary: full capability stack (analyze, object, daemon, mcp; system SQLite; default arm64 analysis)
- `revx-micro` binary: pure-std ultra-low-memory ELF analyzer (`revx analyze --micro`)
- `revx-query`: read-only SQLite query crate for thin CLI

Build the full toolset with:

```bash
cargo build -p revx -p revx-engine -p revx-micro --release
```

Optional full object/debug stack (zip/tar/xz containers + DWARF/PDB):

```bash
cargo build -p revx-engine --release --features full-loader
```

x86_64 decode is optional via `revx-analysis` feature `arch-x64`.

Place `revx`, `revx-engine`, and `revx-micro` side by side on `PATH` (or set `REVX_ENGINE`). Light commands stay in-process; heavy commands spawn `revx-engine`. System `sqlite3` (pkg-config) is required for non-bundled builds.

## Memory and analysis depth

Default analysis structures small functions (≤1 KiB) with the region-tree SSA path even under `--profile fast`, and persists full snapshots; process memory scales with the workload. **Explicit lean mode** (`REVX_LEAN=1`, or `REVX_RSS_MB`/`REVX_RSS_KB` ≤ 32 MB) targets single-digit MB growth (1 job, stub pseudocode, clamped CFG/decode windows) and trades output quality for memory. For the deepest analysis of large functions, raise the budget and use `--profile full`:

```bash
REVX_RSS_MB=512 revx analyze /path/to/binary --profile full
# or
REVX_FULL_MEM=1 revx analyze /path/to/binary --profile full
```

Ultra-low memory: `REVX_MICRO=1` (pure-std ELF analyzer, `revx analyze --micro`).

When memory headroom is raised (`REVX_FULL_MEM=1` or `REVX_RSS_MB`/`REVX_RSS_KB` above the 8 MB default), analysis jobs default to `min(4, available cores)`; lean/micro stay at 1. Set `REVX_JOBS` to override explicitly.

Analysis depth caps are tunable per run without recompiling: `REVX_MAX_GLOBAL_REFERENCES` (512), `REVX_MAX_CFG_BLOCKS` (48), `REVX_MAX_CFG_INSTRUCTIONS` (192), `REVX_MAX_SHARED_STRING_MAP` (64), `REVX_MAX_DATA_REF_SCAN_INSTS` (256). An explicit value wins over the lean-mode clamp.

Native decompiler diagnostics (ARM64/x64 SSA): `REVX_REGION_TREE=0` forces linear block emission (disables the region-tree structurer); `REVX_REGION_TRACE=1` logs region-walk adoption/fallback per function. These are debugging aids, not quality knobs.

Benchmarks: `scripts/bench.sh` runs the criterion suite (`cargo bench -p revx-analysis --bench analyze`) in lean and full-memory passes and writes a CSV baseline to `target/bench-results/<stamp>/summary.csv`.

Agent toolchain benchmark: `scripts/revx-bench.sh` runs the hermetic `revx-bench` suite and writes `target/revx-bench/<stamp>/report.json`. It covers MCP discovery, async tasks, provenance gating, interprocedural analysis, patch diff, investigation state, and differential verification, reporting `solve_rate`, stage score, tool calls, estimated tokens, peak response size, false-claim rate, and untrusted-boundary coverage. It is a deterministic backend baseline, not a claim about frontier LLM task success.

Decompiler fuzzing: `scripts/revx-fuzz.sh` runs the deterministic differential fuzzer against ARM64 multi-block and x86_64 single-block integer functions. It generates pseudo-random instruction streams, including ARM64 `cmp` plus `csel`/`csinc`/`csinv`/`csneg`/`cinc`/`cneg` with signed condition codes, stack-relative `ldr`/`str` accesses, if/else diamonds with join phis, and bounded counted loops with loop-carried phis. Each case executes through both the raw instruction interpreter and the lifted SSA interpreter; mismatch records include instruction blocks, branch references, and minimized counterexample arguments. The runner accepts `ITERATIONS` and `SEED` environment variables and exits nonzero when a mismatch is found. Current coverage excludes calls, indirect control flow, and unbounded or data-dependent loop induction; unsigned/overflow ARM64 condition codes such as `hi`, `ls`, `cs`, `cc`, `mi`, and `vs` are currently reported unsupported rather than silently miscompiled.

Fuzz regression fixtures: `cargo run -p revx-verify --bin revx-fuzz -- --iterations N --emit-fixtures crates/revx-verify/tests/fixtures` writes one JSON fixture per mismatch with the full function, references, minimized args, and expected status. `scripts/revx-fuzz-regress.sh` replays every fixture in that directory and exits nonzero if any expected mismatch no longer reproduces or any expected verified case regresses.

Real-compiler corpus benchmark: `scripts/revx-corpus-bench.sh` compiles `corpus/c/*.c` at `-O0` and `-O2` for `arm64` and `x86_64` with clang, runs `analysis_run` on every produced binary, then verifies every analyzed function through `verify_function`. It reports compiled/analyzed cases, function totals, verified/mismatch/unsupported rates, per-case times, mismatch function names, and unsupported instruction/reason frequency. When `/usr/bin/nm` and `/usr/bin/otool` are available, each case also reports external function match (`nm`), overlapping instruction addresses, mnemonic agreement (`otool -tv`, with x86 size-suffix normalization), and missing/extra ReVX instruction counts. For the host architecture, it also compiles a native C oracle driver from the same source and feeds its expected return values into `verify_function`, reporting `native_oracle_vectors`, `oracle_verified`, and `oracle_mismatch`. The benchmark is a real compiler-output corpus, not a synthetic instruction-stream corpus; pass `--source`, `--opt`, `--arch`, `--cc`, `--profile`, and `--max-functions` to narrow a run.

## Commands

The public command surface is constrained to the v1 plan:

- `revx daemon start|stop|status`
- `revx init <path>`
- `revx add <path>`
- `revx analyze <path> [--profile fast|full]`
- `revx status`
- `revx survey`
- `revx funcs`
- `revx func <name|addr>`
- `revx xrefs <target>`
- `revx strings`
- `revx search text <pattern>`
- `revx search bytes <pattern>`
- `revx evidence <subject>`
- `revx brief <query>`
- `revx report generate <topic>`
- `revx trace import <file>`
- `revx mcp serve|doctor|config|install`

## Workspace authority

The workspace layout is:

```text
.revx/
  project.toml
  state.sqlite
  artifacts/
  cache/
  reports/
  log/
```

Large payloads are written into `.revx/artifacts/` as content-addressed blobs. SQLite stores summaries, query fields, and artifact handles rather than raw survey/function/report payloads.

`project.toml` is schema-gated. Pre-v1 unstable layouts are not migrated forward; reinitialize and reanalyze instead.

## IPC and MCP

- daemon transport default:
  - macOS/Linux: Unix domain socket at `.revx/daemon.sock`
  - Windows: named pipe (`\\.\pipe\revx-<hash>`), path marker at `.revx/daemon.pipe`
- MCP transport default:
  - stdio JSON-RPC surface exposing only high-level tools
  - protocol versions `2026-07-28`, `2025-11-25`, and legacy `2024-11-05`
  - modern clients receive a bounded core tool surface (`project_open`, `project_status`, `artifact_read`, `tool_search`, `tool_call`, `response_page`, `claim_validate`) instead of loading every capability up front
  - `REVX_MCP_TOOL_PROFILE=full` restores the full 47-tool catalog; legacy clients keep it by default
  - deterministic `tools/list` pagination, `server/discover`, `resultType`, `outputSchema`, tool annotations and `execution.taskSupport`
  - MCP Tasks extension support (`io.modelcontextprotocol/tasks`) for `analysis_run`, `object_pipeline`, `investigation_run`, `object_analyze_binary`, and `dex_decompile`; task records persist under `.revx/cache/mcp_tasks/`
  - oversized modern tool responses are budgeted at 32 KiB structured payload; the first chunk and `nextCursor` are returned, and `response_page` reads the remaining chunks
  - binary-derived tool text is wrapped as untrusted data; `claim_validate` requires independent origins (or a dynamic verification origin) before a claim is marked supported
- Optional HTTP MCP transport (`revx-engine mcp http --bind 127.0.0.1:9310`):
  - requires a bearer token: `--token` or `REVX_MCP_TOKEN`; when neither is set a token is generated into `.revx/mcp-token` (owner-only permissions) and reused on later starts
  - clients send `Authorization: Bearer <token>` (or `X-Revx-Token`); requests without a valid token get 401, including `/health`
  - no wildcard CORS: browsers cannot read responses cross-origin; preflight only reflects loopback origins

The core MCP meta tools are:

- `tool_search` - search the full capability catalog and load only matching schemas
- `tool_call` - invoke a capability discovered through `tool_search`
- `response_page` - paginate an oversized budgeted response
- `claim_validate` - group evidence by origin and reject unsupported claims

The full capability catalog discovered through `tool_search` includes:

- `project_open`
- `project_status`
- `binary_list`
- `analysis_run`
- `analysis_status`
- `binary_survey`
- `function_search`
- `function_profile`
- `decompile_function`
- `disassemble_function`
- `xrefs_query`
- `callgraph_slice`
- `string_search`
- `evidence_pack`
- `hypothesis_create`
- `hypothesis_update`
- `report_generate`
- `analysis_brief`
- `trace_import`
- `trace_query`
- `investigation_start` - start or resume a persisted investigation with a seeded frontier
- `investigation_next` - rank pending targets by `uncertainty * impact * (1 + evidence_gap) / estimated_tokens`
- `investigation_record` - record visits, token spend, discovered children, and claim status
- `investigation_checkpoint` - snapshot or restore frontier, visits, and claims
- `investigation_report` - render a deterministic report from persisted investigation state

Investigation state is stored in SQLite (`investigations` table, schema version 7). The frontier, visits, claims, and checkpoints are serialized in `state_json`; every update is durable across daemon restarts.

Interprocedural MCP tools:

- `function_summary` - direct callees/callers, indirect call sites, unresolved flags, string references, stack frame/calling convention, and external-call signal
- `call_targets` - indirect call target sets: resolved analyzer references plus a bounded address-taken over-approximation for unresolved sites
- `dataflow_slice` - forward/backward slice over the persisted reference graph from an address, function, or string
- `vtable_scan` - contiguous 8-byte address-taken function pointer tables as structural vtable candidates

These summaries are deterministic and evidence-oriented: `candidate_set` and `function_pointer_table` outputs are explicitly marked as candidates, not proof of runtime dispatch.

Multi-backend and diff MCP tools:

- `backend_list` - native backend plus optional `ghidra`, `ida`, and `binaryninja` external adapters; unavailable adapters report `available: false`
- `backend_decompile` - canonical decompile result with a `backend` and `origin` field
- `backend_compare` - run the same function through available backends, compare pseudocode text and call-summary fields, and return `agree` / `disagree` / `single_backend` without auto-resolving disagreements
- `patch_diff` - match functions between two analyzed binaries and classify unchanged, modified, added, and removed functions; similarity is explicitly marked as candidate matching

External adapters use a small process contract:

```text
<program> decompile <binary_path> <query>
```

They must print one JSON object to stdout. Configure them with `REVX_GHIDRA_ADAPTER_BIN`, `REVX_IDA_ADAPTER_BIN`, or `REVX_BINJA_ADAPTER_BIN`. Each backend result carries a distinct origin so `backend_compare` can surface disagreements instead of collapsing them into one answer.

Semantic verification MCP tool:

- `verify_function` - differentially executes an integer function through two independent paths: a raw instruction interpreter and ReVX's lifted SSA interpreter
- supported subset for v1: ARM64 multi-block CFG with `b`/`cbz`/`cbnz`/`tbz`/`tbnz`/`b.cond`, counted and self-loops with phis, stack/byte/halfword/word load-store, `sdiv`/`madd`/`msub`/`ror`/`movk`, signed and unsigned condition codes; x86_64 stack frames, indexed memory, width registers, branches, `cmov`, `rol/ror`, `cqo`, `idiv`; `bl`/`call` and `adrp` image-backed data addressing remain unsupported
- default vectors cover zero, one, small positive pairs, negative values, and a full-range boundary; callers can supply `vectors: [{args, expected}]` to add an oracle
- status is `verified`, `mismatch`, or `unsupported`
- verified and mismatch runs are persisted as evidence with provenance source `differential_ir_verification`; mismatches use kind `verification_contradiction`
- `claim_validate` treats a dynamic verification origin as sufficient support and a verification contradiction as `contradicted`

The verifier proves raw-instruction versus lifted-SSA consistency for the supported subset. It does not yet claim compiled pseudocode equivalence, loops with nontrivial induction, or general heap/pointer memory semantics.

## MCP

Local only. Analysis uses **your machine** CPU/RAM.

```json
{
  "mcpServers": {
    "revx": {
      "url": "http://127.0.0.1:9310/mcp",
      "headers": {
        "Authorization": "Bearer <token from .revx/mcp-token>"
      }
    }
  }
}
```

The one-click starters print the token and a ready-to-paste client config after launch.

### One-click start

| OS | Command |
|----|---------|
| macOS | `./deploy/local/start-macos.sh` |
| Linux | `./deploy/local/start-linux.sh` |
| Windows | `deploy/local/start-windows.cmd` |

Release packages (GitHub Releases) ship the binary next to the starter:

| Package | Contents |
|---------|----------|
| `revx-mcp-macos-arm64` | `revx-engine` + `start.sh` |
| `revx-mcp-macos-x64` | `revx-engine` + `start.sh` |
| `revx-mcp-linux-x64` | `revx-engine` + `start.sh` |
| `revx-mcp-windows-x64` | `revx-engine.exe` + `start.cmd` |

```bash
# from a release folder
./start.sh          # macOS / Linux
start.cmd           # Windows
```

Stop: `./deploy/local/stop-macos.sh` / `stop-linux.sh` / `stop-windows.ps1`

Publish builds: push a tag `v0.1.0` (workflow `.github/workflows/release.yml`).


## Build and smoke

```bash
cargo check
cargo test

cargo run -p revx -- init .
cargo run -p revx -- add /path/to/binary
cargo run -p revx -- analyze /path/to/binary --profile fast
cargo run -p revx -- survey
cargo run -p revx -- func main
cargo run -p revx -- brief ActiveDesk
```

## Contributing

Issue → PR into `main` → CI (**ci / test**) green → merge (Issue closes via `Fixes #N`). See [CONTRIBUTING.md](CONTRIBUTING.md); coding agents: [AGENTS.md](AGENTS.md).
