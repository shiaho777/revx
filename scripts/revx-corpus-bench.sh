#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="target/revx-corpus-bench/$STAMP"
mkdir -p "$OUT"
cargo run -q -p revx-corpus-bench -- --out "$OUT/report.json"
