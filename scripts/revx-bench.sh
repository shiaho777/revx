#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="target/revx-bench/$STAMP"
mkdir -p "$OUT"
cargo run -q -p revx-bench -- --out "$OUT/report.json"
