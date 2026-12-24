#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="target/revx-fuzz/$STAMP"
mkdir -p "$OUT"
iterations="${ITERATIONS:-2000}"
seed="${SEED:-20261224}"
cargo run -q -p revx-verify --bin revx-fuzz -- --iterations "$iterations" --seed "$seed" --out "$OUT/report.json"
