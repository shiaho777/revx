#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
FIXTURE_DIR="${FIXTURE_DIR:-crates/revx-verify/tests/fixtures}"
cargo run -q -p revx-verify --bin revx-fuzz -- --fixtures "$FIXTURE_DIR"
