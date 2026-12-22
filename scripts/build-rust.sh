#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
# Build the standalone native Rust broker & MCP server binary in release mode.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"

cd "$ROOT_DIR/rust"
cargo build --release --locked

BIN="${CARGO_TARGET_DIR:-$ROOT_DIR/rust/target}/release/agent-autofill-rs"
if [[ "$(uname -s)" == Darwin ]]; then
  python3 "$ROOT_DIR/agent_autofill/signing.py" "$BIN" "$@"
  if [[ "${1:-}" == "--install" ]]; then
    BIN="${AGENT_AUTOFILL_BIN_DIR:-$HOME/.local/bin}/agent-autofill-rs"
  fi
elif [[ "${1:-}" == "--install" ]]; then
  INSTALL_DIR="${AGENT_AUTOFILL_BIN_DIR:-$HOME/.local/bin}"
  mkdir -p "$INSTALL_DIR"
  install -m 755 "$BIN" "$INSTALL_DIR/agent-autofill-rs"
  echo "Installed $INSTALL_DIR/agent-autofill-rs"
fi
echo "Built $BIN ($(du -h "$BIN" | awk '{print $1}'))"
"$BIN" --version
