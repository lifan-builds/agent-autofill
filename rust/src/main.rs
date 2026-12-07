// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = agent_autofill_rs::cli::run_cli(args);
    std::process::exit(code);
}
