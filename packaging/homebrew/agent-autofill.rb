# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
class AgentAutofill < Formula
  desc "Local-first personal information broker and MCP server for AI agents (native Rust)"
  homepage "https://github.com/lifan-builds/agent-autofill"
  url "https://github.com/lifan-builds/agent-autofill/archive/refs/tags/v0.2.5.tar.gz"
  license "AGPL-3.0-only"
  head "https://github.com/lifan-builds/agent-autofill.git", branch: "main"

  depends_on "rust" => :build

  def install
    cd "rust" do
      system "cargo", "install", *std_cargo_args
    end
  end

  test do
    assert_match "Based on Agent Autofill by lifan-builds", shell_output("#{bin}/agent-autofill-rs --version")
  end
end
