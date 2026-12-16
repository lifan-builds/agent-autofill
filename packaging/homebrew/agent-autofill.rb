# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
class AgentAutofill < Formula
  desc "Local-first personal information broker and MCP server for AI agents (native Rust)"
  homepage "https://github.com/lifan-builds/agent-autofill"
  url "https://files.pythonhosted.org/packages/7d/87/06223be5c6c8a5508c9ef366f6ec2d61d888f01099d52f482e7369600cf3/agent_autofill-0.3.4.tar.gz"
  sha256 "5ccb41dc0302a9ac23de7fbb1ef297012e99d3aa9ee5da8791e72b459db924ae"
  license "AGPL-3.0-only"
  head "https://github.com/lifan-builds/agent-autofill.git", branch: "main"

  depends_on "rust" => :build

  def install
    cd "rust" do
      system "cargo", "install", *std_cargo_args
    end
  end

  def caveats
    <<~EOS
      `agent-autofill-rs` reads your existing SQLite Fernet vault (~/.agent-autofill.sqlite3)
      and macOS Keychain (`vault:v1`, Gmail/IMAP OAuth refresh tokens, and local service tokens)
      with zero migration required.

      Drop-in MCP server (add --profile full for all 29 tools):
        agent-autofill-rs serve --service <antigravity|codex|devin>

      Loopback browser-extension fill bridge:
        agent-autofill-rs fill-server --host 127.0.0.1 --port 8766
    EOS
  end

  test do
    assert_match "Based on Agent Autofill by lifan-builds", shell_output("#{bin}/agent-autofill-rs --version")
    rpc = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
    out = pipe_output("#{bin}/agent-autofill-rs serve", "#{rpc}\n")
    assert_match "request_auth_code_for_recipient", out
    assert_match "request_messages_auth_code", out
  end
end
