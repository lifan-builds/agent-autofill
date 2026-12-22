# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
class AgentAutofill < Formula
  desc "Local-first personal information broker and MCP server for AI agents (native Rust)"
  homepage "https://github.com/lifan-builds/agent-autofill"
  url "https://files.pythonhosted.org/packages/c3/1c/0b23feb0a4d19b01f8884ff53e58b08083d1fafa39ab6ea54dd3526d80b0/agent_autofill-0.3.5.tar.gz"
  sha256 "684be792d4b1f136659817e2776aff48cb5864dfb5641349609ac3760a29f8c4"
  license "AGPL-3.0-only"
  head "https://github.com/lifan-builds/agent-autofill.git", branch: "main"

  depends_on "rust" => :build

  def install
    cd "rust" do
      system "cargo", "install", *std_cargo_args
    end
    libexec.install "agent_autofill/signing.py" if OS.mac? && File.exist?("agent_autofill/signing.py")
  end

  def post_install
    return unless OS.mac?

    # Personal signing keys belong on the user's Mac, never in a bottle.
    if (libexec/"signing.py").exist?
      system "/usr/bin/python3", libexec/"signing.py", bin/"agent-autofill-rs"
    elsif (Pathname.new(Dir.home)/".agent-autofill/signing").exist? || ENV["AGENT_AUTOFILL_CODESIGN_IDENTITY"]
      # The 0.3.5 sdist predates the standalone installer.
      system "agent-autofill", "sign-binary", "--binary", bin/"agent-autofill-rs"
    end
  end

  def caveats
    <<~EOS
      `agent-autofill-rs` reads your existing SQLite Fernet vault (~/.agent-autofill.sqlite3)
      and macOS Keychain (`vault:v1`, Gmail/IMAP OAuth refresh tokens, and local service tokens)
      using the same vault format.

      On macOS run `agent-autofill setup-signing --binary #{opt_bin}/agent-autofill-rs`
      before the first `#{opt_bin}/agent-autofill-rs authorize-keychain`.
      Use the Python CLI from the same release. Upgrades reuse your signing certificate.

      MCP server (14 Core tools, 31 with --profile full).
      Binding a service adds saved_sign_in_status (15 Core, 32 Full):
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
