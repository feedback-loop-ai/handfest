# Homebrew formula for Handfest (`brew install feedback-loop-ai/tap/handfest`).
# Checksums and version are updated deterministically from release SHA256SUMS
# by `packaging/bump-from-sums.sh` (wired at the bench — ready for first tagged release).
class Handfest < Formula
  desc "Executable Ricardian mandates for humans, organizations, and AI agents"
  homepage "https://github.com/feedback-loop-ai/handfest"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v0.1.2/handfest-macos-arm64.tar.gz"
      sha256 "92fe41cd98aaae69129376f937d4b0c4db5f0bb88be216dffe811c0ddde68db4"
    end

    on_intel do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v0.1.2/handfest-macos-x86_64.tar.gz"
      sha256 "256e6f201982d69171a16acb4d29d8e447f8195756257316bb3c29b7fbb54079"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v0.1.2/handfest-linux-aarch64.tar.gz"
      sha256 "2affe325676b15cbf40fa3ccbfef13092ade3e2a4c9e8644e356c805a6286cb8"
    end

    on_intel do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v0.1.2/handfest-linux-x86_64.tar.gz"
      sha256 "e0a13a304dd3bd2ac199d9041b6b86ee35247b51282adaf08ca7ebe208bb2bb3"
    end
  end

  def install
    odie "Handfest needs glibc 2.39 or newer" if OS.linux? && OS::Linux::Glibc.system_version < "2.39"
    bin.install "handfest"
    bin.install "handfest-approver"
    bin.install "handfest-mcp"
    bin.install "handfest-exec"
    bin.install "handfest-http"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/handfest --version")
  end
end
