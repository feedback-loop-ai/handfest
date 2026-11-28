# Homebrew formula for Handfest (`brew install feedback-loop-ai/tap/handfest`).
# Checksums and version are updated deterministically from release SHA256SUMS
# by `packaging/bump-from-sums.sh` (wired at the bench — ready for first tagged release).
class Handfest < Formula
  desc "Executable Ricardian mandates for humans, organizations, and AI agents"
  homepage "https://github.com/feedback-loop-ai/handfest"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v#{version}/handfest-macos-arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end

    on_intel do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v#{version}/handfest-macos-x86_64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v#{version}/handfest-linux-aarch64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end

    on_intel do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v#{version}/handfest-linux-x86_64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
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
