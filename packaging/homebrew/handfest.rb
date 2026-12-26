# Homebrew formula for Handfest (`brew install feedback-loop-ai/tap/handfest`).
# Checksums and version are updated deterministically from release SHA256SUMS
# by `packaging/bump-from-sums.sh` (wired at the bench — ready for first tagged release).
class Handfest < Formula
  desc "Executable Ricardian mandates for humans, organizations, and AI agents"
  homepage "https://github.com/feedback-loop-ai/handfest"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v0.1.1/handfest-macos-arm64.tar.gz"
      sha256 "6201a298d0b491ac74ed78f5057c802d0d505b9feb52991853c6afebca525da9"
    end

    on_intel do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v0.1.1/handfest-macos-x86_64.tar.gz"
      sha256 "5f8e8c3d639ed92bf2890b2e5a4ec27932001811487140c1fdd8760a897a84a7"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v0.1.1/handfest-linux-aarch64.tar.gz"
      sha256 "0bac388d604bb63f8c9f2f335000140894a946a7e359cca2d47d355586481930"
    end

    on_intel do
      url "https://github.com/feedback-loop-ai/handfest/releases/download/v0.1.1/handfest-linux-x86_64.tar.gz"
      sha256 "de2b0ccf333f0c74f4106f613f3dc809350c4a7d56769771e49dae4c8aef04fd"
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
