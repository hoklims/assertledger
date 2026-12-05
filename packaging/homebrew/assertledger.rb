# Homebrew formula template for AssertLedger.
# Before publishing to a tap (e.g. hoklims/homebrew-tap), update `version` and
# replace the SHA-256 placeholders below with the exact digests from the
# GitHub Release `SHA256SUMS.txt` asset.

class Assertledger < Formula
  desc "Fail-closed, cryptographically replayable proof engine for AI-generated tests"
  homepage "https://hoklims.github.io/assertledger/"
  version "3.11.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/hoklims/assertledger/releases/download/v#{version}/assertledger-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS_TXT_DARWIN_ARM64"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/hoklims/assertledger/releases/download/v#{version}/assertledger-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS_TXT_LINUX_X86_64"
    end

    on_arm do
      url "https://github.com/hoklims/assertledger/releases/download/v#{version}/assertledger-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS_TXT_LINUX_AARCH64"
    end
  end

  def install
    bin.install "assertledger"
    bin.install_symlink "assertledger" => "testforge"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/assertledger version")
    assert_match version.to_s, shell_output("#{bin}/testforge version")
  end
end
