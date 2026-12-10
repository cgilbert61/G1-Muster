# G1 Muster — Homebrew Formula (G1163RT Security Labs)
# Verify SHA-256 digests against the official v2.1.0 release SHA256SUMS.txt:
#   https://github.com/cgilbert61/G1-Muster/releases/download/v2.1.0/SHA256SUMS.txt
class Muster < Formula
  desc "Post-quantum cryptography estate scanner, CycloneDX 1.6 CBOM, OSCAL 1.1.2, and dual-signed repair kit"
  homepage "https://g1163rt.ai/muster"
  version "2.1.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/cgilbert61/G1-Muster/releases/download/v2.1.0/muster_v2.1.0_darwin_arm64"
      # Replace with digest from https://github.com/cgilbert61/G1-Muster/releases/download/v2.1.0/SHA256SUMS.txt
      sha256 :no_check
    else
      url "https://github.com/cgilbert61/G1-Muster/releases/download/v2.1.0/muster_v2.1.0_darwin_amd64"
      sha256 :no_check
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/cgilbert61/G1-Muster/releases/download/v2.1.0/muster_v2.1.0_linux_arm64"
      sha256 :no_check
    else
      url "https://github.com/cgilbert61/G1-Muster/releases/download/v2.1.0/muster_v2.1.0_linux_amd64"
      sha256 :no_check
    end
  end

  def install
    bin.install Dir["muster_v*"].first => "muster"
  end

  test do
    assert_match "G1 Muster 2.1.0", shell_output("#{bin}/muster version")
  end
end
