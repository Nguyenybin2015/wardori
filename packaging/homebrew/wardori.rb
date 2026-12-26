class Wardori < Formula
  desc "Self-hosted application security scanner and dashboard"
  homepage "https://github.com/Nguyenybin2015/wardori"
  version "0.2.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_darwin_arm64.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_ARM64_SHA256_FROM_CHECKSUMS_TXT"
    end
    on_intel do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_darwin_amd64.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_AMD64_SHA256_FROM_CHECKSUMS_TXT"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_linux_arm64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256_FROM_CHECKSUMS_TXT"
    end
    on_intel do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_linux_amd64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_AMD64_SHA256_FROM_CHECKSUMS_TXT"
    end
  end

  def install
    bin.install "wardori"
  end

  def caveats
    <<~EOS
      Install the pinned, checksum-verified scanners before your first scan:
        wardori tools install
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/wardori --version")
  end
end
