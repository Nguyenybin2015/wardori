class Wardori < Formula
  desc "Self-hosted application security scanner and dashboard"
  homepage "https://github.com/Nguyenybin2015/wardori"
  version "0.3.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_darwin_arm64.tar.gz"
      sha256 "37556e572f04fa5c8a5938fdc6ba6fb68d5397b6e22f1766028b21f6de3d71a7"
    end
    on_intel do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_darwin_amd64.tar.gz"
      sha256 "84f099c2281c5e6b443e943ebe463860880df60fea779dfd0d8accb444e73f96"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_linux_arm64.tar.gz"
      sha256 "f2b320b0ec51a1e750cc50a1828b962ed0ad06864b54662b2f109b38a9c8ecff"
    end
    on_intel do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_linux_amd64.tar.gz"
      sha256 "90e73146d98450817dd4490b21274d8eeaa19fc2a12fc863e4d087da3c4862cc"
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
