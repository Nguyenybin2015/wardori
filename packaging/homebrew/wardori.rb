class Wardori < Formula
  desc "AI-native, fail-closed AppSec CLI and local MCP server"
  homepage "https://github.com/Nguyenybin2015/wardori"
  version "0.6.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_darwin_arm64.tar.gz"
      sha256 "1f176f235e3e5604a84b64a5f120f6e35e9a2f48f917dab3a260eb5dc5bec449"
    end
    on_intel do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_darwin_amd64.tar.gz"
      sha256 "e8b4fdb0a80986c43961b81196f1bcdb9ad1fc766fe9217d61f140c1a0bc7bb3"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_linux_arm64.tar.gz"
      sha256 "c0ea2797891c9cdff166941689422eb77f513eebe24737c3cc093d249f9ab99d"
    end
    on_intel do
      url "https://github.com/Nguyenybin2015/wardori/releases/download/v#{version}/wardori_linux_amd64.tar.gz"
      sha256 "b178862da7c3b770c2c589787a714d7dfdd48f3d43373718ec362d787a94ab0c"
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
