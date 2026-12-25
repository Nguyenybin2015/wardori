#!/bin/sh
# Installs the wardori command and its scanners:
#   curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
# WARDORI_VERSION=v0.1.0 picks a release, WARDORI_BIN the directory (default ~/.local/bin).
set -eu

main() {
  repo=https://github.com/Nguyenybin2015/wardori
  bin=${WARDORI_BIN:-$HOME/.local/bin}
  case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) fail "only Linux and macOS are supported (on Windows use WSL2)" ;;
  esac
  case $(uname -m) in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) fail "no build for $(uname -m)" ;;
  esac
  if [ -n "${WARDORI_VERSION:-}" ]; then
    url=$repo/releases/download/$WARDORI_VERSION
  else
    url=$repo/releases/latest/download
  fi
  file=wardori_${os}_$arch.tar.gz

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  echo "Downloading $url/$file"
  curl -fsSL --retry 3 -o "$tmp/$file" "$url/$file" || fail "download failed"
  curl -fsSL --retry 3 -o "$tmp/checksums.txt" "$url/checksums.txt" || fail "download failed"
  want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/checksums.txt")
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$tmp/$file")
  else
    got=$(shasum -a 256 "$tmp/$file")
  fi
  [ -n "$want" ] && [ "${got%% *}" = "$want" ] || fail "checksum of $file does not match"

  tar -xzf "$tmp/$file" -C "$tmp" wardori
  mkdir -p "$bin"
  # A new file and a rename, so that a running wardori is not overwritten.
  install -m 755 "$tmp/wardori" "$bin/.wardori.new"
  mv -f "$bin/.wardori.new" "$bin/wardori"
  "$bin/wardori" tools install
  "$bin/wardori" --version
  case :$PATH: in
    *":$bin:"*) echo "Ready. Run: wardori scan ." ;;
    *) echo "Installed to $bin, which is not in PATH. Add this line to your shell profile:"
       echo "  export PATH=\"$bin:\$PATH\"" ;;
  esac
}

fail() {
  echo "wardori install: $*" >&2
  exit 1
}

# Called last, so that a download cut short runs nothing.
main
