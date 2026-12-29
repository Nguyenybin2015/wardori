#!/bin/sh
# Installs the wardori command and its scanners:
#   curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
# WARDORI_VERSION=v0.1.0 picks a release, WARDORI_BIN the directory (default ~/.local/bin).
# On Windows PowerShell, use install.ps1 instead.
set -eu

tmp=""
bin_tmp=""

cleanup() {
  if [ -n "$tmp" ]; then
    rm -rf "$tmp"
  fi
  if [ -n "$bin_tmp" ]; then
    rm -f "$bin_tmp"
  fi
}

validate_version() {
  ver=$1
  case "$ver" in
    *[!0-9A-Za-z.-]* | *..*) fail "invalid WARDORI_VERSION: $ver" ;;
  esac
  printf '%s\n' "$ver" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$' || fail "invalid WARDORI_VERSION: $ver"
}

main() {
  repo=https://github.com/Nguyenybin2015/wardori
  bin=${WARDORI_BIN:-$HOME/.local/bin}
  ext=""
  case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    MINGW* | MSYS* | CYGWIN*) os=windows; ext=".exe" ;;
    *) fail "only Linux, macOS, and Windows are supported (on Windows PowerShell use install.ps1)" ;;
  esac
  raw_arch=$(uname -m)
  if [ "$os" = "windows" ]; then
    case "${PROCESSOR_ARCHITEW6432:-${PROCESSOR_ARCHITECTURE:-}}" in
      ARM64 | arm64) raw_arch=arm64 ;;
    esac
  fi
  case "$raw_arch" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) fail "no build for $raw_arch" ;;
  esac
  if [ -n "${WARDORI_VERSION:-}" ]; then
    validate_version "$WARDORI_VERSION"
    url=$repo/releases/download/$WARDORI_VERSION
  else
    url=$repo/releases/latest/download
  fi
  if [ "$os" = "windows" ]; then
    file=wardori_${os}_$arch.zip
  else
    file=wardori_${os}_$arch.tar.gz
  fi

  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  tmp=$(mktemp -d)
  echo "Downloading $url/$file"
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$tmp/$file" "$url/$file" || fail "download failed"
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$tmp/checksums.txt" "$url/checksums.txt" || fail "download failed"
  want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/checksums.txt")
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$tmp/$file")
  else
    got=$(shasum -a 256 "$tmp/$file")
  fi
  [ -n "$want" ] && [ "${got%% *}" = "$want" ] || fail "checksum of $file does not match"

  if [ "$os" = "windows" ]; then
    if command -v unzip >/dev/null 2>&1; then
      unzip -q -o "$tmp/$file" "wardori$ext" -d "$tmp" || fail "failed to extract $file"
    elif command -v tar >/dev/null 2>&1; then
      tar -xf "$tmp/$file" -C "$tmp" "wardori$ext" || fail "failed to extract $file"
    elif command -v powershell.exe >/dev/null 2>&1; then
      powershell.exe -NoProfile -NonInteractive -Command "Expand-Archive -LiteralPath '$(cygpath -w "$tmp/$file")' -DestinationPath '$(cygpath -w "$tmp")' -Force" || fail "failed to extract $file"
    else
      fail "no zip extractor found (install unzip or run install.ps1 in PowerShell)"
    fi
  else
    tar -xzf "$tmp/$file" -C "$tmp" "wardori$ext"
  fi
  mkdir -p "$bin"
  # A unique file and a rename, so that a running wardori is not overwritten
  # and a pre-existing symlink at a fixed temp name cannot be followed.
  bin_tmp=$(mktemp "$bin/.wardori.XXXXXX")
  cp "$tmp/wardori$ext" "$bin_tmp"
  chmod 755 "$bin_tmp"
  if ! mv -f "$bin_tmp" "$bin/wardori$ext" 2>/dev/null; then
    if [ "$os" = "windows" ] && [ -e "$bin/wardori$ext" ]; then
      rm -f "$bin/wardori$ext.old"
      mv -f "$bin/wardori$ext" "$bin/wardori$ext.old"
      if mv -f "$bin_tmp" "$bin/wardori$ext"; then
        rm -f "$bin/wardori$ext.old" 2>/dev/null || true
      else
        mv -f "$bin/wardori$ext.old" "$bin/wardori$ext" 2>/dev/null || true
        fail "failed to replace $bin/wardori$ext"
      fi
    else
      fail "failed to replace $bin/wardori$ext"
    fi
  fi
  bin_tmp=""
  "$bin/wardori$ext" tools install
  "$bin/wardori$ext" --version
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
