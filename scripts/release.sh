#!/usr/bin/env bash
# Builds the release archives into dist/. Usage: scripts/release.sh v0.1.0
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?version, such as v0.1.0}
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
  echo "release.sh: invalid version '$version' (expected e.g. v0.1.0)" >&2
  exit 1
fi
if [ ! -f internal/server/dist/index.html ]; then
  echo "release.sh: internal/server/dist/index.html is missing; run 'make web' first" >&2
  exit 1
fi
dir=""
trap 'if [ -n "$dir" ]; then rm -rf "$dir"; fi' EXIT
rm -rf dist; mkdir dist
for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  os=${platform%/*} arch=${platform#*/}
  dir=$(mktemp -d)
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=${version#v}" -o "$dir/wardori" ./cmd/wardori
  cp LICENSE README.md internal/notices/THIRD_PARTY_NOTICES.txt "$dir/"
  tar -czf "dist/wardori_${os}_$arch.tar.gz" -C "$dir" wardori LICENSE README.md THIRD_PARTY_NOTICES.txt
  rm -rf "$dir"
  dir=""
done
cd dist && sha256sum ./*.tar.gz | sed 's#\./##' > checksums.txt
