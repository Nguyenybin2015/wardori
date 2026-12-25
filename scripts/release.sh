#!/usr/bin/env bash
# Builds the release archives into dist/. Usage: scripts/release.sh v0.1.0
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?version, such as v0.1.0}
rm -rf dist; mkdir dist
for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  os=${platform%/*} arch=${platform#*/}
  dir=$(mktemp -d)
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=${version#v}" -o "$dir/wardori" ./cmd/wardori
  cp LICENSE README.md internal/notices/THIRD_PARTY_NOTICES.txt "$dir/"
  tar -czf "dist/wardori_${os}_$arch.tar.gz" -C "$dir" wardori LICENSE README.md THIRD_PARTY_NOTICES.txt
  rm -r "$dir"
done
cd dist && sha256sum ./*.tar.gz | sed 's#\./##' > checksums.txt
