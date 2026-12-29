VERSION ?= dev
PREFIX ?= $(HOME)/.local
EXE := $(if $(filter Windows_NT,$(OS)),.exe,)
.PHONY: all web build build-windows release install test
all: web build
web:
	cd web && npm ci --ignore-scripts && npm run build
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/wardori$(EXE) ./cmd/wardori
build-windows:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/wardori_windows_amd64.exe ./cmd/wardori
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/wardori_windows_arm64.exe ./cmd/wardori
release:
	scripts/release.sh $(VERSION)
install: all
	mkdir -p "$(PREFIX)/bin"
	install -m755 bin/wardori$(EXE) "$(PREFIX)/bin/wardori$(EXE)"
	"$(PREFIX)/bin/wardori$(EXE)" tools install
test:
	go vet ./... && go test ./...
	cd web && npm test
