VERSION ?= dev
PREFIX ?= $(HOME)/.local
.PHONY: all web build install test
all: web build
web:
	cd web && npm ci --ignore-scripts && npm run build
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/wardori ./cmd/wardori
install: all
	mkdir -p "$(PREFIX)/bin"
	install -m755 bin/wardori "$(PREFIX)/bin/wardori"
	"$(PREFIX)/bin/wardori" tools install
test:
	go vet ./... && go test ./...
	cd web && npm test
