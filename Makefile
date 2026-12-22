.PHONY: build test lint check-boundary clean

build:
	go build -o bin/sagad ./cmd/sagad
	go build -o bin/sagactl ./cmd/sagactl

test:
	go test -race -cover ./...

lint:
	golangci-lint run ./...

check-boundary:
	@if go list -f '{{join .Imports "\n"}}' ./packages/core/... ./cmd/... | grep -q "packages/ee"; then \
		echo "ERROR: core packages cannot import packages/ee"; \
		exit 1; \
	fi
	@echo "OK: open-core boundary intact"

clean:
	rm -rf bin/ dist/ coverage.out
