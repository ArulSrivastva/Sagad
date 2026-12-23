.PHONY: build test chaos bench lint check-boundary audit clean

build:
	go build -o bin/sagad ./cmd/sagad
	go build -o bin/sagactl ./cmd/sagactl

test:
	go test -race -count=1 -p=1 -cover ./...

chaos:
	go test -race -count=1 -v ./tests/chaos/...

bench:
	go test -bench=. -benchmem -v ./benchmarks/...

lint:
	golangci-lint run ./...

check-boundary:
	@if go list -f '{{join .Imports "\n"}}' ./packages/core/... ./cmd/... | grep -q "packages/ee"; then \
		echo "ERROR: core packages cannot import packages/ee"; \
		exit 1; \
	fi
	@echo "OK: open-core boundary intact"

audit: check-boundary
	deadcode -test ./cmd/... ./packages/core/...
	govulncheck ./...
	golangci-lint run --enable=unused,ineffassign,unparam ./...
	go test -race -count=1 ./...

clean:
	rm -rf bin/ dist/ coverage.out
