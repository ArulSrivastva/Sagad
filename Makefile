.PHONY: build test chaos bench lint check-boundary audit verify-live clean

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
	go vet ./...
	deadcode -test ./cmd/... ./packages/core/...
	govulncheck ./...
	golangci-lint run --enable=unused,ineffassign,unparam ./...
	go test -race -count=1 ./...
	go mod tidy
	git diff --exit-code go.mod go.sum

verify-live:
	@echo "Running env-gated live sandbox verification tests..."
	@if [ -z "$$SAGAD_STRIPE_TEST_KEY" ] && [ -z "$$SAGAD_TEST_POSTGRES_DSN" ] && [ -z "$$SAGAD_GITHUB_TEST_TOKEN" ]; then \
		echo "SKIP: set SAGAD_STRIPE_TEST_KEY, SAGAD_TEST_POSTGRES_DSN, or SAGAD_GITHUB_TEST_TOKEN"; \
		exit 0; \
	fi
	go test -v -count=1 ./packages/core/verify/...

clean:
	rm -rf bin/ dist/ coverage.out
