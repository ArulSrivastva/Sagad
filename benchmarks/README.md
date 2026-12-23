# Sagad Latency Benchmarks

This directory measures local `policy-engine` evaluation overhead and end-to-end `sagad-gateway` step execution latency (policy evaluation + pre-flight snapshot + single-transaction HMAC-SHA256 `audit_events` write + SQLite WAL commit + instant loopback HTTP mock target).

## Running Locally

```bash
go test -bench=. -benchmem -v ./benchmarks/...
```

To also run the PostgreSQL 16 percentile test (`TestLatencyPercentilesPostgres`), set `SAGAD_TEST_POSTGRES_DSN`:

```bash
SAGAD_TEST_POSTGRES_DSN="postgres://sagad:password@127.0.0.1:5432/sagad_ledger_test?sslmode=disable" \
  go test -v -run TestLatencyPercentilesPostgres ./benchmarks/...
```

## Measured Baseline Results

Environment:
- **CPU:** `13th Gen Intel(R) Core(TM) i7-13700HX` (`24` logical threads)
- **OS / Arch:** `windows/amd64`
- **Go:** `go1.27.5`
- **Backend:** SQLite WAL (`modernc.org/sqlite`, `BEGIN IMMEDIATE`, `busy_timeout=5000`, `MaxOpenConns(1)`)
- **Upstream target:** Instant loopback `httptest.Server` (external network latency excluded)

### Go Benchmarks (`go test -bench=. -benchmem -v ./benchmarks/...`)

| Benchmark | Iterations | Latency | Memory | Allocations |
| :--- | ---: | ---: | ---: | ---: |
| `BenchmarkPolicyEvaluation-24` | `6,392,284` | `187.4 ns/op` | `336 B/op` | `4 allocs/op` |
| `BenchmarkGatewayStepExecution-24` | `55` | `20,698,342 ns/op` (`20.70 ms/op`) | `34,265 B/op` | `718 allocs/op` |

### End-to-End Percentiles (`n = 200` requests)

| Backend | p50 | p95 | p99 |
| :--- | ---: | ---: | ---: |
| `sqlite_wal` | `21.1146 ms` | `27.1503 ms` | `30.0463 ms` |
| `postgres_16` | *skipped locally (`SAGAD_TEST_POSTGRES_DSN` unset)* | - | - |

*Note: On Windows NTFS, each synchronous SQLite WAL fsync inside single-transaction state transitions dominates the ~20 ms step time. In-process `policy-engine` evaluation is sub-microsecond (`187.4 ns/op`).*
