# `sagad` Runtime Gateway (Pre-1.0, Frozen)

> **Status:** Pre-1.0 and **frozen for new feature expansion**. Active development focuses on `sagactl verify` and `sagactl score` for pre-deployment CI verification (see [`../ROADMAP.md`](../ROADMAP.md)). `sagad` remains maintained for bug and security fixes.

`sagad` is an optional fail-closed MCP Streamable HTTP proxy backed by a SQLite WAL or PostgreSQL ledger (`run-ledger`), deterministic HMAC-SHA256 audit chain (`audit_events`), dead-letter queue (`dlq_entries`), and separate Agent (`8080`) / Admin gRPC (`9090` or Unix socket) listeners.

For the complete flag reference, environment variables, policy limits, TLS 1.3 setup, and audit anchor configuration, see [`CONFIGURATION.md`](CONFIGURATION.md). For component design and invariants, see [`architecture.md`](architecture.md).

## Running the Gateway

```bash
sagad \
  --db-driver sqlite \
  --db-dsn sagad.db \
  --manifests ./compensators \
  --agent-addr 127.0.0.1:8080 \
  --admin-addr 127.0.0.1:9090
```

- **Fail-closed defaults:** Unbound mutating tools, invalid OCS manifests, or ledger outages return typed JSON-RPC errors (`-32001 LEDGER_UNAVAILABLE`, `-32002 POLICY_DENIED`, `-32003 AWAITING_GATE`).
- **Principal separation:** Operator actions (`approve`, `reject`, `rollback`, `dlq`) run on the separate Admin gRPC listener (`9090` / Unix socket), which rejects agent tokens.
- **Credential isolation:** Agents never receive raw target database or SaaS credentials; `comp-runner` injects credentials per call and scrubs secrets via `packages/core/redact` before logging.

## Watch-Only Shadow Mode (`--watch-only`)

`--watch-only` runs a non-blocking HTTP/MCP proxy that records observed requests and compares them against your configured OCS manifests in SQLite WAL telemetry (`sagad-watch.db`).

> **Scope note:** Watch-Only mode observes traffic that passes through the proxy against declared manifests. It does **not** perform automatic database or hidden external side-effect capture.

```bash
sagad --watch-only \
  --watch-upstream http://127.0.0.1:3000 \
  --agent-addr 127.0.0.1:8080 \
  --watch-db sagad-watch.db

# Or via sagactl:
sagactl watch proxy --listen 127.0.0.1:8080 --upstream http://127.0.0.1:3000 --manifests ./compensators --db sagad-watch.db

# Summarize observed endpoints over the last 7 days:
sagactl watch report --db sagad-watch.db --since 7d --format text
```

All telemetry stored in `watch_events` scrubs bearer tokens, API keys, and DSN credentials via `packages/core/redact` before writing to SQLite.

## Related Documentation

- [`CONFIGURATION.md`](CONFIGURATION.md) — Full `sagad` daemon flag table, TLS 1.3, operator tokens, circuit breakers, and audit anchors
- [`architecture.md`](architecture.md) — Component boundaries and transactional invariants
- [`ocs-v0.1.md`](ocs-v0.1.md) — Open Compensator Specification (`v0.1`)
