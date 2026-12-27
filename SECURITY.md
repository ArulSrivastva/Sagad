# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v0.3.x` | Yes |
| `< v0.3.0` | No (upgrade to `v0.3.x`) |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories on this repository (**Security -> Report a vulnerability**) with:

- Affected component (`sagad-gateway`, `policy-engine`, `saga-coord`, `comp-runner`, `outbox-worker`, `gate-svc`, `run-ledger`, `sagactl`, or `sdks/python`).
- Reproduction steps or a minimal proof-of-concept manifest/request.
- Expected fail-closed behavior vs. observed behavior.

We will acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Security Design Invariants

- Fail-closed defaults on unbound mutating tools, ledger outages, invalid policy/OCS manifests, missing/unpaired TLS certs, and unverified write manifests (`--require-verified-manifests`).
- Single-transaction HMAC-SHA256 `audit_events` chaining with constant-time verification, secret redaction (`packages/core/redact`), and optional off-server checkpoints (`--audit-anchor-file`, `--audit-anchor-webhook`).
- Separate Agent (`:8080`) and Admin (`:9090` / Unix socket) authentication tokens with server-verified identities (`--agent-tokens`, `--operator-tokens`) and built-in TLS 1.3 (`--tls-cert`, `--admin-tls-cert`).
- Pre-act `undo_preflight` validation, `undoable_until` point-of-no-return deadlines, and per-tool consecutive-failure circuit breakers (`--undo-breaker-threshold`).
- Strict parameterized SQL (`$1, $2, ...`) rejecting template interpolation in PostgreSQL manifests.
- SSRF-hardened HTTP dialer blocking loopback, RFC 1918, link-local, CGNAT, multicast, and unspecified IPs by default.
- Replay-protected (`+/-300s`) HMAC-SHA256 gate approval webhook callbacks.
