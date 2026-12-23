# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v0.1.x` | Yes |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories on this repository (**Security -> Report a vulnerability**) with:

- Affected component (`sagad-gateway`, `policy-engine`, `saga-coord`, `comp-runner`, `outbox-worker`, `gate-svc`, `run-ledger`, `sagactl`, or `sdks/python`).
- Reproduction steps or a minimal proof-of-concept manifest/request.
- Expected fail-closed behavior vs. observed behavior.

We will acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Security Design Invariants

- Fail-closed defaults on unbound mutating tools, ledger outages, and invalid policy/OCS manifests.
- Single-transaction HMAC-SHA256 `audit_events` chaining with constant-time verification and secret redaction.
- Separate Agent (`:8080`) and Admin (`:9090` / Unix socket) authentication tokens; constant-time token comparison.
- Strict parameterized SQL (`$1, $2, ...`) rejecting template interpolation in PostgreSQL manifests.
- SSRF-hardened HTTP dialer blocking loopback, RFC 1918, link-local, CGNAT, multicast, and unspecified IPs by default.
- Replay-protected (`+/-300s`) HMAC-SHA256 gate approval webhook callbacks.
