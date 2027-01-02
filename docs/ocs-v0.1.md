# Open Compensator Spec (`OCS v0.1`)

`OCS v0.1` is the declarative YAML contract defining how Sagad validates, snapshots, executes, redacts, and rolls back a mutating agent tool. The canonical JSON Schema Draft 2020-12 definition lives at `schemas/ocs-v0.1.json`.

## Top-Level Structure

```yaml
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: stripe.customer_balance.credit
  version: 0.1.0
  description: Issues a Stripe customer balance credit and reverses it via an offsetting debit.
  owner: payments-platform
spec:
  reversibility: reversible # read_only | reversible | delayed_recall | irreversible
  driver: http              # http | postgres | mcp | plugin
  credentialRef: secret://stripe/api_key_restricted_balance
  inputSchema:
    type: object
    required: ["customer_id", "amount_cents"]
    additionalProperties: false
    properties:
      customer_id: { type: string, pattern: "^cus_[A-Za-z0-9]+$" }
      amount_cents: { type: integer, minimum: 1 }
  preflight: { ... }
  forward: { ... }
  compensate: { ... }
  driftCheck:
    mode: strict_cas
    expression: "current.prior_balance == forward.ending_balance"
  audit:
    redactFields: ["$.headers.Authorization"]
    retentionClass: financial
```

## Reversibility Classes

| Class | Requirements | Runtime Routing |
| :--- | :--- | :--- |
| `read_only` | No `compensate` or `recallWindow`. | Executes directly without mutation rollback. |
| `reversible` | Requires both `preflight` and `compensate`. | Snapshots external state, executes `forward`, rolls back with `strict_cas` drift check. |
| `delayed_recall` | Requires `recallWindow` (e.g., `30s`, `5m`). | Held in `outbox_queue` until `dispatch_after`; cancellable before dispatch. |
| `irreversible` | Optional `gatePolicy` (`requireApproval`, `timeout`, `onTimeout`). | Pauses in `AWAITING_GATE` until explicit operator approval or rejection. |

## Static Security Lints (`sagactl validate`)

In addition to Draft 2020-12 schema validation and `KnownFields(true)` strict YAML decoding, `packages/core/ocs` enforces:

1. `SQL_TEMPLATE_INTERPOLATION`: Rejects `{{` or `}}` in PostgreSQL `sql` strings; requires `$1, $2, ...` positional parameters.
2. `DRIVER_OPERATION_MISMATCH`: Ensures `postgres` manifests set `sql` (never `method`/`url`) and `http` manifests set `method` and `url` (never `sql`).
3. `HTTP_URL_SCHEME`: Restricts HTTP URLs to `https://` or `http://`.
4. `TEMPLATE_SANDBOX_VIOLATION`: Parses `url`, `bodyTemplate`, `headers`, `shadow.resourceKey`, and `shadow.forwardValue` allowing only `urlquery`, `json`, and `printf`.
5. `SECRET_REDACTION_REQUIRED`: Requires `$.headers.<HeaderName>` in `spec.audit.redactFields` whenever a header references `.secret.`.
6. `READ_ONLY_MUTATION_FIELDS`: Rejects `compensate` or `recallWindow` on `read_only` manifests.
7. `RETRY_BACKOFF_INVERSION`: Requires `maxBackoffMs >= baseBackoffMs`.
8. `DRIFT_CHECK_INCOMPLETE`: Requires `driftCheck.expression` for `http` or a `WHERE` clause in `compensate.sql` for `postgres` when `driftCheck.mode == "strict_cas"`. The expression compares `current.`, `preflight.`, `forward.`, and `input.` fields; use `input.` when the write returns no body.

## Extract schema drift (`sagactl verify`)

When verifying an `http` manifest, every path in `preflight.extract`, `forward.extract`, and `compensate.extract` is checked against the responses the target actually sends. A path that does not resolve adds a failing `EXTRACT_SCHEMA_DRIFT` row naming the step, key, and path. The row appears only on failure. A path that indexes an empty or `null` list is not reported.

To also check types, declare `extractTypes` beside `extract`, using `string`, `number`, `boolean`, `object`, or `array`. A declared key must not be `null`.

```yaml
preflight:
  extract:
    story_id: "$.id"
    prior_state_id: "$.workflow_state_id"
  extractTypes:
    prior_state_id: number
```

## MCP driver transports (`driver: mcp`)

Each MCP operation picks exactly one transport:

- **Streamable HTTP:** `serverUrl` (+ `toolName`, optional `headers` / `argumentsTemplate`).
- **stdio:** `command` + optional `args` — Sagad spawns the server locally and speaks
  newline-delimited JSON-RPC 2.0 over stdin/stdout (`initialize`, then `tools/call`), which is
  how most local/CI MCP servers run. The process tree is killed on timeout or cancellation.
  Host environment variables are **not** inherited (only a minimal non-secret allowlist such as
  `PATH`); pass a secret explicitly via templated `env`, e.g. `API_KEY: "{{ .secret.value }}"`.

```yaml
spec:
  driver: mcp
  forward:
    timeoutMs: 10000
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
    toolName: write_file
```

The same stdio transport is available standalone in the verifier:
`sagactl verify --mcp-cmd '<command>' --action-tool <tool> --undo-tool <tool> --probe-tool <tool>`
(`--mcp-env KEY=VALUE` adds explicit env entries; `--mcp-inherit-env` explicitly opts into
inheriting the full host environment).

Validate any manifest or directory locally:

```bash
sagactl validate ./compensators
sagactl validate --json ./compensators/stripe/customer_balance_credit.yaml
```
