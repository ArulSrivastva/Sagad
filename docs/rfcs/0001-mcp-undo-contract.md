# RFC 0001: Open MCP Undo Contract

- **Status:** Draft (`v0.4.0` target)
- **Authors:** Sagad Contributors
- **Created:** 2026-12-30
- **Discussion:** https://github.com/ArulSrivastva/Sagad/issues/56

---

## 1. Summary

This RFC proposes a vendor-agnostic, optional metadata extension for Model Context Protocol (MCP) tool definitions — the **Open MCP Undo Contract** — allowing MCP servers to declare:

1. A tool's **reversibility class** (`read_only`, `reversible`, `conditional`, or `irreversible`),
2. A **paired undo (compensation) tool** and deterministic argument mapping,
3. A **read-only probe tool** for capturing pre- and post-execution state snapshots, and
4. **Compensation rules** (idempotency keys, CAS drift checks, recall windows, and redaction paths).

MCP clients, gateways, and verification harnesses (such as `sagactl`) can consume this metadata to automatically snapshot state, gate irreversible actions, verify rollback invariants in CI, and execute safe LIFO saga compensations — while remaining **100% backward-compatible** with existing MCP servers and clients that ignore unknown `_meta` fields.

---

## 2. Motivation

Standard MCP `tools/list` responses describe a tool's `name`, `description`, and `inputSchema`, and optionally advisory `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`). Those hints are insufficient for transactional safety or automated rollback verification because they do not specify:

- **How** to inspect the affected external resource before and after execution,
- **Which** paired tool reverses or offsets a mutation and how to map forward inputs/outputs into undo arguments,
- **Under what conditions** rollback is still valid (e.g., before settlement, within a recall window, or only when no concurrent write has mutated the resource), or
- **Which fields** contain credentials or PII that must be scrubbed from snapshots and audit logs.

Today, teams must hand-author separate compensator manifests (such as `OCS v0.1` YAML) even when the MCP server already exposes the corresponding read and undo tools. Declaring an optional, standardized undo contract directly in MCP tool metadata enables zero-glue discovery and verification while allowing local policy to override or harden untrusted server claims.

---

## 3. Metadata Extension Placement & Schema

An MCP server declares undo metadata inside the standard MCP tool `_meta` object under the namespaced key `"org.mcp.undo/v1alpha1"`:

```json
{
  "name": "<tool_name>",
  "description": "...",
  "inputSchema": { "...": "..." },
  "_meta": {
    "org.mcp.undo/v1alpha1": {
      "version": "1alpha1",
      "reversibility": "reversible | conditional | irreversible | read_only",
      "probe": { "...": "..." },
      "undo": { "...": "..." },
      "compensation": { "...": "..." },
      "gate": { "...": "..." },
      "audit": { "...": "..." }
    }
  }
}
```

### 3.1 Top-Level Fields (`org.mcp.undo/v1alpha1`)

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `version` | `string` | Yes | Contract schema version. Must be `"1alpha1"` for this RFC. |
| `reversibility` | `string` | Yes | One of `"read_only"`, `"reversible"`, `"conditional"`, `"irreversible"`. |
| `probe` | `object` | Required for `reversible` and `conditional`; optional for `irreversible`; forbidden for `read_only` | Declares a read-only MCP tool used to snapshot resource state before forward execution and before/after undo. |
| `undo` | `object` | Required for `reversible` and `conditional`; forbidden for `read_only` and `irreversible` | Declares the paired MCP tool that reverses or compensates the forward mutation. |
| `compensation` | `object` | Required for `reversible` and `conditional`; optional for `irreversible`; forbidden for `read_only` | Declares drift-check mode, idempotency behavior, retry/DLQ rules, and optional `recallWindow` or `conditions`. |
| `gate` | `object` | Optional (applicable to `irreversible` and `conditional`) | Advisory human-approval gate policy (`requireApproval`, `timeoutSeconds`, `onTimeout`). |
| `audit` | `object` | Optional | Declares JSONPath expressions in `redactFields` that must be scrubbed before persisting snapshots, diffs, or audit events. |

### 3.2 `probe` Object

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `tool` | `string` | Yes | Name of a read-only tool exposed by the same MCP server. The referenced tool MUST declare `reversibility: "read_only"` (or be explicitly allowlisted by local policy). |
| `argMap` | `object<string, string>` | Yes | Maps probe tool input parameters to JSONPath expressions over `$.input` (the forward call arguments) or `$.output` (when probing post-execution). |
| `resourceKey` | `string` | Yes | Deterministic identifier expression (e.g., `"$.input.payment_intent_id"`) used to correlate pre- and post-snapshots and detect cross-resource mutations. |
| `stateFields` | `string[]` | Optional | Subset of probe output JSONPaths to include in CAS comparison and diff views (defaults to the entire scrubbed probe payload). |

### 3.3 `undo` Object

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `tool` | `string` | Yes | Name of the paired compensation tool exposed by the same MCP server. |
| `strategy` | `string` | Yes | `"restore"` (restores prior state directly), `"offset"` (appends a compensating/reversing record such as a ledger contra-entry), or `"cancel"` (cancels a pending action before settlement). |
| `argMap` | `object<string, string>` | Yes | Maps undo tool input parameters to JSONPath expressions over `$.input` (forward arguments), `$.output` (forward result), `$.preSnapshot` (pre-execution probe output), or `$.idempotencyKey` (gateway-generated deterministic compensation key). |
| `idempotent` | `boolean` | Yes | Whether repeating the undo call with the same `$.idempotencyKey` is safe under network retries and post-commit timeouts. |

### 3.4 `compensation` Object

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `driftCheck` | `object` | Yes for `reversible`/`conditional` | `{ "mode": "strict_cas" \| "best_effort" \| "none", "expression": "<boolean expression over current, preSnapshot, forward>" }`. Defaults to `strict_cas` when omitted by a gateway. |
| `conditions` | `string[]` | Required for `conditional` | Machine- or human-readable preconditions under which undo remains possible (e.g., `"current.status == 'pending'"`, `"elapsed_seconds < 300"`). If any condition fails at rollback time, the step MUST route to DLQ rather than forcing an invalid undo. |
| `recallWindowSeconds` | `integer` | Optional | Optional delay window during which an action can be held in an outbox and cancelled before external dispatch (maps to `OCS v0.1` `delayed_recall`). |
| `onDrift` | `string` | Optional | `"dlq"` (default, fail-closed) or `"abort"`. Silent overwrite is forbidden. |
| `maxRetries` | `integer` | Optional | Advisory retry cap for transient undo transport failures (default `3`, bounded by gateway policy). |

### 3.5 `audit` Object

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `redactFields` | `string[]` | Optional | JSONPath expressions over tool inputs, outputs, and probe snapshots to scrub before storage or display (e.g., `"$.input.recipient_email"`, `"$.headers.Authorization"`). |
| `retentionClass` | `string` | Optional | Advisory classification such as `"financial"`, `"pii"`, or `"operational"`. |

---

## 4. Reversibility Classes & Fail-Closed Defaults

| Class | Meaning | Required Fields | Gateway / Harness Behavior |
| :--- | :--- | :--- | :--- |
| `read_only` | Pure query with no persistent external side effects. | No `undo`, `probe`, or `compensation`. | Executes directly without pre-snapshot or rollback registration. |
| `reversible` | Mutation that can be reliably undone or offset via a paired `undo` tool. | `probe`, `undo`, `compensation` (`driftCheck`). | Runs `probe` (pre-snapshot), executes forward tool, registers LIFO compensation; on rollback re-probes, verifies `strict_cas` drift check, then invokes `undo`. |
| `conditional` | Mutation that is reversible only while declared `compensation.conditions` hold (e.g., before settlement, within a time window, or while status is uncaptured). | `probe`, `undo`, `compensation` (`driftCheck` + `conditions`). | Same as `reversible`, except rollback first evaluates `conditions` against the live `probe` state; if conditions no longer hold, routes immediately to DLQ (or human gate) instead of calling `undo`. |
| `irreversible` | External side effect that cannot be reliably undone once dispatched (e.g., sending an email, firing a third-party webhook, permanent deletion). | No `undo`. Optional `probe`, `gate`, `compensation.recallWindowSeconds`. | Pauses in `AWAITING_GATE` for explicit operator approval (or holds in an outbox for `recallWindowSeconds` if configured). Never auto-dispatched without policy approval. |

### 4.1 Fail-Closed Defaults

When an MCP tool omits `_meta["org.mcp.undo/v1alpha1"]`, or when the metadata fails schema validation, references an unknown `probe`/`undo` tool, or declares an unsupported `version`:

1. **Default class is `irreversible`.** Gateways MUST NOT treat unannotated tools as `read_only` or `reversible`.
2. **Missing `driftCheck.mode` defaults to `"strict_cas"`.**
3. **Missing `onDrift` defaults to `"dlq"`.**
4. **Missing `gate.onTimeout` defaults to `"reject"`.**
5. **Local policy always wins.** A gateway's local manifest or allowlist may upgrade a tool to a stricter class (e.g., treating a server-claimed `read_only` tool as `irreversible`), and MUST NEVER let untrusted server metadata downgrade a locally configured `irreversible` tool.

---

## 5. Concrete JSON Examples

### 5.1 Example 1: REST Refund (`conditional` with Paired Cancel/Credit & CAS Probe)

A payment refund can be cancelled while still `pending` (before bank settlement), or becomes non-cancellable once `succeeded`.

```json
{
  "name": "payments.refund.create",
  "description": "Create a refund against a captured payment intent.",
  "inputSchema": {
    "type": "object",
    "required": ["payment_intent_id", "amount_cents", "currency"],
    "additionalProperties": false,
    "properties": {
      "payment_intent_id": { "type": "string", "pattern": "^pi_[A-Za-z0-9]+$" },
      "amount_cents": { "type": "integer", "minimum": 1 },
      "currency": { "type": "string", "pattern": "^[A-Z]{3}$" },
      "reason": { "type": "string" }
    }
  },
  "_meta": {
    "org.mcp.undo/v1alpha1": {
      "version": "1alpha1",
      "reversibility": "conditional",
      "probe": {
        "tool": "payments.refund.get",
        "argMap": {
          "payment_intent_id": "$.input.payment_intent_id",
          "refund_id": "$.output.refund_id"
        },
        "resourceKey": "$.input.payment_intent_id",
        "stateFields": ["$.status", "$.amount_refunded_cents", "$.currency"]
      },
      "undo": {
        "tool": "payments.refund.cancel",
        "strategy": "cancel",
        "argMap": {
          "refund_id": "$.output.refund_id",
          "idempotency_key": "$.idempotencyKey"
        },
        "idempotent": true
      },
      "compensation": {
        "driftCheck": {
          "mode": "strict_cas",
          "expression": "current.amount_refunded_cents == preSnapshot.amount_refunded_cents + input.amount_cents"
        },
        "conditions": [
          "current.status == 'pending'"
        ],
        "onDrift": "dlq",
        "maxRetries": 3
      },
      "audit": {
        "redactFields": ["$.input.customer_email", "$.output.receipt_url"],
        "retentionClass": "financial"
      }
    }
  }
}
```

### 5.2 Example 2: Append-Only Ledger Reversal (`reversible` via Offsetting Contra-Entry)

Accounting ledgers are append-only: posted journal entries are never deleted in place; rollback posts an equal-and-opposite reversing entry referencing the original entry ID.

```json
{
  "name": "ledger.journal_entry.post",
  "description": "Post a balanced double-entry journal record to the append-only ledger.",
  "inputSchema": {
    "type": "object",
    "required": ["debit_account", "credit_account", "amount_minor", "currency", "reference"],
    "additionalProperties": false,
    "properties": {
      "debit_account": { "type": "string" },
      "credit_account": { "type": "string" },
      "amount_minor": { "type": "integer", "minimum": 1 },
      "currency": { "type": "string", "pattern": "^[A-Z]{3}$" },
      "reference": { "type": "string" }
    }
  },
  "_meta": {
    "org.mcp.undo/v1alpha1": {
      "version": "1alpha1",
      "reversibility": "reversible",
      "probe": {
        "tool": "ledger.journal_entry.get",
        "argMap": {
          "entry_id": "$.output.entry_id",
          "debit_account": "$.input.debit_account",
          "credit_account": "$.input.credit_account"
        },
        "resourceKey": "$.input.reference",
        "stateFields": ["$.entry_status", "$.debit_balance_minor", "$.credit_balance_minor"]
      },
      "undo": {
        "tool": "ledger.journal_entry.reverse",
        "strategy": "offset",
        "argMap": {
          "original_entry_id": "$.output.entry_id",
          "reason": "saga_compensation",
          "idempotency_key": "$.idempotencyKey"
        },
        "idempotent": true
      },
      "compensation": {
        "driftCheck": {
          "mode": "strict_cas",
          "expression": "current.entry_status == 'posted' && current.reversed_by == null"
        },
        "onDrift": "dlq",
        "maxRetries": 5
      },
      "audit": {
        "redactFields": ["$.input.counterparty_iban"],
        "retentionClass": "financial"
      }
    }
  }
}
```

### 5.3 Example 3: Irreversible Email Send (`irreversible` with Gate & Optional Recall Window)

Once handed to SMTP/ESP delivery, an external email cannot be recalled. The contract forbids an `undo` block and declares an approval gate (with an optional local recall window if the gateway supports outbox staging).

```json
{
  "name": "notifications.email.send",
  "description": "Send a transactional email to an external recipient.",
  "inputSchema": {
    "type": "object",
    "required": ["to", "subject", "body_text"],
    "additionalProperties": false,
    "properties": {
      "to": { "type": "string", "format": "email" },
      "subject": { "type": "string", "maxLength": 200 },
      "body_text": { "type": "string" }
    }
  },
  "_meta": {
    "org.mcp.undo/v1alpha1": {
      "version": "1alpha1",
      "reversibility": "irreversible",
      "gate": {
        "requireApproval": true,
        "timeoutSeconds": 900,
        "onTimeout": "reject"
      },
      "compensation": {
        "recallWindowSeconds": 30
      },
      "audit": {
        "redactFields": ["$.input.to", "$.input.body_text"],
        "retentionClass": "pii"
      }
    }
  }
}
```

---

## 6. Security Considerations

### 6.1 Untrusted Tool Metadata
MCP `tools/list` metadata originates from the remote MCP server and MUST be treated as **untrusted input**:
- A malicious or misconfigured server could label a destructive tool as `read_only` to bypass approval gates and snapshots.
- Gateways MUST enforce a local trust policy: either require signed/pinned tool catalogs, restrict `read_only` bypasses to explicitly allowlisted tools, or verify claimed `read_only` and `undo` tools in CI before promoting them to live mode.
- `argMap` and `driftCheck.expression` MUST be evaluated in a strict, side-effect-free expression sandbox (no arbitrary code execution, no filesystem/network access, bounded evaluation depth).

### 6.2 SSRF & Cross-Server Tool Invocation
- `probe.tool` and `undo.tool` MUST resolve **only** to tools registered on the **same** MCP server connection; cross-server or URL-based tool indirection is forbidden.
- If a gateway maps `probe` or `undo` to HTTP endpoints (as in `OCS v0.1`), it MUST enforce outbound URL scheme allowlists (`https://`), block private/link-local/metadata IP ranges (RFC 1918, loopback, `169.254.169.254`, IPv6 ULA/loopback), and disable automatic redirects across origins.

### 6.3 Secret Redaction & PII Scrubbing
- Tool inputs, outputs, and probe snapshots frequently contain bearer tokens, API keys, signed URLs, or customer PII.
- Gateways MUST apply both server-declared `audit.redactFields` **and** built-in secret scrubbers (e.g., Bearer tokens, API key prefixes, credentials in URLs) **before** persisting pre-snapshots, audit events, DLQ error details, or rendering Decision Cards in HTML/Slack.
- Redaction failures MUST fail closed (omit the raw payload rather than logging unredacted bytes).

### 6.4 CAS Drift & Concurrent Mutations
- Between forward execution and rollback, another human or system may modify the same external resource (e.g., a partial refund or manual balance adjustment).
- Executing `undo` blindly under drift risks corrupting external state or double-crediting a customer.
- Under `strict_cas` (the default), the gateway MUST re-run `probe` immediately before `undo` and evaluate `driftCheck.expression`. Any mismatch MUST halt automated rollback, preserve the evidence snapshot, and enqueue the step into the Dead Letter Queue (`DLQ`) for operator resolution.

---

## 7. Backward Compatibility

- **Existing MCP Servers:** Servers that do not implement this RFC require zero changes. Undo-aware gateways treat their tools as `irreversible` by default (fail-closed) unless paired with a local `OCS v0.1` manifest.
- **Existing MCP Clients:** Because `"org.mcp.undo/v1alpha1"` lives inside the standard MCP `_meta` extension bag on `Tool` objects, clients unaware of this contract ignore it without protocol errors.
- **Alignment with `OCS v0.1`:** Every concept in this RFC maps cleanly onto Sagad's `OCS v0.1` (`docs/ocs-v0.1.md`):
  - `read_only` ↔ `read_only`
  - `reversible` ↔ `reversible` (`preflight` + `compensate` + `strict_cas`)
  - `conditional` ↔ `reversible` + precondition guard (routing to DLQ when unmet)
  - `irreversible` (+ optional `recallWindowSeconds`) ↔ `irreversible` / `delayed_recall`

---

## 8. Minimal Validation Checklist

Implementations validating an MCP server's `"org.mcp.undo/v1alpha1"` tool metadata MUST verify:

- [ ] **Schema & Version:** `version` is `"1alpha1"` and `reversibility` is one of `read_only`, `reversible`, `conditional`, `irreversible`; unknown fields are rejected in strict mode.
- [ ] **Class Invariants:**
  - `read_only` declares none of `probe`, `undo`, or `compensation`.
  - `reversible` declares `probe`, `undo`, and `compensation.driftCheck`.
  - `conditional` declares `probe`, `undo`, `compensation.driftCheck`, and non-empty `compensation.conditions`.
  - `irreversible` declares no `undo` block.
- [ ] **Referential Integrity:** `probe.tool` and `undo.tool` exist on the same MCP server, `probe.tool` is `read_only`, and every required parameter of `probe.tool` and `undo.tool` is satisfied by `argMap`.
- [ ] **Idempotency:** `undo.idempotent` is `true` and `undo.argMap` binds `$.idempotencyKey` (or the tool documents natural idempotency).
- [ ] **Expression Sandbox:** All `argMap` JSONPaths and `driftCheck.expression` parse cleanly under the side-effect-free expression grammar.
- [ ] **Redaction:** Sensitive inputs/outputs are listed in `audit.redactFields` and pass secret-scrubber verification.
- [ ] **Fail-Closed Verification:** Missing/invalid metadata defaults to `irreversible`, missing `driftCheck.mode` defaults to `strict_cas`, and drift routes to DLQ without executing `undo`.
