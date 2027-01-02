# sagad (TypeScript SDK)

Zero-dependency TypeScript/Node client SDK for the [Sagad](https://github.com/ArulSrivastva/Sagad) MCP `2026-07-28` gateway. Same methods and errors as `SagadClient` in the [Python SDK](../python/README.md). Needs Node 22 or newer, ESM only.

## Installation

Build it from a checkout, then install the tarball in your project:

```bash
cd sdks/typescript && npm install && npm pack
npm install /path/to/Sagad/sdks/typescript/sagad-0.3.1.tgz
```

## Quick Start

```ts
import { AwaitingGateError, SagadClient } from "sagad";

// The agent token comes from SAGAD_AGENT_TOKEN, or pass { agentToken }.
const client = new SagadClient("http://127.0.0.1:8080");

await client.run("run_123", async () => {
  await client.callTool("stripe.customer_balance.credit", {
    customer_id: "cus_9012",
    amount_cents: 4500,
    currency: "usd",
    reason: "damaged_order_goodwill",
  });
  try {
    await client.callTool("stripe.refund.create", {
      charge_id: "ch_4401",
      amount_cents: 120000,
      reason: "requested_by_customer",
    });
  } catch (error) {
    if (!(error instanceof AwaitingGateError)) throw error;
    console.log(`Paused at commit gate: run=${error.runId} step=${error.stepSeq}`);
  }
});
```

`client.discover()` and `client.listTools()` return the gateway info and the tools.

`run()` hands its run id to every `callTool` inside, also across `await` and with several runs at the same time. Without an id, `run(async ({ runId }) => ...)` makes one. If the function throws, the error passes through and nothing is rolled back: a rollback is up to an operator (`sagactl rollback <run_id>`).

### Context Propagation With `run()`

```ts
await Promise.all([
  client.run("run_order_101", async () => {
    await client.callTool("inventory.reserve", { sku: "sku_42", qty: 1 });
    await client.callTool("payment.capture", { order_id: "ord_101" });
  }),
  client.run(async ({ runId }) => {
    console.log("Generated run id:", runId);
    await client.callTool("audit.note", { message: "parallel run" });
  }),
]);
```

### Handling Typed Errors

```ts
import {
  AwaitingGateError,
  OutcomeUnknownError,
  PolicyDeniedError,
  SagadClient,
} from "sagad";

const client = new SagadClient("http://127.0.0.1:8080");

try {
  await client.callTool("stripe.refund.create", {
    charge_id: "ch_4401",
    amount_cents: 120000,
  });
} catch (error) {
  if (error instanceof PolicyDeniedError) {
    console.error(`Denied by rule ${error.ruleId}: ${error.reason}`);
  } else if (error instanceof AwaitingGateError) {
    console.log(
      `Approval required for ${error.toolName} at step ${error.stepSeq} (expires ${error.expiresAt}): ${error.reason}`,
    );
  } else if (error instanceof OutcomeUnknownError) {
    console.warn(
      `Step ${error.stepSeq} ended in ${error.state}: ${error.detail}`,
    );
    // Re-check or resume later with the same pair:
    // await client.callTool(name, args, { runId: error.runId, idempotencyKey: error.idempotencyKey });
  } else {
    throw error;
  }
}
```

### Custom CA Certificates (`node:https`)

For an `https://` gateway signed by an internal or self-signed CA, pass `caCert` (or set `SAGAD_CA_CERT`) so `node:https` verifies the server against that PEM file only:

```ts
const tlsClient = new SagadClient("https://gateway.internal:8443", {
  agentToken: process.env.SAGAD_AGENT_TOKEN,
  caCert: "/etc/ssl/certs/sagad-ca.pem",
});
```

## Options

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `agentToken` | `SAGAD_AGENT_TOKEN` | Bearer token of the agent. |
| `timeoutSec` | `30` | Limit for one try, from connecting to the last byte. Keep it well above the `timeoutMs` of your manifests: if the client hangs up, the gateway stops waiting for the target and the step ends as `UNKNOWN`. |
| `maxRetries` | `2` | How often a try is repeated. `0` turns retries off. |
| `caCert` | `SAGAD_CA_CERT` | Path of a PEM file. An `https://` gateway is then checked against this CA only. |

`callTool(name, args, options)` takes `runId`, `idempotencyKey` and `signal`, the other two methods take `signal`. An `AbortSignal` ends the call at any point, also in the pause between two tries, and the promise rejects with its reason. `AbortSignal.timeout(ms)` limits all tries together.

Redirects are never followed, so the token stays with the host you configured.

## Retries

The gateway recognises a repeated call by its idempotency key, but it looks up the key only inside the run. So every `callTool` sends both. It makes the ones you do not pass, and all tries of a call share them. The gateway executes such a pair once and answers a repeat from the run-ledger.

Repeated up to `maxRetries` times, after about 0.25 s, 0.5 s and so on:

- No complete answer: connection refused or cut, timeout.
- `LEDGER_UNAVAILABLE`. On PostgreSQL many parallel calls in one run cause it too.
- `OUTCOME_UNKNOWN` while the first try still runs (state `PENDING`, `PRE_SNAPSHOT` or `EXECUTING`).
- HTTP 429, 502, 503 or 504 without a JSON-RPC error, so from a proxy in between.

Everything else fails at once: a denial, a gate, `OUTCOME_UNKNOWN` with another state, HTTP 401 and 403, a redirect, an answer that is not JSON-RPC.

To repeat a failed call later, pass on both values from the error. A key alone does not help, because the next `callTool` would start a new run.

```ts
const { runId, idempotencyKey } = error; // any SagadError from callTool
await client.callTool(name, args, { runId, idempotencyKey });
```

## Errors

| Class | Code | Fields |
| :--- | :--- | :--- |
| `SagadError` | any other | `code`, `data`, `runId`, `idempotencyKey`, `cause` |
| `LedgerUnavailableError` | `-32001` | |
| `PolicyDeniedError` | `-32002` | `ruleId`, `reason` |
| `AwaitingGateError` | `-32003` | `stepSeq`, `toolName`, `reason`, `expiresAt` |
| `RunFencedError` | `-32004` | |
| `RunOwnerMismatchError` | `-32005` | |
| `DriverMisconfiguredError` | `-32006` | |
| `ExecutionFailedError` | `-32007` | |
| `OutcomeUnknownError` | `-32008` | `stepSeq`, `state`, `detail` |
| `HeaderMismatchError` | `-32020` | |
| `AuthenticationError` | HTTP 401, 403 | |

All of them extend `SagadError`. Without any answer `code` is undefined and `cause` is the network or timeout error. After a repeat `cause` is the error of the first try. The agent token is cut out of everything an error shows.

## Development

```bash
npm install
npm test                          # needs Node 22.18+, and openssl for the TLS tests
SAGAD_BIN=/path/to/sagad npm test # also runs against the real daemon
```

## License

Apache-2.0
