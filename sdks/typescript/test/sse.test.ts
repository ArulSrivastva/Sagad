import assert from "node:assert/strict";
import type { ServerResponse } from "node:http";
import { describe, test } from "node:test";
import { inspect } from "node:util";

import {
  AuthenticationError,
  LedgerUnavailableError,
  PolicyDeniedError,
  SagadClient,
  SagadError,
} from "sagad";

import { type Answer, certificate, fakeGateway, noTls } from "./helpers.ts";

const TOKEN = "sse-secret-token";
const committedPayload = {
  run_id: "run_sse",
  step_seq: 1,
  state: "COMMITTED",
  extracted: { note: "café €" },
  message: "ok",
};

function sseResult(id: number, payload: unknown = committedPayload): string {
  return JSON.stringify({
    jsonrpc: "2.0",
    id,
    result: { structuredContent: payload, isError: false },
  });
}

async function failure(promise: Promise<unknown>): Promise<any> {
  return promise.then(
    (value) => assert.fail(`expected an error, got ${inspect(value)}`),
    (error) => error,
  );
}

test("requests advertise text/event-stream in Accept header", async (t) => {
  const { url, seen } = await fakeGateway(t, [
    { body: { result: { protocolVersion: "2026-07-28", serverInfo: { name: "sagad", version: "0" }, capabilities: {} } } },
  ]);
  await new SagadClient(url).discover();
  assert.equal(seen[0].headers.accept, "application/json, text/event-stream");
});

for (const way of ["fetch", "node:https"] as const) {
  describe(`SSE over ${way}`, { skip: way === "node:https" && noTls }, () => {
    const tls = way === "node:https" ? certificate : undefined;
    const clientFor = (url: string, options = {}) =>
      new SagadClient(url, { agentToken: TOKEN, maxRetries: 0, caCert: tls?.certFile, ...options });

    test("handles chunked UTF-8, split CRLF, keepalive, notifications, wrong IDs, multi-line data, and [DONE]", async (t) => {
      const multiLine = [
        "data: {",
        'data:   "jsonrpc": "2.0",',
        'data:   "id": 1,',
        `data:   "result": {"structuredContent": ${JSON.stringify(committedPayload)}, "isError": false}`,
        "data: }",
      ].join("\r\n");

      const fullStream = [
        "\uFEFF: keepalive",
        "",
        "event: message\r\nid: 10\r\nretry: 500\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"pct\":50}}",
        "",
        "data: [DONE]",
        "",
        ": another keepalive",
        "data: {\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{\"wrong\":true}}",
        "",
        "event: message",
        multiLine,
        "",
        "",
      ].join("\r\n");

      const bytes = Buffer.from(fullStream, "utf8");
      // Intentionally split at odd byte boundaries to split CRLF and multibyte UTF-8 sequences.
      const streamAnswer: Answer = (res: ServerResponse) => {
        res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
        let offset = 0;
        const pump = () => {
          if (offset >= bytes.length) {
            res.end();
            return;
          }
          const step = offset % 2 === 0 ? 1 : 3;
          res.write(bytes.subarray(offset, offset + step));
          offset += step;
          setTimeout(pump, 1);
        };
        pump();
      };

      const { url } = await fakeGateway(t, [streamAnswer], tls);
      const result = await clientFor(url).callTool("stripe.refund.create", { amount: 1 });
      assert.deepEqual(result, {
        runId: "run_sse",
        stepSeq: 1,
        state: "COMMITTED",
        extracted: { note: "café €" },
        message: "ok",
      });
    });

    test("resolves immediately when matching SSE event arrives before stream closes", async (t) => {
      let ended = false;
      const openStream: Answer = (res) => {
        res.writeHead(200, { "Content-Type": "TEXT/EVENT-STREAM" });
        res.write(": ping\n\n");
        res.write(`event: message\ndata: ${sseResult(1)}\n\n`);
        const timer = setTimeout(() => {
          ended = true;
          res.end();
        }, 5_000);
        res.on("close", () => clearTimeout(timer));
      };

      const { url } = await fakeGateway(t, [openStream], tls);
      const result = await clientFor(url, { timeoutSec: 2 }).callTool("t");
      assert.equal(result.state, "COMMITTED");
      assert.equal(ended, false);
    });

    test("parses trailing SSE event without terminating blank line and maps JSON-RPC errors", async (t) => {
      const deniedBody = `data: ${JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        error: { code: -32002, message: "POLICY_DENIED", data: { rule_id: "r_sse", reason: "denied" } },
      })}`;
      const { url } = await fakeGateway(t, [
        { status: 200, headers: { "Content-Type": "text/event-stream" }, body: deniedBody },
      ], tls);
      const error = await failure(clientFor(url).callTool("t"));
      assert.ok(error instanceof PolicyDeniedError);
      assert.equal(error.ruleId, "r_sse");
      assert.equal(error.reason, "denied");
    });

    test("retries transient JSON-RPC errors received over SSE", async (t) => {
      const transient: Answer = {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
        body: `data: ${JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32001, message: "LEDGER_UNAVAILABLE" } })}\n\n`,
      };
      const ok: Answer = {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
        body: `data: ${sseResult(1)}\n\n`,
      };
      const { url, seen } = await fakeGateway(t, [transient, ok], tls);
      const result = await clientFor(url, { maxRetries: 2 }).callTool("t");
      assert.equal(result.state, "COMMITTED");
      assert.equal(seen.length, 2);
    });

    test("supports text/plain fallback when body begins with SSE field lines", async (t) => {
      const body = `event: message\ndata: ${sseResult(1)}\n\n`;
      const { url } = await fakeGateway(t, [
        { status: 200, headers: { "Content-Type": "text/plain" }, body },
      ], tls);
      const result = await clientFor(url).callTool("t");
      assert.equal(result.runId, "run_sse");
    });

    test("fails closed without retrying on malformed or unmatched SSE frames and redacts tokens", async (t) => {
      const cases: [string, string, RegExp][] = [
        ["malformed JSON", `data: {broken ${TOKEN}\n\n`, /^invalid MCP SSE JSON event: \{broken \[REDACTED\]$/],
        ["non-object JSON", "data: [1, 2, 3]\n\n", /^invalid MCP SSE JSON event: \[1, 2, 3\]$/],
        ["truncated JSON at EOF", "data: {\"jsonrpc\":\"2.0\",\"id\":1", /^invalid MCP SSE JSON event:/],
        ["only keepalives", ": keepalive\n\n: ping\n\n", /^MCP SSE stream ended without matching JSON-RPC response$/],
        ["only notifications and [DONE]", "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/log\"}\n\ndata: [DONE]\n\n", /^MCP SSE stream ended without matching JSON-RPC response$/],
        ["mismatched id", `data: ${sseResult(42)}\n\n`, /^MCP SSE stream ended without matching JSON-RPC response$/],
      ];
      for (const [name, body, pattern] of cases) {
        const { url, seen } = await fakeGateway(t, [
          { status: 200, headers: { "Content-Type": "text/event-stream" }, body },
        ], tls);
        const error = await failure(clientFor(url, { maxRetries: 2 }).callTool("t"));
        assert.equal(error.constructor, SagadError, name);
        assert.equal(error.cause, undefined, name);
        assert.match(error.message, pattern, name);
        assert.ok(!inspect(error, { depth: 5 }).includes(TOKEN), name);
        assert.equal(seen.length, 1, `${name} should not retry`);
      }
    });

    test("preserves HTTP status errors when non-2xx text/event-stream has no JSON-RPC error", async (t) => {
      const { url } = await fakeGateway(t, [
        { status: 401, headers: { "Content-Type": "text/event-stream" }, body: `data: bad ${TOKEN}\n\n` },
      ], tls);
      const error = await failure(clientFor(url).callTool("t"));
      assert.ok(error instanceof AuthenticationError);
      assert.equal(error.code, 401);
      assert.ok(!error.message.includes(TOKEN));
    });

    test("enforces timeout on stalled SSE stream after partial frame", async (t) => {
      const stalled: Answer = (res) => {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write(": keepalive\n\n");
      };
      const { url } = await fakeGateway(t, [stalled], tls);
      const error = await failure(clientFor(url, { timeoutSec: 0.1 }).callTool("t"));
      assert.equal(error.constructor, SagadError);
      assert.equal(error.message, "no answer from the gateway: timed out after 0.1 s");
      assert.equal(error.cause.name, "TimeoutError");
    });

    test("falls back to retrying when transient error arrives after a malformed SSE stream breaks off", async (t) => {
      const cutMidStream: Answer = (res) => {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write('data: {"jsonrpc":"2.0","id":');
        setTimeout(() => res.destroy(), 20);
      };
      const ok: Answer = {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
        body: `data: ${sseResult(1)}\n\n`,
      };
      const { url, seen } = await fakeGateway(t, [cutMidStream, ok], tls);
      const result = await clientFor(url, { maxRetries: 1 }).callTool("t");
      assert.equal(result.state, "COMMITTED");
      assert.equal(seen.length, 2);
    });

    test("handles HTTP 500 JSON-RPC error encoded inside SSE stream", async (t) => {
      const body = `data: ${JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32001, message: "LEDGER_UNAVAILABLE" } })}\n\n`;
      const { url } = await fakeGateway(t, [
        { status: 500, headers: { "Content-Type": "text/event-stream" }, body },
      ], tls);
      const error = await failure(clientFor(url).callTool("t"));
      assert.ok(error instanceof LedgerUnavailableError);
    });
  });
}
