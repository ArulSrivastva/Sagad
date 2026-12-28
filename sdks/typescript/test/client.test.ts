import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import { writeFileSync } from "node:fs";
import type { ServerResponse } from "node:http";
import { join } from "node:path";
import { describe, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { inspect } from "node:util";

import {
  AuthenticationError,
  AwaitingGateError,
  DriverMisconfiguredError,
  encodeMcpName,
  ExecutionFailedError,
  HeaderMismatchError,
  LedgerUnavailableError,
  OutcomeUnknownError,
  PolicyDeniedError,
  RunFencedError,
  RunOwnerMismatchError,
  SagadClient,
  SagadError,
} from "sagad";

import { type Answer, certificate, fakeGateway, listen, noTls, otherCertificate, tempDir } from "./helpers.ts";

delete process.env.SAGAD_AGENT_TOKEN;
delete process.env.SAGAD_CA_CERT;

const TOKEN = "test-agent-token";
const committed: Answer = {
  body: { result: { structuredContent: { run_id: "run_1", step_seq: 1, state: "COMMITTED" }, isError: false } },
};
const rpcError = (code: number, message: string, data?: unknown, status = 200): Answer => ({
  status,
  body: { error: { code, message, data } },
});
const hang: Answer = () => {};

/** Resolves with the error of a promise that has to fail. */
async function failure(promise: Promise<unknown>): Promise<any> {
  return promise.then(
    (value) => assert.fail(`expected an error, got ${inspect(value)}`),
    (error) => error,
  );
}

test("encodeMcpName", () => {
  const encoded = (name: string) => `=?base64?${Buffer.from(name).toString("base64")}?=`;
  assert.equal(encodeMcpName("stripe.refund.create"), "stripe.refund.create");
  for (const name of ["tool/café", "two words", "line\nbreak", "=?base64?Zm9v?="]) {
    assert.equal(encodeMcpName(name), encoded(name), JSON.stringify(name));
  }
});

test("discover and listTools send the 2026-07-28 headers", async (t) => {
  const { url, seen } = await fakeGateway(t, [
    { body: { result: { protocolVersion: "2026-07-28", serverInfo: { name: "sagad" } } } },
    { body: { result: { tools: [{ name: "stripe.refund.create" }] } } },
    { body: { result: {} } },
  ]);
  const client = new SagadClient(url, { agentToken: TOKEN });
  assert.equal((await client.discover()).protocolVersion, "2026-07-28");
  assert.deepEqual(await client.listTools(), [{ name: "stripe.refund.create" }]);
  assert.deepEqual(await client.listTools(), []);

  const [discover, list] = seen;
  assert.equal(discover.headers["mcp-protocol-version"], "2026-07-28");
  assert.equal(discover.headers["mcp-method"], "server/discover");
  assert.equal(discover.headers.authorization, `Bearer ${TOKEN}`);
  assert.deepEqual(discover.body, { jsonrpc: "2.0", id: 1, method: "server/discover" });
  assert.equal(list.headers["mcp-method"], "tools/list");
  assert.equal(list.body.id, 2);
});

test("the endpoint is /mcp below the given address", async (t) => {
  const { url, seen } = await fakeGateway(t, [committed]);
  for (const path of ["", "/", "/mcp", "/mcp/", "/sagad//", "/sagad/mcp"]) {
    await new SagadClient(url + path).callTool("t");
  }
  assert.deepEqual(seen.map(({ path }) => path), ["/mcp", "/mcp", "/mcp", "/mcp", "/sagad/mcp", "/sagad/mcp"]);
});

test("callTool sends run id and key as header and _meta and reads both result shapes", async (t) => {
  const flat = { run_id: "run_7", step_seq: 3, state: "OUTBOX_HELD", extracted: { id: "x" }, message: "held" };
  const { url, seen } = await fakeGateway(t, [
    { body: { result: { content: [], structuredContent: flat, isError: false } } },
    { body: { result: flat } },
  ]);
  const client = new SagadClient(url);
  const expected = { runId: "run_7", stepSeq: 3, state: "OUTBOX_HELD", extracted: { id: "x" }, message: "held" };
  const ids = { runId: "run_7", idempotencyKey: "key_1" };
  assert.deepEqual(await client.callTool("tool/café", { note: "ü" }, ids), expected);
  assert.deepEqual(await client.callTool("mail.send"), expected);

  const [first, second] = seen;
  assert.equal(first.headers["mcp-method"], "tools/call");
  assert.equal(first.headers["mcp-name"], encodeMcpName("tool/café"));
  assert.equal(first.headers["x-sagad-run-id"], "run_7");
  assert.equal(first.headers["idempotency-key"], "key_1");
  assert.equal(first.headers.authorization, undefined);
  assert.deepEqual(first.body.params, {
    name: "tool/café",
    arguments: { note: "ü" },
    _meta: { "io.sagad/callKey": "key_1", "io.sagad/runId": "run_7" },
  });
  // Without ids the client makes its own, new ones for every call.
  assert.match(String(second.headers["x-sagad-run-id"]), /^run_[0-9a-f]{32}$/);
  assert.match(String(second.headers["idempotency-key"]), /^call_[0-9a-f]{32}$/);
});

test("run() hands its id to nested calls, also at the same time", async (t) => {
  const { url, seen } = await fakeGateway(t, [committed]);
  const client = new SagadClient(url);
  const other = new SagadClient(url);
  const steps = async (label: string) => {
    for (const step of [1, 2]) {
      await client.callTool("t", { label: `${label}${step}` });
      await sleep(Math.random() * 5);
    }
  };
  const result = await Promise.all([
    client.run("run_a", () => steps("a")),
    client.run("run_b", async (run) => {
      await steps("b");
      await client.run("run_inner", () => other.callTool("t", { label: "inner" }));
      await client.callTool("t", { label: "explicit" }, { runId: "run_x" });
      return run.runId;
    }),
    client.run(async (run) => {
      await client.callTool("t", { label: run.runId });
      return run.runId;
    }),
  ]);
  await client.callTool("t", { label: "outside" });

  assert.equal(result[1], "run_b");
  assert.match(result[2], /^run_[0-9a-f]{32}$/);
  const { outside, ...inside } = Object.fromEntries(
    seen.map(({ headers, body }) => [body.params.arguments.label, headers["x-sagad-run-id"]]),
  );
  assert.deepEqual(inside, {
    a1: "run_a",
    a2: "run_a",
    b1: "run_b",
    b2: "run_b",
    inner: "run_inner",
    explicit: "run_x",
    [result[2]]: result[2],
  });
  assert.match(String(outside), /^run_[0-9a-f]{32}$/);
  assert.notEqual(outside, result[2]);
});

test("run() passes an error on and sends nothing else", async (t) => {
  const { url, seen } = await fakeGateway(t, [committed]);
  const client = new SagadClient(url);
  const boom = new Error("boom");
  const error = await failure(
    client.run("run_1", async () => {
      await client.callTool("t");
      throw boom;
    }),
  );
  assert.equal(error, boom);
  assert.equal(seen.length, 1);
});

test("every JSON-RPC code has its class and fields", async (t) => {
  const denied = { rule_id: "r1", reason: "blocked" };
  const gate = { run_id: "run_1", step_seq: 3, tool_name: "t", reason: "paid", expires_at: "2027-01-01T00:00:00Z" };
  const lost = { run_id: "run_1", step_seq: 2, state: "UNKNOWN", detail: "lost" };
  // The gateway sends these HTTP statuses, the JSON-RPC code decides.
  const cases: [number, number, string, unknown, typeof SagadError, object][] = [
    [503, -32001, "LEDGER_UNAVAILABLE", "ledger: down", LedgerUnavailableError, { data: "ledger: down" }],
    [403, -32002, "POLICY_DENIED", denied, PolicyDeniedError, { ruleId: "r1", reason: "blocked" }],
    [200, -32003, "AWAITING_GATE", gate, AwaitingGateError, { stepSeq: 3, toolName: "t", reason: "paid" }],
    [200, -32003, "AWAITING_GATE", gate, AwaitingGateError, { expiresAt: gate.expires_at, data: gate }],
    [409, -32004, "RUN_FENCED", undefined, RunFencedError, {}],
    [403, -32005, "RUN_OWNER_MISMATCH", undefined, RunOwnerMismatchError, {}],
    [500, -32006, "DRIVER_MISCONFIGURED", undefined, DriverMisconfiguredError, {}],
    [502, -32007, "EXECUTION_FAILED", undefined, ExecutionFailedError, {}],
    [504, -32008, "OUTCOME_UNKNOWN", lost, OutcomeUnknownError, { stepSeq: 2, state: "UNKNOWN", detail: "lost" }],
    [504, -32008, "OUTCOME_UNKNOWN", "runner: EOF", OutcomeUnknownError, { state: "", detail: "runner: EOF" }],
    [400, -32020, "HEADER_MISMATCH", undefined, HeaderMismatchError, {}],
    [404, -32601, "method not found", "x", SagadError, { data: "x" }],
  ];
  for (const [status, code, message, data, type, fields] of cases) {
    const { url } = await fakeGateway(t, [rpcError(code, message, data, status)]);
    const client = new SagadClient(url, { maxRetries: 0 });
    const error = await failure(client.callTool("t", {}, { runId: "run_1", idempotencyKey: "key_1" }));
    assert.equal(error.constructor, type);
    assert.ok(error.stack.startsWith(`${type.name}: ${message}\n`), error.stack);
    assert.partialDeepStrictEqual({ ...error }, { code, runId: "run_1", idempotencyKey: "key_1", ...fields });
  }
});

test("a tool result with isError is an error", async (t) => {
  const result = { isError: true, content: [{ type: "text", text: "card declined" }] };
  const { url, seen } = await fakeGateway(t, [{ body: { result } }]);
  const error = await failure(new SagadClient(url).callTool("t"));
  assert.ok(error instanceof ExecutionFailedError);
  assert.deepEqual(error.data, result);
  assert.equal(seen.length, 1);
});

test("PolicyDeniedError reads rule and reason from the text", () => {
  const cases = [
    ["POLICY_DENIED: builtin.unbound_tool (no manifest)", "builtin.unbound_tool", "no manifest"],
    ["POLICY_DENIED: cumulative_limit (5.00 > 1.00 (scope=run))", "cumulative_limit", "5.00 > 1.00 (scope=run)"],
    ["POLICY_DENIED: r (line 1\n- line (2))", "r", "line 1\n- line (2)"],
    ["POLICY_DENIED: no-reason ()", "no-reason", ""],
    ["something else", "", "something else"],
    [undefined, "", "POLICY_DENIED"],
  ] as const;
  for (const [data, ruleId, reason] of cases) {
    const error = new PolicyDeniedError("POLICY_DENIED", { data });
    assert.deepEqual([error.ruleId, error.reason], [ruleId, reason]);
  }
});

describe("retries", { concurrency: true }, () => {
  const running = (state: string) => rpcError(-32008, "OUTCOME_UNKNOWN", { state });
  const cut: Answer = (res) => res.destroy();
  const cases: [string, Answer, boolean][] = [
    ["a cut connection", cut, true],
    ["LEDGER_UNAVAILABLE", rpcError(-32001, "LEDGER_UNAVAILABLE"), true],
    ["OUTCOME_UNKNOWN while the first try runs", running("EXECUTING"), true],
    ["HTTP 429", { status: 429, body: "slow down" }, true],
    ["HTTP 502", { status: 502, body: "<html>" }, true],
    ["HTTP 503", { status: 503, body: "" }, true],
    ["HTTP 504", { status: 504, body: "" }, true],
    ["OUTCOME_UNKNOWN for good", running("UNKNOWN"), false],
    ["POLICY_DENIED", rpcError(-32002, "POLICY_DENIED"), false],
    ["AWAITING_GATE", rpcError(-32003, "AWAITING_GATE"), false],
    ["EXECUTION_FAILED with HTTP 502", rpcError(-32007, "EXECUTION_FAILED", undefined, 502), false],
    ["HTTP 401", { status: 401, body: "unauthorized" }, false],
    ["HTTP 500", { status: 500, body: "" }, false],
    ["no JSON", { body: "<html>" }, false],
  ];
  for (const [name, answer, repeats] of cases) {
    test(`${name} is ${repeats ? "" : "not "}repeated`, async (t) => {
      const { url, seen } = await fakeGateway(t, [answer, committed]);
      const call = new SagadClient(url).callTool("t", { amount: 5 });
      if (!repeats) {
        await failure(call);
        assert.equal(seen.length, 1);
        return;
      }
      assert.equal((await call).state, "COMMITTED");
      assert.equal(seen.length, 2);
      const [first, second] = seen;
      assert.equal(second.raw, first.raw);
      for (const header of ["x-sagad-run-id", "idempotency-key"]) {
        assert.ok(first.headers[header]);
        assert.equal(second.headers[header], first.headers[header]);
      }
    });
  }

  test("maxRetries is the limit, and the error has what a later repeat needs", async (t) => {
    for (const maxRetries of [0, 2]) {
      const { url, seen } = await fakeGateway(t, [cut]);
      const error = await failure(new SagadClient(url, { maxRetries }).callTool("t"));
      assert.equal(error.constructor, SagadError);
      assert.match(error.message, /^no answer from the gateway: ./);
      assert.equal(seen.length, 1 + maxRetries);
      assert.equal(error.runId, seen[0].headers["x-sagad-run-id"]);
      assert.equal(error.idempotencyKey, seen[0].headers["idempotency-key"]);
    }
  });

  test("an error after a repeat keeps the first one as its cause", async (t) => {
    const first = rpcError(-32001, "LEDGER_UNAVAILABLE", "http 500 from POST");
    const { url } = await fakeGateway(t, [first, running("UNKNOWN")]);
    const error = await failure(new SagadClient(url).callTool("t"));
    assert.ok(error instanceof OutcomeUnknownError && error.cause instanceof LedgerUnavailableError);
    assert.equal(error.cause.data, "http 500 from POST");
  });

  test("a signal stops the pause between two tries", async (t) => {
    const abort = new AbortController();
    const reason = new Error("stop");
    let done = false;
    let inTime = false;
    // The pause takes at least 125 ms.
    const answer: Answer = (res) => {
      res.writeHead(503).end();
      setTimeout(() => abort.abort(reason), 20);
      setTimeout(() => (inTime = done), 100);
    };
    const { url, seen } = await fakeGateway(t, [answer]);
    const error = await failure(new SagadClient(url).callTool("t", {}, { signal: abort.signal }));
    done = true;
    assert.equal(error, reason);
    await sleep(400);
    assert.ok(inTime);
    assert.equal(seen.length, 1);
  });
});

for (const way of ["fetch", "node:https"] as const) {
  describe(`over ${way}`, { skip: way === "node:https" && noTls }, () => {
    const tls = way === "node:https" ? certificate : undefined;
    const clientFor = (url: string, options = {}) =>
      new SagadClient(url, { agentToken: TOKEN, maxRetries: 0, caCert: tls?.certFile, ...options });
    const half = (res: ServerResponse) => res.writeHead(200, { "Content-Length": "999" }).write('{"jsonrpc":');

    test("the right module is used", async (t) => {
      const fetchMock = t.mock.method(globalThis, "fetch");
      const { url, seen } = await fakeGateway(t, [committed], tls);
      assert.equal((await clientFor(url).callTool("t", { note: "ü" })).state, "COMMITTED");
      assert.equal(seen[0].body.params.arguments.note, "ü");
      assert.equal(seen[0].headers["accept-encoding"], "identity");
      assert.equal(fetchMock.mock.callCount(), tls ? 0 : 1);
    });

    test("HTTP errors and bodies without JSON-RPC", async (t) => {
      const cases: [number, string, typeof SagadError, number | undefined, RegExp][] = [
        [401, "unauthorized\n", AuthenticationError, 401, /^HTTP 401: unauthorized$/],
        [403, "", AuthenticationError, 403, /^HTTP 403: unauthorized$/],
        [404, "404 page not found", SagadError, 404, /^HTTP 404: 404 page not found$/],
        [500, "x".repeat(2000), SagadError, 500, /^HTTP 500: x{500}$/],
        [200, "<html>", SagadError, undefined, /^invalid JSON-RPC response from gateway: <html>$/],
        [200, "", SagadError, undefined, /^invalid JSON-RPC response/],
        [200, "[]", SagadError, undefined, /^invalid JSON-RPC response/],
        [200, '{"jsonrpc":"2.0","id":1}', SagadError, undefined, /^invalid JSON-RPC response/],
      ];
      for (const [status, body, type, code, message] of cases) {
        const { url } = await fakeGateway(t, [{ status, body }], tls);
        const error = await failure(clientFor(url).callTool("t"));
        assert.equal(error.constructor, type);
        assert.equal(error.code, code);
        assert.match(error.message, message);
      }
    });

    test("an answer that breaks off is no answer", async (t) => {
      const broken: Answer = (res) => {
        half(res);
        setTimeout(() => res.destroy(), 20);
      };
      const { url, seen } = await fakeGateway(t, [broken, committed], tls);
      const error = await failure(clientFor(url).callTool("t"));
      assert.match(error.message, /^no answer from the gateway: ./);
      assert.ok(error.cause instanceof Error);
      assert.equal((await clientFor(url).callTool("t")).state, "COMMITTED");
      assert.equal(seen.length, 2);
    });

    test("a large answer arrives complete", async (t) => {
      const tools = Array.from({ length: 20_000 }, (_, i) => ({ name: `tool_${i}`, description: "ü".repeat(99) }));
      const { url } = await fakeGateway(t, [{ body: { result: { tools } } }], tls);
      assert.deepEqual(await clientFor(url).listTools(), tools);
    });

    test("a redirect is not followed", async (t) => {
      let visits = 0;
      const target = await listen(t, (_, res) => void (visits++, res.end("{}")));
      for (const status of [301, 302, 303, 307, 308]) {
        const { url } = await fakeGateway(t, [{ status, headers: { Location: target }, body: "" }], tls);
        const error = await failure(clientFor(url).callTool("t"));
        assert.equal(error.code, status);
        assert.match(error.message, /redirects are not followed/);
      }
      assert.equal(visits, 0);
    });

    test("the time limit covers headers and body", async (t) => {
      for (const answer of [hang, half as Answer]) {
        const { url, seen } = await fakeGateway(t, [answer], tls);
        const error = await failure(clientFor(url, { timeoutSec: 0.1, maxRetries: 1 }).callTool("t"));
        assert.equal(error.constructor, SagadError);
        assert.equal(error.message, "no answer from the gateway: timed out after 0.1 s");
        assert.equal(error.cause.name, "TimeoutError");
        assert.equal(seen.length, 2);
        assert.equal(seen[1].headers["idempotency-key"], seen[0].headers["idempotency-key"]);
      }
    });

    test("a signal cancels the call, and nothing stays behind", async (t) => {
      const abort = new AbortController();
      const reason = new Error("stop");
      const { url, seen } = await fakeGateway(t, [committed, half as Answer, hang], tls);
      const client = clientFor(url);
      await client.callTool("t", {}, { signal: abort.signal });
      assert.equal(getEventListeners(abort.signal, "abort").length, 0);
      assert.ok(!process.getActiveResourcesInfo().includes("Timeout"));
      for (const count of [2, 3]) {
        const own = new AbortController();
        const call = failure(client.discover({ signal: own.signal }));
        while (seen.length < count) await sleep(5);
        await sleep(20);
        own.abort(reason);
        assert.equal(await call, reason);
        assert.equal(getEventListeners(own.signal, "abort").length, 0);
      }
      abort.abort(reason);
      assert.equal(await failure(client.listTools({ signal: abort.signal })), reason);
      assert.equal(seen.length, 3);
    });

    test("the token never gets into an error", async (t) => {
      const echo = (status: number, body: (auth: string) => string): Answer => (res, headers) =>
        void res.writeHead(status).end(body(String(headers.authorization)));
      const answers = [
        echo(502, (auth) => `upstream said no to ${auth}`),
        echo(401, (auth) => auth),
        echo(200, (auth) => auth),
        echo(500, (auth) => "x".repeat(480) + auth),
        echo(200, (auth) => JSON.stringify({ error: { code: -32007, message: auth, data: { sent: [auth] } } })),
        echo(200, (auth) => JSON.stringify({ result: { isError: true, content: [{ text: auth }] } })),
      ];
      for (const answer of answers) {
        const { url } = await fakeGateway(t, [answer], tls);
        const error = await failure(clientFor(url).callTool("t"));
        const shown = inspect(error, { depth: 9, showHidden: true });
        assert.match(shown, /REDACTED|x{480}/);
        assert.ok(!shown.includes(TOKEN.slice(0, 8)), shown);
      }
      assert.ok(!inspect(clientFor("http://127.0.0.1"), { depth: 9, showHidden: true }).includes(TOKEN));
    });
  });
}

test("a signal with a time limit covers all tries together", async (t) => {
  const { url, seen } = await fakeGateway(t, [hang]);
  const client = new SagadClient(url, { timeoutSec: 0.05, maxRetries: 1000 });
  const error = await failure(client.callTool("t", {}, { signal: AbortSignal.timeout(400) }));
  assert.equal(error.name, "TimeoutError");
  assert.ok(seen.length >= 2);
});

test("an https gateway has to be trusted", { skip: noTls }, async (t) => {
  const { url, seen } = await fakeGateway(t, [committed], certificate);
  const causeOf = async (target: string, caCert?: string) =>
    (await failure(new SagadClient(target, { caCert, maxRetries: 0 }).discover())).cause.code;
  assert.equal(await causeOf(url), "DEPTH_ZERO_SELF_SIGNED_CERT");
  assert.equal(await causeOf(url, otherCertificate?.certFile), "DEPTH_ZERO_SELF_SIGNED_CERT");
  const otherName = url.replace("127.0.0.1", "localhost");
  assert.equal(await causeOf(otherName, certificate?.certFile), "ERR_TLS_CERT_ALTNAME_INVALID");
  assert.equal(seen.length, 0);
});

test("SAGAD_AGENT_TOKEN and SAGAD_CA_CERT are the defaults", { skip: noTls }, async (t) => {
  const { url, seen } = await fakeGateway(t, [committed], certificate);
  process.env.SAGAD_AGENT_TOKEN = TOKEN;
  process.env.SAGAD_CA_CERT = certificate?.certFile;
  t.after(() => {
    delete process.env.SAGAD_AGENT_TOKEN;
    delete process.env.SAGAD_CA_CERT;
  });
  await new SagadClient(url).callTool("t");
  await new SagadClient(url, { agentToken: "" }).callTool("t");
  assert.deepEqual(seen.map(({ headers }) => headers.authorization), [`Bearer ${TOKEN}`, undefined]);
  // The variable is also set for sagactl, so it must not get in the way of a local http gateway.
  const local = await fakeGateway(t, [committed]);
  assert.equal((await new SagadClient(local.url).callTool("t")).state, "COMMITTED");
});

test("bad values are refused before anything is sent", async (t) => {
  const { url, seen } = await fakeGateway(t, [committed]);
  const noCert = join(tempDir, "empty.pem");
  writeFileSync(noCert, "no certificate in here");
  const settings: [string, object, RegExp][] = [
    ["not a url", {}, /^gatewayUrl must be/],
    ["ftp://127.0.0.1", {}, /^gatewayUrl must be/],
    ["http://user:secret@127.0.0.1", {}, /^gatewayUrl must be/],
    [url, { agentToken: `${TOKEN}\n` }, /^agentToken must be/],
    [url, { timeoutSec: 0 }, /^timeoutSec must be/],
    [url, { timeoutSec: Number.NaN }, /^timeoutSec must be/],
    [url, { timeoutSec: 301 }, /^timeoutSec must be/],
    [url, { maxRetries: -1 }, /^maxRetries must be/],
    [url, { maxRetries: Number.NaN }, /^maxRetries must be/],
    [url, { caCert: join(tempDir, "missing.pem") }, /ENOENT/],
    [url, { caCert: noCert }, /^no PEM certificate in .*empty\.pem$/],
  ];
  for (const [target, options, message] of settings) {
    assert.throws(
      () => new SagadClient(target, options),
      (error: Error) => {
        assert.match(error.message, message);
        assert.doesNotMatch(inspect(error), /secret|test-agent-token/);
        return true;
      },
    );
  }
  const client = new SagadClient(url);
  for (const bad of [" ", "run_1\r\nX-Evil: 1", "run_é", "run_\u4e2d", " run_1", "run_1 "]) {
    for (const option of ["runId", "idempotencyKey"]) {
      const error = await failure(client.callTool("t", {}, { [option]: bad }));
      assert.match(error.message, new RegExp(`^${option} must be printable ASCII`));
    }
    assert.match((await failure(client.run(bad, () => {}))).message, /^runId must be/);
  }
  assert.match((await failure(client.run("run_1", undefined as never))).message, /needs a function/);
  assert.equal(seen.length, 0);
});

test("many calls can share one signal", async (t) => {
  const { url } = await fakeGateway(t, [committed]);
  const client = new SagadClient(url);
  const { signal } = new AbortController();
  const warnings: Error[] = [];
  const onWarning = (warning: Error) => warnings.push(warning);
  process.on("warning", onWarning);
  t.after(() => process.off("warning", onWarning));
  await Promise.all(Array.from({ length: 30 }, () => client.callTool("t", {}, { signal })));
  await sleep(10);
  assert.deepEqual(warnings, []);
});
