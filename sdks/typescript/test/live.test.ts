/** Runs against the real daemon. Needs SAGAD_BIN, the path of a built `sagad`. */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { type AddressInfo, createServer } from "node:net";
import { join } from "node:path";
import { text } from "node:stream/consumers";
import { test, type TestContext } from "node:test";

import { AuthenticationError, AwaitingGateError, PolicyDeniedError, SagadClient } from "sagad";

import { type Certificate, certificate, listen, noTls, tempDir } from "./helpers.ts";

const bin = process.env.SAGAD_BIN;
const compensators = join(import.meta.dirname, "../../../compensators/stripe");
const CREDIT = "stripe.customer_balance.credit";
const credit = { customer_id: "cus_1", amount_cents: 4500, currency: "usd", reason: "sdk test" };

async function freePort(): Promise<number> {
  const server = createServer().listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  server.close();
  await once(server, "close");
  return port;
}

/** Starts sagad with the Stripe manifests of this repository, pointed at `target`. */
async function startSagad(t: TestContext, target: string, agentToken: string, tls?: Certificate): Promise<string> {
  const dir = join(tempDir, randomUUID());
  mkdirSync(dir);
  for (const file of readdirSync(compensators)) {
    const manifest = readFileSync(join(compensators, file), "utf8");
    writeFileSync(join(dir, file), manifest.replaceAll("https://api.stripe.com", target));
  }
  const port = await freePort();
  const flags = {
    "--db-dsn": join(dir, "ledger.db"),
    "--manifests": dir,
    "--agent-addr": `127.0.0.1:${port}`,
    "--admin-addr": `127.0.0.1:${await freePort()}`,
    ...(tls && { "--tls-cert": tls.certFile, "--tls-key": tls.keyFile }),
  };
  const sagad = spawn(
    String(bin),
    ["--allow-private-network", ...Object.entries(flags).map(([name, value]) => `${name}=${value}`)],
    {
      stdio: ["ignore", "ignore", "inherit"],
      env: {
        ...process.env,
        SAGAD_AUDIT_KEY: randomUUID() + randomUUID(),
        SAGAD_AGENT_TOKEN: agentToken,
        SAGAD_OPERATOR_TOKEN: randomUUID(),
        SAGAD_SECRET_STRIPE_API_KEY_RESTRICTED_BALANCE: randomUUID(),
        SAGAD_SECRET_STRIPE_API_KEY_RESTRICTED_REFUNDS: randomUUID(),
      },
    },
  );
  t.after(async () => {
    if (sagad.kill()) await once(sagad, "exit");
  });
  return `${tls ? "https" : "http"}://127.0.0.1:${port}`;
}

for (const way of ["fetch", "node:https"] as const) {
  const skip = bin ? way === "node:https" && noTls : "SAGAD_BIN is not set";
  test(`the real gateway over ${way}`, { skip }, async (t) => {
    const tls = way === "node:https" ? certificate : undefined;
    let balance = 0;
    let writes = 0;
    const stripe = await listen(t, async (req, res) => {
      const form = new URLSearchParams(await text(req));
      if (req.method === "POST") {
        writes += 1;
        balance += Number(form.get("amount"));
      }
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ id: `txn_${writes}`, balance, ending_balance: balance, amount: 120_000 }));
    });
    const agentToken = randomUUID();
    const url = await startSagad(t, stripe, agentToken, tls);
    const settings = { agentToken, caCert: tls?.certFile };

    // The retries also wait until the daemon listens.
    const client = new SagadClient(url, { ...settings, maxRetries: 6 });
    assert.equal((await client.discover()).protocolVersion, "2026-07-28");
    const tools = await client.listTools();
    assert.ok(tools.some(({ name }) => name === CREDIT));

    await client.run("run_live", async () => {
      const options = { idempotencyKey: "key_1" };
      const first = await client.callTool(CREDIT, credit, options);
      assert.deepEqual(first, {
        runId: "run_live",
        stepSeq: 1,
        state: "COMMITTED",
        extracted: { balance_txn_id: "txn_1", ending_balance: -4500 },
        message: "",
      });
      const again = await client.callTool(CREDIT, credit, options);
      assert.deepEqual(again, { ...first, message: "replayed from idempotency key" });
      assert.equal(writes, 1);

      const denied = [
        ["no.such_tool", {}, "builtin.unbound_tool"],
        [CREDIT, { ...credit, amount_cents: "(1)\n" }, "builtin.invalid_input_schema"],
      ] as const;
      for (const [name, args, ruleId] of denied) {
        await assert.rejects(client.callTool(name, args), (error) => {
          assert.ok(error instanceof PolicyDeniedError);
          assert.equal(error.ruleId, ruleId);
          assert.ok(error.reason && !error.reason.startsWith("POLICY_DENIED"));
          return true;
        });
      }
      const refund = { charge_id: "ch_1", amount_cents: 100, reason: "duplicate" };
      await assert.rejects(client.callTool("stripe.refund.create", refund), (error) => {
        assert.ok(error instanceof AwaitingGateError);
        assert.deepEqual([error.runId, error.stepSeq, error.toolName], ["run_live", 4, "stripe.refund.create"]);
        assert.ok(Date.parse(error.expiresAt) > Date.now());
        return true;
      });
    });
    await assert.rejects(new SagadClient(url, { ...settings, agentToken: "wrong" }).discover(), AuthenticationError);

    // The gateway commits, but its first answer never reaches the client.
    let lost = false;
    const lossy = await listen(
      t,
      (req, res) => {
        const options = { method: "POST", headers: req.headers, ca: tls?.cert };
        const forward = (tls ? https : http).request(`${url}/mcp`, options, (answer) => {
          if (lost) {
            res.writeHead(answer.statusCode ?? 0, answer.headers);
            answer.pipe(res);
            return;
          }
          lost = true;
          answer.resume().on("end", () => res.destroy());
        });
        req.pipe(forward);
      },
      tls,
    );
    const result = await new SagadClient(lossy, settings).callTool(CREDIT, credit);
    assert.ok(lost);
    assert.equal(result.message, "replayed from idempotency key");
    assert.equal(writes, 2);
    assert.equal(balance, -9000);
  });
}
