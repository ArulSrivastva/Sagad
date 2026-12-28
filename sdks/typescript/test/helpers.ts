import { execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http, { type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { text } from "node:stream/consumers";
import { after, type TestContext } from "node:test";

export const tempDir = mkdtempSync(join(tmpdir(), "sagad-ts-"));
after(() => rmSync(tempDir, { recursive: true, force: true }));

export interface Certificate {
  certFile: string;
  keyFile: string;
  cert: Buffer;
  key: Buffer;
}

/** Makes a self-signed certificate for 127.0.0.1, or returns undefined on a machine without openssl. */
function makeCertificate(name: string): Certificate | undefined {
  const certFile = join(tempDir, `${name}.pem`);
  const keyFile = join(tempDir, `${name}.key`);
  const args = `req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=${name}`;
  try {
    execFileSync(
      "openssl",
      [...args.split(" "), "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", keyFile, "-out", certFile],
      { stdio: "ignore" },
    );
  } catch {
    return undefined;
  }
  return { certFile, keyFile, cert: readFileSync(certFile), key: readFileSync(keyFile) };
}

export const certificate = makeCertificate("sagad-test");
export const otherCertificate = makeCertificate("other-test");
export const noTls = certificate ? false : "openssl is not installed";

export type Listener = (req: IncomingMessage, res: ServerResponse) => void;

/** Starts a server on a free port and stops it after the test. */
export async function listen(t: TestContext, listener: Listener, tls?: Certificate): Promise<string> {
  const server = tls ? https.createServer(tls, listener) : http.createServer(listener);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  return `${tls ? "https" : "http"}://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

/** A string body goes out as it is, an object is wrapped into a JSON-RPC envelope. */
export type Answer =
  | { status?: number; headers?: Record<string, string>; body: string | object }
  | ((res: ServerResponse, headers: IncomingHttpHeaders) => void);

export interface Seen {
  path: string | undefined;
  headers: IncomingHttpHeaders;
  raw: string;
  body: any;
}

/** Gives one answer per request and repeats the last one. */
export async function fakeGateway(t: TestContext, answers: Answer[], tls?: Certificate) {
  const seen: Seen[] = [];
  const url = await listen(
    t,
    async (req, res) => {
      const raw = await text(req);
      const answer = answers[Math.min(seen.length, answers.length - 1)]!;
      seen.push({ path: req.url, headers: req.headers, raw, body: JSON.parse(raw) });
      if (typeof answer === "function") {
        answer(res, req.headers);
        return;
      }
      const { status = 200, headers = {}, body } = answer;
      res.writeHead(status, { "Content-Type": "application/json", ...headers });
      res.end(typeof body === "string" ? body : JSON.stringify({ jsonrpc: "2.0", id: 1, ...body }));
    },
    tls,
  );
  return { url, seen };
}
