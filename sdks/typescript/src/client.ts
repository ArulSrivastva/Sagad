/** Zero-dependency MCP 2026-07-28 Streamable HTTP client for Sagad. */

import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";

import {
  AuthenticationError,
  ExecutionFailedError,
  fromRpcError,
  isObject,
  OutcomeUnknownError,
  SagadError,
} from "./errors.js";
import { looksLikeSseBody, SseDecoder } from "./sse.js";
import { type HttpAnswer, post, type SseEventHandler } from "./transport.js";

const PROTOCOL_VERSION = "2026-07-28";

interface SseCollector {
  readonly handle: SseEventHandler;
  readonly matched: Record<string, unknown> | undefined;
  readonly invalidPayload: string | undefined;
}

/** Step states in which the first try of a call is still running. */
const UNFINISHED = new Set(["PENDING", "PRE_SNAPSHOT", "EXECUTING"]);
/**
 * LEDGER_UNAVAILABLE, which on PostgreSQL also means that parallel calls of a run got in each other's way,
 * and what a proxy in front of the gateway answers for a moment.
 */
const TRANSIENT = new Set<number | undefined>([-32001, 429, 502, 503, 504]);

const activeRunId = new AsyncLocalStorage<string>();

export interface SagadClientOptions {
  /** Bearer token of the agent. Default: `SAGAD_AGENT_TOKEN`. */
  agentToken?: string | undefined;
  /** Time limit for one try, from connecting to the last byte. Default 30, at most 300. */
  timeoutSec?: number | undefined;
  /** Path of a PEM file with the only CA to trust for an https gateway. Default: `SAGAD_CA_CERT`. */
  caCert?: string | undefined;
  /** How often a try without a clear answer is repeated. Default 2, 0 turns retries off. */
  maxRetries?: number | undefined;
}

export interface RequestOptions {
  /** Cancels the call, also while it waits for the next try. The promise rejects with `signal.reason`. */
  signal?: AbortSignal | undefined;
}

export interface CallToolOptions extends RequestOptions {
  /** Default: the run of the surrounding `run()`, otherwise a new one. */
  runId?: string | undefined;
  /** The gateway looks it up inside the run only, so it needs the same `runId` to find an earlier call. */
  idempotencyKey?: string | undefined;
}

export interface RunContext {
  readonly runId: string;
}

export interface ToolResult {
  runId: string;
  stepSeq: number;
  state: string;
  extracted: Record<string, unknown>;
  message: string;
}

export interface DiscoverResult {
  protocolVersion: string;
  serverInfo: { name: string; version: string };
  capabilities: Record<string, unknown>;
  [key: string]: unknown;
}

export interface Tool {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  [key: string]: unknown;
}

/** Encodes a tool name for the Mcp-Name header: everything but visible ASCII goes into a base64 sentinel. */
export function encodeMcpName(name: string): string {
  if (/^[\x21-\x7e]*$/.test(name) && !/^=\?base64\?.*\?=$/.test(name)) {
    return name;
  }
  return `=?base64?${Buffer.from(name, "utf8").toString("base64")}?=`;
}

/**
 * The gateway trims these values and has no encoding for them. A blank run id or key would count as
 * missing there, and then a retry would run twice.
 */
function headerValue(label: string, value: string): string {
  if (!/^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/.test(value)) {
    throw new TypeError(`${label} must be printable ASCII without line breaks or outer spaces`);
  }
  return value;
}

function newId(prefix: string): string {
  return `${prefix}_${randomUUID().replaceAll("-", "")}`;
}

/** Proxies like to echo a request, so the token is cut out of everything that ends up in an error. */
function redact<T>(value: T, token: string): T {
  // The gateway and the Python SDK leave shorter values alone too.
  if (token.length < 6) {
    return value;
  }
  const hide = (_key: string, item: unknown) =>
    typeof item === "string" ? item.replaceAll(token, "[REDACTED]") : item;
  return JSON.parse(JSON.stringify(value, hide));
}

/** Every callTool sends a run id and a key, and the gateway never executes that pair twice, so any repeat is safe. */
function isRetryable(error: SagadError): boolean {
  if (error instanceof OutcomeUnknownError) {
    return UNFINISHED.has(error.state);
  }
  // Only a try without a complete answer has a cause.
  return error.cause !== undefined || TRANSIENT.has(error.code);
}

/** Thin client speaking MCP 2026-07-28 to sagad-gateway. */
export class SagadClient {
  readonly #endpoint: URL;
  readonly #agentToken: string;
  readonly #timeoutSec: number;
  readonly #maxRetries: number;
  readonly #ca: string | undefined;
  #requestId = 0;

  constructor(gatewayUrl: string, options: SagadClientOptions = {}) {
    const url = URL.canParse(gatewayUrl) ? new URL(gatewayUrl) : undefined;
    if (!url || !/^https?:$/.test(url.protocol) || url.username || url.password) {
      throw new TypeError("gatewayUrl must be an http or https URL without user name and password");
    }
    const path = url.pathname.replace(/\/+$/, "");
    url.pathname = path.endsWith("/mcp") ? path : `${path}/mcp`;
    this.#endpoint = url;

    const token = options.agentToken ?? process.env.SAGAD_AGENT_TOKEN;
    this.#agentToken = token ? headerValue("agentToken", token) : "";

    const { timeoutSec = 30, maxRetries = 2 } = options;
    // fetch gives up after 300 seconds on its own.
    if (!(timeoutSec > 0 && timeoutSec <= 300)) {
      throw new RangeError("timeoutSec must be above 0 and at most 300");
    }
    if (!Number.isInteger(maxRetries) || maxRetries < 0) {
      throw new RangeError("maxRetries must be a whole number of 0 or more");
    }
    this.#timeoutSec = timeoutSec;
    this.#maxRetries = maxRetries;

    const caCert = options.caCert ?? process.env.SAGAD_CA_CERT;
    if (caCert) {
      this.#ca = readFileSync(caCert, "utf8");
      try {
        // node:https takes a file without a certificate without a word and then trusts nobody.
        new X509Certificate(this.#ca);
      } catch (cause) {
        throw new TypeError(`no PEM certificate in ${caCert}`, { cause });
      }
    }
  }

  /**
   * Runs `fn` with a run id that every tool call inside uses. If `fn` throws, the error passes through
   * and nothing is rolled back: a rollback is up to an operator (`sagactl rollback`).
   */
  run<T>(fn: (run: RunContext) => T | Promise<T>): Promise<T>;
  run<T>(runId: string | undefined, fn: (run: RunContext) => T | Promise<T>): Promise<T>;
  async run<T>(
    first: string | undefined | ((run: RunContext) => T | Promise<T>),
    second?: (run: RunContext) => T | Promise<T>,
  ): Promise<T> {
    const [given, fn] = typeof first === "function" ? [undefined, first] : [first, second];
    if (typeof fn !== "function") {
      throw new TypeError("run() needs a function");
    }
    const runId = headerValue("runId", given || newId("run"));
    return activeRunId.run(runId, () => fn({ runId }));
  }

  /** Calls server/discover. */
  async discover(options: RequestOptions = {}): Promise<DiscoverResult> {
    return (await this.#rpc("server/discover", options.signal)) as DiscoverResult;
  }

  /** Calls tools/list. */
  async listTools(options: RequestOptions = {}): Promise<Tool[]> {
    const { tools } = await this.#rpc("tools/list", options.signal);
    return Array.isArray(tools) ? tools : [];
  }

  /** Calls tools/call. All tries of one call share its run id and key, so the gateway executes it once. */
  async callTool(
    name: string,
    args: Record<string, unknown> = {},
    options: CallToolOptions = {},
  ): Promise<ToolResult> {
    const runId = headerValue("runId", options.runId || activeRunId.getStore() || newId("run"));
    const idempotencyKey = headerValue("idempotencyKey", options.idempotencyKey || newId("call"));
    const meta = { "io.sagad/callKey": idempotencyKey, "io.sagad/runId": runId };
    const headers = {
      "Mcp-Name": encodeMcpName(name),
      "X-Sagad-Run-ID": runId,
      "Idempotency-Key": idempotencyKey,
    };
    try {
      const params = { name, arguments: args, _meta: meta };
      const result = await this.#rpc("tools/call", options.signal, params, headers);
      if (result.isError === true) {
        throw new ExecutionFailedError("the tool reported an error", {
          data: redact(result, this.#agentToken),
        });
      }
      const payload = isObject(result.structuredContent) ? result.structuredContent : result;
      return {
        runId: String(payload.run_id ?? runId),
        stepSeq: Number(payload.step_seq ?? 0),
        state: String(payload.state ?? ""),
        extracted: isObject(payload.extracted) ? payload.extracted : {},
        message: String(payload.message ?? ""),
      };
    } catch (error) {
      if (error instanceof SagadError) {
        error.runId = runId;
        error.idempotencyKey = idempotencyKey;
      }
      throw error;
    }
  }

  async #rpc(
    method: string,
    signal: AbortSignal | undefined,
    params?: Record<string, unknown>,
    extraHeaders?: Record<string, string>,
  ): Promise<Record<string, unknown>> {
    this.#requestId += 1;
    const requestId = this.#requestId;
    const body = JSON.stringify({ jsonrpc: "2.0", id: requestId, method, params });
    const headers: Record<string, string> = {
      Accept: "application/json, text/event-stream",
      "Accept-Encoding": "identity",
      "Content-Type": "application/json",
      // Only the 2026-07-28 era. An `initialize` handshake would set its version and Mcp-Session-Id here.
      "MCP-Protocol-Version": PROTOCOL_VERSION,
      "Mcp-Method": method,
      ...extraHeaders,
    };
    if (this.#agentToken) {
      headers.Authorization = `Bearer ${this.#agentToken}`;
    }

    let firstError: SagadError | undefined;
    for (let retry = 0; ; retry += 1) {
      try {
        const sse = this.#createSseCollector(requestId);
        const answer = await this.#send(headers, body, signal, sse.handle);
        return this.#read(answer, requestId, sse);
      } catch (error) {
        if (!(error instanceof SagadError)) {
          throw error;
        }
        if (retry >= this.#maxRetries || !isRetryable(error)) {
          // A repeat often gets a bare OUTCOME_UNKNOWN, and the first error has the reason.
          if (firstError) error.cause ??= firstError;
          throw error;
        }
        firstError ??= error;
      }
      // 250 ms, 500 ms, 1 s and so on, minus up to half of it so that many clients do not come back at once.
      const pause = Math.min(250 * 2 ** retry, 10_000) * (1 - Math.random() / 2);
      await sleep(pause, undefined, { signal }).catch(() => signal?.throwIfAborted());
    }
  }

  /** One try with its own time limit. */
  async #send(
    headers: Record<string, string>,
    body: string,
    signal: AbortSignal | undefined,
    onSseEvent?: SseEventHandler,
  ): Promise<HttpAnswer> {
    signal?.throwIfAborted();
    const abort = new AbortController();
    const onAbort = () => abort.abort(signal?.reason);
    signal?.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => {
      abort.abort(new DOMException(`timed out after ${this.#timeoutSec} s`, "TimeoutError"));
    }, this.#timeoutSec * 1000);
    try {
      return await post(this.#endpoint, headers, body, abort.signal, this.#ca, onSseEvent);
    } catch (error) {
      signal?.throwIfAborted();
      const cause = abort.signal.aborted ? abort.signal.reason : error;
      const { message, code } = cause as NodeJS.ErrnoException;
      throw new SagadError(`no answer from the gateway: ${message || code}`, { cause });
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    }
  }

  #createSseCollector(expectedId: number): SseCollector {
    let matched: Record<string, unknown> | undefined;
    let invalidPayload: string | undefined;

    const handle: SseEventHandler = (payload: string) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(payload);
      } catch {
        invalidPayload = redact(payload, this.#agentToken).slice(0, 500);
        return true;
      }
      if (!isObject(parsed)) {
        invalidPayload = redact(payload, this.#agentToken).slice(0, 500);
        return true;
      }
      // Skip server-to-client JSON-RPC notifications (no id and has method).
      if ((parsed.id === undefined || parsed.id === null) && typeof parsed.method === "string" && parsed.method !== "") {
        return false;
      }
      if (parsed.id !== undefined && parsed.id !== null && String(parsed.id) === String(expectedId)) {
        matched = parsed;
        return true;
      }
      return false;
    };

    return {
      handle,
      get matched() {
        return matched;
      },
      get invalidPayload() {
        return invalidPayload;
      },
    };
  }

  #read(
    { status, body, contentType, sseHandled }: HttpAnswer,
    expectedId: number,
    sse: SseCollector,
  ): Record<string, unknown> {
    let envelope: unknown;
    let usedSse = sseHandled === true;

    if (usedSse) {
      envelope = sse.matched;
    } else if (looksLikeSseBody(contentType, body)) {
      usedSse = true;
      const fallbackSse = this.#createSseCollector(expectedId);
      const decoder = new SseDecoder();
      let stopped = false;
      for (const payload of decoder.push(body)) {
        if (fallbackSse.handle(payload)) {
          stopped = true;
          break;
        }
      }
      if (!stopped) {
        for (const payload of decoder.flush()) {
          if (fallbackSse.handle(payload)) {
            break;
          }
        }
      }
      sse = fallbackSse;
      envelope = fallbackSse.matched;
    } else {
      try {
        envelope = JSON.parse(body);
      } catch {
        // Handled below, the HTTP status says more.
      }
    }

    if (isObject(envelope) && isObject(envelope.error)) {
      throw fromRpcError(redact(envelope.error, this.#agentToken));
    }
    const text = redact(body, this.#agentToken).trim().slice(0, 500);
    if (status === 401 || status === 403) {
      throw new AuthenticationError(`HTTP ${status}: ${text || "unauthorized"}`, { code: status });
    }
    if (status >= 300 && status < 400) {
      throw new SagadError(`HTTP ${status}: redirects are not followed`, { code: status });
    }
    if (status >= 400) {
      throw new SagadError(`HTTP ${status}: ${text}`, { code: status });
    }
    if (usedSse && sse.invalidPayload !== undefined) {
      throw new SagadError(`invalid MCP SSE JSON event: ${sse.invalidPayload}`);
    }
    if (usedSse && envelope === undefined) {
      throw new SagadError("MCP SSE stream ended without matching JSON-RPC response");
    }
    if (!isObject(envelope) || !isObject(envelope.result)) {
      throw new SagadError(`invalid JSON-RPC response from gateway: ${text}`);
    }
    return envelope.result;
  }
}
