import type { IncomingMessage } from "node:http";
import { request } from "node:https";
import { text } from "node:stream/consumers";

import { isSseContentType, SseDecoder } from "./sse.js";

const SSE_FALLBACK_LIMIT = 2048;

export interface HttpAnswer {
  status: number;
  body: string;
  contentType: string;
  sseHandled?: boolean;
}

/**
 * Callback invoked for each decoded SSE `data` payload while streaming.
 * Return `true` to stop reading the stream immediately (for example, once the matching JSON-RPC id arrives).
 */
export type SseEventHandler = (payload: string) => boolean;

/**
 * Reads an SSE response stream incrementally, cancelling/destroying it as soon as `onSseEvent` returns `true`.
 * When `keepFallback` is true (non-2xx responses), keeps up to SSE_FALLBACK_LIMIT chars for error reporting.
 */
async function consumeSseChunks(
  chunks: AsyncIterable<Uint8Array | string>,
  onSseEvent: SseEventHandler,
  keepFallback: boolean,
  stop: () => void | Promise<void>,
): Promise<string> {
  const sse = new SseDecoder();
  const utf8 = new TextDecoder("utf-8");
  let fallback = "";
  let stopped = false;

  const emit = (payloads: string[]): boolean => {
    for (const payload of payloads) {
      if (onSseEvent(payload)) {
        return true;
      }
    }
    return false;
  };

  try {
    for await (const raw of chunks) {
      const chunk = typeof raw === "string" ? raw : utf8.decode(raw, { stream: true });
      if (keepFallback && fallback.length < SSE_FALLBACK_LIMIT) {
        fallback += chunk.slice(0, SSE_FALLBACK_LIMIT - fallback.length);
      }
      if (emit(sse.push(chunk))) {
        stopped = true;
        return fallback;
      }
    }
    const tail = utf8.decode();
    if (tail && keepFallback && fallback.length < SSE_FALLBACK_LIMIT) {
      fallback += tail.slice(0, SSE_FALLBACK_LIMIT - fallback.length);
    }
    if (tail && emit(sse.push(tail))) {
      stopped = true;
      return fallback;
    }
    emit(sse.flush());
    return fallback;
  } finally {
    if (stopped) {
      await stop();
    }
  }
}

async function* readWebStream(body: ReadableStream<Uint8Array>): AsyncIterable<Uint8Array> {
  const reader = body.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        return;
      }
      yield value;
    }
  } finally {
    reader.releaseLock();
  }
}

/**
 * Sends one POST and reads the answer (streaming SSE incrementally when `text/event-stream` is returned).
 * Redirects are never followed, because the token must not reach another host.
 */
export async function post(
  url: URL,
  headers: Record<string, string>,
  body: string,
  signal: AbortSignal,
  ca?: string,
  onSseEvent?: SseEventHandler,
): Promise<HttpAnswer> {
  // fetch has no option for a CA, node:https has one and does not follow redirects either.
  if (ca !== undefined && url.protocol === "https:") {
    const res = await new Promise<IncomingMessage>((resolve, reject) => {
      request(url, { method: "POST", headers, ca, signal }, resolve).on("error", reject).end(body);
    });
    const status = res.statusCode ?? 0;
    const contentType = res.headers["content-type"] ?? "";
    if (onSseEvent && isSseContentType(contentType)) {
      const fallback = await consumeSseChunks(
        res,
        onSseEvent,
        status >= 400,
        () => { res.destroy(); },
      );
      return { status, body: fallback, contentType, sseHandled: true };
    }
    return { status, body: await text(res), contentType };
  }
  try {
    const res = await fetch(url, { method: "POST", headers, body, signal, redirect: "manual" });
    const status = res.status;
    const contentType = res.headers.get("content-type") ?? "";
    if (onSseEvent && isSseContentType(contentType) && res.body !== null) {
      const fallback = await consumeSseChunks(
        readWebStream(res.body),
        onSseEvent,
        status >= 400,
        async () => { await res.body?.cancel().catch(() => {}); },
      );
      return { status, body: fallback, contentType, sseHandled: true };
    }
    return { status, body: await res.text(), contentType };
  } catch (error) {
    // "fetch failed" says nothing, its cause is the error node:https would give.
    throw error instanceof TypeError && error.cause !== undefined ? error.cause : error;
  }
}
