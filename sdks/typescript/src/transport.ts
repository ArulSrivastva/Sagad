import type { IncomingMessage } from "node:http";
import { request } from "node:https";
import { text } from "node:stream/consumers";

export interface HttpAnswer {
  status: number;
  body: string;
}

/**
 * Sends one POST and reads the whole answer. It rejects if the answer does not arrive completely.
 * Redirects are never followed, because the token must not reach another host.
 */
export async function post(
  url: URL,
  headers: Record<string, string>,
  body: string,
  signal: AbortSignal,
  ca?: string,
): Promise<HttpAnswer> {
  // fetch has no option for a CA, node:https has one and does not follow redirects either.
  if (ca !== undefined && url.protocol === "https:") {
    const res = await new Promise<IncomingMessage>((resolve, reject) => {
      request(url, { method: "POST", headers, ca, signal }, resolve).on("error", reject).end(body);
    });
    return { status: res.statusCode ?? 0, body: await text(res) };
  }
  try {
    const res = await fetch(url, { method: "POST", headers, body, signal, redirect: "manual" });
    return { status: res.status, body: await res.text() };
  } catch (error) {
    // "fetch failed" says nothing, its cause is the error node:https would give.
    throw error instanceof TypeError && error.cause !== undefined ? error.cause : error;
  }
}
