/** Zero-dependency Server-Sent Events (`text/event-stream`) parser for MCP Streamable HTTP. */

/** Returns true when a Content-Type header designates `text/event-stream` (ignoring parameters and case). */
export function isSseContentType(contentType: string): boolean {
  const mediaType = contentType.split(";", 1)[0]?.trim().toLowerCase() ?? "";
  return mediaType === "text/event-stream";
}

/** Returns true when a plain/untyped body starts with an SSE `event:` or `data:` field line. */
export function looksLikeSseBody(contentType: string, body: string): boolean {
  const mediaType = contentType.split(";", 1)[0]?.trim().toLowerCase() ?? "";
  if (mediaType !== "" && mediaType !== "text/plain") {
    return false;
  }
  const trimmed = body.trimStart();
  return trimmed.startsWith("event:") || trimmed.startsWith("data:");
}

/**
 * Incremental SSE event decoder.
 * Handles arbitrary chunk splits, `\r\n` / `\r` / `\n` line terminators, keepalive comments,
 * multi-line `data:` fields, and ignores `[DONE]` and empty event blocks.
 */
export class SseDecoder {
  #buffer = "";
  #pendingCR = false;
  #dataLines: string[] = [];
  #sawStart = false;

  /** Feeds a decoded UTF-8 text chunk and returns every complete event payload emitted. */
  push(chunk: string): string[] {
    if (chunk.length === 0) {
      return [];
    }
    let input = chunk;
    if (this.#pendingCR) {
      this.#pendingCR = false;
      if (input.startsWith("\n")) {
        input = input.slice(1);
      }
      if (input.length === 0) {
        return [];
      }
    }
    if (!this.#sawStart) {
      this.#sawStart = true;
      if (input.startsWith("\uFEFF")) {
        input = input.slice(1);
      }
    }

    const events: string[] = [];
    const combined = this.#buffer + input;
    this.#buffer = "";
    let start = 0;

    for (let i = 0; i < combined.length; i += 1) {
      const ch = combined.charCodeAt(i);
      if (ch !== 10 && ch !== 13) {
        continue;
      }
      const line = combined.slice(start, i);
      const emitted = this.#handleLine(line);
      if (emitted !== undefined) {
        events.push(emitted);
      }
      if (ch === 13) {
        if (i + 1 === combined.length) {
          this.#pendingCR = true;
          start = i + 1;
          break;
        }
        if (combined.charCodeAt(i + 1) === 10) {
          i += 1;
        }
      }
      start = i + 1;
    }

    if (start < combined.length) {
      this.#buffer = combined.slice(start);
    }
    return events;
  }

  /** Flushes any trailing unterminated line and event block at end of stream. */
  flush(): string[] {
    const events: string[] = [];
    this.#pendingCR = false;
    if (this.#buffer.length > 0) {
      const line = this.#buffer;
      this.#buffer = "";
      const emitted = this.#handleLine(line);
      if (emitted !== undefined) {
        events.push(emitted);
      }
    }
    const tail = this.#flushEvent();
    if (tail !== undefined) {
      events.push(tail);
    }
    return events;
  }

  #handleLine(line: string): string | undefined {
    if (line === "") {
      return this.#flushEvent();
    }
    if (line.startsWith(":")) {
      return undefined;
    }
    if (line.startsWith("data:")) {
      const val = line.slice(5);
      this.#dataLines.push(val.startsWith(" ") ? val.slice(1) : val);
    }
    return undefined;
  }

  #flushEvent(): string | undefined {
    if (this.#dataLines.length === 0) {
      return undefined;
    }
    const payload = this.#dataLines.join("\n").trim();
    this.#dataLines.length = 0;
    if (payload === "" || payload === "[DONE]") {
      return undefined;
    }
    return payload;
  }
}
