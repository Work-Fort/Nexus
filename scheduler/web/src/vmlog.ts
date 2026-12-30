// Reads the SSE stream of GET /v1/vms/{id}/logs?follow=true: "log" events, each a VmLogEvent in
// ProtoJSON with its offset as the event id, and one "end" event with the reason the stream ended.

export interface LogEvent {
  offset: number;
  line: string;
  partial: boolean;
  stream: "stdout" | "stderr" | null;
  time?: string;
}

export interface LogHandlers {
  log: (ev: LogEvent) => void;
  end: (reason: string) => void;
}

function streamOf(v: unknown): "stdout" | "stderr" | null {
  if (typeof v !== "string" || v === "") return null;
  return /err/i.test(v) ? "stderr" : "stdout";
}

// parseLogEvent turns the data of one "log" event into a LogEvent, or null if it is not one.
// Both the proto and the JSON field names are accepted.
export function parseLogEvent(data: string, id: string): LogEvent | null {
  let raw: any;
  try {
    raw = JSON.parse(data);
  } catch {
    return null;
  }
  if (!raw || typeof raw !== "object") return null;
  const offset = Number(raw.offset ?? id);
  if (!Number.isFinite(offset)) return null;
  return {
    offset,
    line: typeof raw.line === "string" ? raw.line : "",
    partial: raw.partial === true,
    stream: streamOf(raw.stream),
    time: typeof raw.time === "string" ? raw.time : undefined,
  };
}

// SSEParser splits a byte stream into events, following the WHATWG event stream rules.
export class SSEParser {
  private buf = "";
  private data: string[] = [];
  private name = "";
  private id = "";
  private decoder = new TextDecoder();

  constructor(private onEvent: (name: string, data: string, id: string) => void) {}

  push(chunk: Uint8Array) {
    this.buf += this.decoder.decode(chunk, { stream: true });
    let nl: number;
    while ((nl = this.buf.search(/\r\n|\r|\n/)) >= 0) {
      const sep = this.buf.startsWith("\r\n", nl) ? 2 : 1;
      // a lone CR at the end of the buffer may be the first half of CRLF
      if (sep === 1 && this.buf[nl] === "\r" && nl === this.buf.length - 1) break;
      const line = this.buf.slice(0, nl);
      this.buf = this.buf.slice(nl + sep);
      this.line(line);
    }
  }

  private line(line: string) {
    if (line === "") {
      if (this.data.length > 0) this.onEvent(this.name || "message", this.data.join("\n"), this.id);
      this.data = [];
      this.name = "";
      return;
    }
    if (line.startsWith(":")) return;
    const colon = line.indexOf(":");
    const field = colon < 0 ? line : line.slice(0, colon);
    let value = colon < 0 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    switch (field) {
      case "data":
        this.data.push(value);
        break;
      case "event":
        this.name = value;
        break;
      case "id":
        if (!value.includes("\0")) this.id = value;
        break;
    }
  }
}

// readLogEvents reads body until it ends or an "end" event arrives. It throws if the stream breaks.
export async function readLogEvents(body: ReadableStream<Uint8Array>, h: LogHandlers): Promise<void> {
  const reader = body.getReader();
  let done = false;
  const parser = new SSEParser((name, data, id) => {
    if (done) return;
    if (name === "log") {
      const ev = parseLogEvent(data, id);
      if (ev) h.log(ev);
    } else if (name === "end") {
      done = true;
      h.end(data);
    }
  });
  try {
    while (!done) {
      const { value, done: eof } = await reader.read();
      if (eof) break;
      if (value) parser.push(value);
    }
  } finally {
    if (done) void reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}
