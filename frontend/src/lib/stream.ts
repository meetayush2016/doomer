import type { StreamEvent } from "./types";

export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000";

/** POST a scan and yield server-sent events as they arrive. */
export async function* streamScan(url: string, ai: boolean, signal: AbortSignal): AsyncGenerator<StreamEvent> {
  const res = await fetch(`${API_URL}/api/scan/stream`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url, ai }),
    signal,
  });
  if (!res.ok || !res.body) {
    let detail = `Scanner returned ${res.status}`;
    try {
      const body = await res.json();
      if (typeof body?.detail === "string") detail = body.detail;
    } catch {
      /* keep default */
    }
    yield { event: "error", data: { kind: "http", detail } };
    return;
  }

  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += value;
    let sep: number;
    while ((sep = buffer.indexOf("\n\n")) !== -1) {
      const raw = buffer.slice(0, sep);
      buffer = buffer.slice(sep + 2);
      let event = "message";
      const data: string[] = [];
      for (const line of raw.split("\n")) {
        if (line.startsWith("event:")) event = line.slice(6).trim();
        else if (line.startsWith("data:")) data.push(line.slice(5).trimStart());
      }
      if (data.length) yield { event, data: JSON.parse(data.join("\n")) } as StreamEvent;
    }
  }
}
