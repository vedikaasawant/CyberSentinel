import { getStoredToken } from "./api";

export interface SseEventMessage {
  id: string;
  event: string;
  data: Record<string, unknown>;
}

export function subscribeSseStream(
  onEvent: (msg: SseEventMessage) => void,
  onStatus?: (connected: boolean) => void,
): () => void {
  const controller = new AbortController();
  let stopped = false;

  async function connectLoop() {
    let lastEventId = "";
    while (!stopped) {
      const token = getStoredToken();
      if (!token) {
        onStatus?.(false);
        await new Promise((r) => setTimeout(r, 1500));
        continue;
      }
      try {
        const headers: Record<string, string> = { "X-CS-Token": token };
        if (lastEventId) {
          headers["Last-Event-ID"] = lastEventId;
        }
        const res = await fetch("/api/v1/stream", {
          headers,
          signal: controller.signal,
        });
        if (!res.ok || !res.body) {
          onStatus?.(false);
          await new Promise((r) => setTimeout(r, 2500));
          continue;
        }
        const ctype = res.headers.get("content-type") || "";
        if (ctype.includes("application/json")) {
          onStatus?.(false);
          await new Promise((r) => setTimeout(r, 2500));
          continue;
        }
        onStatus?.(true);
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (!stopped) {
          const { done, value } = await reader.read();
          if (done) {
            break;
          }
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split("\n\n");
          buffer = frames.pop() || "";
          for (const frame of frames) {
            const lines = frame.split("\n");
            let id = "";
            let event = "message";
            const dataLines: string[] = [];
            for (const line of lines) {
              if (!line || line.startsWith(":")) continue;
              if (line.startsWith("id:")) id = line.slice(3).trim();
              else if (line.startsWith("event:")) event = line.slice(6).trim();
              else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
            }
            if (id) lastEventId = id;
            if (dataLines.length > 0) {
              try {
                const parsed = JSON.parse(dataLines.join("\n")) as Record<string, unknown>;
                onEvent({ id, event, data: parsed });
              } catch {
                // ignore malformed frame
              }
            }
          }
        }
        onStatus?.(false);
        if (!stopped) {
          await new Promise((r) => setTimeout(r, 2500));
        }
      } catch {
        if (!stopped) {
          onStatus?.(false);
          await new Promise((r) => setTimeout(r, 3000));
        }
      }
    }
  }

  void connectLoop();
  return () => {
    stopped = true;
    controller.abort();
  };
}
