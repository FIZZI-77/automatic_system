import { api, loadSession } from "@/shared/api";
import { config } from "@/shared/config";

export function connectNotifications(
  token: string,
  callbacks: {
    message: (event: MessageEvent) => void;
    opened?: (signal: AbortSignal) => Promise<void>;
    disconnected?: () => void;
  },
) {
  let socket: WebSocket;
  let retry: ReturnType<typeof setTimeout>;
  let request: AbortController | undefined;
  let delay = 1000;
  let stopped = false;

  function connect() {
    const accessToken = loadSession()?.accessToken || token;
    const url = new URL(config.wsUrl, window.location.href);
    url.searchParams.set("access_token", accessToken);
    socket = new WebSocket(url);
    socket.onmessage = callbacks.message;
    socket.onopen = () => {
      delay = 1000;
      request = new AbortController();
      void callbacks.opened?.(request.signal).catch(() => undefined);
    };
    socket.onclose = () => {
      if (stopped) return;
      request?.abort();
      callbacks.disconnected?.();
      retry = setTimeout(() => {
        request = new AbortController();
        const signal = request.signal;
        void api(config.endpoints.me, undefined, "GET", token, { signal })
          .catch(() => undefined)
          .finally(() => {
            if (!stopped && loadSession()) connect();
          });
      }, delay);
      delay = Math.min(delay * 2, 30000);
    };
  }

  connect();
  return () => {
    stopped = true;
    clearTimeout(retry);
    request?.abort();
    socket.onmessage = null;
    socket.onopen = null;
    socket.close();
  };
}
