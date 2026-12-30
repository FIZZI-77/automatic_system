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
  let socket: WebSocket | undefined;
  let retry: ReturnType<typeof setTimeout> | undefined;
  let request: AbortController | undefined;
  let delay = 1000;
  let stopped = false;

  function reconnect() {
    if (stopped) return;
    request?.abort();
    callbacks.disconnected?.();
    if (!loadSession()) return;

    retry = setTimeout(() => void connect(), delay);
    delay = Math.min(delay * 2, 30000);
  }

  async function connect() {
    request = new AbortController();
    const { signal } = request;

    try {
      // Каждый handshake, включая повторное подключение, получает новый билет.
      const { ticket } = await api<{ ticket: string }>(
        config.endpoints.notificationStreamTicket, undefined, "POST", token, { signal },
      );

      if (signal.aborted || stopped) return;
      if (!/^[A-Za-z0-9_-]{43}$/.test(ticket)) throw new Error("Invalid stream ticket");

      const url = new URL(config.wsUrl, window.location.href);
      if (url.search || url.hash) throw new Error("Invalid stream URL");

      socket = new WebSocket(url, ["acs.notifications.v1", `ticket.${ticket}`]);
      socket.onmessage = callbacks.message;
      socket.onopen = () => {
        delay = 1000;
        void callbacks.opened?.(signal).catch(() => undefined);
      };
      socket.onclose = reconnect;
    } catch {
      if (!signal.aborted) reconnect();
    }
  }

  void connect();
  return () => {
    stopped = true;
    clearTimeout(retry);
    request?.abort();

    if (socket) {
      socket.onclose = null;
      socket.onmessage = null;
      socket.onopen = null;
      socket.close();
    }
  };
}
