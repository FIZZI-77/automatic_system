import { expect, test, type WebSocketRoute } from "@playwright/test";

test("parallel 401 responses share refresh and notifications catch up after disconnect", async ({
  page,
}) => {
  await page.addInitScript(() => {
    sessionStorage.setItem("city-services-session", JSON.stringify({
      accessToken: "expired-browser-test-token",
      refreshToken: "browser-test-refresh-token",
      expiresAt: 0,
      user: {
        user_id: "40000000-0000-4000-8000-000000000001",
        email: "browser-test@city.local",
        roles: ["admin"],
      },
    }));
  });

  const sockets: WebSocketRoute[] = [];
  await page.routeWebSocket(/\/notifications\/ws(?:\?|$)/, (socket) => {
    expect(new URL(socket.url()).search).toBe("");
    sockets.push(socket);
  });

  const first = { id: "first", title: "Уже получено", body: "Первое уведомление", created_at: 1795250000 };
  const missed = { id: "missed", title: "Пропущено при разрыве", body: "Второе уведомление", created_at: 1795250001 };
  const expiredRequests = new Set<string>();
  const retriedRequests = new Set<string>();
  let refreshRequests = 0;
  let notificationReads = 0;
  let disconnected = false;
  const parallelPaths = new Set(["/tickets/list", "/brigades/list", "/analytics/tickets/overview", "/analytics/sla/summary"]);

  await page.route(/\/(?:auth|tickets|brigades|analytics|notifications)\//, async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const headers = {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
      "access-control-allow-headers": "authorization, content-type, x-idempotency-key",
    };
    if (request.method() === "OPTIONS") {
      await route.fulfill({ status: 204, headers });
      return;
    }

    if (path === "/auth/refresh") {
      refreshRequests++;
      expect(request.postDataJSON().refresh_token).toBe("browser-test-refresh-token");
      await expect.poll(() => expiredRequests.size).toBeGreaterThanOrEqual(2);
      await route.fulfill({ headers, json: {
        access_token: "new-browser-test-token",
        refresh_token: "rotated-browser-test-token",
        access_expires_at_unix: 1796540800,
      } });
      return;
    }

    if (parallelPaths.has(path)) {
      if (request.headers().authorization === "Bearer expired-browser-test-token") {
        expiredRequests.add(path);
        await route.fulfill({ status: 401, headers, json: {} });
        return;
      }
      if (request.headers().authorization === "Bearer new-browser-test-token") retriedRequests.add(path);
    }

    if (path === "/notifications/ws-ticket") {
      expect(request.method()).toBe("POST");
      expect(request.headers().authorization).toMatch(/^Bearer /);
      await route.fulfill({ headers, json: { ticket: "A".repeat(43) } });
      return;
    }

    if (path === "/notifications/list") notificationReads++;
    await route.fulfill({ headers, json: {
      tickets: [],
      brigades: [],
      notifications: disconnected ? [missed, first] : [first],
    } });
  });

  await page.goto("/");
  await expect.poll(() => retriedRequests.size).toBeGreaterThanOrEqual(2);
  expect(refreshRequests).toBe(1);
  await expect.poll(async () => page.evaluate(() =>
    JSON.parse(sessionStorage.getItem("city-services-session") || "{}").refreshToken,
  )).toBe("rotated-browser-test-token");

  await page.getByRole("button", { name: "Открыть уведомления" }).click();
  await expect(page.getByText(first.title, { exact: true })).toBeVisible();
  await expect.poll(() => sockets.length).toBeGreaterThanOrEqual(2);
  const before = sockets.length;
  const readsBefore = notificationReads;
  disconnected = true;
  await sockets[before - 1].close({ code: 1012 });

  await expect.poll(() => sockets.length).toBeGreaterThan(before);
  await expect.poll(() => notificationReads).toBeGreaterThan(readsBefore);
  await expect(page.getByText(missed.title, { exact: true })).toHaveCount(1);
  await expect(page.getByText(first.title, { exact: true })).toHaveCount(1);
  expect(refreshRequests).toBe(1);
});
