import { expect, test, type Page, type Route } from "@playwright/test";

const activeTicket = "активная-заявка";
const cancelledTicket = "отменённая-заявка";
const headers = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, OPTIONS",
  "access-control-allow-headers": "authorization, content-type, x-idempotency-key",
};

function sla(ticketId: string, status: string) {
  return {
    id: `sla-${ticketId}`,
    ticket_id: ticketId,
    priority: "HIGH",
    status,
    response_breached: false,
    resolution_breached: false,
    response_warning_sent: false,
    resolution_warning_sent: false,
  };
}

function gate() {
  let open!: () => void;
  const wait = new Promise<void>((resolve) => { open = resolve; });
  return { wait, open };
}

async function openPage(page: Page, list: (route: Route, status: string) => Promise<void>) {
  await page.addInitScript(() => {
    sessionStorage.setItem("city-services-session", JSON.stringify({
      accessToken: "sla-browser-fixture",
      refreshToken: "",
      expiresAt: 0,
      user: { user_id: "40000000-0000-4000-8000-000000000001", roles: ["admin"] },
    }));
  });
  await page.routeWebSocket(/\/notifications\/ws(?:\?|$)/, () => {});
  await page.route((url) => /^\/(?:api|sla|tickets|brigades|brigade-zones|locations|analytics|notifications)\//.test(url.pathname), async (route) => {
    if (route.request().method() === "OPTIONS") {
      await route.fulfill({ status: 204, headers });
      return;
    }
    const url = new URL(route.request().url());
    if (url.pathname === "/sla/tickets/list") {
      await list(route, url.searchParams.get("status") || "");
      return;
    }
    await route.fulfill({ headers, json: {
      tickets: [], brigades: [], zones: [], locations: {}, notifications: [], features: [],
    } });
  });
  await page.goto("/");
  await page.locator("aside nav").getByText("SLA", { exact: true }).click();
  return page.locator(".sla-page");
}

test("ошибка нового фильтра SLA не подменяется старыми строками, счётчиками или пустой выдачей", async ({ page }) => {
  const started = gate();
  const release = gate();
  let cancelledCalls = 0;
  const screen = await openPage(page, async (route, status) => {
    if (status === "CANCELLED" && ++cancelledCalls === 1) {
      started.open();
      await release.wait;
      await route.fulfill({ status: 503, headers, json: {} });
      return;
    }
    const slas = status === "ACTIVE" ? [sla(activeTicket, status)]
      : status === "CANCELLED" && cancelledCalls > 2 ? [sla(cancelledTicket, status)] : [];
    await route.fulfill({ headers, json: { slas } });
  });
  const filter = screen.getByRole("combobox", { name: "Статус", exact: true });
  const summary = screen.locator(".sla-summary");
  const empty = screen.getByText("По выбранным условиям записей SLA нет.");
  await filter.selectOption("ACTIVE");
  await expect(screen.getByText(activeTicket, { exact: true })).toBeVisible();
  await expect(summary.locator("article").filter({ hasText: "Активные SLA" }).locator("b")).toHaveText("1");
  try {
    await filter.selectOption("CANCELLED");
    await started.wait;
    await expect(screen.getByRole("status")).toHaveText("Загружаем список SLA…");
    await expect(screen.getByText(activeTicket, { exact: true })).toHaveCount(0);
    await expect(summary).toHaveCount(0);
    await expect(empty).toHaveCount(0);
  } finally {
    release.open();
  }
  await expect(screen.getByRole("alert")).toContainText("Не удалось загрузить список SLA");
  await expect(screen.getByText(activeTicket, { exact: true })).toHaveCount(0);
  await expect(summary).toHaveCount(0);
  await expect(empty).toHaveCount(0);
  await screen.getByRole("button", { name: "Повторить загрузку" }).click();
  await expect(empty).toBeVisible();
  await expect(summary).toContainText("Всего в выборке: 0");
  await expect(screen.getByRole("alert")).toHaveCount(0);
  await screen.getByRole("button", { name: "Обновить" }).click();
  await expect(screen.getByText(cancelledTicket, { exact: true })).toBeVisible();
  await expect(summary).toContainText("Всего в выборке: 1");
  await expect(summary.locator("article").filter({ hasText: "Активные SLA" }).locator("b")).toHaveText("0");
});

test("запоздавший ответ ACTIVE не заменяет успешно загруженный CANCELLED", async ({ page }) => {
  // Моделируем транспорт, который уже начал отдавать ответ и не подчиняется отмене.
  await page.addInitScript(() => {
    const fetch = window.fetch.bind(window);
    window.fetch = (input, init) => fetch(input,
      String(input).includes("/sla/tickets/list") ? { ...init, signal: undefined } : init);
  });
  const started = gate();
  const release = gate();
  const screen = await openPage(page, async (route, status) => {
    if (status === "ACTIVE") {
      started.open();
      await release.wait;
    }
    await route.fulfill({ headers, json: { slas: status ? [
      sla(status === "ACTIVE" ? activeTicket : cancelledTicket, status),
    ] : [] } });
  });
  const filter = screen.getByRole("combobox", { name: "Статус", exact: true });
  await filter.selectOption("ACTIVE");
  await started.wait;
  const lateResponse = page.waitForResponse((response) =>
    new URL(response.url()).searchParams.get("status") === "ACTIVE" && response.request().method() === "GET");
  try {
    await filter.selectOption("CANCELLED");
    await expect(screen.getByText(cancelledTicket, { exact: true })).toBeVisible();
  } finally {
    release.open();
  }
  await (await lateResponse).finished();
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(screen.getByText(cancelledTicket, { exact: true })).toBeVisible();
  await expect(screen.getByText(activeTicket, { exact: true })).toHaveCount(0);
});
