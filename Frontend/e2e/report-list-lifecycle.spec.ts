import { expect, test, type Page } from "@playwright/test";

type Reply = "pending" | "failed" | "error";
type ReportRead = { filter: string; signal?: AbortSignal | null; reply: (as: Reply) => void };

declare global {
  interface Window { pendingReportReads: ReportRead[] }
}

// Управляем моментом ответа, а не таймерами. Макет намеренно может доставить
// ответ даже после abort(): в таком случае UI обязан проигнорировать результат.
test.beforeEach(async ({ page }) => {
  await page.routeWebSocket(/\/notifications\/ws(?:\?|$)/, () => undefined);
  await page.addInitScript(() => {
    sessionStorage.setItem("city-services-session", JSON.stringify({
      accessToken: "report-list-ui-fixture", expiresAt: 0,
      user: { user_id: "report-list-ui", email: "report-ui@example.test", roles: ["admin"] },
    }));
    window.pendingReportReads = [];
    const realFetch = window.fetch.bind(window);
    window.fetch = (input, init) => {
      const url = new URL(input instanceof Request ? input.url : String(input), location.href);
      if (url.pathname === "/reports/list") {
        return new Promise<Response>((resolve, reject) => {
          window.pendingReportReads.push({
            filter: url.searchParams.get("status") || "",
            signal: init?.signal,
            reply(as) {
              if (as === "error") return reject(new Error("STALE_REPORT_LIST_ERROR"));
              resolve(Response.json({ reports: [{
                id: as, name: "fixture-" + as, type: 1, format: 1, status: as === "failed" ? 4 : 1,
              }] }));
            },
          });
        });
      }
      if (new Headers(init?.headers).get("authorization") === "Bearer report-list-ui-fixture") {
        return Promise.resolve(Response.json({ tickets: [], brigades: [], notifications: [], departments: [], categories: [] }));
      }
      return realFetch(input, init);
    };
  });
  await page.goto("/?section=reports");
  await waitForRead(page, "");
});

async function waitForRead(page: Page, filter: string) {
  await expect.poll(() => page.evaluate((status) =>
    window.pendingReportReads.some((read) => read.filter === status && !read.signal?.aborted), filter)).toBe(true);
}

async function reply(page: Page, filter: string, value: Reply) {
  await page.evaluate(async ({ filter, value }) => {
    // StrictMode при разработке может запустить чтение дважды.
    for (const read of window.pendingReportReads.filter((read) => read.filter === filter)) read.reply(value);
    await new Promise<void>((done) => requestAnimationFrame(() => requestAnimationFrame(() => done())));
  }, { filter, value });
}

for (const obsolete of ["pending", "error"] as const) {
  test("новый фильтр сохраняет выдачу после запоздалого ответа: " + obsolete, async ({ page }) => {
    const table = page.locator(".report-table");
    await page.getByRole("combobox", { name: "Статус", exact: true }).selectOption("FAILED");
    await waitForRead(page, "failed");
    await reply(page, "failed", "failed");
    await expect(table).toContainText("fixture-failed");

    await reply(page, "", obsolete);
    await expect(table.locator("article")).toHaveCount(1);
    await expect(table).toContainText("fixture-failed");
    await expect(table).not.toContainText("fixture-pending");
    await expect(page.getByText("STALE_REPORT_LIST_ERROR", { exact: true })).toHaveCount(0);
  });
}

test("уход из отчётов отменяет чтение и не показывает ошибку на следующей странице", async ({ page }) => {
  await page.locator("aside nav").getByText("Заявки", { exact: true }).click();
  await expect(page.locator(".reports-page")).toHaveCount(0);
  expect(await page.evaluate(() => window.pendingReportReads.every((read) => read.signal?.aborted))).toBe(true);
  await reply(page, "", "error");
  await expect(page.getByText("STALE_REPORT_LIST_ERROR", { exact: true })).toHaveCount(0);
});

test("выход из сессии отменяет незавершённое чтение отчётов", async ({ page }) => {
  await page.getByRole("button", { name: "Выйти", exact: true }).click();
  await expect(page.getByRole("button", { name: "Открыть демо" })).toBeVisible();
  expect(await page.evaluate(() => window.pendingReportReads.every((read) => read.signal?.aborted))).toBe(true);
  await reply(page, "", "pending");
  await expect(page.getByText("fixture-pending", { exact: true })).toHaveCount(0);
});
