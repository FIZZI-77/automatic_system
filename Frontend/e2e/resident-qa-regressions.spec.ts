import { expect, test } from "@playwright/test";
import type { Ticket } from "@/entities/ticket";

const userID = "40000000-0000-4000-8000-000000000001";

test.beforeEach(async ({ page }) => {
  await page.addInitScript((id) => {
    sessionStorage.setItem("city-services-session", JSON.stringify({
      accessToken: "resident-browser-test-token",
      expiresAt: Date.now() + 60_000,
      user: { user_id: id, email: "resident-browser@city.local", roles: ["user"] },
    }));
  }, userID);
  await page.routeWebSocket(/\/notifications\/ws(?:\?|$)/, () => undefined);
  await page.route(/\/(?:auth|brigades|departments|notifications|tickets|user-profiles)\//, async (route) => {
    await route.fulfill({ json: { tickets: [], departments: [], notifications: [] } });
  });
});

test("существующая отмена подтверждается после таймаута", async ({ page }) => {
  const ticket: Ticket = {
    id: "30000000-0000-4000-8000-000000000001",
    user_id: userID,
    department_id: "10000000-0000-4000-8000-000000000001",
    category_id: "20000000-0000-4000-8000-000000000001",
    title: "Тест отмены заявки",
    description: "Браузерная проверка",
    address: "Москва",
    latitude: 55.76,
    longitude: 37.61,
    status: "NEW",
    priority: "LOW",
    created_at: 1796540800,
    updated_at: 1796540800,
  };
  await page.route((url) => url.pathname === "/tickets/list", (route) => route.fulfill({ json: { tickets: [ticket] } }));
  await page.route((url) => url.pathname === "/tickets/get", (route) => route.fulfill({ json: { ticket } }));
  let cancellations = 0;
  await page.route("**/tickets/cancel", async (route) => {
    cancellations++;
    expect(route.request().headers()["x-idempotency-key"]).toBeTruthy();
    ticket.status = "CANCELED";
    await route.fulfill({ status: 504, json: { code: "UPSTREAM_TIMEOUT" } });
  });

  await page.goto("/");
  await page.getByRole("button", { name: "Мои заявки" }).click();
  await page.getByText(ticket.title, { exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Причина отмены").fill("Проблема уже устранена");
  await dialog.getByRole("button", { name: "Отменить заявку" }).click();
  await expect(page.getByText("Заявка отменена", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Отменить заявку" })).toHaveCount(0);
  expect(cancellations).toBe(1);
});

test("изменённое ФИО сохраняется и загружается при повторном входе в профиль", async ({ page }) => {
  const profile = {
    id: "20000000-0000-4000-8000-000000000001",
    user_id: userID,
    full_name: "Тестовый житель",
    preferred_contact_method: "EMAIL",
  };
  let reads = 0;
  await page.route("**/user-profiles/me", async (route) => {
    reads++;
    await route.fulfill({ json: { user_profile: profile } });
  });
  await page.route("**/user-profiles/update", async (route) => {
    const body = route.request().postDataJSON();
    expect(body.preferred_contact_method).toBe("email");
    profile.full_name = body.full_name;
    await route.fulfill({ json: { user_profile: profile } });
  });

  await page.goto("/");
  await page.getByRole("button", { name: "Профиль", exact: true }).click();
  await page.getByLabel("ФИО").fill("Обновлённое имя");
  await page.getByRole("button", { name: "Сохранить изменения" }).click();
  await expect(page.getByText("Профиль сохранён")).toBeVisible();
  await page.getByRole("button", { name: "Мои заявки" }).click();
  await page.getByRole("button", { name: "Профиль", exact: true }).click();
  await expect(page.getByLabel("ФИО")).toHaveValue("Обновлённое имя");
  expect(reads).toBeGreaterThanOrEqual(2);
});
