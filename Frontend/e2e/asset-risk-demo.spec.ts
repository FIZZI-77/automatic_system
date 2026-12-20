import { expect, test } from "@playwright/test";

test("паспорт объекта показывает балл для очерёдности осмотров", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Открыть демо" }).click();
  await page.locator(".demo-bar").getByRole("button", { name: "Администратор" }).click();
  await page.locator("aside nav").getByText("Инфраструктура", { exact: true }).click();
  await page.getByRole("button", { name: /Опора освещения №124/ }).click();
  await page.getByRole("button", { name: "Оценка риска", exact: true }).click();

  const card = page.locator(".asset-prediction");
  await expect(card).toContainText("28,4 из 100");
  await expect(card).toContainText("За последние 90 дней");
  await expect(card).toContainText("Плановый осмотр просрочен");
  await expect(card).not.toContainText("%");
});
