import { gatewayRequest } from "./support/gateway-request";
import { expect, test } from "@playwright/test";
import { apiLogin, bearer, loginThroughUi } from "./support/auth";
import { gatewayUrl } from "./support/environment";

async function selectTestAddress(page: import("@playwright/test").Page) {
  await page.route("**/api/geocode**", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        suggestions: [
          {
            id: "e2e-address",
            address: "Москва, Тверская улица, 1",
            latitude: 55.757393,
            longitude: 37.613218,
          },
        ],
      }),
    });
  });

  await page.getByLabel("Адрес").fill("Москва, Тверская улица, 1");
  await page.getByRole("button", { name: "Москва, Тверская улица, 1" }).click();
}

test.describe("Заявки и пользовательские функции", () => {
  test("диспетчер видит составной инцидент и управляет своей частью", async ({
    page,
    request,
  }) => {
    const adminToken = await apiLogin(request, "admin");
    const dispatcherToken = await apiLogin(request, "dispatcher");
    const dispatcherMe = await request.get(`${gatewayUrl}/auth/me`, {
      headers: bearer(dispatcherToken),
    });
    const dispatcherUser = (await dispatcherMe.json()) as { user_id: string };
    const workingDepartmentResponse = await gatewayRequest(request, "/profile-checks/resolve-working-department", {
        headers: bearer(dispatcherToken),
        data: { user_id: dispatcherUser.user_id },
      },
    );
    await expect(workingDepartmentResponse).toBeOK();
    const workingDepartment = (await workingDepartmentResponse.json()) as {
      department_id: string;
      can_operate: boolean;
    };
    expect(workingDepartment.can_operate).toBeTruthy();

    const departmentsResponse = await gatewayRequest(request, "/departments/list", {
        headers: bearer(adminToken),
        data: { limit: 100, offset: 0 },
      },
    );
    await expect(departmentsResponse).toBeOK();
    const departments = (await departmentsResponse.json()) as {
      departments: Array<{ id: string }>;
    };
    const foreignDepartment = departments.departments.find(
      (item) => item.id !== workingDepartment.department_id,
    );
    expect(foreignDepartment).toBeTruthy();

    const categoriesResponse = await gatewayRequest(request, "/ticket-categories/list", {
        headers: bearer(adminToken),
        data: { limit: 100, offset: 0 },
      },
    );
    await expect(categoriesResponse).toBeOK();
    const categories = (await categoriesResponse.json()) as {
      categories: Array<{ id: string; is_active: boolean }>;
    };
    const category = categories.categories.find((item) => item.is_active);
    expect(category).toBeTruthy();

    const suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    const foreignRequestResponse = await request.post(
      `${gatewayUrl}/tickets/requests/create`,
      {
        headers: bearer(adminToken),
        data: {
          department_id: foreignDepartment!.id,
          category_id: category!.id,
          title: `UI составной инцидент A ${suffix}`,
          description: "Часть другого департамента",
          priority: "HIGH",
          address: "Москва, Тверская улица, 10",
          latitude: 55.757393,
          longitude: 37.613218,
        },
      },
    );
    expect(foreignRequestResponse.status()).toBe(201);
    const foreignRequest = (await foreignRequestResponse.json()) as {
      incident: { id: string };
    };

    const ownTitle = `UI составной инцидент B ${suffix}`;
    const ownRequestResponse = await request.post(
      `${gatewayUrl}/tickets/requests/create`,
      {
        headers: bearer(dispatcherToken),
        data: {
          department_id: workingDepartment.department_id,
          category_id: category!.id,
          title: ownTitle,
          description: "Часть департамента диспетчера",
          priority: "HIGH",
          address: "Москва, Петровка, 12",
          latitude: 55.761393,
          longitude: 37.617218,
        },
      },
    );
    expect(ownRequestResponse.status()).toBe(201);
    const ownRequest = (await ownRequestResponse.json()) as {
      request: { id: string };
    };

    const attachResponse = await request.post(
      `${gatewayUrl}/tickets/requests/attach`,
      {
        headers: bearer(dispatcherToken),
        data: {
          incident_id: foreignRequest.incident.id,
          request_id: ownRequest.request.id,
          reason: "UI E2E: общий городской инцидент",
        },
      },
    );
    await expect(attachResponse).toBeOK();

    const compositionResponse = await gatewayRequest(request, "/tickets/requests/list", {
        headers: bearer(dispatcherToken),
        data: {
          incident_id: foreignRequest.incident.id,
          limit: 100,
          offset: 0,
        },
      },
    );
    await expect(compositionResponse).toBeOK();
    const composition = (await compositionResponse.json()) as {
      total: number;
      completed: number;
      department_count: number;
      is_composite: boolean;
    };
    expect(composition.total).toBeGreaterThanOrEqual(2);
    expect(composition.department_count).toBeGreaterThanOrEqual(2);
    expect(composition.is_composite).toBeTruthy();

    await loginThroughUi(page, "dispatcher");
    await page
      .locator("aside nav")
      .getByText("Инциденты", { exact: true })
      .click();
    await page
      .getByRole("searchbox", { name: "Поиск", exact: true })
      .fill(ownTitle);
    await page.getByText(ownTitle, { exact: true }).click();

    const dialog = page.getByRole("dialog");
    await expect(
      dialog.getByText("Составной междепартаментный инцидент", { exact: true }),
    ).toBeVisible();
    await expect(
      dialog.getByRole("heading", {
        name: `Выполнено ${composition.completed} из ${composition.total}`,
      }),
    ).toBeVisible();
    await expect(
      dialog.getByText(`${composition.department_count} деп.`, { exact: true }),
    ).toBeVisible();

    await dialog
      .getByLabel("Причина исключения")
      .fill("UI E2E: проверяем исключение части");
    const detachResponse = page.waitForResponse(
      (response) =>
        response.url().endsWith("/tickets/requests/detach") &&
        response.request().method() === "POST",
    );
    await dialog
      .getByRole("button", { name: "Исключить из инцидента" })
      .click();
    expect((await detachResponse).status()).toBe(200);

    await dialog
      .getByLabel("ID целевого инцидента")
      .fill(foreignRequest.incident.id);
    await dialog
      .getByLabel("Причина изменения")
      .fill("UI E2E: возвращаем часть в состав");
    const reattachResponse = page.waitForResponse(
      (response) =>
        response.url().endsWith("/tickets/requests/attach") &&
        response.request().method() === "POST",
    );
    await dialog.getByRole("button", { name: "Добавить в инцидент" }).click();
    expect((await reattachResponse).status()).toBe(200);
    await expect(
      dialog.getByText("Составной междепартаментный инцидент", { exact: true }),
    ).toBeVisible();
    await expect(
      dialog.getByRole("heading", {
        name: `Выполнено ${composition.completed} из ${composition.total}`,
      }),
    ).toBeVisible();
  });

  test("житель создаёт заявку и находит её фильтром", async ({ page }) => {
    await loginThroughUi(page, "user");
    await page
      .locator("aside nav")
      .getByText("Сообщить", { exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Сообщить о проблеме" }),
    ).toBeVisible();
    await expect(
      page.getByLabel("Департамент").locator("option"),
    ).not.toHaveCount(0);
    await expect(
      page.getByLabel("Категория").locator("option"),
    ).not.toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Создать заявку" }),
    ).toBeEnabled();
    const title = `E2E: повреждение покрытия ${Date.now()}`;
    await page.getByLabel("Заголовок").fill(title);
    await page
      .getByLabel("Описание")
      .fill("Проверка полного сценария создания обращения через браузер.");
    await selectTestAddress(page);
    await page.getByLabel("Приоритет").selectOption("HIGH");
    const createResponse = page.waitForResponse(
      (response) =>
        response.url().endsWith("/tickets/requests/create") &&
        response.request().method() === "POST",
    );
    await page.getByRole("button", { name: "Создать заявку" }).click();
    expect((await createResponse).status()).toBe(201);
    await page
      .locator("aside nav")
      .getByText("Мои заявки", { exact: true })
      .click();
    await page
      .getByRole("searchbox", { name: "Поиск", exact: true })
      .fill(title);
    await expect(page.getByText(title, { exact: true })).toBeVisible();
  });

  test("форма сохраняет данные и показывает понятную ошибку при недоступном Ticket Service", async ({
    page,
  }) => {
    await page.route("**/tickets/requests/create", async (route) => {
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        headers: { "access-control-allow-origin": "*" },
        body: JSON.stringify({
          code: "SERVICE_UNAVAILABLE",
          error: "Сервис временно недоступен",
        }),
      });
    });
    await loginThroughUi(page, "user");
    await page
      .locator("aside nav")
      .getByText("Сообщить", { exact: true })
      .click();

    const title = `E2E: недоступный Ticket Service ${Date.now()}`;
    await page.getByLabel("Заголовок").fill(title);
    await page
      .getByLabel("Описание")
      .fill("Проверка отображения отказа без потери формы.");
    await selectTestAddress(page);
    await page.getByRole("button", { name: "Создать заявку" }).click();

    await expect(page.getByRole("status")).toContainText(
      "Сохранение заявки ещё не подтверждено",
    );
    await expect(page.getByLabel("Заголовок")).toHaveValue(title);
    await expect(
      page.getByRole("button", { name: "Создать заявку" }),
    ).toBeEnabled();
  });

  test("повтор после тайм-аута сохраняет ключ отправки и открывает одну заявку", async ({ page }) => {
    const keys: (string | undefined)[] = [];
    await page.route("**/tickets/requests/create", async (route) => {
      keys.push(route.request().headers()["x-idempotency-key"]);
      if (keys.length > 1) {
        await route.continue();
        return;
      }
      await route.fulfill({
        status: 504,
        json: { code: "UPSTREAM_TIMEOUT" },
      });
    });
    await loginThroughUi(page, "user");
    await page.locator("aside nav").getByText("Сообщить", { exact: true }).click();
    const title = `E2E повтор заявки ${Date.now()}`;
    await page.getByLabel("Заголовок").fill(title);
    await page.getByLabel("Описание").fill("Проверяем повтор сохранения после тайм-аута.");
    await selectTestAddress(page);
    const submit = page.getByRole("button", { name: "Создать заявку" });
    await submit.click();
    await expect(page.getByRole("status")).toContainText("Сохранение заявки ещё не подтверждено");
    await expect(page.getByLabel("Заголовок")).toHaveValue(title);
    await submit.click();
    await expect(page.getByRole("status")).toContainText(title);
    expect(keys[0]).toBeTruthy();
    expect(keys).toEqual([keys[0], keys[0]]);
    await page.locator("aside nav").getByText("Мои заявки", { exact: true }).click();
    await page.getByRole("searchbox", { name: "Поиск" }).fill(title);
    await expect(page.getByText(title, { exact: true })).toHaveCount(1);
  });

  test("фильтры заявок и карточка работают в демо", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");
    await page.getByRole("button", { name: "Открыть демо" }).click();
    await page
      .locator("aside nav")
      .getByText("Инциденты", { exact: true })
      .click();
    await page
      .locator(".ticket-filters label")
      .filter({ hasText: /^Статус/ })
      .locator("select")
      .selectOption("NEW");
    await expect(
      page.getByText("Повреждён дорожный знак", { exact: true }),
    ).toBeVisible();
    await page.getByText("Повреждён дорожный знак", { exact: true }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByText(/Заявка inc-1031/i)).toBeVisible();
    await expect(dialog.getByText("Ожидает назначения")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
  });

  test("выбор объекта бригадой находится внутри карточки заявки", async ({
    page,
  }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");
    await page.getByRole("button", { name: "Открыть демо" }).click();
    await page.getByRole("button", { name: "Работник", exact: true }).click();
    await page
      .locator("aside nav")
      .getByText("Задания", { exact: true })
      .click();
    await page.getByRole("button", { name: /Повреждение водопровода/ }).click();

    const dialog = page.getByRole("dialog", { name: /Заявка/ });
    await expect(
      dialog.getByRole("heading", { name: "Объект работ" }),
    ).toBeVisible();
    await expect(
      dialog.getByRole("group", { name: "Способ выбора объекта" }),
    ).toBeVisible();
    await expect(
      page.locator(".ticket-workspace > .ticket-asset-linker"),
    ).toHaveCount(0);
  });

  test("карта показывает назначенный маршрут без перекрывающей панели слоёв", async ({
    page,
  }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");
    await page.getByRole("button", { name: "Открыть демо" }).click();

    await expect(page.locator(".layers-window")).toHaveCount(0);
    await expect(page.locator(".assigned-route")).toBeVisible();
    await expect(page.locator(".map-legend")).toContainText(
      "Назначенный маршрут",
    );
  });

  test("карта сохраняет последнюю позицию машины после окончания онлайн-интервала", async ({
    page,
  }) => {
    await page.clock.install({ time: new Date("2026-09-16T09:00:00Z") });
    await page.goto("/");
    await page.waitForLoadState("networkidle");
    await page.getByRole("button", { name: "Открыть демо" }).click();
    await expect(page.locator(".leaflet-vehicle")).not.toHaveCount(0);

    await page.clock.fastForward("03:00");
    await page.getByRole("button", { name: "Работник", exact: true }).click();
    await page.getByRole("button", { name: "Диспетчер", exact: true }).click();

    await expect(page.locator(".leaflet-vehicle.stale")).not.toHaveCount(0);
    await expect(
      page.getByText("Последняя позиция", { exact: true }).first(),
    ).toBeVisible();
    const vehicleNames = await page
      .locator(".vehicle-feed-row small")
      .allTextContents();
    expect(new Set(vehicleNames).size).toBe(vehicleNames.length);
  });

  test("профиль открывает отдельное окно смены пароля с подтверждением", async ({
    page,
  }) => {
    await loginThroughUi(page, "worker");
    await page.getByRole("button", { name: "Открыть профиль" }).click();
    await page.getByRole("button", { name: "Изменить пароль" }).click();
    const dialog = page.getByRole("dialog", { name: "Изменить пароль" });
    await expect(dialog.getByLabel("Текущий пароль")).toBeVisible();
    await expect(
      dialog.getByLabel("Новый пароль", { exact: true }),
    ).toBeVisible();
    await expect(dialog.getByLabel("Повторите новый пароль")).toBeVisible();
    await dialog.getByRole("button", { name: "Отмена" }).click();
    await expect(dialog).toBeHidden();
  });

  test("профиль жителя не запрашивает отсутствующий рабочий профиль", async ({
    page,
  }) => {
    const workProfileRequests: string[] = [];
    page.on("request", (request) => {
      if (request.url().includes("/work-profiles/get-by-user")) {
        workProfileRequests.push(request.url());
      }
    });

    await loginThroughUi(page, "user");
    await page.getByRole("button", { name: "Открыть профиль" }).click();
    await expect(
      page.getByRole("heading", { name: "Профиль", exact: true, level: 2 }),
    ).toBeVisible();
    await expect(page.getByLabel("ФИО")).toBeVisible();
    expect(workProfileRequests).toEqual([]);
  });

  test("карточка инфраструктуры закрывается по карте, а отсутствие паспорта не считается ошибкой", async ({
    page,
  }) => {
    await page.route("**/api/moscow-infrastructure", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          features: [
            {
              id: "test-infrastructure-1",
              latitude: 55.764833,
              longitude: 37.609087,
              category: "roads",
              name: "Тестовый объект инфраструктуры",
              kind: "station",
            },
          ],
        }),
      });
    });
    await page.route("http://localhost:8081/**", async (route) => {
      if (new URL(route.request().url()).pathname === "/assets/nearby") {
        await route.fulfill({
          status: 404,
          contentType: "application/json",
          headers: { "access-control-allow-origin": "*" },
          body: JSON.stringify({ code: "NOT_FOUND" }),
        });
        return;
      }

      const response = await route.fetch();
      await route.fulfill({
        response,
        headers: {
          ...response.headers(),
          "access-control-allow-origin": "*",
        },
      });
    });
    await loginThroughUi(page, "admin");

    const marker = page.locator(".infra-marker").first();
    await expect(marker).toBeVisible();
    await marker.click();

    const card = page.getByLabel("Карточка объекта инфраструктуры");
    await expect(card).toBeVisible();
    await expect(
      card.getByText("Паспорт для этого объекта ещё не создан."),
    ).toBeVisible();
    await expect(card.getByText("Запрошенные данные не найдены")).toHaveCount(
      0,
    );

    await page.locator(".map-root").click({ position: { x: 500, y: 350 } });
    await expect(card).toBeHidden();
  });
});
