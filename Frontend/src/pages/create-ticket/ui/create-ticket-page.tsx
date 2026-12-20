"use client";

/* eslint-disable react-hooks/set-state-in-effect */

import { FormEvent, useCallback, useEffect, useRef, useState } from "react";

import { ApiError, api, type Session } from "@/shared/api";
import { config } from "@/shared/config";
import type { Ticket, Category } from "@/entities/ticket";

import { TicketLocationPicker, type TicketLocation } from "@/features/select-ticket-location";

import type { Notice } from "@/shared/ui";
import type { Department } from "@/entities/department";

export function CreateTicketPage({
  session,
  onCreated,
  onNotice,
}: {
  session: Session;
  onCreated: (ticket: Ticket) => void;
  onNotice: Notice;
}) {
  const demo = session.accessToken === "demo";
  const [categories, setCategories] = useState<Category[]>([]),
    [departments, setDepartments] = useState<Department[]>([]),
    [busy, setBusy] = useState(false),
    [catalogsLoading, setCatalogsLoading] = useState(!demo),
    [location, setLocation] = useState<TicketLocation>();
  const submission = useRef<{ signature: string; key: string }>(undefined);
  const selectLocation = useCallback(
    (next: TicketLocation) => setLocation(next),
    [],
  );
  useEffect(() => {
    if (demo) {
      setCategories([{ id: "cat-demo", name: "Городская инфраструктура" }]);
      setDepartments([{ id: "dep-roads", name: "Дорожное хозяйство" }]);
      setCatalogsLoading(false);
      return;
    }
    setCatalogsLoading(true);
    Promise.all([
      api<{ categories: Category[] }>(
        config.endpoints.ticketCategoriesList,
        { limit: 100, offset: 0, only_active: true },
        "GET",
        session.accessToken,
      ),
      api<{ departments: Department[] }>(
        config.endpoints.departmentsList,
        { limit: 100, offset: 0, status: "active" },
        "GET",
        session.accessToken,
      ),
    ])
      .then(([c, d]) => {
        setCategories(c.categories || []);
        setDepartments(d.departments || []);
      })
      .catch((error) =>
        onNotice(
          error instanceof Error
            ? error.message
            : "Не удалось загрузить справочники",
        ),
      )
      .finally(() => setCatalogsLoading(false));
  }, [demo, onNotice, session.accessToken]);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!location) {
      onNotice("Выберите адрес из подсказок или укажите точку на карте");
      return;
    }
    const formElement = event.currentTarget,
      form = new FormData(formElement);
    setBusy(true);
    try {
      const payload = {
        intake_kind: "REPORT",
        department_id: String(form.get("department_id")),
        category_id: String(form.get("category_id")),
        title: String(form.get("title")),
        description: String(form.get("description")),
        priority: String(form.get("priority")),
        address: location.address,
        latitude: location.latitude,
        longitude: location.longitude,
      };
      let ticket: Ticket = {
        ...payload,
        id: `draft-${Date.now()}`,
        user_id: session.user?.user_id || "",
        status: "NEW",
        created_at: Date.now() / 1000,
        updated_at: Date.now() / 1000,
      };
      let duplicate = false;
      if (!demo) {
        const signature = JSON.stringify(payload);
        if (submission.current?.signature !== signature) {
          submission.current = { signature, key: crypto.randomUUID() };
        }
        const result = await api<{ request: Ticket; duplicate_matched: boolean }>(
          config.endpoints.ticketRequestsCreate,
          payload,
          "POST",
          session.accessToken,
          { idempotencyKey: submission.current.key },
        );
        ticket = result.request;
        duplicate = result.duplicate_matched;
      }
      submission.current = undefined;
      onCreated(ticket);
      formElement.reset();
      setLocation(undefined);
      onNotice(duplicate
        ? `Заявка «${ticket.title}» добавлена к существующему инциденту`
        : `Заявка «${ticket.title}» создана`);
    } catch (error) {
      onNotice(
        error instanceof ApiError && error.status === 504
          ? "Сохранение заявки ещё не подтверждено. Повторите отправку с теми же данными."
          : error instanceof Error ? error.message : "Не удалось создать заявку",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="content-page service-form-page">
      <div className="page-toolbar">
        <div>
          <h2>Сообщить о проблеме</h2>
          <p>Новая заявка сразу попадёт в очередь выбранной городской службы</p>
        </div>
      </div>
      <form className="service-form" onSubmit={submit}>
        <div className="form-grid">
          <label>
            Департамент
            <select
              name="department_id"
              required
              disabled={catalogsLoading || departments.length === 0}
            >
              {departments.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Категория
            <select
              name="category_id"
              required
              disabled={catalogsLoading || categories.length === 0}
            >
              {categories.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
          <label className="wide">
            Заголовок
            <input name="title" required minLength={3} />
          </label>
          <label className="wide">
            Описание
            <textarea name="description" required rows={5} />
          </label>
          <TicketLocationPicker value={location} onChange={selectLocation} />
          <label>
            Приоритет
            <select name="priority" defaultValue="MEDIUM">
              <option value="LOW">Низкий</option>
              <option value="MEDIUM">Средний</option>
              <option value="HIGH">Высокий</option>
              <option value="EMERGENCY">Экстренный</option>
            </select>
          </label>
        </div>
        <button
          className="primary"
          disabled={
            busy ||
            catalogsLoading ||
            departments.length === 0 ||
            categories.length === 0
          }
        >
          {busy
            ? "Создаём…"
            : catalogsLoading
              ? "Загружаем справочники…"
              : "Создать заявку"}
        </button>
      </form>
    </section>
  );
}
