"use client";

/* eslint-disable react-hooks/set-state-in-effect */

import { FormEvent, useCallback, useEffect, useRef, useState } from "react";

import { api, isUnconfirmedWrite, type Session } from "@/shared/api";
import { config } from "@/shared/config";
import type { Role } from "@/entities/user";
import type { Ticket, Category } from "@/entities/ticket";

import { TicketLocationPicker, type TicketLocation } from "@/features/select-ticket-location";

import type { Notice } from "@/shared/ui";
import type { Department } from "@/entities/department";

const unconfirmedNotice = "Сохранение заявки ещё не подтверждено. Проверьте список заявок в другой вкладке или повторите отправку здесь, не меняя данные.";

export function CreateTicketPage({
  session,
  role,
  onCreated,
  onNotice,
}: {
  session: Session;
  role: Role;
  onCreated: (ticket: Ticket) => void;
  onNotice: Notice;
}) {
  const demo = session.accessToken === "demo";
  const [categories, setCategories] = useState<Category[]>([]),
    [departments, setDepartments] = useState<Department[]>([]),
    [busy, setBusy] = useState(false),
    [catalogsLoading, setCatalogsLoading] = useState(!demo),
    [location, setLocation] = useState<TicketLocation>();
  const [departmentID, setDepartmentID] = useState("");
  const [nearby, setNearby] = useState<{ id: string; name: string; department_id?: string }[]>([]);
  const [assetID, setAssetID] = useState("");
  const [assetHint, setAssetHint] = useState("");
  const operator = role === "admin" || role === "dispatcher";
  const department = departmentID || departments[0]?.id || "";
  const submission = useRef<{ signature: string; key: string }>(undefined);
  const selectLocation = useCallback(
    (next?: TicketLocation) => {
      setAssetID("");
      setNearby([]);
      setLocation(next);
    },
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
  useEffect(() => {
    if (!location || demo) return;
    const controller = new AbortController();
    setAssetHint("Ищем объекты рядом…");
    void api<{ assets?: typeof nearby }>(
      config.endpoints.assetsNearby,
      { latitude: location.latitude, longitude: location.longitude, radius_meters: 300, limit: 30 },
      "GET", session.accessToken, { signal: controller.signal },
    ).then((result) => {
      if (controller.signal.aborted) return;
      const matches = (result.assets || []).filter((asset) => asset.department_id === department);
      setNearby(matches);
      setAssetHint(matches.length ? "" : "Рядом нет объектов выбранного ведомства");
    }).catch(() => {
      if (!controller.signal.aborted) setAssetHint("Реестр недоступен. Заявку можно отправить без объекта.");
    });
    return () => controller.abort();
  }, [demo, department, location, session.accessToken]);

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
        intake_kind: operator && form.get("intake_kind") === "WORK_PART" ? "WORK_PART" : "REPORT",
        ...(assetID && nearby.some((asset) => asset.id === assetID && asset.department_id === department) ? { asset_id: assetID } : {}),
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
        // Код 201 без читаемого тела не подтверждает, какую именно заявку создали.
        if (!result?.request?.id) {
          onNotice(unconfirmedNotice);
          return;
        }
        ticket = result.request;
        duplicate = result.duplicate_matched;
      }
      submission.current = undefined;
      onCreated(ticket);
      formElement.reset();
      selectLocation(undefined);
      onNotice(duplicate
        ? `Заявка «${ticket.title}» добавлена к существующему инциденту`
        : `Заявка «${ticket.title}» создана`);
    } catch (error) {
      onNotice(
        isUnconfirmedWrite(error)
          ? unconfirmedNotice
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
          <h2>{operator ? "Новая заявка" : "Сообщить о проблеме"}</h2>
          <p>Новая заявка сразу попадёт в очередь выбранной городской службы</p>
        </div>
      </div>
      <form className="service-form" onSubmit={submit}>
        <div className="form-grid">
          {operator && <label>Назначение записи
            <select name="intake_kind" defaultValue="REPORT"><option value="REPORT">Обращение о проблеме</option><option value="WORK_PART">Отдельная работа для бригады</option></select>
          </label>}
          <label>
            Департамент
            <select
              name="department_id"
              value={department}
              onChange={(event) => { setDepartmentID(event.target.value); setNearby([]); setAssetID(""); }}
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
          {location && !demo && <label>Объект инфраструктуры (необязательно)
            <select value={assetID} onChange={(event) => setAssetID(event.target.value)}>
              <option value="">Не привязывать объект</option>
              {nearby.map((asset) => <option key={asset.id} value={asset.id}>{asset.name}</option>)}
            </select>
            {assetHint && <small>{assetHint}</small>}
          </label>}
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
