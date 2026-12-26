"use client";

/* eslint-disable react-hooks/set-state-in-effect, react-hooks/exhaustive-deps */

import { FormEvent, useEffect, useLayoutEffect, useRef, useState } from "react";

import { api, type Session } from "@/shared/api";
import { config } from "@/shared/config";
import { attachmentAccept, uploadAttachments } from "@/shared/lib/report-attachments";
import type { Role } from "@/entities/user";
import type { Ticket, Category } from "@/entities/ticket";

import type { Notice } from "@/shared/ui";
import type { Department } from "@/entities/department";

const demoReport = {
  id: "demo-report",
  name: "Сводка обращений",
  type: "TICKET_OVERVIEW",
  format: "PDF",
  status: "DEMO",
};

export type GeneratedReport = {
  id: string;
  name: string;
  type: string | number;
  format: string | number;
  status: string | number;
  error?: string;
  created_at?: string;
};

export type TicketReportExample = {
  id: string;
  name: string;
  ticketTitle: string;
};

const reportTypes = [
  "UNSPECIFIED",
  "TICKET_OVERVIEW",
  "SLA_SUMMARY",
  "TICKET_BREAKDOWN",
  "DAILY_TICKETS",
];

const reportFormats = ["UNSPECIFIED", "PDF", "XLSX", "CSV"];

const reportStatuses = [
  "UNSPECIFIED",
  "PENDING",
  "PROCESSING",
  "COMPLETED",
  "FAILED",
  "CANCELED",
];

function reportEnum(value: string | number, labels: string[]): string {
  return typeof value === "number" ? labels[value] || "UNSPECIFIED" : value;
}

export function ReportsPage({
  session,
  tickets,
  examples,
  onExample,
  ticketExamples,
  onTicketExample,
  role,
  onNotice,
}: {
  session: Session;
  tickets: Ticket[];
  examples: GeneratedReport[];
  onExample: (report: GeneratedReport) => void;
  ticketExamples: TicketReportExample[];
  onTicketExample: (report: TicketReportExample) => void;
  role: Role;
  onNotice: Notice;
}) {
  const demo = session.accessToken === "demo";
  const scopeDepartment =
    role === "dispatcher" ? session.user?.department_id || "" : "";
  const [items, setItems] = useState<GeneratedReport[]>([]),
    [busy, setBusy] = useState(false),
    [statusFilter, setStatusFilter] = useState(""),
    [reportQuery, setReportQuery] = useState("");
  const [mode, setMode] = useState<"full" | "ticket">(
      role === "worker" ? "ticket" : "full",
    ),
    [files, setFiles] = useState<File[]>([]);
  const [draftTicketID, setDraftTicketID] = useState("");
  const confirmed = useRef(new WeakMap<File, string>());
  const reportAttempt = useRef<{ signature: string; key: string }>(undefined);
  const [departments, setDepartments] = useState<Department[]>([]),
    [categories, setCategories] = useState<Category[]>([]);
  const activeTickets = tickets.filter((ticket) =>
    ["ASSIGNED", "IN_PROGRESS"].includes(ticket.status) && !["REPORT", "SUMMARY"].includes(ticket.dispatch_kind || ""),
  );

  const [listRevision, setListRevision] = useState(0);
  const scope = useRef<AbortController | null>(null);

  // Результат действия принадлежит роли и сессии, в которой его начали.
  useLayoutEffect(() => {
    const current = new AbortController();
    scope.current = current;
    setBusy(false);
    return () => current.abort();
  }, [role, session.accessToken, session.user?.user_id, scopeDepartment]);

  // При смене фильтра отменяем старый GET. Даже если ответ пришёл одновременно
  // с отменой, он не должен перезаписать список или показать устаревшую ошибку.
  useLayoutEffect(() => {
    setItems([]);
    if (demo || role === "worker") return;

    const request = new AbortController();
    async function readReports() {
      try {
        const result = await api<{ reports: GeneratedReport[] }>(
          config.endpoints.reportsList,
          {
            limit: 100,
            offset: 0,
            ...(statusFilter ? { status: statusFilter.toLowerCase() } : {}),
          },
          "GET",
          session.accessToken,
          { signal: request.signal },
        );
        if (request.signal.aborted) return;

        setItems((result.reports || []).map((item) => ({
          ...item,
          type: reportEnum(item.type, reportTypes),
          format: reportEnum(item.format, reportFormats),
          status: reportEnum(item.status, reportStatuses),
        })));
      } catch (error) {
        if (!request.signal.aborted) {
          onNotice(error instanceof Error ? error.message : "Не удалось загрузить отчёты");
        }
      }
    }

    void readReports();
    return () => request.abort();
  }, [demo, role, session.accessToken, session.user?.user_id, scopeDepartment, statusFilter, listRevision, onNotice]);
  useEffect(() => {
    if (role === "worker") return;
    if (demo) {
      setDepartments(
        [
          { id: "dep-roads", name: "Дорожное хозяйство" },
          { id: "dep-utilities", name: "Городское хозяйство" },
        ].filter((item) => !scopeDepartment || item.id === scopeDepartment),
      );
      setCategories([
        { id: "cat-roads", name: "Дороги" },
        { id: "cat-light", name: "Освещение" },
      ]);
      return;
    }
    const requestScope = scope.current?.signal;
    let active = true;
    Promise.all([
      api<{ departments: Department[] }>(
        config.endpoints.departmentsList,
        { limit: 100, offset: 0 },
        "GET",
        session.accessToken,
      ),
      api<{ categories: Category[] }>(
        config.endpoints.ticketCategoriesList,
        { limit: 100, offset: 0 },
        "GET",
        session.accessToken,
      ),
    ])
      .then(([departmentResult, categoryResult]) => {
        if (active && !requestScope?.aborted) {
          setDepartments(
            (departmentResult.departments || []).filter(
              (item) => !scopeDepartment || item.id === scopeDepartment,
            ),
          );
          setCategories(categoryResult.categories || []);
        }
      })
      .catch((error) => {
        if (active && !requestScope?.aborted)
          onNotice(
            error instanceof Error
              ? error.message
              : "Не удалось загрузить фильтры отчёта",
          );
      });
    return () => {
      active = false;
    };
  }, [demo, onNotice, role, scopeDepartment, session.accessToken, session.user?.user_id]);

  async function createFull(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget),
      from = String(form.get("from") || ""),
      to = String(form.get("to") || "");
    const filter = {
      ...(from ? { from: new Date(from + "T00:00:00Z").toISOString() } : {}),
      ...(to ? { to: new Date(to + "T23:59:59Z").toISOString() } : {}),
      ...(scopeDepartment || form.get("department_id")
        ? {
            department_id: scopeDepartment || String(form.get("department_id")),
          }
        : {}),
      ...(form.get("category_id")
        ? { category_id: String(form.get("category_id")) }
        : {}),
      ...(form.get("priority")
        ? { priority: String(form.get("priority")) }
        : {}),
    };
    const owner = scope.current?.signal;
    if (!owner || owner.aborted) return;
    setBusy(true);
    try {
      if (demo) {
        const preview = {
          id: crypto.randomUUID(),
          name: String(form.get("name")),
          type: String(form.get("type")).toUpperCase(),
          format: String(form.get("format")).toUpperCase(),
          status: "DEMO",
        };
        onExample(preview);
        setStatusFilter("");
        setReportQuery("");
        onNotice("Пример добавлен в список. Для создания файла войдите в систему.");
        return;
      }
      await api(
        config.endpoints.reportsCreate,
        {
          name: String(form.get("name")),
          type: String(form.get("type")),
          format: String(form.get("format")),
          filter,
        },
        "POST",
        session.accessToken,
      );
      if (owner.aborted) return;
      onNotice("Полный аналитический отчёт поставлен в очередь");
      setListRevision((revision) => revision + 1);
    } catch (error) {
      if (owner.aborted) return;
      onNotice(
        error instanceof Error
          ? error.message
          : "Не удалось создать полный отчёт",
      );
    } finally {
      if (!owner.aborted) setBusy(false);
    }
  }

  async function createTicketReport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formElement = event.currentTarget,
      form = new FormData(formElement),
      ticketId = String(form.get("ticket_id") || ""),
      description = String(form.get("description") || "").trim(),
      ticket = tickets.find((item) => item.id === ticketId);
    if (!ticket) {
      onNotice("Выберите заявку");
      return;
    }
    const owner = scope.current?.signal;
    if (!owner || owner.aborted) return;
    setBusy(true);
    try {
      const fileIds = demo ? [] : await uploadAttachments(files, session.accessToken, confirmed.current);
      if (owner.aborted) return;
      if (demo) {
        onTicketExample({
          id: crypto.randomUUID(),
          name: "Отчёт " + ticket.id + ".pdf",
          ticketTitle: ticket.title,
        });
      } else {
        const signature = JSON.stringify([ticket.id, description, fileIds]);
        if (reportAttempt.current?.signature !== signature) reportAttempt.current = { signature, key: crypto.randomUUID() };
        await api(
          config.endpoints.completionReportsCreate,
          { ticket_id: ticket.id, description, file_ids: fileIds },
          "POST",
          session.accessToken,
          { idempotencyKey: reportAttempt.current.key },
        );
      }
      if (owner.aborted) return;
      setFiles([]);
      setDraftTicketID("");
      reportAttempt.current = undefined;
      formElement.reset();
      onNotice(
        demo
          ? "Пример акта по заявке «" + ticket.title + "» добавлен. Скачать PDF можно после входа"
          : "Акт по заявке «" +
              ticket.title +
              "» поставлен в очередь. PDF появится в карточке заявки после обработки",
      );
    } catch (error) {
      if (owner.aborted) return;
      onNotice(
        error instanceof Error
          ? error.message
          : "Не удалось сформировать отчёт по заявке",
      );
    } finally {
      if (!owner.aborted) setBusy(false);
    }
  }

  async function action(
    item: GeneratedReport,
    kind: "download" | "retry" | "cancel",
  ) {
    if (demo) {
      onNotice("Действие доступно после входа");
      return;
    }
    const owner = scope.current?.signal;
    if (!owner || owner.aborted) return;

    try {
      if (kind === "download") {
        const result = await api<{ download_url: string }>(
          config.endpoints.reportsDownload,
          { report_id: item.id },
          "GET",
          session.accessToken,
          { signal: owner },
        );
        if (!owner.aborted) window.open(result.download_url, "_blank", "noopener,noreferrer");
      } else {
        await api(
          kind === "retry" ? config.endpoints.reportsRetry : config.endpoints.reportsCancel,
          { report_id: item.id },
          "POST",
          session.accessToken,
        );
        if (!owner.aborted) setListRevision((revision) => revision + 1);
      }
    } catch (error) {
      if (!owner.aborted) {
        onNotice(error instanceof Error ? error.message : "Не удалось выполнить действие с отчётом");
      }
    }
  }

  const history = demo ? [...examples, demoReport] : items;
  const visibleItems = (
    demo && statusFilter
      ? history.filter(
          (item) => String(item.status).toUpperCase() === statusFilter,
        )
      : history
  ).filter(
    (item) =>
      !reportQuery.trim() ||
      `${item.id} ${item.name} ${item.type} ${item.format} ${item.status}`
        .toLocaleLowerCase("ru-RU")
        .includes(reportQuery.trim().toLocaleLowerCase("ru-RU")),
  );
  return (
    <section className="content-page reports-page">
      <div className="page-toolbar">
        <div>
          <h2>Отчёты</h2>
          <p>
            {role === "worker"
              ? "Акт выполнения по назначенной заявке"
              : "Полная аналитика или акт выполнения по конкретной заявке"}
          </p>
        </div>
      </div>
      {role !== "worker" && (
        <div
          className="report-mode-tabs"
          role="tablist"
          aria-label="Режим формирования отчёта"
        >
          <button
            className={mode === "full" ? "active" : ""}
            onClick={() => setMode("full")}
          >
            Полный отчёт
          </button>
          <button
            className={mode === "ticket" ? "active" : ""}
            onClick={() => setMode("ticket")}
          >
            По заявке
          </button>
        </div>
      )}
      {role !== "worker" && mode === "full" ? (
        <form className="report-builder" onSubmit={createFull}>
          <div className="report-builder-head">
            <div>
              <span className="eyebrow">Аналитика</span>
              <h3>Полный аналитический отчёт</h3>
              <p>Сводка по всем данным или по выбранным условиям.</p>
            </div>
          </div>
          <div className="report-fields">
            <label className="wide">
              Название
              <input
                name="name"
                required
                defaultValue="Полный отчёт по городским обращениям"
              />
            </label>
            <label>
              Тип
              <select name="type">
                <option value="ticket_overview">Обзор заявок</option>
                <option value="sla_summary">SLA</option>
                <option value="ticket_breakdown">
                  Распределение по департаментам
                </option>
                <option value="daily_tickets">Динамика по дням</option>
              </select>
            </label>
            <label>
              Формат
              <select name="format">
                <option value="pdf">PDF</option>
                <option value="xlsx">XLSX</option>
                <option value="csv">CSV</option>
              </select>
            </label>
            <label>
              С даты
              <input name="from" type="date" />
            </label>
            <label>
              По дату
              <input name="to" type="date" />
            </label>
            <label>
              Департамент
              <select
                name="department_id"
                defaultValue={scopeDepartment}
                disabled={Boolean(scopeDepartment)}
              >
                <option value="">Все департаменты</option>
                {departments.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Категория
              <select name="category_id">
                <option value="">Все категории</option>
                {categories.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Приоритет
              <select name="priority">
                <option value="">Все приоритеты</option>
                <option value="LOW">Низкий</option>
                <option value="MEDIUM">Средний</option>
                <option value="HIGH">Высокий</option>
                <option value="EMERGENCY">Экстренный</option>
              </select>
            </label>
          </div>
          <div className="report-submit">
            <small>
              {demo
                ? "В демо можно проверить форму и увидеть пример в списке. Создание файлов доступно после входа."
                : "Если условия не выбраны, отчёт охватит все доступные данные."}
            </small>
            <button className="primary" disabled={busy}>
              {busy ? "Формируем…" : "Сформировать полный отчёт"}
            </button>
          </div>
        </form>
      ) : (
        <form
          className="report-builder ticket-report-builder"
          onSubmit={createTicketReport}
        >
          <div className="report-builder-head">
            <div>
              <span className="eyebrow">Заявка</span>
              <h3>Отчёт о выполнении</h3>
              <p>
                PDF с заявкой, адресом и описанием работ. Состав бригады указан на момент запроса акта, а не как список фактических исполнителей.
              </p>
            </div>
          </div>
          <div className="report-fields">
            <label className="wide">
              Заявка
              <select name="ticket_id" required value={draftTicketID} disabled={busy} onChange={(event) => {
                setDraftTicketID(event.target.value);
                setFiles([]);
                reportAttempt.current = undefined;
              }}>
                <option value="" disabled>
                  Выберите активную заявку
                </option>
                {activeTickets.map((ticket) => (
                  <option key={ticket.id} value={ticket.id}>
                    {ticket.title} · {ticket.address}
                  </option>
                ))}
              </select>
            </label>
            <label className="wide">
              Что было выполнено
              <textarea
                key={draftTicketID}
                name="description"
                rows={5}
                required
                minLength={3}
                placeholder="Опишите выполненные работы и результат"
              />
            </label>
            <label className="wide report-file-field">
              Фотографии и документы
              <input
                key={draftTicketID}
                disabled={!draftTicketID || busy}
                name="files"
                type="file"
                multiple
                accept={attachmentAccept}
                onChange={(event) =>
                  setFiles(Array.from(event.target.files || []))
                }
              />
              <span>
                {files.length
                  ? "Выбрано файлов: " + files.length
                  : "Фотографии будут встроены в PDF"}
              </span>
            </label>
          </div>
          {!activeTickets.length && (
            <p className="report-warning">
              Нет назначенных или выполняемых заявок, для которых можно создать
              отчёт.
            </p>
          )}
          <div className="report-submit">
            <small>Создание отчёта не завершает заявку автоматически.</small>
            <button
              className="primary"
              disabled={busy || !activeTickets.length}
            >
              {busy ? "Формируем PDF…" : "Сформировать по заявке"}
            </button>
          </div>
        </form>
      )}
      {demo && ticketExamples.length > 0 && (
        <div className="ticket-artifacts">
          <h3>Примеры актов по заявкам</h3>
          {ticketExamples.map((item) => (
            <article key={item.id}>
              <div>
                <b>{item.ticketTitle}</b>
                <small>{item.name}</small>
              </div>
              <small>Демо · PDF доступен после входа</small>
            </article>
          ))}
        </div>
      )}
      {role !== "worker" && (
        <>
          <div className="report-history-head">
            <h3>Полные аналитические отчёты</h3>
            <div className="service-filters compact">
              <label className="filter-search">
                Поиск
                <input
                  value={reportQuery}
                  onChange={(event) => setReportQuery(event.target.value)}
                  placeholder="Название, тип или ID"
                />
              </label>
              <label>
                Статус
                <select
                  value={statusFilter}
                  onChange={(event) => setStatusFilter(event.target.value)}
                >
                  <option value="">Все</option>
                  {demo ? (
                    <option value="DEMO">Пример</option>
                  ) : (
                    reportStatuses.slice(1).map((value) => <option key={value}>{value}</option>)
                  )}
                </select>
              </label>
              <button
                onClick={() => {
                  setStatusFilter("");
                  setReportQuery("");
                }}
              >
                Сбросить
              </button>
            </div>
          </div>
          <div className="report-table">
            {visibleItems.map((item) => (
              <article key={item.id}>
                <div>
                  <b>{item.name}</b>
                  <small>
                    {String(item.type)} · {String(item.format)}
                  </small>
                </div>
                <em>{demo ? "Пример" : String(item.status)}</em>
                <div>
                  {item.status === "COMPLETED" && (
                    <button onClick={() => action(item, "download")}>
                      Скачать
                    </button>
                  )}
                  {item.status === "FAILED" && (
                    <button onClick={() => action(item, "retry")}>
                      Повторить
                    </button>
                  )}
                  {(item.status === "PENDING" || item.status === "FAILED") && (
                    <button onClick={() => action(item, "cancel")}>
                      Отменить
                    </button>
                  )}
                </div>
              </article>
            ))}
          </div>
        </>
      )}
    </section>
  );
}
