"use client";
/* eslint-disable react-hooks/set-state-in-effect */

import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, api, isUnconfirmedWrite, type Session } from "@/shared/api";
import { config } from "@/shared/config";
import { enumLabel } from "@/shared/lib/format";
import { attachmentAccept, uploadAttachments } from "@/shared/lib/report-attachments";
import { TicketLocationPicker, type TicketLocation } from "@/features/select-ticket-location";
import type { Role } from "@/entities/user";
import type { Ticket } from "@/entities/ticket";
import { loadBrigades } from "@/entities/brigade";
import { TicketAssetPicker } from "@/features/link-ticket-asset";

const dispatchStatuses = ["UNKNOWN", "PENDING", "RESERVED", "CONFIRMING", "ASSIGNED", "FAILED", "CANCELLED", "EXPIRED"];
type DispatchAttempt = { ticket_id: string; status: string | number; failure_reason?: string; requested_by?: string };

const statusNames: Record<string, string> = {
  NEW: "Новая",
  ASSIGNED: "Назначена",
  IN_PROGRESS: "В работе",
  DONE: "Завершена",
  CANCELED: "Отменена",
};

type WorkReport = {
  id: string;
  ticket_id: string;
  author_user_id: string;
  description: string;
  file_ids: string[];
  completion_status?: string;
  created_at: string | number;
};
type StoredFile = {
  id: string;
  name: string;
  content_type: string;
  size: number;
  status: string;
};
type DispatchCandidate = {
  brigade_id: string;
  rank: number;
  distance_meters: number;
  eta_seconds: number;
  reachable: boolean;
};
type TicketHistory = {
  id: string;
  old_status?: string;
  new_status: string;
  changed_by?: string;
  comment?: string;
  created_at: number;
};
type DemoTicket = Ticket & { demo_report_description?: string };
type TicketFeedback = {
  ticket_id: string;
  user_id: string;
  rating: number;
  problem_resolved: boolean;
  comment: string;
  updated_at: string;
};
type IncidentComposition = {
  requests: Ticket[];
  total: number;
  work_total?: number;
  report_total?: number;
  completed: number;
  department_count: number;
  is_composite: boolean;
  all_parts_completed: boolean;
};

export function TicketWorkspace({
  tickets,
  session,
  role,
  onUpdate: updateDashboard,
  onMap,
  onNotice,
}: {
  tickets: Ticket[];
  session: Session;
  role: Role;
  onUpdate: (ticket: Ticket) => void;
  onMap: (id: string) => void;
  onNotice: (text: string) => void;
}) {
  const [selected, setSelected] = useState<Ticket>();
  const [draft, setDraft] = useState<{ ticketID: string; files: File[] }>();
  const files = selected && draft?.ticketID === selected.id ? draft.files : [];
  const confirmed = useRef(new WeakMap<File, string>());
  const reportAttempt = useRef<{ signature: string; key: string }>(undefined);
  const [editLocation, setEditLocation] = useState<TicketLocation>();
  const [reports, setReports] = useState<WorkReport[]>([]);
  const [reportFiles, setReportFiles] = useState<Record<string, StoredFile[]>>(
    {},
  );
  const [busy, setBusy] = useState(false);
  const cancelSubmission = useRef<{ ticketID: string; reason: string; key: string }>(undefined);
  const [candidates, setCandidates] = useState<DispatchCandidate[]>([]);
  const [lastFailure, setLastFailure] = useState<DispatchAttempt>();
  const [attemptRevision, setAttemptRevision] = useState(0);
  const [history, setHistory] = useState<TicketHistory[]>([]);
  const [feedback, setFeedback] = useState<TicketFeedback>();
  const [rating, setRating] = useState(0);
  const [problemResolved, setProblemResolved] = useState(true);
  const [feedbackComment, setFeedbackComment] = useState("");
  const [editing, setEditing] = useState(false);
  const [composition, setComposition] = useState<IncidentComposition>();
  const [relationBusy, setRelationBusy] = useState(false);
  const [registry, setRegistry] = useState<Ticket[]>();
  const [registryLoading, setRegistryLoading] = useState(false);
  const [registryIncomplete, setRegistryIncomplete] = useState(false);
  const [registryRevision, setRegistryRevision] = useState(0);
  const [departmentNames, setDepartmentNames] = useState<Record<string, string>>({});
  const [filters, setFilters] = useState({
    query: "",
    status: "",
    priority: "",
    assignment: "",
    createdFrom: "",
    createdTo: "",
    sort: "created_desc",
  });
  const [visibleCount, setVisibleCount] = useState(20);
  const demo = session.accessToken === "demo";
  const brigades = loadBrigades().filter(
    (item) => !["INACTIVE", "OFFLINE", "ARCHIVED"].includes(item.status),
  );
  function canAssign(item: (typeof brigades)[number]) {
    if (item.status !== "AVAILABLE" || item.department_id !== selected?.department_id) {
      return false;
    }
    return !demo || !tickets.some(
      (ticket) =>
        ticket.brigade_id === item.id &&
        (ticket.status === "ASSIGNED" || ticket.status === "IN_PROGRESS"),
    );
  }
  const selectedIncidentID =
    selected?.ticket_type === "INCIDENT" ? selected.id : selected?.incident_id;
  const isReport = selected?.dispatch_kind === "REPORT";
  const isRequestBackedIncident = selected?.dispatch_kind === "SUMMARY" || (
    selected?.ticket_type === "INCIDENT" && selected.dispatch_kind !== "INCIDENT_WORK" &&
    Boolean(composition?.work_total ?? composition?.total)
  );
  const workTotal = composition?.work_total ?? composition?.total ?? 0;
  const departmentID = role === "dispatcher" ? session.user?.department_id : undefined;
  const sourceTickets = registry ?? tickets;

  useEffect(() => {
    if (demo || (role === "dispatcher" && !departmentID)) return;
    const controller = new AbortController();
    const limit = 100;
    const loaded = new Map<string, Ticket>();
    setRegistryLoading(true);
    setRegistryIncomplete(false);
    async function load() {
      try {
        let offset = 0;
        let total = 0;
        do {
          const page = await api<{ tickets: Ticket[]; total: number }>(
            config.endpoints.ticketsList,
            {
              limit, offset, sort_by: "created_at", sort_order: "desc",
              ...(departmentID ? { department_id: departmentID } : {}),
            },
            "GET",
            session.accessToken,
            { signal: controller.signal },
          );
          if (controller.signal.aborted) return;
          for (const ticket of page.tickets) loaded.set(ticket.id, ticket);
          total = page.total;
          offset += page.tickets.length;
          if (!page.tickets.length) break;
        } while (offset < total);
        setRegistry(Array.from(loaded.values()));
      } catch (error) {
        if (controller.signal.aborted) return;
        if (loaded.size) setRegistry(Array.from(loaded.values()));
        setRegistryIncomplete(true);
        onNotice(error instanceof Error ? error.message : "Не удалось загрузить реестр заявок");
      } finally {
        if (!controller.signal.aborted) setRegistryLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [demo, departmentID, onNotice, registryRevision, role, session.accessToken]);

  const selectedID = selected?.id;
  useEffect(() => {
    if (!selectedID) return;
    function closeOnEscape(event: KeyboardEvent) {
      if (!busy && event.key === "Escape") setSelected(undefined);
    }
    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [selectedID, busy]);

  function onUpdate(ticket: Ticket) {
    setRegistry((current) => current?.map((item) => item.id === ticket.id ? ticket : item));
    updateDashboard(ticket);
  }

  const visibleTickets = useMemo(() => {
    const query = filters.query.trim().toLocaleLowerCase("ru-RU");
    const from = filters.createdFrom
      ? new Date(`${filters.createdFrom}T00:00:00`).getTime() / 1000
      : 0;
    const to = filters.createdTo
      ? new Date(`${filters.createdTo}T23:59:59`).getTime() / 1000
      : Number.POSITIVE_INFINITY;
    const requestParents = role === "user" ? new Set(sourceTickets.flatMap((ticket) =>
      ticket.ticket_type === "REQUEST" && ticket.incident_id ? [ticket.incident_id] : [],
    )) : undefined;
    const result = sourceTickets.filter((ticket) => {
      if (ticket.ticket_type === "INCIDENT" && requestParents?.has(ticket.id)) return false;
      if (
        query &&
        ![ticket.id, ticket.title, ticket.address, ticket.description].some(
          (value) =>
            String(value || "")
              .toLocaleLowerCase("ru-RU")
              .includes(query),
        )
      )
        return false;
      if (filters.status && ticket.status !== filters.status) return false;
      if (filters.priority && ticket.priority !== filters.priority)
        return false;
      if (filters.assignment === "assigned" && !ticket.brigade_id) return false;
      if (filters.assignment === "unassigned" && ticket.brigade_id)
        return false;
      return (
        Number(ticket.created_at) >= from && Number(ticket.created_at) <= to
      );
    });
    return result.sort((left, right) => {
      if (filters.sort === "created_asc")
        return Number(left.created_at) - Number(right.created_at);
      if (filters.sort === "updated_desc")
        return Number(right.updated_at) - Number(left.updated_at);
      if (filters.sort === "priority_desc")
        return (
          ({ EMERGENCY: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }[right.priority] || 0) -
          ({ EMERGENCY: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }[left.priority] || 0)
        );
      if (filters.sort === "status")
        return (statusNames[left.status] || left.status).localeCompare(
          statusNames[right.status] || right.status,
          "ru",
        );
      return Number(right.created_at) - Number(left.created_at);
    });
  }, [filters, role, sourceTickets]);
  useEffect(() => setVisibleCount(20), [filters]);

  async function openTicket(ticket: Ticket) {
    if (busy) return;
    setReports([]);
    setReportFiles({});
    setHistory([]);
    setEditing(false);
    setEditLocation(undefined);
    setSelected(ticket);
    if (demo) return;
    try {
      const result = await api<{ ticket: Ticket }>(
        config.endpoints.ticketsGet,
        { ticket_id: ticket.id },
        "GET",
        session.accessToken,
      );
      setSelected((current) =>
        current?.id === ticket.id ? result.ticket : current,
      );
      onUpdate(result.ticket);
    } catch (error) {
      onNotice(
        error instanceof Error ? error.message : "Не удалось обновить заявку",
      );
    }
  }

  async function loadComposition(incidentID: string) {
    const result = await api<IncidentComposition>(
      config.endpoints.ticketRequestsList,
      { incident_id: incidentID, limit: 100, offset: 0 },
      "GET",
      session.accessToken,
    );

    setComposition(result);
  }

  useEffect(() => {
    setComposition(undefined);

    if (!selectedIncidentID || demo || !["admin", "dispatcher"].includes(role))
      return;

    let active = true;

    api<IncidentComposition>(
      config.endpoints.ticketRequestsList,
      { incident_id: selectedIncidentID, limit: 100, offset: 0 },
      "GET",
      session.accessToken,
    )
      .then((result) => {
        if (active) setComposition(result);
      })
      .catch((error) => {
        if (active)
          onNotice(
            error instanceof Error
              ? error.message
              : "Не удалось загрузить состав инцидента",
          );
      });

    return () => {
      active = false;
    };
  }, [demo, onNotice, role, selectedIncidentID, session.accessToken]);

  const compositionDepartments = [...new Set(composition?.requests.map((part) => part.department_id))].sort().join(",");
  useEffect(() => {
    if (!compositionDepartments) return;
    const controller = new AbortController();
    const ids = compositionDepartments.split(",");
    void Promise.allSettled(ids.map(async (id) => {
      const { department } = await api<{ department: { name: string } }>(
        config.endpoints.departmentsGet, { id }, "GET", session.accessToken, { signal: controller.signal },
      );
      return [id, department.name] as const;
    })).then((results) => {
      if (controller.signal.aborted) return;
      setDepartmentNames(Object.fromEntries(results.flatMap((result) =>
        result.status === "fulfilled" ? [result.value] : [],
      )));
    });
    return () => controller.abort();
  }, [compositionDepartments, session.accessToken]);

  async function attachRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected) return;

    const form = event.currentTarget;
    const data = new FormData(form);
    const incidentID =
      selected.ticket_type === "INCIDENT"
        ? selected.id
        : String(data.get("incident_id") || "").trim();
    const requestID =
      selected.ticket_type === "REQUEST"
        ? selected.id
        : String(data.get("request_id") || "").trim();
    const reason = String(data.get("reason") || "").trim();

    if (!incidentID || !requestID || !reason) return;

    setRelationBusy(true);

    try {
      const result = await api<{ request: Ticket }>(
        config.endpoints.ticketRequestsAttach,
        { incident_id: incidentID, request_id: requestID, reason },
        "POST",
        session.accessToken,
      );

      if (selected.id === requestID) {
        const updated = { ...selected, ...result.request };
        setSelected(updated);
        onUpdate(updated);
      }

      await loadComposition(incidentID);
      form.reset();
      onNotice("Заявка добавлена в состав инцидента");
    } catch (error) {
      onNotice(
        error instanceof Error
          ? error.message
          : "Не удалось добавить заявку в инцидент",
      );
    } finally {
      setRelationBusy(false);
    }
  }

  async function detachRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (
      !selected ||
      selected.ticket_type !== "REQUEST" ||
      !selected.incident_id
    )
      return;

    const form = event.currentTarget;
    const data = new FormData(form);
    const reason = String(data.get("reason") || "").trim();

    if (!reason) return;

    setRelationBusy(true);

    try {
      const result = await api<{ request: Ticket }>(
        config.endpoints.ticketRequestsDetach,
        { request_id: selected.id, reason },
        "POST",
        session.accessToken,
      );

      const updated = { ...selected, ...result.request };
      setSelected(updated);
      onUpdate(updated);
      setComposition(undefined);
      form.reset();
      onNotice("Заявка исключена из состава инцидента");
    } catch (error) {
      onNotice(
        error instanceof Error
          ? error.message
          : "Не удалось исключить заявку из инцидента",
      );
    } finally {
      setRelationBusy(false);
    }
  }

  useEffect(() => {
    if (!selected) {
      setReports([]);
      setReportFiles({});
      setHistory([]);
      return;
    }
    if (demo) {
      setReports(
        selected.status === "DONE"
          ? [
              {
                id: "demo-report",
                ticket_id: selected.id,
                author_user_id: "demo-worker",
                description:
                  (selected as DemoTicket).demo_report_description ||
                  "Работы выполнены, объект проверен и передан диспетчеру.",
                file_ids: [],
                created_at: Date.now() / 1000,
              },
            ]
          : [],
      );
      setHistory([
        {
          id: "demo-history",
          new_status: selected.status,
          comment: "Текущее состояние",
          created_at: selected.updated_at,
        },
      ]);
      return;
    }
    let active = true;
    let reportPoll: ReturnType<typeof setTimeout> | undefined;
    async function loadReportFiles(items: WorkReport[]) {
      const entries = await Promise.all(items.map(async (report) => {
        const response = await api<{ files: StoredFile[] }>(
          config.endpoints.filesList,
          { resource_type: "work_report", resource_id: report.id, ticket_id: report.ticket_id },
          "GET",
          session.accessToken,
        );
        return [report.id, response.files || []] as const;
      }));
      if (active) setReportFiles(Object.fromEntries(entries));
    }
    function pollReports(ticketID: string, items: WorkReport[]) {
      if (!active || !items.some((item) => item.completion_status === "PENDING")) return;
      reportPoll = setTimeout(async () => {
        try {
          const result = await api<{ reports: WorkReport[] }>(
            config.endpoints.ticketReportsList, { ticket_id: ticketID }, "GET", session.accessToken,
          );
          if (!active) return;
          const updated = result.reports || [];
          setReports(updated);
          await loadReportFiles(updated);
          pollReports(ticketID, updated);
        } catch {
          pollReports(ticketID, items);
        }
      }, 5000);
    }
    (async () => {
      try {
        const [result, historyResult] = await Promise.all([
          api<{ reports: WorkReport[] }>(
            config.endpoints.ticketReportsList,
            { ticket_id: selected.id },
            "GET",
            session.accessToken,
          ),
          api<{ history: TicketHistory[] }>(
            config.endpoints.ticketsHistory,
            { ticket_id: selected.id, limit: 100, offset: 0 },
            "GET",
            session.accessToken,
          ),
        ]);
        if (!active) return;
        const items = result.reports || [];
        setReports(items);
        setHistory(historyResult.history || []);
        pollReports(selected.id, items);
        await loadReportFiles(items);
      } catch (error) {
        if (active)
          onNotice(
            error instanceof Error
              ? error.message
              : "Не удалось загрузить отчёты",
          );
      }
    })();
    return () => {
      active = false;
      clearTimeout(reportPoll);
    };
  }, [demo, onNotice, selected, session.accessToken]);

  useEffect(() => {
    setFeedback(undefined);
    setRating(0);
    setProblemResolved(true);
    setFeedbackComment("");
    if (!selected || selected.status !== "DONE" || demo) return;
    let active = true;
    api<TicketFeedback>(
      config.endpoints.ticketFeedbackGet,
      { ticket_id: selected.id },
      "GET",
      session.accessToken,
    )
      .then((value) => {
        if (active) {
          setFeedback(value);
          setRating(value.rating);
          setProblemResolved(value.problem_resolved);
          setFeedbackComment(value.comment);
        }
      })
      .catch((error) => {
        if (active && !(error instanceof ApiError && error.status === 404))
          onNotice(
            error instanceof Error
              ? error.message
              : "Не удалось загрузить оценку",
          );
      });
    return () => {
      active = false;
    };
  }, [demo, onNotice, selected, session.accessToken]);

  async function submitFeedback(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected || rating < 1 || rating > 5) return;
    setBusy(true);
    try {
      if (demo) {
        onNotice("В демо оценка не сохраняется");
        return;
      }
      const value = await api<TicketFeedback>(
        config.endpoints.ticketFeedbackSubmit,
        {
          ticket_id: selected.id,
          rating,
          problem_resolved: problemResolved,
          comment: feedbackComment.trim(),
        },
        "POST",
        session.accessToken,
      );
      setFeedback(value);
      onNotice("Оценка выполнения сохранена");
    } catch (error) {
      onNotice(
        error instanceof Error ? error.message : "Не удалось сохранить оценку",
      );
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (
      !selected ||
      selected.status !== "NEW" || isReport || isRequestBackedIncident ||
      !["admin", "dispatcher"].includes(role) ||
      demo
    ) {
      setCandidates([]);
      return;
    }
    let active = true;
    api<{ candidates: DispatchCandidate[] }>(
      config.endpoints.dispatchPreview,
      { ticket_id: selected.id, limit: 100 },
      "GET",
      session.accessToken,
    )
      .then((result) => {
        if (active)
          setCandidates(
            (result.candidates || [])
              .filter((item) => item.reachable)
              .sort((a, b) => a.rank - b.rank),
          );
      })
      .catch((error) => {
        if (active)
          onNotice(
            error instanceof Error
              ? error.message
              : "Не удалось подобрать бригады",
          );
      });
    return () => {
      active = false;
    };
  }, [demo, isReport, isRequestBackedIncident, onNotice, role, selected, session.accessToken]);

  async function status(next: string) {
    if (!selected) return;
    setBusy(true);
    try {
      let updated = { ...selected, status: next.toUpperCase() };
      if (!demo) {
        const result = await api<{ ticket: Ticket }>(
          config.endpoints.ticketsStatus,
          {
            ticket_id: selected.id,
            new_status: next,
            changed_by: session.user?.user_id,
            comment: "Изменено из рабочего окна",
          },
          "PATCH",
          session.accessToken,
        );
        updated = { ...result.ticket, dispatch_kind: result.ticket.dispatch_kind ?? selected.dispatch_kind };
      }
      setSelected(updated);
      onUpdate(updated);
      onNotice(
        `Статус заявки изменён: ${statusNames[updated.status] || updated.status}`,
      );
    } catch (error) {
      onNotice(
        error instanceof Error ? error.message : "Не удалось изменить статус",
      );
    } finally {
      setBusy(false);
    }
  }

  async function assign(brigadeId: string) {
    if (!selected || !brigadeId) return;
    setBusy(true);
    try {
      const updated: Ticket = {
        ...selected,
        brigade_id: brigadeId,
        status: "ASSIGNED",
      };
      if (!demo) {
        const reserved = await api<{
          operation: { id: string; version: number };
        }>(
          config.endpoints.dispatchReserve,
          {
            ticket_id: selected.id,
            brigade_id: brigadeId,
            requested_by: session.user?.user_id,
            reservation_ttl_seconds: 120,
          },
          "POST",
          session.accessToken,
        );
        await api(
          config.endpoints.dispatchConfirm,
          {
            id: reserved.operation.id,
            confirmed_by: session.user?.user_id,
            expected_version: reserved.operation.version,
          },
          "POST",
          session.accessToken,
        );
      }
      setSelected(updated);
      onUpdate(updated);
      onNotice("Бригада назначена");
    } catch (error) {
      onNotice(
        error instanceof Error ? error.message : "Не удалось назначить бригаду",
      );
    } finally {
      setBusy(false);
    }
  }

  // A failed operation is not a failed/assigned ticket; show the recorded attempt on reopen.
  useEffect(() => {
    setLastFailure(undefined);
    if (!selected || selected.status !== "NEW" || isReport || isRequestBackedIncident ||
        demo || !["admin", "dispatcher"].includes(role)) return;
    const controller = new AbortController();
    api<{operations?: DispatchAttempt[]}>(config.endpoints.dispatchList, {ticket_id:selected.id, limit:1},
      "GET", session.accessToken, {signal:controller.signal})
      .then(({operations}) => {
        const last = operations?.[0];
        if (!controller.signal.aborted && last?.ticket_id === selected.id && enumLabel(last.status, dispatchStatuses) === "FAILED") setLastFailure(last);
      }).catch(() => { /* Optional context must not block opening or assigning a ticket. */ });
    return () => controller.abort();
  }, [selected, session.accessToken, demo, role, isReport, isRequestBackedIncident, attemptRevision]);

  async function autoAssign() {
    if (!selected) return;
    if (demo) {
      const available = brigades.find(canAssign);
      if (!available) {
        onNotice("В этом департаменте нет свободных бригад");
        return;
      }
      await assign(available.id);
      return;
    }
    setBusy(true);
    try {
      const result = await api<{ operation: { brigade_id?: string; status: string | number; failure_reason?: string } }>(
        config.endpoints.dispatchAuto,
        {
          ticket_id: selected.id,
          requested_by: session.user?.user_id,
          candidate_limit: 100,
        },
        "POST",
        session.accessToken,
      );
      if (enumLabel(result.operation.status, dispatchStatuses) !== "ASSIGNED" || !result.operation.brigade_id) {
        onNotice(result.operation.failure_reason || "Назначение не подтверждено; заявка остаётся без бригады.");
        return;
      }
      const updated: Ticket = {
        ...selected,
        brigade_id: result.operation.brigade_id,
        status: "ASSIGNED",
      };
      setSelected(updated);
      onUpdate(updated);
      onNotice("Dispatch Service автоматически назначил бригаду");
    } catch (error) {
      onNotice(
        error instanceof Error
          ? error.message
          : "Не удалось выполнить автоназначение",
      );
    } finally {
      setAttemptRevision((value) => value + 1);
      setBusy(false);
    }
  }

  async function complete(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected) return;
    const description = String(
      new FormData(event.currentTarget).get("description") || "",
    ).trim();
    setBusy(true);
    try {
      const fileIds = demo ? [] : await uploadAttachments(files, session.accessToken, confirmed.current);
      if (!demo) {
        const signature = JSON.stringify([selected.id, description, fileIds]);
        if (reportAttempt.current?.signature !== signature) {
          reportAttempt.current = { signature, key: crypto.randomUUID() };
        }
        const generated = await api<{
          work_report: WorkReport;
          status: string;
        }>(
          config.endpoints.completionReportsCreate,
          { ticket_id: selected.id, description, file_ids: fileIds },
          "POST",
          session.accessToken,
          { idempotencyKey: reportAttempt.current.key },
        );
        setReports((current) => [generated.work_report, ...current.filter((report) => report.id !== generated.work_report.id)]);
        const result = await api<{ ticket: Ticket }>(
          config.endpoints.ticketsComplete,
          {
            ticket_id: selected.id,
            completed_by: session.user?.user_id,
            comment: description,
          },
          "POST",
          session.accessToken,
        );
        const updated = { ...result.ticket, dispatch_kind: result.ticket.dispatch_kind ?? selected.dispatch_kind };
        setSelected(updated);
        onUpdate(updated);
      } else {
        const updated: DemoTicket = {
          ...selected,
          status: "DONE",
          demo_report_description: description,
        };
        setSelected(updated);
        onUpdate(updated);
      }
      setDraft(undefined);
      reportAttempt.current = undefined;
      onNotice(
        demo
          ? "Демо: заявка завершена. Фото и PDF не сохраняются"
          : "Заявка завершена. Акт поставлен в очередь, PDF появится после обработки",
      );
    } catch (error) {
      onNotice(
        error instanceof Error ? error.message : "Не удалось завершить заявку",
      );
    } finally {
      setBusy(false);
    }
  }

  async function cancel(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected) return;
    const reason = String(
      new FormData(event.currentTarget).get("reason") || "",
    ).trim();
    setBusy(true);
    try {
      let updated = { ...selected, status: "CANCELED" };
      if (!demo) {
        if (cancelSubmission.current?.ticketID !== selected.id ||
            cancelSubmission.current.reason !== reason) {
          cancelSubmission.current = { ticketID: selected.id, reason, key: crypto.randomUUID() };
        }
        try {
          const result = await api<{ ticket: Ticket }>(
            config.endpoints.ticketsCancel,
            { ticket_id: selected.id, reason },
            "POST",
            session.accessToken,
            { idempotencyKey: cancelSubmission.current.key },
          );
          if (result?.ticket?.id !== selected.id || result.ticket.status !== "CANCELED") {
            onNotice("Отмена ещё не подтверждена. Проверьте статус или повторите отмену с той же причиной.");
            return;
          }
          updated = { ...result.ticket, dispatch_kind: result.ticket.dispatch_kind ?? selected.dispatch_kind };
        } catch (error) {
          if (!isUnconfirmedWrite(error)) throw error;

          const current = await api<{ ticket: Ticket }>(
            config.endpoints.ticketsGet,
            { ticket_id: selected.id },
            "GET",
            session.accessToken,
            { signal: AbortSignal.timeout(6000) },
          ).catch(() => undefined);
          if (current?.ticket?.id !== selected.id || current.ticket.status !== "CANCELED") {
            onNotice("Отмена ещё не подтверждена. Проверьте статус или повторите отмену с той же причиной.");
            return;
          }
          // Сверка подтверждает статус заявки, но не автора отмены.
          cancelSubmission.current = undefined;
          setSelected(current.ticket);
          onUpdate(current.ticket);
          onNotice("По данным сервера заявка уже отменена.");
          return;
        }
        cancelSubmission.current = undefined;
      }
      setSelected(updated);
      onUpdate(updated);
      setHistory((items) => [
        {
          id: `local-${Date.now()}`,
          old_status: selected.status,
          new_status: "CANCELED",
          changed_by: session.user?.user_id,
          comment: reason,
          created_at: Date.now() / 1000,
        },
        ...items,
      ]);
      onNotice("Заявка отменена");
    } catch (error) {
      onNotice(
        error instanceof Error ? error.message : "Не удалось отменить заявку",
      );
    } finally {
      setBusy(false);
    }
  }
  async function updateTicket(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected) return;
    if (selected.status === "NEW" && !editLocation) {
      onNotice("Выберите адрес из подсказок или укажите точку на карте");
      return;
    }
    const changedLocation = selected.status === "NEW" && editLocation && (
      editLocation.address !== selected.address || editLocation.latitude !== selected.latitude || editLocation.longitude !== selected.longitude
    ) ? editLocation : undefined;
    const d = new FormData(event.currentTarget),
      payload = {
        ticket_id: selected.id,
        title: String(d.get("title")),
        description: String(d.get("description")),
        priority: String(d.get("priority")),
        ...(changedLocation || {}),
        updated_by: session.user?.user_id,
      };
    setBusy(true);
    try {
      let updated: Ticket = {
        ...selected,
        title: payload.title,
        description: payload.description,
        priority: payload.priority,
        ...(changedLocation || {}),
      };
      if (!demo) {
        const result = await api<{ ticket: Ticket }>(
          config.endpoints.ticketsUpdate,
          payload,
          "PATCH",
          session.accessToken,
        );
        updated = { ...result.ticket, dispatch_kind: result.ticket.dispatch_kind ?? selected.dispatch_kind };
      }
      setSelected(updated);
      onUpdate(updated);
      setEditing(false);
      onNotice("Данные заявки обновлены");
    } catch (error) {
      onNotice(
        error instanceof Error ? error.message : "Не удалось обновить заявку",
      );
    } finally {
      setBusy(false);
    }
  }

  async function download(file: StoredFile, report: WorkReport) {
    if (demo) {
      onNotice("В демо файл не загружается");
      return;
    }
    try {
      const result = await api<{ download_url: string }>(
        config.endpoints.filesDownload,
        { file_id: file.id, work_report_id: report.id, ticket_id: report.ticket_id },
        "GET",
        session.accessToken,
      );
      window.open(result.download_url, "_blank", "noopener,noreferrer");
    } catch (error) {
      onNotice(
        error instanceof Error ? error.message : "Не удалось открыть файл",
      );
    }
  }

  async function removeStoredFile(reportId: string, file: StoredFile) {
    if (demo) return;
    try {
      await api(
        config.endpoints.filesDelete,
        { file_id: file.id },
        "DELETE",
        session.accessToken,
      );
      setReportFiles((current) => ({
        ...current,
        [reportId]: (current[reportId] || []).filter(
          (item) => item.id !== file.id,
        ),
      }));
      onNotice(`Файл «${file.name}» удалён`);
    } catch (error) {
      onNotice(
        error instanceof Error ? error.message : "Не удалось удалить файл",
      );
    }
  }

  return (
    <section className="content-page ticket-workspace">
      <div className="page-toolbar">
        <div>
          <h2>Работа с заявками</h2>
          <p>Назначение, исполнение и подтверждённые отчёты</p>
        </div>
      </div>
      <div className="service-filters ticket-filters">
        <label className="filter-search">
          Поиск
          <input
            type="search"
            value={filters.query}
            onChange={(event) =>
              setFilters((current) => ({
                ...current,
                query: event.target.value,
              }))
            }
            placeholder="Номер, название или адрес"
          />
        </label>
        <label>
          Статус
          <select
            value={filters.status}
            onChange={(event) =>
              setFilters((current) => ({
                ...current,
                status: event.target.value,
              }))
            }
          >
            <option value="">Все статусы</option>
            <option value="NEW">Новая</option>
            <option value="ASSIGNED">Назначена</option>
            <option value="IN_PROGRESS">В работе</option>
            <option value="DONE">Завершена</option>
            <option value="CANCELED">Отменена</option>
          </select>
        </label>
        <label>
          Приоритет
          <select
            value={filters.priority}
            onChange={(event) =>
              setFilters((current) => ({
                ...current,
                priority: event.target.value,
              }))
            }
          >
            <option value="">Все приоритеты</option>
            <option value="EMERGENCY">Экстренный</option>
            <option value="HIGH">Высокий</option>
            <option value="MEDIUM">Средний</option>
            <option value="LOW">Низкий</option>
          </select>
        </label>
        <label>
          Назначение
          <select
            value={filters.assignment}
            onChange={(event) =>
              setFilters((current) => ({
                ...current,
                assignment: event.target.value,
              }))
            }
          >
            <option value="">Все заявки</option>
            <option value="assigned">Бригада назначена</option>
            <option value="unassigned">Без бригады</option>
          </select>
        </label>
        <label>
          Создана с
          <input
            type="date"
            value={filters.createdFrom}
            onChange={(event) =>
              setFilters((current) => ({
                ...current,
                createdFrom: event.target.value,
              }))
            }
          />
        </label>
        <label>
          Создана до
          <input
            type="date"
            value={filters.createdTo}
            onChange={(event) =>
              setFilters((current) => ({
                ...current,
                createdTo: event.target.value,
              }))
            }
          />
        </label>
        <label>
          Сортировка
          <select
            value={filters.sort}
            onChange={(event) =>
              setFilters((current) => ({
                ...current,
                sort: event.target.value,
              }))
            }
          >
            <option value="created_desc">Сначала новые</option>
            <option value="created_asc">Сначала старые</option>
            <option value="updated_desc">Недавно изменённые</option>
            <option value="priority_desc">По приоритету</option>
            <option value="status">По статусу</option>
          </select>
        </label>
        <button
          type="button"
          onClick={() =>
            setFilters({
              query: "",
              status: "",
              priority: "",
              assignment: "",
              createdFrom: "",
              createdTo: "",
              sort: "created_desc",
            })
          }
        >
          Сбросить
        </button>
        <span className="filter-result-count">
          Найдено: <b>{visibleTickets.length}</b>
        </span>
      </div>
      {registryLoading && <p role="status">Загружаем реестр заявок…</p>}
      {registryIncomplete && (
        <p role="status">
          Реестр загружен частично. <button type="button" onClick={() => setRegistryRevision((value) => value + 1)}>Повторить загрузку</button>
        </p>
      )}
      <div className="work-ticket-list">
        {visibleTickets.slice(0, visibleCount).map((ticket) => (
          <button
            key={ticket.id}
            className={selected?.id === ticket.id ? "selected" : ""}
            onClick={() => void openTicket(ticket)}
          >
            <span className={`priority ${ticket.priority.toLowerCase()}`} />
            <div>
              <b>{ticket.title}</b>
              <small>
                {ticket.ticket_type === "REQUEST" && role !== "user"
                  ? "Часть инцидента"
                  : ticket.ticket_type === "INCIDENT"
                    ? "Инцидент"
                    : "Заявка"}{" "}
                · {ticket.address}
              </small>
            </div>
            <em className={`status ${ticket.status.toLowerCase()}`}>
              {statusNames[ticket.status] || ticket.status}
            </em>
          </button>
        ))}
        {!visibleTickets.length && (
          <p className="ticket-filter-empty">
            По выбранным фильтрам заявок нет.
          </p>
        )}
      </div>
      {visibleTickets.length > 20 && (
        <div className="list-pagination">
          <span>
            Показано {Math.min(visibleCount, visibleTickets.length)} из{" "}
            {visibleTickets.length}
          </span>
          <button
            onClick={() =>
              setVisibleCount((current) =>
                current >= visibleTickets.length
                  ? 20
                  : Math.min(current + 20, visibleTickets.length),
              )
            }
          >
            {visibleCount >= visibleTickets.length
              ? "Свернуть"
              : "Показать ещё"}
          </button>
        </div>
      )}
      {selected && (
        <div
          className="ticket-modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (!busy && event.currentTarget === event.target) setSelected(undefined);
          }}
        >
          <article
            className="ticket-modal"
            role="dialog"
            aria-modal="true"
            aria-label={`Заявка ${selected.id}`}
          >
            <button
              className="detail-close"
              disabled={busy}
              onClick={() => setSelected(undefined)}
              aria-label="Закрыть"
            >
              ×
            </button>
            <span className="eyebrow">Заявка {selected.id}</span>
            {editing ? (
              <form className="ticket-edit-form" onSubmit={updateTicket}>
                <label>
                  Заголовок
                  <input name="title" defaultValue={selected.title} required />
                </label>
                <label>
                  Описание
                  <textarea
                    name="description"
                    rows={4}
                    defaultValue={selected.description}
                    required
                  />
                </label>
                {selected.status === "NEW" ? (
                  <TicketLocationPicker value={editLocation} onChange={setEditLocation} />
                ) : <p>Адрес назначенной работы: {selected.address}</p>}
                <label>
                  Приоритет
                  <select name="priority" defaultValue={selected.priority}>
                    <option value="LOW">Низкий</option>
                    <option value="MEDIUM">Средний</option>
                    <option value="HIGH">Высокий</option>
                    <option value="EMERGENCY">Экстренный</option>
                  </select>
                </label>
                <div>
                  <button type="button" onClick={() => setEditing(false)}>
                    Отмена
                  </button>
                  <button className="primary" disabled={busy}>
                    Сохранить
                  </button>
                </div>
              </form>
            ) : (
              <>
                <h2>{selected.title}</h2>
                <p className="ticket-description">{selected.description}</p>
                {["admin", "dispatcher", "user"].includes(role) && (
                  <button
                    className="link ticket-edit-link"
                    onClick={() => { setEditLocation({ address: selected.address, latitude: selected.latitude, longitude: selected.longitude }); setEditing(true); }}
                  >
                    Изменить данные заявки
                  </button>
                )}
              </>
            )}
            <dl className="ticket-facts">
              <div>
                <dt>Адрес</dt>
                <dd>{selected.address}</dd>
              </div>
              <div>
                <dt>Статус</dt>
                <dd>{statusNames[selected.status] || selected.status}</dd>
              </div>
              {isReport && selected.work_status && <div>
                <dt>Статус связанных работ</dt>
                <dd>{statusNames[selected.work_status] || selected.work_status}</dd>
              </div>}
              <div>
                <dt>Тип</dt>
                <dd>
                  {role === "user"
                    ? (isReport ? "Сообщение жителя" : "Заявка")
                    : isReport ? "Сообщение об инциденте (не отдельная работа)"
                    : selected.ticket_type === "REQUEST"
                    ? "Часть инцидента"
                    : selected.ticket_type === "INCIDENT"
                      ? "Инцидент"
                      : "Заявка"}
                </dd>
              </div>
              <div>
                <dt>Создал</dt>
                <dd>
                  {selected.created_by_name ||
                    (selected.user_id === session.user?.user_id ? "Вы" : "Заявитель")}
                </dd>
              </div>
              <div>
                <dt>Принял</dt>
                <dd>
                  {selected.brigade_id
                    ? selected.accepted_by_name ||
                      brigades.find((brigade) => brigade.id === selected.brigade_id)?.name ||
                      "Бригада назначена"
                    : isReport ? "Выезд назначается по инциденту" : "Ожидает назначения"}
                </dd>
              </div>
            </dl>
            {composition && selectedIncidentID && (
              <section className="incident-composition">
                <div className="incident-composition-heading">
                  <div>
                    <span className="eyebrow">
                      {composition.is_composite
                        ? "Составной междепартаментный инцидент"
                        : "Состав инцидента"}
                    </span>
                    <h3>
                      {workTotal > 0 ? `Выполнено работ: ${composition.completed} из ${workTotal}` : "Отдельных дочерних работ нет"}. Сообщений: {composition.report_total ?? 0}
                    </h3>
                  </div>
                  {workTotal > 0 && <strong>{composition.department_count} деп.</strong>}
                </div>
                <div className="incident-progress">
                  <span
                    style={{
                      width: `${workTotal ? Math.round((composition.completed / workTotal) * 100) : 0}%`,
                    }}
                  />
                </div>
                <div className="incident-parts">
                  {composition.requests.map((part) => (
                    <button
                      type="button"
                      key={part.id}
                      onClick={() => void openTicket(part)}
                    >
                      <span>
                        <b>{part.title}</b>
                        {part.dispatch_kind === "REPORT" && <small>Сообщение, не работа</small>}
                        <small>{departmentNames[part.department_id] || "Департамент недоступен"}</small>
                      </span>
                      <em className={`status ${part.status.toLowerCase()}`}>
                        {statusNames[part.status] || part.status}
                      </em>
                    </button>
                  ))}
                </div>
                {composition.total > composition.requests.length && (
                  <small>
                    Показаны первые {composition.requests.length} из{" "}
                    {composition.total} частей.
                  </small>
                )}
                {composition.all_parts_completed && (
                  <p className="incident-complete-note">
                    Все части выполнены — инцидент закрывается автоматически.
                  </p>
                )}
              </section>
            )}
            {["admin", "dispatcher"].includes(role) && (
              <section className="incident-relations">
                <h3>Состав инцидента</h3>
                <form onSubmit={attachRequest}>
                  {selected.ticket_type === "INCIDENT" ? (
                    <label>
                      ID добавляемой заявки
                      <input
                        name="request_id"
                        required
                        placeholder="UUID заявки"
                      />
                    </label>
                  ) : (
                    <label>
                      ID целевого инцидента
                      <input
                        name="incident_id"
                        defaultValue={selected.incident_id || ""}
                        required
                        placeholder="UUID инцидента"
                      />
                    </label>
                  )}
                  <label>
                    Причина изменения
                    <input
                      name="reason"
                      required
                      minLength={3}
                      maxLength={1000}
                      placeholder="Почему заявки относятся к одному инциденту"
                    />
                  </label>
                  <button className="ghost" type="submit" disabled={relationBusy}>
                    {relationBusy ? "Сохраняем…" : "Добавить в инцидент"}
                  </button>
                </form>
                {selected.ticket_type === "REQUEST" && selected.incident_id && !isReport && (
                  <form onSubmit={detachRequest}>
                    <label>
                      Причина исключения
                      <input
                        name="reason"
                        required
                        minLength={3}
                        maxLength={1000}
                        placeholder="Почему заявка больше не относится к инциденту"
                      />
                    </label>
                    <button
                      type="submit"
                      className="danger-action"
                      disabled={relationBusy}
                    >
                      Исключить из инцидента
                    </button>
                  </form>
                )}
              </section>
            )}
            {lastFailure?.ticket_id === selected.id && (
              <aside aria-label="Последняя попытка назначения">
                <strong>Бригада не назначена</strong>
                <p>{lastFailure.failure_reason === "no reachable brigade" ? "Не нашлось доступной бригады, которая может доехать." : lastFailure.failure_reason || "Причина не указана."}</p>
                {lastFailure.requested_by && <small>Инициатор попытки: {lastFailure.requested_by === session.user?.user_id ? "вы" : lastFailure.requested_by}</small>}
              </aside>
            )}
            <div className="ticket-modal-actions">
              <button className="ghost" onClick={() => onMap(selected.id)}>
                Показать на карте
              </button>
              {["admin", "dispatcher"].includes(role) &&
                !isRequestBackedIncident && !isReport && (
                  <label>
                    Назначить бригаду
                    <select
                      value={selected.brigade_id || ""}
                      onChange={(event) => assign(event.target.value)}
                      disabled={busy || selected.status !== "NEW"}
                    >
                      <option value="">Выберите бригаду</option>
                      {(candidates.length
                        ? candidates
                            .map((candidate) =>
                              brigades.find(
                                (item) => item.id === candidate.brigade_id,
                              ),
                            )
                            .filter((item): item is NonNullable<typeof item> =>
                              Boolean(item),
                            )
                        : brigades.filter((item) =>
                            item.id === selected.brigade_id || canAssign(item),
                          )
                      ).map((brigade) => (
                        <option key={brigade.id} value={brigade.id}>
                          {brigade.name}
                        </option>
                      ))}
                    </select>
                    {selected.status === "NEW" && candidates.length > 0 && (
                      <small>
                        Доступные бригады отсортированы Dispatch Service
                      </small>
                    )}
                    {selected.status === "NEW" && (
                      <button
                        type="button"
                        className="link"
                        disabled={busy}
                        onClick={autoAssign}
                      >
                        Назначить автоматически
                      </button>
                    )}
                  </label>
                )}
            </div>
            {selected.status === "ASSIGNED" &&
              !isRequestBackedIncident && !isReport &&
              ["admin", "dispatcher", "worker"].includes(role) && (
                <button
                  className="primary full-action"
                  disabled={busy}
                  onClick={() => status("in_progress")}
                >
                  Начать выполнение
                </button>
              )}
            {role === "worker" && selected.status === "IN_PROGRESS" && (
              <TicketAssetPicker
                ticket={selected}
                session={session}
                demo={demo}
                onUpdate={(ticket) => {
                  setSelected(ticket);
                  onUpdate(ticket);
                }}
                onNotice={onNotice}
              />
            )}
            {!["DONE", "CANCELED"].includes(selected.status) &&
              !isRequestBackedIncident && !(role === "user" && ["WORK_PART", "INCIDENT_WORK"].includes(selected.dispatch_kind ?? "")) &&
              ["admin", "dispatcher", "user"].includes(role) && (
                <form className="ticket-cancel-form" onSubmit={cancel}>
                  <label>
                    Причина отмены
                    <input
                      name="reason"
                      required
                      minLength={3}
                      placeholder="Укажите причину"
                    />
                  </label>
                  <button className="danger-action" disabled={busy}>
                    Отменить заявку
                  </button>
                </form>
              )}
            {isRequestBackedIncident && selected.status !== "DONE" && (
              <p className="incident-complete-note">
                Инцидент нельзя закрыть вручную: он завершится после выполнения
                всех входящих заявок.
              </p>
            )}
            {selected.status === "IN_PROGRESS" &&
              !isRequestBackedIncident && !isReport &&
              ["admin", "dispatcher", "worker"].includes(role) && (
                <form key={selected.id} className="completion-form" onSubmit={complete}>
                  <h3>Отчёт о выполнении</h3>
                  <label>
                    Что выполнено
                    <textarea
                      name="description"
                      required
                      rows={4}
                      placeholder="Опишите выполненные работы и результат"
                    />
                  </label>
                  {demo ? (
                    <p>В демо фото и PDF не сохраняются.</p>
                  ) : (
                    <label className="file-drop">
                      Фото и документы
                      <input
                        type="file"
                        multiple
                        accept={attachmentAccept}
                        disabled={busy}
                        onChange={(event) =>
                          setDraft({ ticketID: selected.id, files: Array.from(event.target.files || []) })
                        }
                      />
                      <span>Выбрать файлы</span>
                      <small>JPEG, PNG, GIF и WebP встраиваются в PDF; PDF, CSV и XLSX остаются вложениями.</small>
                    </label>
                  )}
                  {files.length > 0 && (
                    <ul className="report-files">
                      {files.map((file) => (
                        <li key={`${file.name}-${file.size}`}>
                          <div>
                            <b>{file.name}</b>
                            <small>
                              {(file.size / 1024 / 1024).toFixed(2)} МБ
                            </small>
                          </div>
                          <button
                            type="button"
                            onClick={() =>
                              setDraft({ ticketID: selected.id, files: files.filter((item) => item !== file) })
                            }
                          >
                            ×
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                  <button className="primary" disabled={busy} type="submit">
                    {busy
                      ? "Формируем отчёт…"
                      : demo
                        ? "Завершить заявку (демо)"
                        : "Сформировать PDF и завершить"}
                  </button>
                </form>
              )}
            {reports.length > 0 && (
              <section className="saved-reports">
                <h3>Сохранённые отчёты</h3>
                {reports.map((report) => (
                  <article key={report.id}>
                    <div>
                      <b>{report.description}</b>
                      <small>Автор: {report.author_user_id}</small>
                      {report.completion_status === "PENDING" && <small>PDF формируется…</small>}
                    </div>
                    <div className="saved-report-files">
                      {(reportFiles[report.id] || []).map((file) => (
                        <span key={file.id}>
                          <button onClick={() => download(file, report)}>
                            {file.content_type === "application/pdf"
                              ? "PDF"
                              : "Файл"}{" "}
                            · {file.name}
                          </button>
                          {!["LINKED", "FILE_STATUS_LINKED"].includes(file.status) && ["admin", "dispatcher"].includes(role) && (
                            <button
                              className="file-delete"
                              onClick={() => removeStoredFile(report.id, file)}
                              aria-label={`Удалить ${file.name}`}
                            >
                              ×
                            </button>
                          )}
                        </span>
                      ))}
                    </div>
                  </article>
                ))}
              </section>
            )}
            {selected.status === "DONE" &&
              selected.user_id === session.user?.user_id && (
                <form className="ticket-feedback" onSubmit={submitFeedback}>
                  <h3>Оцените выполненную работу</h3>
                  <p>
                    Ваша оценка поможет оценить качество работы департамента.
                  </p>
                  <fieldset>
                    <legend>Общая оценка</legend>
                    {[1, 2, 3, 4, 5].map((value) => (
                      <button
                        key={value}
                        type="button"
                        className={value <= rating ? "selected" : ""}
                        aria-label={`${value} из 5`}
                        aria-pressed={rating === value}
                        onClick={() => setRating(value)}
                      >
                        ★
                      </button>
                    ))}
                  </fieldset>
                  <label className="ticket-feedback-resolved">
                    <input
                      type="checkbox"
                      checked={problemResolved}
                      onChange={(event) =>
                        setProblemResolved(event.target.checked)
                      }
                    />
                    Проблема решена
                  </label>
                  <label>
                    Комментарий (необязательно)
                    <textarea
                      value={feedbackComment}
                      onChange={(event) =>
                        setFeedbackComment(event.target.value)
                      }
                      maxLength={1000}
                      rows={3}
                      placeholder="Что понравилось или что можно улучшить?"
                    />
                  </label>
                  <button className="primary" disabled={busy || rating === 0}>
                    {feedback ? "Обновить оценку" : "Отправить оценку"}
                  </button>
                </form>
              )}
            {selected.status === "DONE" &&
              feedback &&
              selected.user_id !== session.user?.user_id && (
                <section className="ticket-feedback">
                  <h3>Оценка заявителя</h3>
                  <p>
                    {feedback.rating} из 5 ·{" "}
                    {feedback.problem_resolved
                      ? "Проблема решена"
                      : "Проблема не решена"}
                  </p>
                  {feedback.comment && <p>{feedback.comment}</p>}
                </section>
              )}
            {history.length > 0 && (
              <section className="ticket-history">
                <h3>История статусов</h3>
                {history.map((item) => (
                  <div key={item.id}>
                    <i>●</i>
                    <span>
                      <b>
                        {item.old_status
                          ? `${statusNames[item.old_status] || item.old_status} → `
                          : ""}
                        {statusNames[item.new_status] || item.new_status}
                      </b>
                      <small>
                        {item.comment || "Без комментария"} ·{" "}
                        {item.changed_by || "Система"}
                      </small>
                    </span>
                    <time>
                      {new Date(item.created_at * 1000).toLocaleString("ru-RU")}
                    </time>
                  </div>
                ))}
              </section>
            )}
          </article>
        </div>
      )}
    </section>
  );
}
