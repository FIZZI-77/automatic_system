import type { Role } from "@/entities/user";
import type { NavigationIconName } from "../ui/navigation-icon";

export const navByRole: Record<
  Role,
  { icon: NavigationIconName; label: string; id: string }[]
> = {
  user: [
    { icon: "home", label: "Обзор", id: "overview" },
    { icon: "clipboard", label: "Мои заявки", id: "tickets" },
    { icon: "plus", label: "Сообщить", id: "create" },
    { icon: "bell", label: "Уведомления", id: "notifications" },
    { icon: "user", label: "Профиль", id: "profile" },
  ],
  worker: [
    { icon: "home", label: "Смена", id: "overview" },
    { icon: "clipboard", label: "Задания", id: "tickets" },
    { icon: "map", label: "Маршрут", id: "map" },
    { icon: "report", label: "Отчёты", id: "reports" },
    { icon: "bell", label: "Уведомления", id: "notifications" },
    { icon: "user", label: "Профиль", id: "profile" },
  ],
  dispatcher: [
    { icon: "home", label: "Ситуационный центр", id: "overview" },
    { icon: "map", label: "Живая карта", id: "map" },
    { icon: "clipboard", label: "Инциденты", id: "tickets" },
    { icon: "plus", label: "Создать заявку", id: "create" },
    { icon: "users", label: "Бригады", id: "brigades" },
    { icon: "clock", label: "SLA", id: "sla" },
    { icon: "checklist", label: "Операции", id: "operations" },
    { icon: "report", label: "Отчёты", id: "reports" },
    { icon: "bell", label: "Уведомления", id: "notifications" },
  ],
  admin: [
    { icon: "home", label: "Показатели", id: "overview" },
    { icon: "clipboard", label: "Заявки", id: "tickets" },
    { icon: "plus", label: "Создать заявку", id: "create" },
    { icon: "users", label: "Структура", id: "brigades" },
    { icon: "chart", label: "Аналитика", id: "analytics" },
    { icon: "clock", label: "SLA", id: "sla" },
    { icon: "building", label: "Инфраструктура", id: "assets" },
    { icon: "book", label: "Регламенты", id: "catalog" },
    { icon: "graduation", label: "Квалификации", id: "qualifications" },
    { icon: "badge", label: "Удостоверения", id: "certifications" },
    { icon: "checklist", label: "Операции", id: "operations" },
    { icon: "report", label: "Отчёты", id: "reports" },
    { icon: "history", label: "Аудит", id: "audit" },
    { icon: "bell", label: "Уведомления", id: "notifications" },
    { icon: "settings", label: "Управление", id: "admin" },
  ],
};

export const extraNavigation = { icon: "zones", label: "Зоны бригад", id: "zones" } as const;

export const managementNavigation = {
  icon: "settings",
  label: "Управление",
  id: "management",
} as const;

export const pageTitles: Record<string, string> = {
  overview: "Ситуационный центр",
  map: "Живая карта",
  tickets: "Заявки и инциденты",
  brigades: "Городские бригады",
  zones: "Зоны обслуживания",
  analytics: "Аналитика",
  sla: "Контроль SLA",
  assets: "Городская инфраструктура",
  catalog: "Регламенты и категории",
  qualifications: "Квалификации",
  certifications: "Удостоверения и допуски",
  operations: "Операционный контроль",
  reports: "Отчёты",
  audit: "Журнал аудита",
  profile: "Профиль",
  notifications: "Уведомления",
  create: "Новая заявка",
  admin: "Управление",
  management: "Управление",
  structure: "Структура",
};
