export type Role = "user" | "worker" | "dispatcher" | "admin";

export const roleNames: Record<Role, string> = {
  user: "Житель",
  worker: "Работник",
  dispatcher: "Диспетчер",
  admin: "Администратор",
};

export function normalizeRole(roles: string[] = []): Role {
  const normalized = roles.map((role) => role.toLowerCase());
  if (normalized.includes("admin")) return "admin";
  if (normalized.includes("dispatcher")) return "dispatcher";
  if (
    normalized.some((role) => ["worker", "brigade", "employee"].includes(role))
  )
    return "worker";
  return "user";
}
