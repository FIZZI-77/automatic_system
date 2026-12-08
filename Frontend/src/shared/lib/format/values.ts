export type Dict = Record<string, unknown>;

export function text(value: unknown, fallback: unknown = "—") {
  if (value === null || value === undefined || value === "")
    return String(fallback);
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

export function timestamp(value: unknown) {
  const source =
    typeof value === "object" && value !== null && "seconds" in value
      ? (value as { seconds?: unknown }).seconds
      : value;
  const number = Number(source);
  if (!Number.isFinite(number) || number <= 0) return "—";
  return new Date(
    number > 10_000_000_000 ? number : number * 1000,
  ).toLocaleString("ru-RU");
}

export function enumLabel(value: unknown, labels: string[]) {
  return typeof value === "number"
    ? labels[value] || "UNKNOWN"
    : text(value, "UNKNOWN");
}
