// Gin принимает массивы как повторяющиеся параметры с одним именем.
export function withQuery(path: string, fields: unknown): string {
  const params = new URLSearchParams();
  for (const [name, field] of Object.entries(fields ?? {})) {
    for (const value of Array.isArray(field) ? field : [field]) {
      if (value == null) continue;
      if (typeof value === "object") {
        throw new TypeError(`Параметр ${name} не может быть объектом`);
      }
      params.append(name, String(value));
    }
  }
  if (!params.size) return path;
  return path + (path.includes("?") ? "&" : "?") + params.toString();
}
