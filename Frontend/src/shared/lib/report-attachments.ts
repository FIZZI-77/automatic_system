import { api } from "@/shared/api";
import { config } from "@/shared/config";

const types: Record<string, string> = {
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif", webp: "image/webp",
  pdf: "application/pdf", csv: "text/csv", xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
};

export const attachmentAccept = Object.keys(types).map((suffix) => "." + suffix).join(",");

// Пустой MIME встречается в браузерах Windows: используем лишь известное расширение.
// Сервер независимо проверяет запрос; accept у input не является проверкой.
export function attachmentType(file: File): string {
  const suffix = file.name.split(".").at(-1)?.toLowerCase() || "";
  const type = file.type || types[suffix];
  if (!type || !Object.values(types).includes(type)) throw new Error("Недопустимый формат: " + file.name);
  if (!file.size || file.size > 25 * 1024 * 1024) throw new Error("Файл должен быть от 1 байта до 25 МиБ: " + file.name);
  return type;
}

// Проверяем весь набор до первого PUT; при повторе используем подтверждённые ID этого черновика.
export async function uploadAttachments(files: File[], token: string, confirmed: WeakMap<File, string>): Promise<string[]> {
  if (files.length > 20) throw new Error("К одному акту можно приложить не больше 20 файлов");
  const pending = files.map((file) => ({ file, type: attachmentType(file) }));
  const ids: string[] = [];

  for (const { file, type } of pending) {
    const previous = confirmed.get(file);
    if (previous) {
      ids.push(previous);
      continue;
    }

    const slot = await api<{ file: { id: string }; upload_url: string }>(
      config.endpoints.filesUploadCreate, { name: file.name, size: file.size, content_type: type }, "POST", token,
    );
    const put = await fetch(slot.upload_url, { method: "PUT", headers: { "Content-Type": type }, body: file });
    if (!put.ok) throw new Error("Не удалось загрузить " + file.name);

    await api(config.endpoints.filesUploadConfirm, { file_id: slot.file.id }, "POST", token);
    confirmed.set(file, slot.file.id);
    ids.push(slot.file.id);
  }

  return ids;
}
