import { readFileSync } from "node:fs";
import path from "node:path";
import type { APIRequestContext } from "@playwright/test";
import { withQuery } from "../../src/shared/api/query";
import { gatewayUrl, repositoryRoot } from "./environment";

const spec = path.join(repositoryRoot, "API_Gateway", "src", "core", "handlers", "openapi.json");
const { paths } = JSON.parse(readFileSync(spec, "utf8")) as {
  paths: Record<string, Record<string, unknown>>;
};

export function gatewayRequest(
  request: APIRequestContext,
  route: string,
  { data, ...options }: { data?: unknown; headers?: Record<string, string> },
) {
  const methods = Object.keys(paths[route] ?? {}).filter((key) =>
    ["get", "post", "put", "patch", "delete"].includes(key),
  );
  if (methods.length !== 1) throw new Error(`Не удалось определить HTTP-метод для ${route}`);
  const method = methods[0].toUpperCase();
  const query = method === "GET" || method === "DELETE";
  return request.fetch(gatewayUrl + (query ? withQuery(route, data) : route), {
    ...options,
    method,
    data: query ? undefined : data,
  });
}
