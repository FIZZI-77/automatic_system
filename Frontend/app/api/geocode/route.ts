type NominatimResult = {
  place_id: number;
  display_name: string;
  lat: string;
  lon: string;
};

const maxQueryLength = 256;
const unavailableMessage = "Поиск адреса недоступен. Укажите место на карте.";

function approvedSearchURL(): URL | undefined {
  const configured = process.env.NOMINATIM_URL?.trim();

  if (!configured) return;

  try {
    const url = new URL(configured);
    const host = url.hostname.toLowerCase().replace(/\.$/, "");

    if (
      !["http:", "https:"].includes(url.protocol) ||
      url.username || url.password || url.search || url.hash ||
      host === "nominatim.openstreetmap.org" ||
      host.endsWith(".nominatim.openstreetmap.org")
    ) return;

    url.pathname = url.pathname.replace(/\/+$/, "") + "/search";
    return url;
  } catch {
    return;
  }
}

function reply(payload: object, status = 200) {
  return Response.json(payload, { status, headers: { "Cache-Control": "no-store" } });
}

export async function GET(request: Request) {
  const input = new URL(request.url).searchParams.get("q") || "";

  if (input.length > maxQueryLength) {
    return reply({ error: "Адрес слишком длинный" }, 400);
  }

  const query = input.trim();

  if (query.length < 3) return reply({ suggestions: [] });

  const url = approvedSearchURL();

  // Suggestions are optional. Never send an address to a fallback provider.
  if (!url) return reply({ suggestions: [], enabled: false });

  url.search = new URLSearchParams({
    format: "jsonv2",
    addressdetails: "1",
    limit: "6",
    countrycodes: "ru",
    "accept-language": "ru",
    q: query,
  }).toString();

  try {
    const response = await fetch(url, {
      headers: { "User-Agent": "automatic-city-services/1.0" },
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });

    if (!response.ok) return reply({ error: unavailableMessage }, 503);

    const results = (await response.json()) as NominatimResult[];

    return reply({
      suggestions: results.slice(0, 6).map((result) => ({
        id: String(result.place_id),
        address: result.display_name,
        latitude: Number(result.lat),
        longitude: Number(result.lon),
      })),
    });
  } catch {
    return reply({ error: unavailableMessage }, 503);
  }
}
