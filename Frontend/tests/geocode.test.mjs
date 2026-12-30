import assert from "node:assert/strict";
import test from "node:test";

import { GET } from "../app/api/geocode/route.ts";

const lookup = (q) => GET(new Request("https://frontend.test/api/geocode?" + new URLSearchParams({ q })));

test("address suggestions never use an implicit provider", async (t) => {
  const original = process.env.NOMINATIM_URL;
  t.after(() => {
    if (original === undefined) delete process.env.NOMINATIM_URL;
    else process.env.NOMINATIM_URL = original;
  });

  const outbound = t.mock.method(globalThis, "fetch", () => {
    throw new Error("Unexpected outbound request");
  });

  for (const url of ["", " ", "not-a-url", "https://nominatim.openstreetmap.org/"]) {
    process.env.NOMINATIM_URL = url;
    const result = await lookup("Test street");
    assert.equal(result.status, 200);
    assert.equal((await result.json()).enabled, false);
  }

  process.env.NOMINATIM_URL = "http://geocode.internal/nominatim/";
  assert.equal((await lookup("a".repeat(257))).status, 400);
  assert.deepEqual(await (await lookup("ab")).json(), { suggestions: [] });
  assert.equal(outbound.mock.callCount(), 0);

  outbound.mock.mockImplementation(async (url, options) => {
    assert.equal(url.origin + url.pathname, "http://geocode.internal/nominatim/search");
    assert.equal(url.searchParams.get("q"), "Test street");
    assert.equal(options.redirect, "error");
    assert.ok(options.signal);
    return Response.json([{ place_id: 7, display_name: "Test street", lat: "55", lon: "37" }]);
  });

  const result = await lookup("  Test street  ");
  assert.equal(result.headers.get("cache-control"), "no-store");
  assert.deepEqual(await result.json(), {
    suggestions: [{ id: "7", address: "Test street", latitude: 55, longitude: 37 }],
  });

  outbound.mock.mockImplementation(async () => new Response(null, { status: 503 }));
  assert.equal((await lookup("Test street")).status, 503);
  assert.equal(outbound.mock.callCount(), 2);
});
