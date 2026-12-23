import { crc32, inflateSync } from "node:zlib";
import { expect } from "vitest";
import { createApiTemplate } from "../../../src/compiler/templates.js";
import { CONNECTION_ICON_SIZE as size, MAX_ICON_JSON_BYTES } from "../../../src/core/connection-icons.js";
import { mcpOrigin, origin } from "./host.js";

const admin = "/admin/connections";
export const iconPayload = (revision: number, value = 255) => ({ action: "replace", revision, width: size, height: size,
  pixels: Buffer.alloc(size * size * 4, value).toString("base64") });

export async function connectionIconTrace(send: (request: Request) => Promise<Response>, restart?: () => Promise<void>) {
  const request = (path: string, init?: RequestInit) => send(new Request(new URL(path, origin), init));
  const setup = async (body: Record<string, unknown> = {}) =>
    (await request("/__test", { method: "POST", body: JSON.stringify(body) })).json();
  let cookie = (await setup({ manualGraph: true })).session;
  const post = (path: string, body: unknown, headers?: HeadersInit) => request(path, { method: "POST",
    headers: headers ?? { Cookie: cookie, Origin: origin, "X-Xeno-Control-Plane": "1", "Content-Type": "application/json" },
    body: JSON.stringify(body) });
  const get = (path: string, method = "GET") => request(path, { method, headers: { Cookie: cookie } });
  const json = async (promise: Promise<Response>, status = 200) => {
    const response = await promise;
    const body = await response.json();
    expect(response.status, JSON.stringify(body)).toBe(status);
    return body;
  };
  const { spec, policy } = createApiTemplate("openapi-3.1", "bearer");
  const preview = await json(post(admin + "/import/inspect", { spec: JSON.stringify(spec) }));
  const custom = await json(post(admin + "/import", {
    spec: JSON.stringify(spec), alias: "demo_custom", serviceId: "zotero", providerSubject: "example-account",
    baseOrigin: preview.baseOrigin, basePath: preview.basePath, confirmDestination: true,
    allowWrite: false, allowDestructive: false, credential: "synthetic-bearer",
    operations: [{ operationKey: preview.operations[0].operationKey, effect: "read", explicitWriteApproval: false,
      explicitDestructiveApproval: false }]
  }), 201);
  const zotero = await json(post(admin + "/zotero/key", { alias: "demo_zotero", key: "with_notes" }), 201);
  const microsoft = await json(post(admin + "/microsoft/access-token", {
    alias: "demo_todo", profile: "ms-todo", accessToken: "fixture-graph-access-demo"
  }), 201);
  for (const [setup, mark] of [[custom, "generic-"], [zotero, "zotero"], [microsoft, "microsoft"]] as const) {
    expect(setup.appearanceUrl).toBe(`${admin}/${setup.connection.connectionId}/appearance?setup=1`);
    const response = await get(setup.appearanceUrl);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-security-policy")).toContain("img-src 'self'");
    const html = await response.text();
    expect(html).toContain("Choose a connection icon");
    expect(html).toContain("mark-" + mark);
    expect(html).toContain("Skip for now");
  }
  const customId = custom.connection.connectionId;
  const icon = `${admin}/${customId}/icon`;
  const before = await json(get(admin));
  const grant = await json(request("/__grant", { method: "POST", body: JSON.stringify({ id: customId, scope: "zotero:read" }) }));
  const tools = () => request(`${mcpOrigin}/mcp/c/${customId}`, { method: "POST", headers: {
    Authorization: `Bearer ${grant.token}`, Accept: "application/json, text/event-stream", "Content-Type": "application/json"
  }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }) });
  const beforeTools = await tools();
  expect(beforeTools.status).toBe(200);
  const acceptedTools = await beforeTools.text();
  const listed = JSON.parse(acceptedTools).result.tools as { name: string }[];
  expect(listed.map(tool => tool.name)).toEqual(["zotero_list_records"]);

  expect((await request(icon)).status).toBe(401);
  expect((await request(mcpOrigin + icon, { headers: { Cookie: cookie } })).status).toBe(421);
  expect((await request(icon, { headers: { Cookie: cookie, "Sec-Fetch-Site": "same-site" } })).status).toBe(403);
  expect((await post(icon, iconPayload(0), { Cookie: cookie, Origin: origin, "Content-Type": "application/json" })).status).toBe(403);
  expect((await post(icon, iconPayload(0), { Cookie: cookie, Origin: "https://other.example", "Content-Type": "application/json",
    "X-Xeno-Control-Plane": "1" })).status).toBe(403);
  expect((await post(icon, { ...iconPayload(0), width: size + 1 })).status).toBe(400);
  expect((await post(icon, { ...iconPayload(0), pixels: "<svg/>" })).status).toBe(400);
  expect((await post(icon, { ...iconPayload(0), pixels: iconPayload(0).pixels.slice(1) + "!" })).status).toBe(400);
  expect((await post(icon, { ...iconPayload(0), pixels: "a".repeat(MAX_ICON_JSON_BYTES + 1) })).status).toBe(413);
  expect((await get(icon)).status).toBe(404);
  expect((await json(post(icon, iconPayload(0)))).icon).toEqual({ revision: 1, hasIcon: true });
  const image = await get(icon);
  expect(image.status).toBe(200);
  expect(image.headers.get("content-type")).toBe("image/png");
  expect(image.headers.get("cache-control")).toBe("private, no-store");
  expect(image.headers.get("cross-origin-resource-policy")).toBe("same-origin");
  expect(image.headers.get("x-content-type-options")).toBe("nosniff");
  const png = Buffer.from(await image.arrayBuffer());
  expect(png.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
  expect([png.readUInt32BE(16), png.readUInt32BE(20)]).toEqual([size, size]);
  const revision = /data-revision="(\d+)"/;
  const currentRevision = async () => (await (await get(custom.appearanceUrl)).text()).match(revision)?.[1];
  const firstRevision = await currentRevision();
  expect(firstRevision).toBe("1");
  const replacement = iconPayload(1, 37);
  for (const invalid of [{ ...replacement, width: size - 1 }, { ...replacement, pixels: replacement.pixels.slice(1) + "!" }]) {
    expect((await post(icon, invalid)).status).toBe(400);
    expect(Buffer.from(await (await get(icon)).arrayBuffer())).toEqual(png);
    expect(await currentRevision()).toBe(firstRevision);
  }
  const chunks: string[] = [];
  for (let offset = 8; offset < png.length;) {
    const length = png.readUInt32BE(offset);
    const end = offset + 8 + length;
    chunks.push(png.toString("ascii", offset + 4, offset + 8));
    expect(png.readUInt32BE(end)).toBe(crc32(png.subarray(offset + 4, end)));
    offset = end + 4;
  }
  expect(chunks).toEqual(["IHDR", "IDAT", "IEND"]);
  expect(png.toString("ascii", 37, 41)).toBe("IDAT");
  const rows = inflateSync(png.subarray(41, 41 + png.readUInt32BE(33)));
  expect(rows.length).toBe(size * (size * 4 + 1));
  const expectedRows = Buffer.alloc(rows.length, 255);
  for (let i = 0; i < rows.length; i += size * 4 + 1) expectedRows[i] = 0;
  expect(rows).toEqual(expectedRows);
  const head = await get(icon, "HEAD");
  expect(head.status).toBe(200);
  expect((await head.arrayBuffer()).byteLength).toBe(0);
  if (restart) await restart();
  else await setup({ restart: true });
  expect(Buffer.from(await (await get(icon)).arrayBuffer())).toEqual(png);
  expect((await get("/admin")).status).toBe(200);
  expect(await (await get("/admin")).text()).toContain(`src="${icon}"`);
  expect(await json(get(admin))).toEqual(before);
  expect(await (await tools()).text()).toEqual(acceptedTools);

  const conflicting = await Promise.all([post(icon, iconPayload(1, 67)), post(icon, { action: "delete", revision: 1 })]);
  expect(conflicting.map(response => response.status).sort()).toEqual([200, 409]);
  expect((await post(icon, { action: "delete", revision: 1 })).status).toBe(409);
  expect((await json(post(icon, { action: "delete", revision: 2 }))).icon).toEqual({ revision: 3, hasIcon: false });
  expect((await get(icon)).status).toBe(404);
  expect(await (await get(custom.appearanceUrl)).text()).toContain("Default icon");
  expect((await post(icon, iconPayload(0))).status).toBe(409);
  await json(post(icon, iconPayload(3)));
  expect(await (await tools()).text()).toEqual(acceptedTools);

  await json(post(`${admin}/${customId}/disable`, {}));
  expect(await (await get("/admin")).text()).toContain(`href="${admin}/${customId}/appearance"`);
  await json(post(icon, iconPayload(4, 44)));
  const disabledSummary = await json(get(admin));
  const oldCookie = cookie;
  cookie = (await setup({ contractReset: true })).session;
  expect((await request(icon, { headers: { Cookie: oldCookie } })).status).toBe(401);
  expect((await get(icon)).status).toBe(423);
  expect((await post(icon, { action: "delete", revision: 5 })).status).toBe(423);
  await setup({ releaseResetLock: true });
  expect(await json(get(admin))).toEqual(disabledSummary);
  expect((await get(icon)).status).toBe(200);
  await json(post(`${admin}/${customId}/delete`, {}));
  expect((await get(icon)).status).toBe(404);
  expect((await post(icon, iconPayload(5))).status).toBe(404);
}
