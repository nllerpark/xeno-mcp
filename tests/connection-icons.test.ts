import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
import { crc32 } from "node:zlib";
import { expect, it } from "vitest";
import { CONNECTION_ICON_SIZE, encodeConnectionIcon } from "../src/core/connection-icons.js";
import { createApiTemplate } from "../src/compiler/templates.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { CONNECTION_ICON_SCRIPT, connectionProviderMark } from "../src/server/connection-icon-ui.js";
import { sanitizeConnectionForDisplay } from "../src/core/control-plane-store.js";
import { connectionCards } from "../src/server/connection-dashboard-ui.js";
import { fixtureHost, origin } from "./fixtures/integrations/host.js";
import { iconPayload } from "./fixtures/integrations/connection-icon-trace.js";

it("persists icons across SQLite reopen and purges them on connection and owner deletion", async () => {
  const directory = mkdtempSync(join(tmpdir(), "xeno-icons-"));
  const dbPath = join(directory, "icons.sqlite");
  let driver = new NodeSqliteDriver(dbPath);
  let send = fixtureHost(driver);
  const admin = "/admin/connections";
  const request = (path: string, init?: RequestInit) => send(new Request(origin + path, init));
  const { session } = await (await request("/__test")).json();
  const headers = { Cookie: session, Origin: origin, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1" };
  const post = (path: string, body: unknown) => request(path, { method: "POST", headers, body: JSON.stringify(body) });
  const { spec, policy } = createApiTemplate("openapi-3.1", "bearer");
  async function add(alias: string) {
    const response = await post(admin, { spec, policy, alias, providerSubject: "sample account",
      initialCredential: { accessToken: "fixture-secret", grantedScopes: ["example-api:read"] } });
    expect(response.status).toBe(201);
    return (await response.json()).connection.connectionId as string;
  }
  try {
    const id = await add("demo_example");
    const icon = `${admin}/${id}/icon`;
    let store = new SqlAtomicStateStore(driver);
    const before = (await store.getConnection(id))!;
    expect((await post(icon, iconPayload(0))).status).toBe(200);
    expect(await store.getConnection(id)).toEqual(before);
    driver.close();
    driver = new NodeSqliteDriver(dbPath);
    send = fixtureHost(driver);
    store = new SqlAtomicStateStore(driver);
    expect((await request(icon, { headers })).status).toBe(200);
    expect(await store.getConnection(id)).toEqual(before);
    expect((await post(icon, { action: "delete", revision: 0 })).status).toBe(409);
    const second = await add("demo_second");
    expect((await post(`${admin}/${second}/icon`, iconPayload(0))).status).toBe(200);
    await store.deleteConnectionAtomic(id, before.ownerPrincipal, Date.now());
    expect(driver.all("SELECT connection_id FROM connection_icons")).toEqual([{ connection_id: second }]);
    driver.run("DELETE FROM owner_binding WHERE singleton = 1");
    expect(driver.all("SELECT connection_id FROM connection_icons")).toEqual([]);
  } finally {
    driver.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

it("rechecks the session and connection after an asynchronous request body", async () => {
  const db = new NodeSqliteDriver(":memory:");
  try {
    const send = fixtureHost(db);
    const request = (path: string, init?: RequestInit) => send(new Request(origin + path, init));
    const setup = async (body: Record<string, unknown> = {}) =>
      (await request("/__test", { method: "POST", body: JSON.stringify(body) })).json();
    const { session } = await setup();
    const headers = { Cookie: session, Origin: origin, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1" };
    const admin = "/admin/connections";
    const post = (path: string, body: unknown) => request(path, { method: "POST", headers, body: JSON.stringify(body) });
    const { spec, policy } = createApiTemplate("openapi-3.1", "none");
    const { connection } = await (await post(admin, { spec, policy, alias: "demo_wait", providerSubject: "sample" })).json();
    const icon = `${admin}/${connection.connectionId}/icon`;
    const store = new SqlAtomicStateStore(db);
    const initial = (await store.getConnection(connection.connectionId))!;
    for (const change of ["disable", "reset"] as const) {
      let requested!: () => void;
      const reading = new Promise<void>(resolve => { requested = resolve; });
      let complete!: (value: Uint8Array) => void;
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          requested();
          return new Promise<void>(resolve => {
            complete = value => { controller.enqueue(value); controller.close(); resolve(); };
          });
        }
      }, { highWaterMark: 0 });
      const response = request(icon, { method: "POST", headers, body, duplex: "half" } as RequestInit);
      await reading;
      if (change === "disable") expect((await post(`${admin}/${connection.connectionId}/disable`, {})).status).toBe(200);
      else await setup({ contractReset: true });
      complete(new TextEncoder().encode(JSON.stringify(iconPayload(0))));
      expect((await response).status).toBe(change === "disable" ? 409 : 403);
      expect(await store.listConnectionIcons(initial.ownerPrincipal)).toEqual(new Map());
    }
  } finally { db.close(); }
});

it("reserves provider icons for matching managed IDs, profiles, auth and origins", async () => {
  const db = new NodeSqliteDriver(":memory:");
  try {
    const send = fixtureHost(db);
    const { session } = await (await send(new Request(origin + "/__test"))).json();
    const headers = { Cookie: session, Origin: origin, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1" };
    const res = await send(new Request(origin + "/admin/connections/zotero/key", { method: "POST", headers,
      body: JSON.stringify({ alias: "demo_zotero", key: "with_notes" }) }));
    expect(res.status).toBe(201);
    const { connection } = await res.json();
    const zotero = (await new SqlAtomicStateStore(db).getConnection(connection.connectionId))!;
    expect(connectionProviderMark(zotero)).toBe("zotero");
    expect(connectionProviderMark({ ...zotero, authMode: "oauth1_zotero" })).toBe("zotero");
    const counterfeit = { ...zotero, compiledIr: { ...zotero.compiledIr, baseOrigin: "https://api.zotero.org.example" } };
    const genericMark = connectionProviderMark(counterfeit);
    expect(genericMark).toMatch(/^generic-[0-3]$/);
    expect(connectionProviderMark({ ...counterfeit, alias: "new_alias" })).toBe(genericMark);
    expect(connectionProviderMark({ ...zotero, authMode: "api_key_header" })).toMatch(/^generic-/);
    expect(connectionProviderMark({ ...zotero, providerId: "different" })).toMatch(/^generic-/);
    const legacy = { ...zotero, authMode: "oauth1_zotero" as const, status: "disabled" as const,
      compiledIr: { ...zotero.compiledIr, operations: [] } };
    const card = connectionCards([sanitizeConnectionForDisplay(legacy)], "fixture-csrf", false,
      new Map([[legacy.connectionId, { mark: connectionProviderMark(legacy), icon: { revision: 0, hasIcon: false } }]]));
    expect(card).toContain("0 tools");
    expect(card).toContain("Disabled");
    expect(card).toContain("mark-zotero");
    expect(card).toContain(`/${legacy.connectionId}/appearance`);
    expect(card).toContain("Add icon");
  } finally { db.close(); }
});


const iconSize = CONNECTION_ICON_SIZE;
const pixelCount = iconSize ** 2 * 4;
const tick = () => new Promise<void>(resolve => setImmediate(resolve));
const endpoint = "/admin/connections/conn_0000000000000001/icon";
const bitmap = { width: 60, height: 50, close() {} };

function previewHarness(decode: (source: Blob) => Promise<typeof bitmap> = async () => bitmap,
  respond: () => Promise<{ ok: boolean }> = async () => ({ ok: true })) {
  const element = () => Object.assign(new EventTarget(), {
    hidden: true, disabled: false, textContent: "", value: "", focus() {}
  });
  const input = Object.assign(element(), { files: [] as Blob[] });
  const save = element(), cancel = element(), remove = element(), status = element();
  const form = Object.assign(element(), { querySelector: (query: string) => query === "input" ? input : save });
  const draws: number[][] = [];
  const context = { clearRect() {}, drawImage(_source: unknown, ...args: number[]) { draws.push(args); },
    getImageData: () => ({ data: new Uint8ClampedArray(pixelCount) }), imageSmoothingEnabled: false, imageSmoothingQuality: "low" };
  const preview = Object.assign(element(), { querySelector: () => ({ width: iconSize, height: iconSize, getContext: () => context }) });
  const controls: Record<string, unknown> = { form, "[data-icon-preview]": preview, "[data-icon-status]": status,
    "[data-icon-cancel]": cancel, "[data-icon-delete]": remove };
  const calls: { path: string; init: RequestInit }[] = [];
  const decoded: string[] = [];
  const destinations: string[] = [];
  runInNewContext(CONNECTION_ICON_SCRIPT, {
    AbortSignal, URL, btoa, Uint8Array,
    document: { querySelector: () => ({ querySelector: (query: string) => controls[query], dataset: { endpoint, revision: "4" } }) },
    createImageBitmap: (source: Blob) => { decoded.push(source.type); return decode(source); },
    fetch: (path: string, init: RequestInit) => { calls.push({ path, init }); return respond(); },
    location: { href: origin + "/appearance", replace: (href: string) => { destinations.push(href); } }
  });
  return {
    draws, decoded, calls, destinations, context, preview, save, remove, input, cancel, status,
    select(file: Blob) { input.files = [file]; input.dispatchEvent(new Event("change")); },
    submit() { form.dispatchEvent(new Event("submit", { cancelable: true })); }
  };
}

function pngSource(width = 96, height = 96) {
  const png = Buffer.from(encodeConnectionIcon(new Uint8Array(pixelCount)), "base64");
  png.writeUInt32BE(width, 16);
  png.writeUInt32BE(height, 20);
  png.writeUInt32BE(crc32(png.subarray(12, 29)), 29);
  return png;
}

// Minimal containers exercise identification and dimension checks before the mocked decoder.
function jpegSource(width: number, height: number, frameMarker = 0xc0) {
  return Buffer.from([0xff, 0xd8, 0xff, frameMarker, 0, 11, 8,
    height >> 8, height & 255, width >> 8, width & 255, 1, 1, 0x11, 0,
    0xff, 0xda, 0, 8, 1, 1, 0, 0, 63, 0, 0x34, 0xff, 0xd9]);
}

function webpChunk(kind: string, payload: Buffer) {
  const chunk = Buffer.alloc(8 + payload.length + (payload.length % 2));
  chunk.write(kind);
  chunk.writeUInt32LE(payload.length, 4);
  payload.copy(chunk, 8);
  return chunk;
}

function webp(...chunks: Buffer[]) {
  const header = Buffer.from("RIFF....WEBP");
  header.writeUInt32LE(4 + chunks.reduce((sum, chunk) => sum + chunk.length, 0), 4);
  return Buffer.concat([header, ...chunks]);
}

function webpFrame(width: number, height: number, lossy = false) {
  if (lossy) {
    const payload = Buffer.from([0x10, 0, 0, 0x9d, 0x01, 0x2a, 0, 0, 0, 0]);
    payload.writeUInt16LE(width, 6);
    payload.writeUInt16LE(height, 8);
    return webpChunk("VP8 ", payload);
  }
  const payload = Buffer.from([0x2f, 0, 0, 0, 0]);
  payload.writeUInt32LE((width - 1) | ((height - 1) << 14), 1);
  return webpChunk("VP8L", payload);
}

function webpExtended(width: number, height: number, flags = 0x20) {
  const payload = Buffer.alloc(10);
  payload[0] = flags;
  payload.writeUIntLE(width - 1, 4, 3);
  payload.writeUIntLE(height - 1, 7, 3);
  return webpChunk("VP8X", payload);
}

const localFile = (bytes: Uint8Array) => new Blob([new Uint8Array(bytes)]);

it("previews PNG, baseline and progressive JPEG, and static WebP locally and saves 96px pixels", async () => {
  const ui = previewHarness();
  for (const [type, bytes] of [
    ["image/png", pngSource()], ["image/jpeg", jpegSource(60, 50)], ["image/jpeg", jpegSource(60, 50, 0xc2)],
    ["image/webp", webp(webpFrame(60, 50))], ["image/webp", webp(webpFrame(60, 50, true))],
    ["image/webp", webp(webpExtended(60, 50), webpChunk("ICCP", Buffer.alloc(300_000)), webpFrame(60, 50))]
  ] as const) {
    ui.select(localFile(bytes));
    await tick();
    expect(ui.preview.hidden).toBe(false);
    expect(ui.decoded.at(-1)).toBe(type);
    expect(ui.calls).toHaveLength(0);
    ui.cancel.dispatchEvent(new Event("click"));
    expect(ui.preview.hidden).toBe(true);
  }
  ui.select(localFile(pngSource()));
  await tick();
  expect(ui.draws.at(-1)).toEqual([5, 0, 50, 50, 0, 0, 96, 96]);
  expect(ui.context.imageSmoothingEnabled).toBe(true);
  expect(ui.context.imageSmoothingQuality).toBe("high");
  ui.submit();
  await tick();
  expect(ui.calls).toHaveLength(1);
  expect(ui.calls[0]?.path).toBe(endpoint);
  expect(ui.calls[0]?.init).toMatchObject({ method: "POST", credentials: "same-origin", headers: { "X-Xeno-Control-Plane": "1" } });
  expect(JSON.parse(ui.calls[0]!.init.body as string)).toEqual({ action: "replace", revision: 4, width: 96, height: 96,
    pixels: "A".repeat(49152) });
  expect(ui.destinations).toEqual([origin + "/appearance?saved=1"]);
});

it("rejects oversized, malformed and active sources before decode and discards previously selected pixels", async () => {
  const ui = previewHarness();
  const brokenPng = pngSource();
  brokenPng[32] ^= 1;
  const oversizedJpegHeader = Buffer.concat([Buffer.from([0xff, 0xd8]),
    ...Array.from({ length: 5 }, () => Buffer.concat([Buffer.from([0xff, 0xe1, 0xff, 0xff]), Buffer.alloc(65533)])),
    jpegSource(60, 50).subarray(2)]);
  const malformedWebp = webp(webpFrame(60, 50));
  malformedWebp.writeUInt32LE(0xffffffff, 16);
  const cases = [
    pngSource(8193, 1), pngSource(4096, 4096), brokenPng, pngSource().subarray(0, 32),
    jpegSource(8193, 1), jpegSource(0, 60), jpegSource(60, 60, 0xc3), jpegSource(60, 60).subarray(0, 12), oversizedJpegHeader,
    webp(webpFrame(8193, 1)), webp(webpFrame(4096, 4096, true)), malformedWebp,
    webp(webpExtended(60, 50), webpFrame(60, 51)), webp(webpExtended(60, 50, 2), webpFrame(60, 50)),
    webp(webpFrame(60, 50), webpFrame(60, 50, true)), Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'/>"),
    Buffer.from("<!doctype html><script>void 0</script>"), Buffer.alloc(5 * 1024 * 1024 + 1)
  ];
  ui.select(localFile(pngSource()));
  await tick();
  expect(ui.preview.hidden).toBe(false);
  for (const bytes of cases) {
    ui.select(localFile(bytes));
    await tick();
    expect(ui.preview.hidden).toBe(true);
    expect(ui.save.disabled).toBe(true);
    expect(ui.status.textContent).toContain("Choose a readable");
    ui.submit();
  }
  expect(ui.decoded).toEqual(["image/png"]);
  expect(ui.calls).toEqual([]);
  expect(ui.remove.disabled).toBe(false);
});

it("rejects a bitmap with unsafe dimensions even after an accepted header", async () => {
  let closed = false;
  const ui = previewHarness(async () => ({ width: 8193, height: 1, close() { closed = true; } }));
  ui.select(localFile(pngSource()));
  await tick();
  expect(ui.decoded).toEqual(["image/png"]);
  expect(closed).toBe(true);
  expect(ui.draws).toHaveLength(0);
  expect(ui.save.disabled).toBe(true);
});

it("keeps Restore default as the only mutation when a delayed bitmap completes during the request", async () => {
  let resolveBitmap!: (result: typeof bitmap) => void;
  let resolveRequest!: (result: { ok: boolean }) => void;
  let closed = false;
  const ui = previewHarness(() => new Promise(resolve => { resolveBitmap = resolve; }),
    () => new Promise(resolve => { resolveRequest = resolve; }));
  ui.select(localFile(pngSource()));
  await tick();
  expect(ui.decoded).toEqual(["image/png"]);
  ui.remove.dispatchEvent(new Event("click"));
  ui.remove.dispatchEvent(new Event("click"));
  ui.submit();
  resolveBitmap({ ...bitmap, close() { closed = true; } });
  await tick();
  expect(closed).toBe(true);
  expect(ui.preview.hidden).toBe(true);
  expect(ui.draws).toHaveLength(0);
  expect(ui.save.disabled && ui.input.disabled && ui.remove.disabled && ui.cancel.disabled).toBe(true);
  expect(ui.status.textContent).toBe("Restoring default icon…");
  ui.select(localFile(pngSource()));
  ui.submit();
  expect(ui.calls).toHaveLength(1);
  expect(JSON.parse(ui.calls[0]!.init.body as string)).toEqual({ revision: 4, action: "delete" });
  resolveRequest({ ok: true });
  await tick();
  expect(ui.destinations).toEqual([origin + "/appearance?restored=1"]);
  expect(ui.save.disabled && ui.input.disabled && ui.remove.disabled && ui.cancel.disabled).toBe(true);
  ui.remove.dispatchEvent(new Event("click"));
  ui.submit();
  expect(ui.calls).toHaveLength(1);
  expect(ui.decoded).toHaveLength(1);
});
