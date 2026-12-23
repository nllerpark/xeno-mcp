import { build } from "esbuild";
import { request as nodeRequest } from "node:http";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { expect, it } from "vitest";
import { fixturePasskey } from "./fixtures/integrations/fixture-passkey.js";
import { academicFixture, academicOrigin as origin, academicSession as session } from "./fixtures/integrations/academic-host.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { startNodeXenoHost } from "../src/hosts/node/server.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { ACADEMIC_PATH as addPath } from "../src/server/academic-settings.js";

type Send = (path: string, init?: RequestInit) => Promise<Response>;

const keySet = { openAlexKey: "mock-openalex-key", crossrefKey: "mock-crossref-key",
  semanticScholarKey: "mock-semantic-key", crossrefEmail: "fixture-contact@example.test" };
const replacedKey = "mock-second-openalex";
const secrets = /mock-(?:openalex-key|crossref-key|semantic-key|second-openalex)|fixture-contact@example.test/;

function ui(send: Send) {
  const get = (path: string) => send(path, { headers: { Cookie: session } });
  const json = (path: string, body: object = {}) => send(path, { method: "POST",
    headers: { Cookie: session, Origin: origin, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1" },
    body: JSON.stringify(body)
  });
  async function form(path: string) {
    const page = await get(path);
    expect(page.status).toBe(200);
    expect(page.headers.get("cache-control")).toContain("no-store");
    const html = await page.text();
    expect(html).not.toMatch(secrets);
    const csrf = /name="csrf_token" value="([^"]+)"/.exec(html)?.[1];
    expect(csrf).toBeTruthy();
    const fields: Record<string, string> = { csrf_token: csrf! };
    for (const name of ["generation", "version"]) {
      const value = new RegExp('name="' + name + '" value="(\\d+)"').exec(html)?.[1];
      if (value) fields[name] = value;
    }
    const cookie = session + "; " + page.headers.get("set-cookie")!.split(";")[0];
    return {
      html,
      submit: (extra: Record<string, string> = {}, headers: Record<string, string> = {}) => send(path, {
        method: "POST", headers: { Cookie: cookie, Origin: origin, "Content-Type": "application/x-www-form-urlencoded", ...headers },
        body: new URLSearchParams({ ...fields, ...extra }).toString()
      })
    };
  }
  async function add(alias?: string) {
    const formPage = await form(addPath);
    expect(formPage.html).toContain("arXiv uses no API key");
    const response = await formPage.submit(alias ? { alias } : {});
    expect(response.status, await response.clone().text()).toBe(303);
    return response.headers.get("location")!.split("?")[0]!;
  }
  return { get, json, form, add };
}

function rpc(send: Send, path: string, token?: string, name?: string, args: object = {}) {
  return send(path, { method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
      ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: name ? "tools/call" : "tools/list",
      params: name ? { name, arguments: args } : {} })
  });
}

async function result(response: Response) {
  expect(response.status, await response.clone().text()).toBe(200);
  const { result } = await response.json();
  const text = result.content[0].text;
  expect(text).not.toMatch(secrets);
  return { result, data: JSON.parse(text) };
}

async function zenodoTrace(send: Send, grant: (id: string, scope: string) => Promise<string>) {
  const uiOwner = ui(send);
  const setup = "/admin/connections/scholarly";
  expect((await uiOwner.json(setup, { catalog: "academic" })).status).toBe(400);
  const registered = await uiOwner.json(setup, { catalog: "zenodo" });
  expect(registered.status, await registered.clone().text()).toBe(201);
  const { connection } = await registered.json();
  expect(connection).toMatchObject({ authMode: "zenodo_public", approvedScopes: ["zenodo:read"], hasCredential: false });
  const existing = await (await uiOwner.json(setup, { catalog: "zenodo" })).json();
  expect(existing.connection.connectionId).toBe(connection.connectionId);

  const path = "/mcp/c/" + connection.connectionId;
  const unrelated = await grant(connection.connectionId, "academic:read");
  const wrongTools = await (await rpc(send, path, unrelated)).json();
  expect(wrongTools.result.tools).toEqual([]);
  const token = await grant(connection.connectionId, "zenodo:read");
  const tools = await (await rpc(send, path, token)).json();
  expect(tools.result.tools.map((tool: { name: string }) => tool.name)).toEqual(["zenodo_search", "zenodo_get_record"]);
  expect(tools.result.tools.every((tool: { annotations: { readOnlyHint: boolean } }) => tool.annotations.readOnlyHint)).toBe(true);
  const invalid = await rpc(send, path, token, "zenodo_get_record", { id: "https://example.org/" });
  const error = await invalid.json();
  expect(error.error || error.result?.isError).toBeTruthy();
  const available = await result(await rpc(send, path, token, "zenodo_get_record", { id: "123" }));
  expect(available.data).toMatchObject({ untrustedContent: true, records: [{ id: "123", title: "Public dataset",
    files: [{ downloadUrl: "https://zenodo.org/api/records/123/files/data.csv/content" }, { downloadUrl: null }] }] });
  const cooling = await result(await rpc(send, path, token, "zenodo_search", { query: "numerical methods" }));
  expect(cooling.result.isError).toBe(true);
  expect(cooling.data.error).toBe("zenodo_cooldown");
  expect((await uiOwner.json("/admin/connections/" + connection.connectionId + "/disable")).status).toBe(200);
  const disabled = await (await rpc(send, path, token)).json();
  expect(disabled.result.tools).toEqual([]);
}

it("adds keyless in the administrator UI and serves only granted read tools over local Node HTTP", async () => {
  const driver = new NodeSqliteDriver(":memory:");
  const store = new SqlAtomicStateStore(driver);
  const h = academicFixture(store);
  const node = await startNodeXenoHost({ ...h.env, dbPath: ":memory:", driver, port: 0 });
  try {
    await h.seed();
    const send: Send = (path, init) => new Promise((resolve, reject) => {
      const outgoing = nodeRequest(node.listenUrl + path, {
        method: init?.method, headers: { Host: new URL(origin).host, ...init?.headers }
      }, incoming => {
        const chunks: Buffer[] = [];
        incoming.on("data", (chunk: Buffer) => chunks.push(chunk));
        incoming.on("error", reject);
        incoming.on("end", () => {
          const headers = new Headers();
          for (let index = 0; index < incoming.rawHeaders.length; index += 2) {
            headers.append(incoming.rawHeaders[index]!, incoming.rawHeaders[index + 1]!);
          }
          resolve(new Response(Buffer.concat(chunks).toString("utf8"), { status: incoming.statusCode, headers }));
        });
      });
      outgoing.on("error", reject);
      outgoing.end(init?.body);
    });
    const ownerUi = ui(send);
    expect((await send(addPath)).headers.get("location")).toBe("/admin/login");
    expect((await ownerUi.get("/admin")).status).toBe(200);
    expect(await (await ownerUi.get("/admin")).text()).toContain("Add Academic Search");
    const bad = await ownerUi.form(addPath);
    expect((await bad.submit({}, { Origin: "https://different.example.test" })).status).toBe(403);
    expect((await bad.submit({ csrf_token: "bad" })).status).toBe(403);
    const edit = await ownerUi.add();
    const id = edit.split("/").at(-1)!;
    const path = "/mcp/c/" + id;
    expect((await rpc(send, path)).status).toBe(401);
    const wrong = await h.grant("/mcp", id, 1, false);
    const unrelated = await (await rpc(send, "/mcp", wrong)).json();
    expect(unrelated.result.tools).toEqual([]);
    const token = await h.grant(path, id, 1);
    const list = await (await rpc(send, path, token)).json();
    const annotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };
    const academicTools = ["get_openalex_paper", "search_papers"];
    expect(list.result.tools).toHaveLength(2);
    expect(list.result.tools).toEqual(expect.arrayContaining(academicTools.map(name => expect.objectContaining({ name, annotations }))));
    expect(JSON.stringify(list)).not.toMatch(/openAlexKey|crossrefKey|semanticScholarKey/);
    const unifiedToken = await h.grant("/mcp", id, 1);
    const unified = await (await rpc(send, "/mcp", unifiedToken)).json();
    expect(unified.result.tools).toEqual(expect.arrayContaining(academicTools.map(name => expect.objectContaining({
      name: "academic__" + name, annotations
    }))));
    const { data } = await result(await rpc(send, "/mcp", unifiedToken, "academic__search_papers", { query: "scientific computing" }));
    expect(data).toMatchObject({ status: "partial", partial: true });
    expect(data.papers).toHaveLength(3);
    expect(h.requests).toHaveLength(4);
    expect(h.requests.every(({ headers, url }) => !headers.has("authorization") && !headers.has("x-api-key") &&
      !headers.has("crossref-api-key") && !url.searchParams.has("mailto"))).toBe(true);
    h.advance(1000);
    const detail = await result(await rpc(send, path, token, "get_openalex_paper", { workId: "W123" }));
    expect(detail.data.papers[0]).toMatchObject({ citationCounts: { openalex: [11] } });
    expect(h.requests.at(-1)!.url.pathname).toBe("/works/W123");

    const stale = await ownerUi.form(edit);
    const add = await ownerUi.form(edit);
    expect((await add.submit(keySet)).status).toBe(303);
    expect((await stale.submit({ openAlexKey: replacedKey }, { Cookie: session })).status).toBe(403);
    const newForm = await ownerUi.form(edit);
    expect((await newForm.submit({ generation: "1", version: "1" })).status).toBe(409);
    expect((await (await rpc(send, path, token)).json()).result.tools).toEqual([]);
    const denied = await (await rpc(send, path, token, "search_papers", { query: "scientific computing" })).json();
    expect(denied.result?.isError || denied.error).toBeTruthy();
    const keyPage = await ownerUi.form(edit);
    expect(keyPage.html.match(/\(Configured\)/g)).toHaveLength(4);
    expect((await keyPage.submit({ openAlexKey: replacedKey, remove_crossrefEmail: "yes" })).status).toBe(303);
    const refreshed = (await store.getConnection(id))!;
    expect(refreshed).toMatchObject({ connectionGeneration: 3, credentialVersion: 3 });
    expect(refreshed.encryptedCredentialJson).not.toMatch(secrets);
    const keyed = await h.grant(path, id, 3);
    h.advance(10_000);
    const bound = await result(await rpc(send, path, keyed, "search_papers", { query: "scientific computing" }));
    expect(bound.data.providers.at(-1)).toMatchObject({ status: "rate_limited" });
    const keyedRequests = Object.fromEntries(h.requests.slice(-4).map(request => [request.url.hostname, request]));
    expect(keyedRequests["api.openalex.org"].headers.get("authorization")).toBe("Bearer " + replacedKey);
    expect(keyedRequests["api.crossref.org"].headers.get("crossref-api-key")).toBe("Bearer " + keySet.crossrefKey);
    expect(keyedRequests["api.crossref.org"].url.searchParams.has("mailto")).toBe(false);
    expect(keyedRequests["api.semanticscholar.org"].headers.get("x-api-key")).toBe(keySet.semanticScholarKey);
    expect(keyedRequests["export.arxiv.org"].headers.has("authorization")).toBe(false);
    const blank = await ownerUi.form(edit);
    expect((await blank.submit({ openAlexKey: "", crossrefKey: "" })).status).toBe(303);
    expect(await store.getConnection(id)).toEqual(refreshed);
    for (const action of ["export", "duplicate", "reauthenticate"]) {
      const response = await ownerUi.json("/admin/connections/" + id + "/" + action);
      expect(response.status).toBe(409);
      expect(await response.text()).not.toMatch(secrets);
    }
    expect((await ownerUi.json("/admin/connections/config/review", {
      configuration: JSON.stringify({ xenoVersion: 1, kind: "managed", profile: "academic" })
    })).status).toBe(400);
    expect((await ownerUi.json("/admin/connections/" + id + "/contract")).status).toBe(200);
    expect(await (await ownerUi.json("/admin/connections/" + id + "/contract")).json()).toMatchObject({ editable: false });
    expect(await (await ownerUi.get("/admin/connections")).text()).not.toMatch(secrets);
    const remove = await ownerUi.form(edit);
    expect((await remove.submit({ remove_openAlexKey: "yes", remove_semanticScholarKey: "yes", remove_crossrefKey: "yes" })).status).toBe(303);
    expect((await ownerUi.form(edit)).html.match(/\(Unconfigured\)/g)).toHaveLength(4);

    await zenodoTrace(send, (id, scope) => h.grant("/mcp/c/" + id, id, 1, true, scope));
    const liveToken = await h.grant(path, id, 4);
    h.advance(10_000);
    const sent = h.requests.length;
    h.options.beforeDispatch = async () => { await store.revokeToken(await h.env.crypto.sha256Hex(liveToken), null); };
    const blocked = await result(await rpc(send, path, liveToken, "search_papers", { query: "scientific computing", providers: ["openalex"] }));
    expect(blocked.result.isError).toBe(true);
    expect(h.requests).toHaveLength(sent);
    const revokedOwnerToken = await h.grant(path, id, 4);
    await store.revokeAllForOwner(h.env.clock.nowMs());
    expect((await rpc(send, path, revokedOwnerToken)).status).toBe(401);
    expect((await ownerUi.get(edit)).headers.get("location")).toBe("/admin/login");
    expect(h.logs.join("\n")).not.toMatch(secrets);
  } finally { await node.close(); }
});

it("requires a fresh passkey when one is enrolled and rejects concurrent stale edits", async () => {
  const driver = new NodeSqliteDriver(":memory:");
  const store = new SqlAtomicStateStore(driver);
  const h = academicFixture(store);
  const node = await startNodeXenoHost({ ...h.env, dbPath: ":memory:", driver, port: 0 });
  try {
    await h.seed();
    const send: Send = (path, init) => node.app.fetch(new Request(origin + path, init));
    const ownerUi = ui(send);
    const edit = await ownerUi.add();
    const { credentialId, publicKeyJwkJson, signAssertion } = fixturePasskey(origin);
    const owner = (await store.getOwner())!;
    const beforePasskey = await ownerUi.form(edit);
    await store.saveOwnerPasskey({ ownerPrincipal: owner.principal, credentialId, label: "Test", coseAlg: -7,
      publicKeyJwkJson, signCount: 0, createdAtMs: h.env.clock.nowMs(), lastUsedAtMs: null });
    expect(await (await ownerUi.get(edit)).text()).toContain("Verify your passkey");
    expect((await beforePasskey.submit(keySet)).status).toBe(403);
    const opts = await (await ownerUi.json("/admin/passkeys/step-up/options")).json();
    expect((await ownerUi.json("/admin/passkeys/step-up/verify", signAssertion(opts))).status).toBe(200);
    const first = await ownerUi.form(edit);
    const second = await ownerUi.form(edit);
    const responses = await Promise.all([first.submit(keySet), second.submit({ openAlexKey: replacedKey })]);
    expect(responses.map(response => response.status).sort()).toEqual([303, 409]);
    h.advance(301_000);
    expect(await (await ownerUi.get(edit)).text()).toContain("Verify your passkey");
  } finally { await node.close(); }
});

it("runs the managed UI, grant checks, XML parsing and shared cooldown in local workerd SQLite", async () => {
  const bundle = await build({
    stdin: { resolveDir: process.cwd(), contents: `
      import { DurableObjectSqlDriver } from "./src/hosts/cloudflare/do-sql-driver.ts";
      import { SqlAtomicStateStore } from "./src/core/sql-store.ts";
      import { createXenoApp } from "./src/server/app.ts";
      import { academicFixture } from "./tests/fixtures/integrations/academic-host.ts";
      export class Ledger {
        constructor(ctx) {
          this.fixture = academicFixture(new SqlAtomicStateStore(new DurableObjectSqlDriver(ctx.storage)));
          this.app = createXenoApp(this.fixture.env);
        }
        async fetch(request) {
          const path = new URL(request.url).pathname;
          if (path === "/__seed") { await this.fixture.seed(); return Response.json({ ok: true }); }
          if (path === "/__grant") {
            const { path, id, scope } = await request.json();
            return Response.json({ token: await this.fixture.grant(path, id, 1, true, scope) });
          }
          const url = new URL(request.url);
          const headers = new Headers(request.headers);
          headers.set("Host", new URL(this.fixture.env.publicOrigin).host);
          return this.app.fetch(new Request(this.fixture.env.publicOrigin + url.pathname + url.search, {
            method: request.method, body: request.body, headers
          }));
        }
      }
      export default { fetch(request, env) { return env.LEDGER.get(env.LEDGER.idFromName("fixture")).fetch(request); } };
    ` },
    bundle: true, format: "esm", platform: "neutral", conditions: ["workerd", "worker", "browser"], mainFields: ["module", "main"],
    external: ["node:*"], write: false
  });
  const options = convertV4MiniflareOptions({ host: "127.0.0.1", port: 0, cf: false, telemetry: { enabled: false },
    workers: [{
      name: "academic-fixture", modules: true, script: bundle.outputFiles[0]!.text,
      compatibilityDate: "2026-01-15", compatibilityFlags: ["nodejs_compat"],
      durableObjects: { LEDGER: { className: "Ledger", useSQLite: true } },
      outboundService: () => { throw new Error("Unexpected external egress in academic fixture."); }
    }]
  });
  options.enableDevRegistry = false;
  const worker = new Miniflare(options);
  try {
    const send: Send = (path, init) => worker.dispatchFetch(origin + path, { ...init, redirect: "manual" } as never) as unknown as Promise<Response>;
    expect((await send("/__seed")).status).toBe(200);
    const ownerUi = ui(send);
    const first = await ownerUi.add();
    const second = await ownerUi.add("academic_two");
    async function grant(edit: string) {
      const id = edit.split("/").at(-1)!;
      const path = "/mcp/c/" + id;
      const { token } = await (await send("/__grant", { method: "POST", body: JSON.stringify({ path, id }) })).json();
      return { path, token };
    }
    const a = await grant(first);
    const b = await grant(second);
    expect((await rpc(send, a.path)).status).toBe(401);
    const args = { query: "finite element method", providers: ["arxiv", "crossref"] };
    const firstResult = await result(await rpc(send, a.path, a.token, "search_papers", args));
    expect(firstResult.data.papers[0]).toMatchObject({ arxivIds: [{ id: "1234.5678", version: 2 }] });
    expect(firstResult.data.providers.map((provider: { status: string }) => provider.status)).toEqual(["ok", "ok"]);
    const nextResult = await result(await rpc(send, b.path, b.token, "search_papers", args));
    expect(nextResult.data.providers.map((provider: { status: string }) => provider.status)).toEqual(["cooldown", "cooldown"]);
    expect(nextResult.result.isError).toBe(true);
    await zenodoTrace(send, async (id, scope) => {
      const response = await send("/__grant", { method: "POST", body: JSON.stringify({ path: "/mcp/c/" + id, id, scope }) });
      return (await response.json()).token;
    });
  } finally { await worker.dispose(); }
}, 30000);
