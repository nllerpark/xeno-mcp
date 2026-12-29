import { fixturePasskey } from "./fixtures/integrations/fixture-passkey.js";
import { contractRevisionTrace } from "./fixtures/integrations/contract-revisions.js";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { describe, expect, it } from "vitest";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { compileOpenApiToIR } from "../src/compiler/compile.js";
import { buildOperationInputShape } from "../src/compiler/schema.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { RecordSecretStore } from "../src/core/runtime.js";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { MultiServiceControlPlane } from "../src/server/control-plane.js";
import { z } from "zod";
import { createMicrosoftOneNoteOpenApiSpec, createMicrosoftTodoOpenApiSpec } from "../src/examples/reference-examples.js";
import { defaultOrigin, fixtureHost, mcpOrigin, orgTenant, origin } from "./fixtures/integrations/host.js";

import { graphDeviceTrace } from "./fixtures/integrations/graph-device-trace.js";
import { connectionIconTrace } from "./fixtures/integrations/connection-icon-trace.js";
import { graphAccessTrace } from "./fixtures/integrations/graph-access-trace.js";

const admin = "/admin/connections";
const graphCallback = admin + "/microsoft/callback";
const example = (name: string, file: string) => JSON.parse(readFileSync(`examples/api/${name}/${file}.json`, "utf8"));
type Send = (request: Request) => Promise<Response>;

function driverApi(send: Send) {
  const request = (path: string, init?: RequestInit) => send(new Request(new URL(path, origin), init));
  const set = async (data: Record<string, unknown> = {}) => (await request("/__test", {
    method: "POST", body: JSON.stringify(data)
  })).json();
  const cookie = (r: Response) => r.headers.get("set-cookie")?.split(";")[0] ?? "";
  return { request, set, cookie };
}

async function providerSettingsTrace(send: Send) {
  const { request, set, cookie } = driverApi(send);
  const { credentialId, publicKeyJwkJson, signAssertion } = fixturePasskey(origin);
  const { session } = await set({ credentialId, publicKeyJwkJson });
  const settings = admin + "/provider-settings";
  const headers = { Cookie: session, Origin: origin };
  const post = (path: string, data: object) => request(path, { method: "POST",
    headers: { ...headers, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1" }, body: JSON.stringify(data) });
  let pending: Response | undefined;
  for (const [index, action] of ["save", "save", "remove"].entries()) {
    const page = await request(settings, { headers });
    const html = await page.text();
    expect(html).toContain(origin + admin + "/zotero/callback");
    expect(html).not.toContain("vault-fixture");
    const revision = /name="revision" value="(\d+)"/.exec(html)![1]!;
    expect(revision).toBe(String(index));
    const context = { providerSettingsRevision: revision };
    const opts = await (await post("/admin/passkeys/step-up/options", context)).json();
    const result = await post("/admin/passkeys/step-up/verify", { ...context, ...signAssertion(opts) });
    const form = new URLSearchParams({ revision, action, grant: (await result.json()).providerSettingsGrant,
      csrf_token: /name="csrf_token" value="([^"]+)"/.exec(html)![1]!,
      ...(index ? { confirm: "yes" } : {}), ...(action === "save" ? {
        clientKey: "vault-fixture-key" + index, clientSecret: "vault-fixture-secret" + index
      } : {}) });
    const submit = () => request(settings, { method: "POST", headers: { ...headers, Cookie: session + "; " + cookie(page) }, body: form });
    const outcomes = await Promise.all([submit(), submit()]);
    expect(outcomes.map(r => r.status).sort()).toEqual([303, 409]);
    await set({ restart: true });
    if (pending) {
      const callback = await request(admin + "/zotero/callback?oauth_token=mock_request_id&oauth_verifier=ok",
        { headers: { Cookie: session + "; " + cookie(pending) } });
      expect(callback.status).toBe(409);
      await set({ mode: "vault-complete" });
      const fresh = await post(admin + "/zotero/start", { alias: "vault_fresh" });
      expect(fresh.status).toBe(303);
      const completed = await request(admin + "/zotero/callback?oauth_token=mock_vault_id&oauth_verifier=ok",
        { headers: { Cookie: session + "; " + cookie(fresh) } });
      expect(completed.status).toBe(303);
      expect(completed.headers.get("location")).not.toContain("vault-fixture");
    }
    if (index === 0) {
      pending = await post(admin + "/zotero/start", { alias: "vault_stale" });
      expect(pending.status).toBe(303);
    } else pending = undefined;
  }
  expect((await post(admin + "/zotero/start", { alias: "removed" })).status).toBe(503);
}

async function configurationTrace(send: Send) {
  const { request, set, cookie } = driverApi(send);
  const auth = { Cookie: (await set()).session, Origin: origin, "X-Xeno-Control-Plane": "1", "Content-Type": "application/json" };
  const post = (path: string, value: unknown = {}) =>
    request(admin + path, { method: "POST", headers: auth, body: JSON.stringify(value) });
  const read = async (response: Response, status = 200) => {
    const result = await response.json();
    expect(response.status, result.error_description).toBe(status);
    return result;
  };
  const list = async () => (await read(await request(admin, { headers: auth }))).connections;
  const register = (body: unknown) => post("/config/register", body);
  const reviewFile = (configuration: string) => post("/config/review", { configuration });
  const spec = example("clickup-combined", "openapi");
  spec.paths["/v2/user"].get.summary = "private-annotation";
  const { connection: source } = await read(await post("", {
    spec, policy: example("clickup-combined", "policy"), alias: "original", providerSubject: "original_subject",
    initialCredential: { apiKey: "mock-clickup-key", grantedScopes: ["clickup:read", "clickup:write"] }
  }), 201);
  const path = "/" + source.connectionId;
  const dashboard = await (await request("/admin", { headers: auth })).text();
  for (const label of ["Reauthenticate", "Duplicate", "Export configuration", "Import connection configuration"]) {
    expect(dashboard).toContain(label);
  }
  expect((await request(admin + path + "/export", { method: "POST", headers: { ...auth, Cookie: "" } })).status).toBe(401);
  expect((await request(admin + path + "/export", { method: "POST", headers: { ...auth, Origin: "https://evil.example" } })).status).toBe(403);
  expect((await request(admin + path + "/duplicate", { method: "POST", headers: { ...auth, "X-Xeno-Control-Plane": "" } })).status).toBe(403);
  expect((await post(path + "/export", { includeSecrets: true })).status).toBe(400);
  const { configuration } = await read(await post(path + "/export"));
  const config = JSON.parse(configuration);
  expect(config).toMatchObject({ format: "xeno-connection", version: 1, kind: "api" });
  expect(config.operations).toHaveLength(14);
  expect(configuration).not.toMatch(/original|mock-clickup-key|CLICKUP_API_TOKEN|private-annotation|conn_|credential|secretRef|approvedScopes|grantedScopes|receipt/i);
  const duplicate = await read(await post(path + "/duplicate"));
  expect(duplicate.configuration).toBe(configuration);
  expect(duplicate.summary).toMatchObject({ destination: "https://api.clickup.com/api", writes: true, deletes: true });
  const create = { alias: "second", providerSubject: "second-account", credential: "foreign-clickup-key",
    configuration, review: duplicate.review, confirm: true, approveWrites: true, approveDeletes: true };
  for (const change of [{ credential: undefined }, { alias: undefined }, { review: undefined }, { confirm: false },
    { approveDeletes: false }, { approveWrites: false }, { providerSubject: undefined }, { token: "hidden" }]) {
    expect((await register({ ...create, ...change })).status).toBe(400);
  }
  expect((await register({ ...create, review: "forged" })).status).toBe(403);
  expect((await register({ ...create, configuration: configuration + " " })).status).toBe(409);
  expect((await register({ ...create, alias: source.alias })).status).toBe(409);
  for (const bad of [
    { ...config, version: 2 }, { ...config, refreshToken: "private-annotation" }, { ...config, receipts: [] },
    { ...config, auth: { ...config.auth, secretRef: "OTHER_KEY" } }, { ...config, baseOrigin: "https://127.0.0.1" },
    { ...config, operations: Array(65).fill(config.operations[0]) },
    { ...config, operations: [{ ...config.operations[0], grantedScopes: [] }] },
    { ...config, operations: [{ ...config.operations[0], response: { type: "string", example: "private-annotation" } }] }
  ]) {
    const rejection = await reviewFile(JSON.stringify(bad));
    expect(rejection.status).toBe(400);
    expect(await rejection.text()).not.toContain("private-annotation");
  }
  expect((await reviewFile(configuration.replace('"version":1', '"version":2,"version":1'))).status).toBe(400);
  expect((await reviewFile("é".repeat(262145))).status).toBe(413);
  expect(await list()).toHaveLength(1);
  const { connection: copy } = await read(await register(create), 201);
  expect(copy.connectionId).not.toBe(source.connectionId);
  expect(copy).toMatchObject({ alias: "second", providerSubject: "second-account", toolCount: 14, connectionGeneration: 1 });
  expect((await read(await post("/" + copy.connectionId + "/export"))).configuration).toEqual(configuration);
  expect((await list()).find((c: any) => c.alias === source.alias)).toMatchObject(source);

  const file = await read(await reviewFile(configuration));
  const imported = { ...create, alias: "third", review: file.review };
  auth.Cookie = (await set({ renewSession: true })).session;
  expect((await register(imported)).status).toBe(403);
  imported.review = (await read(await reviewFile(configuration))).review;
  await set({ time: 300001 });
  expect((await register(imported)).status).toBe(409);
  imported.review = (await read(await reviewFile(configuration))).review;
  await read(await register(imported), 201);
  const rotate = { expectedVersion: 1, expectedGeneration: 1, credential: "rotated-clickup-key" };
  const change = (fields: unknown) => post(path + "/reauthenticate", fields);
  expect((await change({ ...rotate, credential: "foreign-clickup-key" })).status).toBe(403);
  expect((await post(path + "/reconnect", { presentedSubject: source.providerSubject, presentedScopes: ["clickup:read"],
    credential: { apiKey: "foreign-clickup-key", grantedScopes: ["clickup:read"] } })).status).toBe(403);
  expect((await change({ ...rotate, credential: "invalid-key" })).status).toBe(409);
  const outcomes = await Promise.all([change(rotate), change(rotate)]);
  expect(outcomes.map(r => r.status).sort()).toEqual([200, 409]);
  const rotated = (await read(outcomes.find(r => r.status === 200)!)).connection;
  expect(rotated).toMatchObject({ connectionId: source.connectionId, alias: source.alias, connectionGeneration: 2, credentialVersion: 2 });
  expect(await list()).toHaveLength(3);
  await read(await post(path + "/disable"));
  expect((await change({ ...rotate, expectedVersion: 2, expectedGeneration: 3 })).status).toBe(409);
  await read(await post(path + "/delete"));
  expect((await post(path + "/duplicate")).status).toBe(404);

  const zotero = (await read(await post("/zotero/key", { alias: "library", key: "with_notes" }), 201)).connection;
  const zPath = "/" + zotero.connectionId;
  const zConfig = (await read(await post(zPath + "/export"))).configuration;
  expect(JSON.parse(zConfig)).toEqual({ format: "xeno-connection", version: 1, kind: "managed", profile: "zotero" });
  const zRotate = (credential: string) => post(zPath + "/reauthenticate", { ...rotate, credential });
  expect((await zRotate("other_user")).status).toBe(403);
  expect((await zRotate("ambiguous_user")).status).toBe(403);
  expect((await read(await zRotate("without_notes"))).connection).toMatchObject({ connectionId: zotero.connectionId, connectionGeneration: 2 });
  const zAuth = await post(zPath + "/reauthenticate", { expectedGeneration: 2, expectedVersion: 2, oauth: true });
  expect(new URL((await read(zAuth)).location).origin).toBe("https://www.zotero.org");
  const zCallback = () => request(admin + "/zotero/callback?oauth_token=mock_request_id&oauth_verifier=mock_zotero_verifier",
    { headers: { Cookie: auth.Cookie + "; " + cookie(zAuth) } });
  expect((await zCallback()).status).toBe(303);
  expect((await zCallback()).status).toBe(403);
  expect((await list()).find((c: any) => c.alias === "library")).toMatchObject({ connectionId: zotero.connectionId, connectionGeneration: 3 });

  const graphConfig = JSON.stringify({ format: "xeno-connection", version: 1, kind: "managed", profile: "ms-todo" });
  const graphReview = await read(await reviewFile(graphConfig));
  const start = { alias: "tasks", oauth: true, confirm: true, review: graphReview.review, configuration: graphConfig };
  expect((await register({ ...start, credential: "wrong" })).status).toBe(400);
  const finish = async (response: Response) => {
    const url = new URL((await read(response)).location);
    expect(url.origin).toBe("https://login.microsoftonline.com");
    await set({ nonce: url.searchParams.get("nonce"), challenge: url.searchParams.get("code_challenge") });
    return request(graphCallback + "?state=" + url.searchParams.get("state") + "&code=mock_code",
      { headers: { Cookie: auth.Cookie + "; " + cookie(response) } });
  };
  expect((await finish(await register(start))).status).toBe(303);
  const graph = (await list()).find((c: any) => c.alias === "tasks");
  const gPath = "/" + graph.connectionId;
  const gDuplicate = await read(await post(gPath + "/duplicate"));
  expect(gDuplicate.configuration).toEqual(graphConfig);
  const flow = await register({ ...start, alias: "tasks_other", review: gDuplicate.review });
  expect((await list()).some((c: any) => c.alias === "tasks_other")).toBe(false);
  expect((await finish(flow)).status).toBe(303);
  expect((await list()).find((c: any) => c.alias === "tasks_other").connectionId).not.toEqual(graph.connectionId);
  const restart = () => post(gPath + "/reauthenticate", { expectedGeneration: 1, expectedVersion: 1, oauth: true });
  const stale = await restart();
  await read(await post(gPath + "/refresh"));
  expect((await finish(stale)).status).toBe(409);
  const current = await post(gPath + "/reauthenticate", { expectedGeneration: 1, expectedVersion: 2, oauth: true });
  expect((await finish(current)).status).toBe(303);
  await set({ restart: true });
  expect((await list()).find((c: any) => c.alias === "tasks")).toMatchObject({ connectionId: graph.connectionId, connectionGeneration: 2, credentialVersion: 3 });
}

async function runTrace(send: Send) {
  const { request, set, cookie } = driverApi(send);
  const { tasks: original } = await set();
  let { session } = await set();
  const auth = { Cookie: session, Origin: origin, "X-Xeno-Control-Plane": "1", "Content-Type": "application/json" };
  const post = (path: string, value: unknown = {}) =>
    request(path, { method: "POST", headers: auth, body: JSON.stringify(value) });
  const ok = async (response: Response, status = 200) => {
    const body = await response.json();
    expect(response.status, JSON.stringify(body)).toBe(status);
    return body;
  };
  const connections = async () => (await ok(await request(admin, { headers: auth }))).connections;
  const grant = async (id: string, scope: string, generation?: number) => (await ok(await request("/__grant",
    { method: "POST", body: JSON.stringify({ id, scope, generation }) }))).token;
  const mcp = async (id: string, token: string, name: string, args: unknown = {}) => {
    const response = await request(`${mcpOrigin}/mcp/c/${id}`, {
      method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })
    });
    const rpc = await response.json();
    if (rpc.error) return { error: rpc.error };
    const resultText = rpc.result.content[0].text;
    const data = resultText.startsWith("{") ? JSON.parse(resultText) : { error: resultText };
    return { isError: rpc.result.isError ?? false, ...data };
  };

  const providerPage = await request(admin + "/providers", { headers: auth });
  const providerHtml = await providerPage.text();
  expect(providerHtml).toContain("Connect Microsoft To Do");
  expect(providerHtml).toContain("Connect Microsoft OneNote");
  expect(providerHtml).toContain("Outlook.com, Hotmail, Live, Xbox or Microsoft 365 Personal");
  expect(providerHtml).toContain("work or school account");
  expect(providerHtml).not.toMatch(/name="(?:tenant|client_id|client_secret)"/);
  expect(providerHtml.split("Zotero personal library")[0]).not.toMatch(/name="alias"[^>]*required/);
  for (const [spec, kind] of [[createMicrosoftTodoOpenApiSpec(), "todo"],
    [createMicrosoftOneNoteOpenApiSpec(), "onenote"]] as const) {
    const inspected = await ok(await post(admin + "/import/inspect", { spec: JSON.stringify(spec) }));
    expect(inspected.operations.some((op: { unsupportedReason: string }) =>
      op.unsupportedReason === `microsoft_${kind}_managed_profile`)).toBe(true);
  }
  const csrf = providerHtml.match(/name="csrf_token" value="([^"]+)"/)![1]!;
  const browserStart = await request(admin + "/microsoft/start", {
    method: "POST", headers: { Cookie: session + "; " + cookie(providerPage), Origin: origin,
      "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ csrf_token: csrf, profile: "ms-todo", tenant: "organizations",
      client_id: "injected", client_secret: "ignored", scope: "Tasks.ReadWrite" })
  });
  expect(browserStart.status).toBe(303);
  const browserUrl = new URL(browserStart.headers.get("location")!);
  expect(browserUrl.pathname).toBe("/common/oauth2/v2.0/authorize");
  expect(browserUrl.searchParams.get("redirect_uri")).toBe(origin + graphCallback);
  expect(browserUrl.searchParams.get("client_id")).not.toBe("injected");
  expect(browserUrl.searchParams.has("client_secret")).toBe(false);
  expect(browserUrl.searchParams.get("scope")).toBe("openid offline_access https://graph.microsoft.com/Tasks.Read");
  expect(browserStart.headers.get("set-cookie")).toContain("HttpOnly");
  expect((await request(admin + "/microsoft/start", {
    method: "POST", headers: { Cookie: session, Origin: "https://different.example", "Content-Type": "application/json" },
    body: JSON.stringify({ alias: "ms_todo" })
  })).status).toBe(403);
  const start = async (connectionId?: string, profile = "ms-todo", alias = "") => {
    const start = await post(admin + "/microsoft/start", { alias, profile, connectionId });
    expect(start.status, start.status === 303 ? "" : await start.clone().text()).toBe(303);
    const authorize = new URL(start.headers.get("location")!);
    expect(authorize.origin).toBe("https://login.microsoftonline.com");
    expect(authorize.pathname).toBe(`/${connectionId ? profile === "ms-todo" ? "consumers" : orgTenant : "common"}/oauth2/v2.0/authorize`);
    expect(authorize.searchParams.get("redirect_uri")).toBe(origin + graphCallback);
    expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authorize.searchParams.get("prompt")).toBe("select_account");
    const scope = profile === "ms-todo" ? "Tasks.Read" : "Notes.Read";
    expect(authorize.searchParams.get("scope")).toBe(`openid offline_access https://graph.microsoft.com/${scope}`);
    expect(authorize.searchParams.has("client_secret")).toBe(false);
    await set({ nonce: authorize.searchParams.get("nonce"), challenge: authorize.searchParams.get("code_challenge"), scope });
    return { state: authorize.searchParams.get("state"), binding: cookie(start) };
  };
  const callback = (tx: Awaited<ReturnType<typeof start>>, query = "code=mock_code", binding = tx.binding) =>
    request(`${graphCallback}?state=${tx.state}&${query}`, { headers: { Cookie: session + "; " + binding } });
  const denied = await start();
  for (const invalidOrigin of [defaultOrigin, mcpOrigin]) {
    const offOrigin = await request(`${invalidOrigin}${graphCallback}?state=${denied.state}&code=mock_code`, { headers: auth });
    expect(offOrigin.status).toBe(421);
  }
  const deniedResponse = await callback(denied, "error=access_denied&error_description=never_display_this");
  expect(deniedResponse.status).toBe(403);
  expect(deniedResponse.headers.get("referrer-policy")).toBe("no-referrer");
  expect(await deniedResponse.text()).not.toContain("never_display_this");
  expect((await callback(denied)).status).toBe(403);
  const authorityChanged = await start();
  const beforeAuthorityChange = (await set()).stats.codes;
  await set({ graphAuthority: "organizations" });
  const orgPage = await (await request(admin + "/providers", { headers: auth })).text();
  expect(orgPage).toContain("work or school account");
  expect(orgPage).not.toContain("Outlook.com");
  expect((await callback(authorityChanged)).status).toBe(403);
  expect((await set()).stats.codes).toBe(beforeAuthorityChange);
  await set({ graphAuthority: "common" });
  const beforeAmbiguous = (await set()).stats.codes;
  for (const duplicate of ["&state=other", "&code=other", "&iss=one&iss=two"]) {
    expect((await callback(await start(), "code=mock_code" + duplicate)).status).toBe(403);
  }
  expect((await set()).stats.codes).toBe(beforeAmbiguous);
  const expired = await start();
  await set({ time: 301_000 });
  expect((await callback(expired)).status).toBe(403);
  for (const mode of ["wrong-issuer", "wrong-key-issuer", "wrong-audience", "wrong-nonce", "expired-id", "expanded-scope", "partial-scope"]) {
    const tx = await start();
    await set({ mode });
    expect((await callback(tx)).status).toBe(502);
    expect(await connections()).toHaveLength(0);
  }
  await set({ mode: "" });
  const mismatchedIssuer = await start();
  expect((await callback(mismatchedIssuer, `code=mock_code&iss=${encodeURIComponent(`https://login.microsoftonline.com/${orgTenant}/v2.0`)}`)).status).toBe(403);
  expect(await connections()).toHaveLength(0);
  const txOther = await start();
  const tx = await start();
  expect((await callback(tx, "code=mock_code", txOther.binding)).status).toBe(403);
  const graphConnected = await callback(tx);
  expect(graphConnected.status).toBe(303);
  expect((await callback(tx)).status).toBe(403);
  let [ms] = await connections();
  expect(graphConnected.headers.get("location")).toBe(`${admin}/${ms.connectionId}/appearance?setup=1`);
  expect(ms).toMatchObject({ alias: "ms_todo", authMode: "oauth2_graph_managed", status: "active", approvedScopes: ["Tasks.Read"] });
  expect(ms.providerSubject).toBe("https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0|verified_subject");
  expect((await post(`${admin}/${ms.connectionId}/reconnect`, {
    presentedSubject: ms.providerSubject, credential: { accessToken: "bypass", grantedScopes: ["Tasks.Read"] }
  })).status).toBe(400);
  const firstToken = await grant(ms.connectionId, "ms-todo:read");
  const first = await mcp(ms.connectionId, firstToken, "ms_todo_list_task_lists");
  expect(first.data.value[0].id).toBe("source=");
  expect((await mcp(ms.connectionId, firstToken, "ms_todo_list_tasks",
    { path: { todoTaskListId: "source=" } })).data.value[0].id).toBe("task_1");
  expect((await mcp(ms.connectionId, firstToken, "ms_todo_get_task",
    { path: { todoTaskListId: "source=", taskId: "task_1" } })).data.status).toBe("completed");
  expect((await mcp(ms.connectionId, firstToken, "ms_onenote_list_notebooks")).isError).toBe(true);

  await set({ time: 95_000 });
  const refreshed = await Promise.all([
    mcp(ms.connectionId, firstToken, "ms_todo_list_task_lists"),
    mcp(ms.connectionId, firstToken, "ms_todo_list_task_lists")
  ]);
  for (const result of refreshed) expect(result.data.value[0].id).toBe("source=");
  expect((await set()).stats.refreshes).toBe(1);
  await set({ graphAuthority: "consumers" });
  const personalPage = await (await request(admin + "/providers", { headers: auth })).text();
  expect(personalPage).toContain("Outlook.com");
  expect(personalPage).not.toContain("work or school account");
  await ok(await post(`${admin}/${ms.connectionId}/refresh`));
  await set({ graphAuthority: "common" });
  await set({ mode: "transient" });
  expect((await post(`${admin}/${ms.connectionId}/refresh`)).status).toBe(502);
  expect((await connections())[0].status).toBe("active");
  await set({ mode: "wrong-subject" });
  expect((await post(`${admin}/${ms.connectionId}/refresh`)).status).toBe(502);
  expect((await connections())[0].status).toBe("active");
  const wrong = await start(ms.connectionId);
  expect((await callback(wrong)).status).toBe(403);
  await set({ mode: "stale", stale: ms.connectionId });
  const stale = await start(ms.connectionId);
  expect((await callback(stale)).status).toBe(409);
  await ok(await post(`${admin}/${ms.connectionId}/enable`));
  await set({ mode: "stale-invalid-grant" });
  expect((await post(`${admin}/${ms.connectionId}/refresh`)).status).toBe(409);
  expect((await connections())[0].status).toBe("disabled");
  await ok(await post(`${admin}/${ms.connectionId}/enable`));
  await set({ mode: "invalid-grant" });
  expect((await post(`${admin}/${ms.connectionId}/refresh`)).status).toBe(401);
  expect((await connections())[0].status).toBe("needs_reauth");
  await set({ mode: "" });
  const reconnect = await start(ms.connectionId);
  expect((await callback(reconnect)).status).toBe(303);
  [ms] = await connections();

  const noteStart = await start(undefined, "ms-onenote");
  const crossProfile = await start(ms.connectionId);
  expect((await callback(noteStart, "code=mock_code", crossProfile.binding)).status).toBe(403);
  await set({ scope: "Notes.Read", mode: "partial-scope" });
  const partialNotes = await start(undefined, "ms-onenote");
  expect((await callback(partialNotes)).status).toBe(502);
  await set({ mode: "wrong-profile-scope" });
  const wrongNotesGrant = await start(undefined, "ms-onenote");
  expect((await callback(wrongNotesGrant)).status).toBe(502);
  await set({ mode: "" });
  const notes = await start(undefined, "ms-onenote");
  expect((await callback(notes)).status).toBe(303);
  const oneNote = (await connections()).find((conn: { providerId: string }) => conn.providerId === "ms-onenote");
  expect(oneNote).toMatchObject({ alias: "ms_onenote", approvedScopes: ["Notes.Read"], authMode: "oauth2_graph_managed" });
  expect(oneNote.providerSubject).toBe(`https://login.microsoftonline.com/${orgTenant}/v2.0|verified_subject`);
  await set({ mode: "wrong-tenant" });
  expect((await post(`${admin}/${oneNote.connectionId}/refresh`)).status).toBe(502);
  const otherTenant = await start(oneNote.connectionId, "ms-onenote");
  expect((await callback(otherTenant)).status).toBe(502);
  expect((await connections()).find((conn: { connectionId: string }) => conn.connectionId === oneNote.connectionId))
    .toMatchObject({ providerSubject: oneNote.providerSubject, credentialVersion: oneNote.credentialVersion });
  await set({ graphAuthority: "consumers", mode: "" });
  expect((await post(`${admin}/${oneNote.connectionId}/refresh`)).status).toBe(409);
  await set({ graphAuthority: "common" });
  expect((await post(admin + "/microsoft/start", { connectionId: oneNote.connectionId, profile: "ms-todo" })).status).toBe(400);
  const noteToken = await grant(oneNote.connectionId, "ms-onenote:read");
  expect((await mcp(oneNote.connectionId, noteToken, "ms_onenote_list_notebooks")).data.value[0].id).toBe("fixture-notebook!1");
  await set({ time: 95_000 });
  expect((await mcp(oneNote.connectionId, noteToken, "ms_onenote_list_notebooks")).data.value[0].id).toBe("fixture-notebook!1");
  expect((await mcp(oneNote.connectionId, noteToken, "ms_onenote_list_sections",
    { path: { notebookId: "fixture-notebook!1" } })).data.value[0].id).toBe("fixture-section!2");
  expect((await mcp(oneNote.connectionId, noteToken, "ms_onenote_list_pages",
    { path: { sectionId: "fixture-section!2" } })).data.value[0].title).toBe("Page metadata fixture");
  expect((await mcp(oneNote.connectionId, noteToken, "ms_todo_list_task_lists")).isError).toBe(true);
  await set({ mode: "wrong-profile-scope" });
  expect((await post(`${admin}/${oneNote.connectionId}/refresh`)).status).toBe(502);
  expect((await connections()).find((conn: { connectionId: string }) => conn.connectionId === oneNote.connectionId))
    .toMatchObject({ status: "active", approvedScopes: ["Notes.Read"] });
  await set({ mode: "" });
  await set({ rotateClient: true });
  expect((await post(`${admin}/${oneNote.connectionId}/refresh`)).status).toBe(409);
  expect((await post(admin + "/microsoft/start", { connectionId: oneNote.connectionId, profile: "ms-onenote" })).status).toBe(409);
  await set({ restoreClient: true, confidential: true });
  await ok(await post(`${admin}/${oneNote.connectionId}/refresh`));
  await set({ rotateSecret: true });
  await ok(await post(`${admin}/${oneNote.connectionId}/refresh`));
  await set({ confidential: false });

  const spec = example("clickup-combined", "openapi");
  const policy = example("clickup-combined", "policy");
  const originalSpec = structuredClone(spec);
  const originalCreate = originalSpec.paths["/v2/list/{list_id}/task"].post;
  const originalUpdate = originalSpec.paths["/v2/task/{task_id}"].put;
  delete originalCreate.requestBody.content["application/json"].schema.properties.assignees;
  delete originalCreate.requestBody.content["application/json"].schema.properties.due_date_time;
  delete originalUpdate.requestBody.content["application/json"].schema.properties.assignees;
  const previous = (await ok(await post(admin, {
    spec: originalSpec, policy, alias: "clickup_original", providerSubject: "fixture_workspace",
    initialCredential: { apiKey: "mock-clickup-key", grantedScopes: ["clickup:read", "clickup:write"] }
  }), 201)).connection;
  const previousGrant = await grant(previous.connectionId, "clickup:write");
  const registered = await ok(await post(admin, {
    spec, policy, alias: "clickup", providerSubject: "fixture_workspace",
    initialCredential: { apiKey: "mock-clickup-key", grantedScopes: ["clickup:read", "clickup:write"] }
  }), 201);
  const click = registered.connection.connectionId;
  expect(click).not.toBe(previous.connectionId);
  const oldContract = await mcp(previous.connectionId, previousGrant, "clickup_create_task",
    { path: { list_id: "2468" }, body: { name: "Old contract", assignees: [371] } });
  expect(oldContract.error ?? oldContract.isError).toBeTruthy();
  const wrongAudience = await mcp(click, previousGrant, "clickup_create_task",
    { path: { list_id: "2468" }, body: { name: "Old grant", assignees: [371] } });
  expect(wrongAudience.data).toBeUndefined();
  expect((await set()).stats.posts).toHaveLength(0);
  const write = await grant(click, "clickup:write");
  const read = await grant(click, "clickup:read");
  const create = await mcp(click, write, "clickup_create_task", { path: { list_id: "2468" }, body: { name: "Assigned", assignees: [371] } });
  expect(create.data.id).toBe("click_1");
  const badCreate = await mcp(click, write, "clickup_create_task", { path: { list_id: "2468" }, body: { name: "Blocked", assignees: [2147483648] } });
  expect(badCreate.error ?? badCreate.isError).toBeTruthy();
  const badUpdate = await mcp(click, write, "clickup_update_task", { path: { task_id: "click_1" }, body: { assignees: { add: [372] } } });
  expect(badUpdate.error ?? badUpdate.isError).toBeTruthy();
  expect((await mcp(click, read, "clickup_update_task", { path: { task_id: "click_1" }, body: { assignees: { add: [], rem: [371] } } })).isError).toBe(true);
  const updated = await mcp(click, write, "clickup_update_task", { path: { task_id: "click_1" }, body: { assignees: { add: [372], rem: [371] } } });
  expect(updated.isError).toBe(false);
  const clickback = await mcp(click, read, "clickup_get_task", { path: { task_id: "click_1" } });
  expect(clickback.data.assignees).toEqual([{ id: 372, username: "Fixture member" }]);
  expect((await set()).stats).toMatchObject({
    posts: [{ name: "Assigned", assignees: [371] }], updates: [{ assignees: { add: [372], rem: [371] } }]
  });

  const input = { sourceConnection: ms.connectionId, sourceList: "source=", targetConnection: click, targetList: "2468",
    decisions: { statuses: { notStarted: "open", inProgress: "working", completed: "done", waitingOnOthers: "blocked", deferred: "later" },
      assignee: 372, body: "plain-text", due: "utc-instant", acknowledgeUnmapped: true } };
  const previewPath = admin + "/migration/preview";
  expect((await post(previewPath, { ...input, sourceConnection: oneNote.connectionId })).status).toBe(409);
  await set({ sourceContract: ms.connectionId });
  const sourceDenied = await post(previewPath, input);
  expect(sourceDenied.status).toBe(409);
  expect((await sourceDenied.json()).error).toBe("migration_todo_required");
  await set({ restoreContract: ms.connectionId });
  const readOnlyTarget = (await ok(await post(admin, {
    spec, policy: { ...policy, operations: policy.operations.filter((op: { effect: string }) => op.effect === "read") },
    alias: "read_only_target", providerSubject: "fixture_read_only",
    initialCredential: { apiKey: "mock-clickup-key", grantedScopes: ["clickup:read"] }
  }), 201)).connection;
  const targetDenied = await post(previewPath, { ...input, targetConnection: readOnlyTarget.connectionId });
  expect(targetDenied.status).toBe(409);
  expect((await targetDenied.json()).error).toBe("migration_destination_contract");
  for (const mode of ["foreign-link", "other-list", "encoded-separator", "normalized-path", "cycle"]) {
    await set({ mode });
    expect((await post(previewPath, input)).status).toBe(502);
  }
  await set({ mode: "raw-equals" });
  await ok(await post(previewPath, input), 201);
  expect((await set()).stats.continuations).toContain("https://graph.microsoft.com/v1.0/me/todo/lists/source=/tasks?$skiptoken=raw%2Btoken%3D&$top=50");
  await set({ mode: "unmapped" });
  const blocked = await ok(await post(previewPath, input), 201);
  expect(blocked.tasks[0]).toMatchObject({ body: null, findings: expect.arrayContaining([
    expect.stringContaining("Unsupported body"), expect.stringContaining("Due date is ambiguous")
  ]) });
  await set({ mode: "" });
  const stalePreview = await ok(await post(previewPath, input), 201);
  await ok(await post(`${admin}/${ms.connectionId}/disable`));
  await ok(await post(`${admin}/${ms.connectionId}/enable`));
  const execute = (preview: { id: string; digest: string }, task: string, digest = preview.digest) =>
    post(admin + "/migration/execute", { preview: preview.id, digest, task });
  expect((await execute(stalePreview, "task_1")).status).toBe(409);
  const preview = await ok(await post(previewPath, input), 201);
  expect(preview.tasks[0].body).toMatchObject({
    name: "First <script>untrusted</script>", description: expect.stringContaining("Line one\nLine two"),
    status: "done", assignees: [372], due_date: Date.parse("2026-12-30T18:00:00Z"), due_date_time: true
  });
  const htmlPreview = await request(`${admin}/migration?preview=${preview.id}`, { headers: auth });
  expect(await htmlPreview.text()).toContain("First &lt;script&gt;untrusted&lt;/script&gt;");
  expect((await set()).stats.posts).toHaveLength(1);
  expect((await set()).stats.continuations).toContain("https://graph.microsoft.com/v1.0/me/todo/lists/source%3D/tasks?$skiptoken=raw%2Btoken%3D&$top=50");
  expect((await execute(preview, "task_1", "wrong_digest")).status).toBe(409);
  await set({ mode: "concurrent" });
  await Promise.all([execute(preview, "task_1"), execute(preview, "task_1")]).then(async results => {
    for (const result of results) await ok(result);
  });
  expect((await set()).stats.posts).toHaveLength(2);
  await set({ mode: "unknown-post" });
  expect((await ok(await execute(preview, "task_2"))).receipt.state).toBe("unknown");
  await set({ restart: true, mode: "hidden-receipt" });
  expect((await ok(await execute(preview, "task_2"))).receipt.state).toBe("unknown");
  await set({ mode: "incomplete-pagination" });
  expect((await execute(preview, "task_2")).status).toBe(409);
  expect((await set()).stats.posts).toHaveLength(3);
  await set({ mode: "incomplete-fields" });
  expect((await ok(await execute(preview, "task_2"))).receipt).toMatchObject({
    state: "confirmed", targetId: "click_3",
    verification: { state: "unverified", mismatched: [], unavailable: ["name", "status", "dueDate", "assignees"] }
  });
  await set({ mode: "" });
  expect((await ok(await execute(preview, "task_2"))).receipt).toMatchObject({
    state: "confirmed", targetId: "click_3", originalDraft: preview.tasks[1].body,
    verification: { state: "verified", mismatched: [], unavailable: [] }
  });
  const rerun = await ok(await post(previewPath, input), 201);
  expect((await ok(await execute(rerun, "task_1"))).receipt).toMatchObject({ state: "confirmed", targetId: "click_2" });
  expect((await set()).stats).toMatchObject({ microsoftWrites: 0, posts: expect.arrayContaining([
    expect.objectContaining({ name: "First <script>untrusted</script>", status: "done", assignees: [372],
      due_date: Date.parse("2026-12-30T18:00:00Z"), due_date_time: true })
  ]) });
  expect((await set()).stats.posts).toHaveLength(3);

  await set({ mode: "post-5xx" });
  expect((await ok(await execute(rerun, "task_3"))).receipt.state).toBe("unknown");
  await set({ restart: true, abandonClaim: true, mode: "" });
  expect((await ok(await execute(rerun, "task_3"))).receipt.state).toBe("inflight");
  expect((await set()).stats.posts).toHaveLength(4);
  await set({ mode: "invalid-success" });
  expect((await ok(await execute(rerun, "task_4"))).receipt.state).toBe("unknown");
  await set({ mode: "hidden-receipt" });
  expect((await ok(await execute(rerun, "task_4"))).receipt.state).toBe("unknown");
  await set({ mode: "" });
  expect((await ok(await execute(rerun, "task_4"))).receipt).toMatchObject({
    state: "confirmed", targetId: "click_5",
    verification: { state: "mismatch", mismatched: ["name", "description", "status", "dueDate", "assignees"], unavailable: [] }
  });
  expect((await set()).stats.posts).toHaveLength(5);
  expect((await set()).tasks).toEqual(original);

  await set({ mode: "missing-id" });
  expect((await ok(await execute(rerun, "task_5"))).receipt.state).toBe("unknown");
  await set({ mode: "ambiguous-receipt" });
  expect((await execute(rerun, "task_5")).status).toBe(409);
  await set({ mode: "" });
  expect((await ok(await execute(rerun, "task_5"))).receipt).toMatchObject({ state: "confirmed", targetId: "click_6" });
  expect((await set()).stats.posts).toHaveLength(6);

  const replacementAuth = await start();
  expect((await callback(replacementAuth)).status).toBe(303);
  const replacementSource = (await connections()).find((c: { alias: string }) => c.alias === "ms_todo_2");
  expect(replacementSource.connectionId).not.toBe(ms.connectionId);
  const replacementClick = (await ok(await post(admin, {
    spec, policy: { ...policy, serviceId: "tasks_destination" }, alias: "destination_new", providerSubject: "other_label",
    initialCredential: { apiKey: "mock-clickup-key", grantedScopes: ["tasks_destination:read", "tasks_destination:write"] }
  }), 201)).connection;
  const replaced = {
    ...input, sourceConnection: replacementSource.connectionId, targetConnection: replacementClick.connectionId,
    decisions: { ...input.decisions, assignee: 371, statuses: { ...input.decisions.statuses, completed: "open" } }
  };
  const migrationSetup = await request(admin + "/migration", { headers: auth });
  const setupHtml = await migrationSetup.text();
  expect(setupHtml).toContain("destination_new");
  expect(setupHtml).not.toContain(oneNote.connectionId);
  const replacementPreview = await ok(await post(previewPath, replaced), 201);
  expect((await ok(await execute(replacementPreview, "task_1"))).receipt).toMatchObject({
    state: "confirmed", targetId: "click_2", draftChanged: true, originalDraft: rerun.tasks[0].body,
    verification: { state: "verified" }
  });
  expect(replacementPreview.tasks[0].body).toMatchObject({
    assignees: [371], status: "open", description: rerun.tasks[0].body.description
  });
  const originalReview = await (await request(`${admin}/migration?preview=${replacementPreview.id}`, { headers: auth })).text();
  expect(originalReview).toContain("an earlier mapping");
  expect(originalReview).toContain("Assignee 372");
  expect((await set()).stats.posts).toHaveLength(6);

  const narrow = await ok(await post(`${admin}/${click}/reconnect`, {
    presentedSubject: "fixture_workspace", presentedScopes: ["clickup:read"],
    credential: { apiKey: "mock-clickup-key", grantedScopes: ["clickup:read"] }
  }));
  expect(narrow.connection.approvedScopes).toEqual(expect.arrayContaining(["clickup:read", "clickup:write"]));
  const narrowToken = await grant(click, "clickup:write", narrow.connection.connectionGeneration);
  expect(await mcp(click, narrowToken, "clickup_create_task", { path: { list_id: "2468" }, body: { name: "Blocked by actual grant" } }))
    .toMatchObject({ isError: true, error: "upstream_insufficient_scope" });

  const keyPath = admin + "/zotero/key";
  expect((await post(keyPath, { alias: "zotero_no_library", key: "missing_library" })).status).toBe(403);
  const { connection: zotero } = await ok(await post(keyPath, { alias: "zotero_personal", key: "with_notes" }), 201);
  expect(zotero).toMatchObject({ providerSubject: "zotero:12345", authMode: "zotero_personal_read" });
  expect(JSON.stringify(await connections())).not.toContain("with_notes");
  const zoteroRead = await grant(zotero.connectionId, "zotero:read");
  await set({ mode: "zotero-backoff" });
  const zoteroPage = await mcp(zotero.connectionId, zoteroRead, "zotero_list_collections");
  expect(zoteroPage).toMatchObject({ totalResults: 51, nextStart: 50, collections: [{ data: { parentCollection: false } }] });
  expect(await mcp(zotero.connectionId, zoteroRead, "zotero_get_item", { itemKey: "AB12CD34" })).toMatchObject({ isError: true, error: "zotero_backoff_active" });
  await set({ time: 16_000, mode: "zotero-rate-limit" });
  expect(await mcp(zotero.connectionId, zoteroRead, "zotero_get_item", { itemKey: "AB12CD34" })).toMatchObject({ isError: true, retryAfterSeconds: 25 });
  await set({ time: 26_000, mode: "" });
  expect(await mcp(zotero.connectionId, zoteroRead, "zotero_get_item", { itemKey: "AB12CD34" })).toMatchObject({
    item: { library: { id: 12345 }, data: { itemType: "note" } }
  });
  const { connection: restricted } = await ok(await post(keyPath, { alias: "zotero_no_notes", key: "without_notes" }), 201);
  expect(await mcp(restricted.connectionId, await grant(restricted.connectionId, "zotero:read"), "zotero_get_item", { itemKey: "AB12CD34" }))
    .toMatchObject({ isError: true, error: "zotero_notes_access_required" });
  const zoteroStart = await post(admin + "/zotero/start", { alias: "zotero_oauth" });
  expect(zoteroStart.status).toBe(303);
  expect(new URL(zoteroStart.headers.get("location")!).searchParams.get("write_access")).toBe("0");
  const zCallback = await request(admin + "/zotero/callback?oauth_token=mock_request_id&oauth_verifier=mock_zotero_verifier",
    { headers: { Cookie: session + "; " + cookie(zoteroStart) } });
  expect(zCallback.status, zCallback.status === 303 ? "" : await zCallback.text()).toBe(303);
  const oauthZotero = (await connections()).find((c: { alias: string }) => c.alias === "zotero_oauth");
  expect(oauthZotero.providerSubject).toBe("zotero:12345");
  expect(zCallback.headers.get("location")).toBe(`${admin}/${oauthZotero.connectionId}/appearance?setup=1`);
  const mutations = { source: replacementSource.connectionId, target: replacementClick.connectionId };
  for (const beforeCreate of ["source-expiry", "target-expiry", "source-version", "target-version"]) {
    await set({ ...mutations, beforeCreate });
    expect((await ok(await execute(replacementPreview, "task_6"), 409)).error)
      .toBe(beforeCreate.endsWith("expiry") ? "migration_credential_expired" : "migration_credential_changed");
    expect((await set({ restoreCredential: true })).stats.posts).toHaveLength(6);
  }
  await set({ ...mutations, beforeCreate: "session" });
  expect((await ok(await execute(replacementPreview, "task_6"), 409)).error).toBe("migration_authority_changed");
  let renewed = await set({ renewSession: true });
  session = renewed.session;
  auth.Cookie = session;
  await set({ ...mutations, beforeCreate: "reset" });
  expect((await ok(await execute(replacementPreview, "task_6"), 409)).error).toBe("migration_authority_changed");
  renewed = await set({ releaseResetLock: true, renewSession: true });
  session = renewed.session;
  auth.Cookie = session;
  const expiring = await ok(await post(previewPath, replaced), 201);
  await set({ ...mutations, beforeCreate: "preview", preview: expiring.id });
  expect((await ok(await execute(expiring, "task_6"), 404)).error).toBe("migration_preview_missing");
  expect((await set()).stats.posts).toHaveLength(6);

  await set({ mode: "revoke-during-post" });
  expect((await execute(replacementPreview, "task_6")).status).toBe(409);
  expect((await set()).stats.posts).toHaveLength(7);
  ({ session } = await set({ renewSession: true, mode: "" }));
  auth.Cookie = session;
  expect((await execute(replacementPreview, "task_6")).status).toBe(409);
  const afterRevoke = await ok(await post(previewPath, replaced), 201);
  expect((await ok(await execute(afterRevoke, "task_6"))).receipt).toMatchObject({ state: "confirmed", targetId: "click_7" });
  expect((await set()).stats.posts).toHaveLength(7);

  await set({ mode: "post-echo-only" });
  expect((await ok(await execute(afterRevoke, "task_7"))).receipt).toMatchObject({
    state: "confirmed", targetId: "click_8",
    verification: { state: "mismatch", mismatched: ["status", "dueDate", "assignees"], unavailable: [] }
  });

  await set({ mode: "readback-fails-after-create" });
  const located = { state: "confirmed", targetId: "click_9", verification: { state: "unverified" } };
  expect((await ok(await execute(afterRevoke, "task_8"))).receipt).toMatchObject(located);
  const unverifiedReview = await (await request(`${admin}/migration?preview=${afterRevoke.id}`, { headers: auth })).text();
  expect(unverifiedReview).toContain("<code>click_9</code> located");
  expect(unverifiedReview).toContain("Applied fields remain unverified");
  for (const mode of ["hidden-receipt", "ambiguous-receipt", "wrong-readback-id"]) {
    await set({ mode });
    expect((await ok(await execute(afterRevoke, "task_8"))).receipt).toMatchObject(located);
  }
  await set({ mode: "revoke-during-readback" });
  expect((await ok(await execute(afterRevoke, "task_8"), 409)).error).toBe("migration_authority_changed");
  ({ session } = await set({ renewSession: true, mode: "" }));
  auth.Cookie = session;
  expect((await ok(await execute(afterRevoke, "task_8"))).receipt).toMatchObject({
    state: "confirmed", targetId: "click_9", verification: { state: "verified", mismatched: [], unavailable: [] }
  });
  expect((await set()).stats.posts).toHaveLength(9);

  await set({ mode: "revoke-on-refresh" });
  const priorVersion = (await connections()).find((c: { connectionId: string }) => c.connectionId === oneNote.connectionId).credentialVersion;
  expect((await post(`${admin}/${oneNote.connectionId}/refresh`)).status).toBe(409);
  expect((await execute(afterRevoke, "task_1")).status).toBe(401);
  expect((await set({ inspect: oneNote.connectionId })).connection?.credentialVersion).toBe(priorVersion);
  ({ session } = await set({ renewSession: true, mode: "reset-during-code" }));
  auth.Cookie = session;
  const afterReset = await start(oneNote.connectionId, "ms-onenote");
  expect((await callback(afterReset)).status).toBe(401);
  expect((await set({ inspect: oneNote.connectionId })).connection?.credentialVersion).toBe(priorVersion);
  expect((await set()).stats.posts).toHaveLength(9);
}

describe("managed integrations with synthetic provider consent", () => {
  it("compiles assignment contracts in both packaged profiles", () => {
    for (const profile of ["clickup-task-crud", "clickup-combined"]) {
      const ir = compileOpenApiToIR(example(profile, "openapi"), example(profile, "policy"));
      const create = z.strictObject(buildOperationInputShape(ir.operations.find(op => op.operationId === "CreateTask")!));
      const update = z.strictObject(buildOperationInputShape(ir.operations.find(op => op.operationId === "UpdateTask")!));
      const validCreate = (assignees: unknown) => create.safeParse({ path: { list_id: "123" }, body: { name: "Task", assignees } }).success;
      const validUpdate = (assignees: unknown) => update.safeParse({ path: { task_id: "task_1" }, body: { assignees } }).success;
      expect(validCreate([1, 2147483647])).toBe(true);
      for (const bad of [[0], ["1"], [1.5], [2147483648], Array(101).fill(1)]) expect(validCreate(bad)).toBe(false);
      expect(validUpdate({ add: [], rem: [1] })).toBe(true);
      expect(validUpdate({ add: [] })).toBe(false);
      expect(validUpdate({ add: [], rem: [], other: [] })).toBe(false);
    }
  });

  it("migrates the canonical Zotero owner library when unrelated connections already exist", async () => {
    const driver = new NodeSqliteDriver(":memory:");
    const store = new SqlAtomicStateStore(driver);
    const crypto = new WebCryptoProvider();
    const storageKey = "19".repeat(32);
    const now = Date.now();
    try {
      await store.bindOwnerFromOAuth1({ purpose: "enroll", expectedRevocationGeneration: 0,
        zoteroUserId: "12345", zoteroUsername: "legacy",
        encryptedApiKey: await crypto.encryptSecret("fixture_legacy_key", storageKey),
        nowMs: now, sessionIdHash: await crypto.sha256Hex("test-session"), sessionExpiresAtMs: now + 30_000 });
      const owner = (await store.getOwner())!;
      await store.revokeAllForOwner(now + 5);
      const cp = new MultiServiceControlPlane({
        hostName: "node", publicOrigin: origin, store, crypto, clock: { nowMs: () => now + 10 },
        secrets: new RecordSecretStore({ XENO_STORAGE_KEY: storageKey }),
        http: { send: async () => { throw new Error("Unexpected egress"); } },
        logger: { info() {}, warn() {}, error() {} }
      });
      const unrelated = await cp.addConnection({
        ownerPrincipal: owner.principal, alias: "zotero_primary", providerSubject: "fixture_workspace",
        specInput: example("clickup-combined", "openapi"), policy: example("clickup-combined", "policy")
      });
      const result = await cp.migrateLegacySingleOwner();
      expect(result).toMatchObject({ providerSubject: "zotero:12345", connectionGeneration: 2, hasCredential: true });
      expect(result.connectionId).not.toBe(unrelated.connectionId);
      expect((await cp.migrateLegacySingleOwner()).connectionId).toBe(result.connectionId);
      expect(await cp.decryptPayloadForConnection((await store.getConnection(result.connectionId))!))
        .toEqual({ apiKey: "fixture_legacy_key", grantedScopes: ["zotero:read"] });
    } finally {
      driver.close();
    }
  });

  const traces = [
    ["provider settings", providerSettingsTrace], ["integration lifecycle", runTrace], ["configuration and reauthentication", configurationTrace],
    ["Microsoft device grant", graphDeviceTrace], ["Microsoft manual Access Token", graphAccessTrace],
    ["connection contract revisions", contractRevisionTrace], ["connection icons", connectionIconTrace]
  ] as const;
  it.each(traces)("runs %s on Node SQLite", async (_, trace) => {
    const db = new NodeSqliteDriver(":memory:");
    try { await trace(fixtureHost(db)); } finally { db.close(); }
  }, 30_000);

  it.each(traces)("runs %s on workerd Durable Object SQLite", async (_, trace) => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-integrations-"));
    const built = await build({ entryPoints: ["tests/fixtures/integrations/worker.ts"], bundle: true, write: false,
      format: "esm", platform: "browser", target: "es2022", conditions: ["workerd", "worker", "browser"], external: ["node:*"] });
    const opts = convertV4MiniflareOptions({
      host: "127.0.0.1", port: 0, cf: false, telemetry: { enabled: false },
      resourcePersistencePath: join(tmp, "persist"), resourceTmpPath: join(tmp, "tmp"),
      workers: [{ name: "xeno-integration-worker", modules: true, script: built.outputFiles[0]!.text,
        compatibilityDate: "2026-01-15", compatibilityFlags: ["nodejs_compat"],
        durableObjects: { LEDGER: { className: "IntegrationDO", useSQLite: true } },
        outboundService: () => { throw new Error("Live network is disabled in integration tests"); } }]
    });
    opts.enableDevRegistry = false;
    let mf = new Miniflare(opts);
    try {
      await mf.ready;
      const dispatch = async (request: Request) => await mf.dispatchFetch(request.url, {
        method: request.method, headers: Object.fromEntries(request.headers.entries()),
        body: request.body, redirect: "manual", duplex: "half"
      }) as unknown as Response;
      if (trace === connectionIconTrace) {
        await trace(dispatch, async () => {
          await mf.dispose();
          mf = new Miniflare(opts);
          await mf.ready;
        });
      } else await trace(dispatch);
    } finally {
      await mf.dispose();
      rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);
});
