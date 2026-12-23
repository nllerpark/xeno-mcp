import { afterEach, expect, it } from "vitest";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { OAuthClientProvider } from "@modelcontextprotocol/sdk/client/auth.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { RedactingLogger } from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createXenoApp } from "../src/server/app.js";
import type { ServiceAdapter } from "../src/core/host.js";
import { XenoError } from "../src/core/types.js";

const admin = "https://admin.example.invalid";
const resource = "https://tools.example.invalid/mcp";
const specific = resource + "/c/conn_0123456789abcdef";
const redirect = "https://client.example.invalid/callback";
const cookie = "xeno_owner_session=session";
const verifier = "v".repeat(48);
const scope = "zotero:read";
const drivers: NodeSqliteDriver[] = [];
afterEach(() => { while (drivers.length) drivers.pop()!.close(); });

async function fixture(sessionMs = 60_000, writes = false) {
  const driver = new NodeSqliteDriver(":memory:");
  drivers.push(driver);
  const store = new SqlAtomicStateStore(driver);
  const crypto = new WebCryptoProvider();
  let time = Date.now();
  let duringCall = "provider";
  let toolCalls = 0, upstreamWrites = 0;
  let reportWrite!: () => void;
  const writeCompleted = new Promise<void>(resolve => { reportWrite = resolve; });
  const adapter: ServiceAdapter = {
    id: "zotero", supportedScopes: [scope, "zotero:write"], defaultReadScopes: [scope],
    registerTools(server, context, verify) {
      server.registerTool("probe", { description: "Test downstream expiry", inputSchema: {} }, async () => {
        toolCalls++;
        if (duringCall === "expire") time += 10_000;
        await verify(duringCall === "scope" ? "zotero:write" : scope);
        throw new XenoError("provider_error", "Synthetic provider authorization failure", 401);
      });
      if (writes) {
        server.registerTool("write_probe", { description: "Synthetic write", inputSchema: {} }, async () => {
          toolCalls++;
          await verify("zotero:write");
          const response = await context.http.send({ method: "POST", url: "https://provider.example.invalid/items" });
          return { content: [{ type: "text", text: response.bodyText }] };
        });
        server.registerTool("late_expiry", { description: "Expire after a completed write", inputSchema: {} }, async () => {
          toolCalls++;
          await writeCompleted;
          time += 10_000;
          await verify(scope);
          return { content: [] };
        });
      }
    }
  };
  await store.bindOwnerFromOAuth1({ purpose: "enroll", expectedRevocationGeneration: 0,
    zoteroUserId: "42", zoteroUsername: "demo", encryptedApiKey: "fixture", nowMs: time,
    sessionIdHash: await crypto.sha256Hex("session"), sessionExpiresAtMs: time + sessionMs });
  const app = createXenoApp({
    hostName: "fixture", publicOrigin: "https://example.invalid", adminOrigin: admin,
    mcpOrigin: new URL(resource).origin, store, crypto, clock: { nowMs: () => time },
    serviceAdapter: adapter, logger: new RedactingLogger(() => {}),
    secrets: { async get() { return undefined; } },
    http: { async send(request) {
      expect(writes).toBe(true);
      expect(request.method).toBe("POST");
      expect(request.url).toBe("https://provider.example.invalid/items");
      upstreamWrites++;
      if (duringCall === "expire_after_write") time += 10_000;
      reportWrite();
      return { status: 201, headers: new Headers(), bodyText: JSON.stringify({ id: "created-" + upstreamWrites }) };
    } },
    consentTxTtlSeconds: 5, accessTokenTtlSeconds: 10
  });
  const registration = await app.fetch(new Request(admin + "/oauth/register", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [redirect], client_name: "Demo app", token_endpoint_auth_method: "none" })
  }));
  expect(registration.status).toBe(201);
  const { client_id } = await registration.json() as { client_id: string };
  const params = new URLSearchParams({ response_type: "code", client_id, redirect_uri: redirect,
    code_challenge_method: "S256", code_challenge: await crypto.sha256Base64Url(verifier), scope: writes ? scope + " zotero:write" : scope, resource, state: "opaque&state" });
  const path = "/oauth/authorize?" + params;
  const get = (url = path, session = cookie, accept = "text/html") =>
    app.fetch(new Request(admin + url, { headers: { cookie: session, accept } }));
  async function consent(url = path, session = cookie) {
    const res = await get(url, session);
    expect(res.status).toBe(200);
    const html = await res.text();
    const field = (name: string) => html.match(new RegExp('name="' + name + '" value="([^"]+)"'))![1]!;
    return new URLSearchParams({ tx_id: field("tx_id"), csrf_token: field("csrf_token"), decision: "approve" });
  }
  const decide = (body: URLSearchParams, session = cookie, accept = "text/html", query = "", origin = admin) =>
    app.fetch(new Request(admin + "/oauth/authorize/decision" + query, { method: "POST",
      headers: { origin, cookie: session, accept }, body }));
  const token = (fields: Record<string, string>) => app.fetch(new Request(admin + "/oauth/token", {
    method: "POST", headers: { accept: "text/html" }, body: new URLSearchParams({ client_id, resource, ...fields })
  }));
  async function issue() {
    const approved = await decide(await consent());
    expect(approved.status).toBe(303);
    const code = new URL(approved.headers.get("location")!).searchParams.get("code")!;
    const res = await token({ grant_type: "authorization_code", code_verifier: verifier, redirect_uri: redirect, code });
    expect(res.status).toBe(200);
    return await res.json() as { access_token: string; refresh_token: string };
  }
  const rpc = (message: JSONRPCMessage | JSONRPCMessage[], bearer?: string, target = resource) =>
    app.fetch(new Request(target, { method: "POST",
      headers: { accept: "application/json, text/event-stream", "content-type": "application/json",
        ...(bearer ? { authorization: "Bearer " + bearer } : {}) },
      body: JSON.stringify(message)
    }));
  const call = (bearer?: string, target = resource) =>
    rpc({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "probe", arguments: {} } }, bearer, target);
  return { get, path, params, consent, decide, issue, token, call, rpc, app, store, crypto, client_id, driver,
    stats: () => ({ toolCalls, upstreamWrites }),
    advance(ms: number) { time += ms; }, during(mode: string) { duringCall = mode; } };
}

async function challenge(response: Response, target = resource, missing = false) {
  expect(response.status).toBe(401);
  const metadata = new URL(resource).origin + "/.well-known/oauth-protected-resource" +
    (target === resource ? "" : new URL(target).pathname);
  expect(response.headers.get("www-authenticate")).toBe('Bearer realm="xeno", resource_metadata="' +
    metadata + '"' + (missing ? "" : ', error="invalid_token"'));
  expect(response.headers.get("location")).toBeNull();
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(await response.json()).toMatchObject({ error: missing ? "unauthorized" : "invalid_token" });
}

it("challenges missing, revoked, expired and cross-resource MCP authority with canonical metadata", async () => {
  const f = await fixture();
  await challenge(await f.call(), resource, true);
  await challenge(await f.call(undefined, specific), specific, true);
  const first = await f.issue();
  await challenge(await f.call(first.access_token, specific), specific);
  await f.store.revokeToken(await f.crypto.sha256Hex(first.access_token), f.client_id);
  await challenge(await f.call(first.access_token));
  const second = await f.issue();
  f.advance(10_000);
  await challenge(await f.call(second.access_token));
  await f.store.revokeAllForOwner(Date.now());
  const refresh = await f.token({ grant_type: "refresh_token", refresh_token: second.refresh_token });
  expect(refresh.status).toBe(400);
  expect(await refresh.json()).toMatchObject({ error: "invalid_grant" });
});

it("challenges live downstream expiry even when the SDK catches it and keeps provider and scope failures separate", async () => {
  const f = await fixture();
  const { access_token } = await f.issue();
  for (const mode of ["provider", "scope"]) {
    f.during(mode);
    const response = await f.call(access_token);
    expect(response.status).toBe(200);
    expect(response.headers.has("www-authenticate")).toBe(false);
    expect(await response.json()).toMatchObject({ result: { isError: true } });
  }
  f.during("expire");
  await challenge(await f.call(access_token));
});

it("rejects empty, single and mixed wire batches before dispatch without an SDK auth retry", async () => {
  const f = await fixture(60_000, true);
  const tokens = await f.issue();
  const write: JSONRPCMessage = { jsonrpc: "2.0", id: 21, method: "tools/call",
    params: { name: "write_probe", arguments: {} } };
  const late: JSONRPCMessage = { jsonrpc: "2.0", id: 22, method: "tools/call",
    params: { name: "late_expiry", arguments: {} } };
  const initialize: JSONRPCMessage = { jsonrpc: "2.0", id: 23, method: "initialize",
    params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "Fixture", version: "1" } } };
  let authAttempts = 0, posts = 0;
  const unexpectedAuth = (): never => { authAttempts++; throw new Error("Unexpected auth retry"); };
  const authProvider: OAuthClientProvider = {
    redirectUrl: redirect, clientMetadata: { redirect_uris: [redirect] },
    tokens: () => ({ ...tokens, token_type: "Bearer" }),
    clientInformation: unexpectedAuth, discoveryState: unexpectedAuth,
    saveTokens: unexpectedAuth, redirectToAuthorization: unexpectedAuth,
    saveCodeVerifier: unexpectedAuth, codeVerifier: unexpectedAuth
  };
  const observed: { status: number; challenge: string | null; cache: string | null; body: unknown }[] = [];
  const client = new StreamableHTTPClientTransport(new URL(resource), {
    authProvider,
    fetch: async (input, init) => {
      const request = new Request(input, init);
      expect(request.url).toBe(resource);
      expect(request.method).toBe("POST");
      posts++;
      const response = await f.app.fetch(request);
      observed.push({ status: response.status, challenge: response.headers.get("www-authenticate"),
        cache: response.headers.get("cache-control"), body: await response.clone().json() });
      return response;
    }
  });
  await client.start();
  try {
    const batches: JSONRPCMessage[][] = [[], [write], [initialize], [write, late], [late, write]];
    for (const messages of batches) {
      const before = posts;
      await expect(client.send(messages)).rejects.toMatchObject({ code: 400 });
      expect(posts).toBe(before + 1);
      expect(observed.at(-1)).toEqual({
        status: 400, challenge: null, cache: "no-store",
        body: { jsonrpc: "2.0", id: null,
          error: { code: -32600, message: "Invalid Request: JSON-RPC batch messages are not supported" } }
      });
      expect(authAttempts).toBe(0);
      expect(f.stats()).toEqual({ toolCalls: 0, upstreamWrites: 0 });
    }
  } finally { await client.close(); }

  // The same permitted write executes as a single message; zero writes above
  // cannot be explained by a missing tool or an insufficient grant.
  const single = await f.rpc(write, tokens.access_token);
  expect(single.status).toBe(200);
  expect(single.headers.has("www-authenticate")).toBe(false);
  expect(await single.json()).toMatchObject({
    result: { content: [{ type: "text", text: JSON.stringify({ id: "created-1" }) }] }
  });
  expect(f.stats()).toEqual({ toolCalls: 1, upstreamWrites: 1 });
});

it("preserves a completed single-write acknowledgement when downstream authority expires during dispatch", async () => {
  const f = await fixture(60_000, true);
  const { access_token } = await f.issue();
  f.during("expire_after_write");
  const response = await f.rpc({ jsonrpc: "2.0", id: 31, method: "tools/call",
    params: { name: "write_probe", arguments: {} } }, access_token);
  expect(response.status).toBe(200);
  expect(response.headers.has("www-authenticate")).toBe(false);
  expect(await response.json()).toMatchObject({
    result: { content: [{ type: "text", text: JSON.stringify({ id: "created-1" }) }] }
  });
  expect(f.stats()).toEqual({ toolCalls: 1, upstreamWrites: 1 });
  await challenge(await f.call(access_token));
  expect(f.stats()).toEqual({ toolCalls: 1, upstreamWrites: 1 });
});

it("gives stale registrations safe re-registration guidance and strips unrelated login parameters", async () => {
  const f = await fixture();
  const dashboard = await (await f.get("/admin")).text();
  expect(dashboard).toContain('id="client-access"');
  expect(dashboard).toContain(resource);
  for (const [key, value] of [["client_id", "missing"], ["redirect_uri", "https://evil.invalid/cb"]]) {
    const params = new URLSearchParams(f.params);
    params.set(key!, value!);
    params.set("return_to", "//evil.invalid");
    const url = "/oauth/authorize?" + params;
    const res = await f.get(url);
    expect(res.status).toBe(400);
    expect(res.headers.get("location")).toBeNull();
    const page = await res.text();
    expect(page).toContain("register again");
    expect(page).not.toMatch(/evil\.invalid|<form|client_secret/);
    expect(await (await f.get(url, cookie, "application/json")).json()).toMatchObject({ error: "invalid_request" });
  }
  const login = await f.get(f.path + "&return_to=//evil.invalid&client_secret=NEVER", "");
  expect(login.headers.get("location")).toBe("/admin/login?return_to=" + encodeURIComponent(f.path));
  expect((await f.get(f.path + "&scope=zotero:write")).status).toBe(400);
});

function restartLink(page: string) {
  return page.match(/href="(\/oauth\/authorize\?[^"]+)"/)?.[1]?.replaceAll("&amp;", "&");
}

it.each([2000, 60000])("restarts only a bound expired form and requires a fresh approval (session %i ms)", async ms => {
  const f = await fixture(ms);
  const form = await f.consent();
  f.advance(ms === 2000 ? 2000 : 5000);
  form.set("return_to", "//evil.invalid");
  form.set("scope", "zotero:write");
  const response = await f.decide(form);
  expect(response.status).toBe(403);
  expect(response.headers.get("location")).toBeNull();
  const html = await response.text();
  expect(html).not.toMatch(/evil\.invalid|zotero:write|xeno_ac_/);
  const restart = restartLink(html);
  expect(restart).toBe(f.path);
  expect(restartLink(await (await f.decide(form)).text())).toBeUndefined();
  let session = cookie;
  if (ms === 2000) {
    expect((await f.get(restart)).headers.get("location")).toBe("/admin/login?return_to=" + encodeURIComponent(f.path));
    const nowMs = Date.now() + 3000;
    const result = await f.store.createOwnerSessionForExistingOwner({ expectedService: "zotero",
      sessionIdHash: await f.crypto.sha256Hex("fresh"), nowMs, sessionExpiresAtMs: nowMs + 60_000 });
    expect(result.ok).toBe(true);
    session = "xeno_owner_session=fresh";
  }
  const fresh = await f.consent(restart, session);
  expect(fresh.get("tx_id")).not.toBe(form.get("tx_id"));
  const approved = await f.decide(fresh, session);
  expect(approved.status).toBe(303);
  const callback = new URL(approved.headers.get("location")!);
  expect(callback.origin + callback.pathname).toBe(redirect);
  expect(callback.searchParams.get("state")).toBe("opaque&state");
  expect(callback.searchParams.get("code")).toBeTruthy();
});

it("drops stale registration context before suggesting a restart and never revives a denied request", async () => {
  const f = await fixture();
  const form = await f.consent();
  const denied = await f.consent();
  denied.set("decision", "deny");
  const response = await f.decide(denied);
  expect(response.headers.get("location")).toContain("error=access_denied");
  denied.set("decision", "approve");
  f.advance(5000);
  expect(restartLink(await (await f.decide(denied)).text())).toBeUndefined();
  f.driver.run("DELETE FROM oauth_clients WHERE client_id = ?", [f.client_id]);
  const stale = await f.decide(form);
  expect(stale.status).toBe(403);
  expect(restartLink(await stale.text())).toBeUndefined();
});

it("refuses to restore expired requests with an absent or wrong session, CSRF, origin, generation or stale context", async () => {
  const f = await fixture();
  const form = await f.consent();
  f.advance(5000);
  const missing = await f.decide(form, "");
  expect(missing.status).toBe(401);
  expect(await missing.text()).toContain('href="/admin/login"');
  expect((await f.decide(form, cookie, "text/html", "?return_to=//evil.invalid")).status).toBe(400);
  expect((await f.decide(form, cookie, "text/html", "", "https://evil.invalid")).status).toBe(403);
  const bad = new URLSearchParams(form);
  bad.set("csrf_token", "bad");
  for (const res of [await f.decide(bad), await f.decide(form, "xeno_owner_session=wrong")]) {
    expect(res.status).toBe(403);
    expect(restartLink(await res.text())).toBeUndefined();
  }
  const duplicate = new URLSearchParams(form);
  duplicate.append("decision", "deny");
  expect((await f.decide(duplicate)).status).toBe(400);
  const json = await f.decide(form, cookie, "application/json");
  expect(json.status).toBe(403);
  expect(await json.json()).toHaveProperty("error");
  const other = await fixture();
  const stale = await other.consent();
  await f.store.revokeAllForOwner(Date.now());
  expect(restartLink(await (await f.decide(form)).text())).toBeUndefined();
  other.advance(606_000);
  expect(restartLink(await (await other.decide(stale)).text())).toBeUndefined();
});
