import { archive, archiveOrigin } from "./effect-contract.js";
import type { CompilerPolicy } from "../../../src/compiler/ir.js";
import { WebCryptoProvider } from "../../../src/core/crypto.js";
import { formatConnectionScopeGrant } from "../../../src/core/control-plane-store.js";
import { PinnedEgressTransport, RecordSecretStore, RedactingLogger } from "../../../src/core/runtime.js";
import { SqlAtomicStateStore, type SyncSqlDriver } from "../../../src/core/sql-store.js";
import { createXenoApp } from "../../../src/server/app.js";
import { MultiServiceControlPlane } from "../../../src/server/control-plane.js";

export const batchOrigin = "https://local-batch.example";
export const next = "https://graph.microsoft.com/v1.0/me/todo/lists/list%3D/tasks?$skiptoken=opaque%2Bcursor&$top=2";
const archiveToken = "test-archive-bearer";
const catalogSecret = "test-catalog-secret";
const catalogOrigin = "https://catalog.example";
const catalogContract = {
  specInput: {
    openapi: "3.1.0", info: { title: "Catalog", version: "1" }, servers: [{ url: catalogOrigin }],
    components: { securitySchemes: { key: { type: "apiKey", in: "header", name: "X-Catalog-Key" } } },
    security: [{ key: [] }],
    paths: { "/records/{record}": { get: {
      operationId: "GetRecord", parameters: [{ name: "record", in: "path", required: true, schema: { type: "string", maxLength: 16 } }],
      responses: { "200": { description: "Record", content: { "application/json": { schema: {
        type: "object", additionalProperties: false, properties: { title: { type: "string", maxLength: 128 } }, required: ["title"]
      } } } } }
    } } }
  },
  policy: {
    serviceId: "catalog", baseOrigin: catalogOrigin, basePath: "",
    auth: { type: "apiKeyHeader", schemeName: "key", headerName: "X-Catalog-Key", secretRef: "CATALOG_KEY" },
    allowWrite: false, operations: [{ operationKey: "GetRecord", effect: "read", toolName: "get_record" }]
  } satisfies CompilerPolicy
};
const graphSecret = "test-graph-delegated-token";
const managedSecret = "test-graph-managed-token";
const clickupSecret = "test-clickup-raw-key";
const zoteroSecret = "test-zotero-read-key";
const graphClientId = "12345678-0000-4000-8000-000000000001";
const graphTenant = "12345678-0000-4000-8000-000000000002";
const managedId = "conn_0123456789abcdef";

export function createBatchFixture(driver: SyncSqlDriver) {
  let mode = "";
  const expected = new Map<string, { node: string; intent: string }>();
  const makeStore = () => new SqlAtomicStateStore({
    backendName: driver.backendName, exec: driver.exec.bind(driver), get: driver.get.bind(driver),
    all: driver.all.bind(driver), transaction: driver.transaction.bind(driver),
    run(sql, params) {
      if (mode === "settlement-loss" && sql.startsWith("UPDATE batch_receipts SET state")) throw new Error("write interrupted");
      const changed = driver.run(sql, params);
      if (changed.changes === 1 && sql.startsWith("INSERT INTO batch_receipts") && params?.[1] === "archive") {
        expected.set(String(params[2]), { node: String(params[9]), intent: String(params[3]) });
      }
      return changed;
    }
  });
  const store = makeStore();
  const crypto = new WebCryptoProvider();
  let clock = 1_777_000_000_000;

  let mcpAbort: AbortController | undefined;
  const wire: Array<{ method: string; url: string; requests?: unknown; body?: unknown }> = [];
  const mockFetch: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const headers = new Headers(init?.headers);
    const subject = headers.get("authorization") === "Bearer " + archiveToken ? "archive-user" :
      headers.get("authorization") === "Bearer second-" + archiveToken ? "archive-other" : null;
    if (url.origin === archiveOrigin && subject &&
        !headers.has("x-catalog-key") && !headers.has("zotero-api-key")) {
      const method = init?.method ?? "GET";
      const claim = expected.get(subject);
      expected.delete(subject);
      if (!claim || !driver.get(
        "SELECT r.node FROM batch_receipts r JOIN batch_effect_receipts e ON e.intent=r.intent AND e.approval=r.approval AND e.node=r.node " +
        "WHERE r.state='inflight' AND r.subject=? AND r.node=? AND r.intent=?", [subject, claim.node, claim.intent]
      )) throw new Error("missing pre-dispatch receipt");
      wire.push({ method, url: url.href, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (mode === "lost") throw new Error("lost reply");
      if (mode === "redirect") return new Response(null, { status: 307, headers: { location: archiveOrigin } });
      if (mode === "throttle") return new Response(null, { status: 429, headers: { "Retry-After": "30" } });
      if (mode === "echo") return Response.json({ id: archiveToken }, { status: 201 });
      if (mode === "queued") return Response.json({ id: "r1" }, { status: 202 });
      if (mode === "malformed") return Response.json({ id: 1 }, { status: 201 });
      if (mode === "escaped-id") return new Response('{"id":"r0","\\u0069d":"r1"}',
        { status: 201, headers: { "Content-Type": "application/json" } });
      if (mode === "duplicate-id") return new Response('{"id":"r0","id":"r1"}',
        { status: 201, headers: { "Content-Type": "application/json" } });
      if (method === "DELETE") return new Response(null, { status: 204 });
      return Response.json({ id: "r1" }, { status: url.pathname === "/records" ? 201 : 200 });
    }
    if (url.origin === catalogOrigin && headers.get("x-catalog-key") === catalogSecret && !headers.has("authorization")) {
      wire.push({ method: init?.method ?? "GET", url: url.href });
      if (url.pathname === "/records/page") return Response.json({ title: "Page" }, { status: 206 });
      if (url.pathname === "/records/echo") return Response.json({ title: catalogSecret });
      if (url.pathname === "/records/bad") return Response.json({ title: 0 });
      return Response.json({ title: "Record" });
    }
    if (url.hostname === "graph.microsoft.com" &&
        [graphSecret, managedSecret].some((token) => headers.get("authorization") === "Bearer " + token)) {
      if (url.pathname === "/v1.0/me") {
        return Response.json({ id: "verified-user", userPrincipalName: "fixture@example.test" });
      }
      if (url.pathname === "/v1.0/me/todo/lists" && url.searchParams.get("$top") === "1") {
        return Response.json({ value: [{ id: "list=" }] });
      }
      if (url.pathname === "/v1.0/me/todo/lists") {
        wire.push({ method: "GET", url: url.href });
        return Response.json({ value: [{ id: "list=" }] });
      }
      if (url.pathname === "/v1.0/$batch") {
        const { requests } = JSON.parse(String(init?.body)) as {
          requests: { id: string; method: string; url: string; dependsOn?: unknown }[]
        };
        wire.push({ method: "POST", url: url.href, requests });
        const responses = requests.map((request) => {
          if (request.method !== "GET" || request.dependsOn !== undefined) {
            return { id: request.id, status: 400, body: {} };
          }
          let status = 200;
          let body: unknown = { value: [{ id: "list=" }] };
          if (request.url.includes("/tasks")) {
            body = request.url.includes("$skiptoken=") ? { value: [{ id: "task-2" }] } :
              { value: [{ id: "task-1" }], "@odata.nextLink": next };
          }
          if (request.id === "denied") status = 403;
          if (request.id === "throttled") status = 429;
          return { id: request.id.toUpperCase(), status, body, headers: { "Retry-After": "15" } };
        }).reverse();
        if (mode === "duplicate") responses.push(responses[0]!);
        if (mode === "invalidate") {
          mode = "";
          await store.revokeToken(await crypto.sha256Hex("mcp-graph"), null);
        }
        if (mode === "cancel") mcpAbort?.abort();
        return Response.json({ responses });
      }
      if (url.href === next) {
        wire.push({ method: "GET", url: url.href });
        return Response.json({ value: [{ id: "task-2" }] });
      }
    }
    if (url.hostname === "api.clickup.com" && headers.get("authorization") === "second-" + clickupSecret &&
        url.pathname === "/api/v2/list/78/task") {
      wire.push({ method: init?.method ?? "GET", url: url.href, body: JSON.parse(String(init?.body)) });
      return Response.json({ id: "task_20" }, { status: 202 });
    }
    if (url.hostname === "api.clickup.com" && headers.get("authorization") === clickupSecret) {
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      wire.push({ method: init?.method ?? "GET", url: url.href, body });
      if (url.pathname === "/api/v2/team") return Response.json({ teams: [] });
      if (url.pathname === "/api/v2/list/123") return Response.json({ id: "123" });
      if (url.pathname === "/api/v2/team/1/space") return Response.json({ id: "21" });
      if (url.pathname === "/api/v2/space/21/folder") return Response.json({ id: "30" });
      if (url.pathname === "/api/v2/folder/30/list") return Response.json({ id: "41" });
      if (url.pathname === "/api/v2/list/41/task") return Response.json({ id: "task_10" });
      if (url.pathname === "/api/v2/task/task_10") return Response.json({ id: "task_10" });
      if (url.pathname === "/api/v2/list/999/task") throw new Error("Synthetic loss of response after provider dispatch");
    }
    if (url.hostname === "api.zotero.org" && headers.get("zotero-api-key") === zoteroSecret) {
      if (url.pathname === "/keys/current") return Response.json({ userID: 123, access: { user: { library: true } } });
      wire.push({ method: init?.method ?? "GET", url: url.href });
      const data: Record<string, unknown> = { key: "ABCDEFGH", version: 1, itemType: "book", title: "Fixture",
        creators: [{ creatorType: "author", firstName: "Test", lastName: "Author" }],
        publicationTitle: "Fixture Journal", DOI: "10.0000/example", collections: [], relations: {} };
      if (mode === "zotero-missing-key") delete data.key;
      if (mode === "zotero-bad-title") data.title = { value: "Malformed" };
      if (mode === "zotero-bad-note") data.note = { html: "Malformed" };
      if (mode === "zotero-note") { data.itemType = "note"; data.note = "Unapproved note"; }
      const item = { key: mode === "zotero-wrong-key" ? "BCDEFGHJ" : "ABCDEFGH", version: 1,
        library: { type: "user", id: 123 }, links: {}, meta: { numChildren: 0,
          ...(mode === "zotero-echo" ? { unexpected: zoteroSecret } : {}) }, data };
      if (url.pathname === "/users/123/items/ABCDEFGH") return Response.json(item);
      if (url.pathname === "/users/123/items") return Response.json([item], { headers: { "Total-Results": "1" } });
      if (url.pathname === "/users/123/collections") return Response.json([{
        key: "BCDEFGHJ", version: 1, library: { type: "user", id: 123 }, links: {}, meta: { numItems: 1 },
        data: { key: "BCDEFGHJ", version: 1, name: "Fixture collection", parentCollection: false, relations: {},
          ...(mode === "zotero-note" ? { note: "Unapproved note" } : {}) }
      }], { headers: { "Total-Results": "1" } });
    }
    throw new Error("Unexpected fixture request");
  };
  const env = {
    hostName: "local-batch-fixture", publicOrigin: batchOrigin, store, crypto,
    microsoftGraphOAuth: { clientId: graphClientId, tenant: graphTenant },
    clock: { nowMs: () => clock },
    secrets: new RecordSecretStore({ XENO_STORAGE_KEY: "a7".repeat(32) }),
    logger: new RedactingLogger(() => {}),
    http: new PinnedEgressTransport({ rules: [], fetchImpl: mockFetch }),
    connectionHttp: (rules: ConstructorParameters<typeof PinnedEgressTransport>[0]["rules"]) =>
      new PinnedEgressTransport({ rules, fetchImpl: mockFetch, dnsLookup: async (hostname) => {
        if (hostname === "archive.example") {
          if (mode === "expire") clock += 21_000;
          if (mode === "revoke-write") await store.revokeToken(await crypto.sha256Hex("mcp-revocable"), null);
          if (mode === "contract-drift") driver.run("UPDATE service_connections SET contract_revision = contract_revision + 1 WHERE alias = ?", ["archive"]);
          if (mode === "revoke-source") driver.run("UPDATE service_connections SET credential_version = credential_version + 1 WHERE alias = ?", ["catalog"]);
          if (mode === "revoke-scope") driver.run("UPDATE service_connections SET approved_scopes_json = ? WHERE alias = ?", ['["archive:remove"]', "archive"]);
        }
        if (hostname === "api.clickup.com" && mode === "rotate-source") {
          driver.run("UPDATE service_connections SET contract_revision = contract_revision + 1 WHERE alias = ?", ["zotero_items"]);
          mode = "";
        }
        if (mode === "preflight") throw new Error("Synthetic DNS failure");
        if (hostname === "graph.microsoft.com" && mode === "revoke-managed-approval") {
          // Change only the disposable row, after preflight and before final admission.
          driver.run("UPDATE service_connections SET approved_scopes_json = ? WHERE connection_id = ?",
            [JSON.stringify(["ms-todo:read"]), managedId]);
          mode = "";
        }
        if (hostname === "graph.microsoft.com" && mode === "revoke-managed-grant") {
          await store.revokeToken(await crypto.sha256Hex("mcp-graph-managed-revocable"), null);
          mode = "";
        }
        return ["8.8.8.8"];
      } })
  };
  let app = createXenoApp(env);

  async function issue(token: string, scopes: string[], resource: string) {
    const owner = (await store.getOwner())!;
    const codeHash = await crypto.sha256Hex("code-" + token);
    const challenge = await crypto.sha256Base64Url("v".repeat(48));
    const clientId = "fixture-client";
    const redirectUri = "https://fixture-client.test/callback";
    await store.saveAuthorizationCode({
      codeHash, ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId, libraryId: owner.libraryId,
      clientId, redirectUri, resource, scopes, codeChallenge: challenge, codeChallengeMethod: "S256",
      revocationGeneration: owner.revocationGeneration, createdAtMs: clock, expiresAtMs: clock + 60_000, spent: false
    });
    const minted = await store.consumeCodeAndMintTokens({
      codeHash, clientId, redirectUri, resource, presentedChallenge: challenge, nowMs: clock, familyId: "family-" + token,
      newAccessToken: { tokenHash: await crypto.sha256Hex(token), createdAtMs: clock, expiresAtMs: clock + 3600_000 },
      newRefreshToken: { tokenHash: await crypto.sha256Hex("refresh-" + token), createdAtMs: clock, expiresAtMs: clock + 7200_000 }
    });
    if (!minted.ok) throw new Error("Could not provision fixture MCP token");
  }

  return async (request: Request): Promise<Response> => {
    const { pathname } = new URL(request.url);
    if (pathname === "/fixture/setup") {
      const { spec, policy } = await request.json() as { spec: object; policy: CompilerPolicy };
      const session = await crypto.sha256Hex("fixture-owner-session");
      await store.bindOperatorOwner({
        service: "control-plane", accountId: "batch-owner", displayName: "Batch Owner",
        resourceScopeId: "fixture:batch", sessionIdHash: session, nowMs: clock, sessionExpiresAtMs: clock + 3600_000
      });
      const owner = (await store.getOwner())!;
      const cp = new MultiServiceControlPlane(env);
      const graph = await cp.connectGraphAccessToken(owner, session, "graph_tasks", "ms-todo", graphSecret);
      const managed = await cp.completeGraph(owner, session, cp.graph("ms-todo"), managedId, "managed_tasks", {
        subject: `https://login.microsoftonline.com/${graphTenant}/v2.0|fixture-user`, expiresAtMs: clock + 3600_000,
        payload: { accessToken: managedSecret, refreshToken: "fixture-refresh", oauthClientId: graphClientId,
          grantedScopes: ["Tasks.Read"] }
      });
      const clickup = await cp.addConnection({
        ownerPrincipal: owner.principal, alias: "clickup_tasks", providerSubject: "clickup-fixture-user",
        specInput: spec, policy,
        initialCredential: { apiKey: clickupSecret, grantedScopes: ["clickup:read", "clickup:write"] }
      });
      const zotero = await cp.connectZotero(owner, session, "zotero_items", zoteroSecret);
      for (const [token, conn] of [["mcp-graph", graph], ["mcp-graph-managed", managed],
        ["mcp-clickup", clickup], ["mcp-zotero", zotero]] as const) {
        const { allowedScopes: scopes } = await cp.listGrantableConnectionScopes(owner.principal, conn.connectionId);
        await issue(token, scopes, batchOrigin + conn.perConnectionMcpPath);
      }
      await cp.addConnection({ ownerPrincipal: owner.principal, alias: "catalog", providerSubject: "catalog-user",
        ...catalogContract, initialCredential: { apiKey: catalogSecret, grantedScopes: ["catalog:read"] } });
      await cp.addConnection({ ownerPrincipal: owner.principal, alias: "other_clickup", providerSubject: "second-fixture-user",
        specInput: spec, policy, initialCredential: { apiKey: "second-" + clickupSecret, grantedScopes: ["clickup:read", "clickup:write"] } });
      const destination = await cp.addConnection({ ownerPrincipal: owner.principal, alias: "archive", providerSubject: "archive-user",
        ...archive, initialCredential: { accessToken: archiveToken, grantedScopes: ["archive:write", "archive:remove"] } });
      await cp.addConnection({ ownerPrincipal: owner.principal, alias: "archive_other", providerSubject: "archive-other",
        ...archive, initialCredential: { accessToken: "second-" + archiveToken, grantedScopes: ["archive:write"] } });
      const unified = await cp.listGrantableConnectionScopes(owner.principal);
      const resource = batchOrigin + "/mcp";
      await issue("mcp-unified", unified.allowedScopes, resource);
      await issue("mcp-partial", [formatConnectionScopeGrant(destination.connectionId, destination.connectionGeneration, "archive:write")], resource);
      await issue("mcp-revocable", unified.allowedScopes, resource);
      await issue("mcp-other", unified.allowedScopes, resource);
      await issue("mcp-limited", unified.defaultReadScopes.filter(scope => !scope.startsWith(zotero.connectionId)), resource);
      const managedResource = batchOrigin + managed.perConnectionMcpPath;
      const { allowedScopes } = await cp.listGrantableConnectionScopes(owner.principal, managed.connectionId);
      await issue("mcp-graph-managed-revocable", allowedScopes, managedResource);
      await issue("mcp-graph-managed-stale", [formatConnectionScopeGrant(managed.connectionId,
        managed.connectionGeneration + 1, "ms-todo:read")], managedResource);
      const { defaultReadScopes } = await cp.listGrantableConnectionScopes(owner.principal, clickup.connectionId);
      await issue("mcp-clickup-read", defaultReadScopes, batchOrigin + clickup.perConnectionMcpPath);
      const compiledManaged = (await store.getConnection(managed.connectionId))!.compiledIr;
      return Response.json({ unified: "/mcp", graph: graph.perConnectionMcpPath, "graph-managed": managed.perConnectionMcpPath,
        clickup: clickup.perConnectionMcpPath, zotero: zotero.perConnectionMcpPath,
        managedScopes: { approved: managed.approvedScopes, supported: compiledManaged.supportedScopes, grantable: allowedScopes } });
    }
    if (pathname === "/fixture/state") {
      const state = await request.json() as { mode?: string; advance?: number; clearWire?: boolean; restart?: boolean };
      if (state.restart) app = createXenoApp({ ...env, store: makeStore() });
      if (state.clearWire) wire.length = 0;
      mode = state.mode ?? mode;
      clock += state.advance ?? 0;
      return Response.json({ wire });
    }
    const headers = new Headers(request.headers);
    headers.set("host", new URL(request.url).host);
    if (mode === "cancel") {
      mcpAbort = new AbortController();
      return app.fetch(new Request(request, { headers, signal: mcpAbort.signal }));
    }
    return app.fetch(new Request(request, { headers }));
  };
}
