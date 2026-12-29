import { expect, it } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { formatConnectionScopeGrant, type PublicConnectionSummary } from "../src/core/control-plane-store.js";
import {
  RecordSecretStore,
  RedactingLogger,
  SystemClock,
  type HttpFetchRequest
} from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createXenoApp } from "../src/server/app.js";


const origin = "https://xeno.test";
const redirect_uri = "https://client.example/cb";

async function harness(independent = false) {
  const driver = new NodeSqliteDriver(":memory:");
  const store = new SqlAtomicStateStore(driver);
  const crypto = new WebCryptoProvider();
  const storage = "55".repeat(32);
  const sid = crypto.randomToken("os_", 24);
  const Cookie = "xeno_owner_session=" + sid;
  const session = {
    sessionIdHash: await crypto.sha256Hex(sid),
    nowMs: Date.now(),
    sessionExpiresAtMs: Date.now() + 600000
  };
  if (independent) {
    await store.bindOperatorOwner({
      ...session,
      service: "xeno",
      accountId: "operator",
      displayName: "owner",
      resourceScopeId: "xeno:owner"
    });
  } else {
    await store.bindOwnerFromOAuth1({
      ...session,
      purpose: "enroll",
      expectedRevocationGeneration: 0,
      zoteroUserId: "777",
      zoteroUsername: "alice",
      encryptedApiKey: await crypto.encryptSecret("upstream-key", storage)
    });
  }
  const sent: HttpFetchRequest[] = [];
  const app = createXenoApp({
    publicOrigin: origin,
    hostName: "test",
    store,
    crypto,
    clock: new SystemClock(),
    secrets: new RecordSecretStore({ XENO_STORAGE_KEY: storage }),
    logger: new RedactingLogger(() => {}),
    http: {
      async send(request) {
        sent.push(request);
        const url = new URL(request.url);
        const headers = new Headers({ "Last-Modified-Version": "6" });
        if (url.hostname === "zenodo.org") return { status: 200, headers, bodyText: '{"hits":{"hits":[]}}' };
        if (url.hostname === "api.crossref.org")
          return {
            status: 200,
            headers,
            bodyText: '{"message":{"items":[{"DOI":"10.1234/abc","title":["Science"]}]}}'
          };
        expect(url.origin).toBe("https://api.zotero.org");
        expect(url.pathname).toMatch(/^\/users\/777\/(items|collections)/);
        const h = new Headers(request.headers);
        expect(h.get("Zotero-API-Key")).toBe("upstream-key");
        if (request.method === "GET") {
          const meta = { key: "ITEM0001", version: 5 };
          const base = { ...meta, library: { type: "user", id: 777, name: "Owner" },
            links: { self: { href: "https://api.zotero.org/users/777/items/ITEM0001" } },
            meta: { numChildren: 0 } };
          const item = { ...base, data: { ...meta, title: "Graphene", itemType: "journalArticle",
            creators: [{ creatorType: "author", lastName: "Lee" }], DOI: "10.1234/graphene",
            publicationTitle: "Fixture Materials Journal", volume: "12", issue: "3", pages: "1–9",
            tags: [], collections: [], relations: {} } };
          const root = { ...base, data: { ...meta, name: "Research", parentCollection: false, relations: {} } };
          const q = url.searchParams.get("q");
          if (q === "version") item.data.version = 4;
          if (q === "oversize") item.data.title = "x".repeat(2001);
          if (q === "library") item.library.id = 123;
          if (q === "credential_echo") item.data.DOI = "upstream-key";
          if (q === "citation_type") (item.data as Record<string, unknown>).DOI = 123;
          if (q === "citation_oversize") item.data.creators = Array.from({ length: 51 }, () => ({ creatorType: "author", lastName: "Lee" }));
          if (q === "custom_contract") return { status: 200, headers, bodyText: JSON.stringify([
            { ...meta, data: { ...meta, title: item.data.title, itemType: item.data.itemType,
              DOI: item.data.DOI, publicationTitle: item.data.publicationTitle } }
          ]) };
          const body = url.pathname.endsWith("collections") ? [root] :
            url.pathname.endsWith("items") ? [item] : item;
          return { status: 200, headers, bodyText: JSON.stringify(body) };
        }
        if (request.method === "POST") {
          expect(h.get("Zotero-Write-Token")).toMatch(/^[0-9a-f]{32}$/);
          const [data] = JSON.parse(String(request.body));
          expect(data).toMatchObject({ collections: [], tags: [], relations: {} });
          return {
            status: 200,
            headers,
            bodyText: JSON.stringify({
              successful: { 0: { key: "ITEM0001", version: 1, data } },
              failed: {},
              unchanged: {}
            })
          };
        }
        expect(request.method).toBe("PATCH");
        return { status: h.get("If-Unmodified-Since-Version") === "5" ? 204 : 412, headers, bodyText: "" };
      }
    }
  });
  const send = (path: string, init?: RequestInit) => app.fetch(new Request(origin + path, init));
  const post = (path: string, body: object, csrf = true) =>
    send(path, {
      method: "POST",
      headers: {
        Cookie,
        Origin: origin,
        "Content-Type": "application/json",
        ...(csrf ? { "X-Xeno-Control-Plane": "1" } : {})
      },
      body: JSON.stringify(body)
    });
  const { client_id } = await (
    await post("/oauth/register", { client_name: "Research client", redirect_uris: [redirect_uri] })
  ).json();
  const form = (path: string, data: Record<string, string>, cookie = Cookie) =>
    send(path, {
      method: "POST",
      headers: { Cookie: cookie, Origin: origin },
      body: new URLSearchParams(data)
    });
  async function authorize(scope: string | undefined, path = "/mcp") {
    const resource = origin + path;
    const code_verifier = crypto.randomToken("v_", 40);
    const query = new URLSearchParams({
      resource,
      client_id,
      redirect_uri,
      response_type: "code",
      code_challenge_method: "S256",
      code_challenge: await crypto.sha256Base64Url(code_verifier),
      ...(scope ? { scope } : {})
    });
    const page = await send("/oauth/authorize?" + query, { headers: { Cookie } });
    const html = await page.text();
    expect(page.status, html).toBe(200);
    const approval = await form("/oauth/authorize/decision", {
      decision: "approve",
      tx_id: /name="tx_id" value="([^"]+)"/.exec(html)![1]!,
      csrf_token: /name="csrf_token" value="([^"]+)"/.exec(html)![1]!
    });
    expect(approval.status).toBe(303);
    const code = new URL(approval.headers.get("location")!).searchParams.get("code")!;
    const token = await form("/oauth/token", {
      grant_type: "authorization_code",
      resource,
      client_id,
      redirect_uri,
      code,
      code_verifier
    });
    const payload = await token.json();
    expect(token.status, JSON.stringify(payload)).toBe(200);
    const rpc = async (name?: string, args?: object) => {
      const res = await send(path, {
        method: "POST",
        headers: {
          Authorization: "Bearer " + payload.access_token,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream"
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: name ? "tools/call" : "tools/list",
          params: name ? { name, arguments: args } : {}
        })
      });
      const data = await res.json();
      return data.result ?? data.error;
    };
    return { html, scope: payload.scope, rpc };
  }
  return { driver, store, post, send, form, Cookie, authorize, sent };
}
it("projects v3 item and collection envelopes under the existing unified read grant", async () => {
  const { driver, post, authorize, sent, store } = await harness();
  try {
    const { connection: c } = await (await post("/admin/connections/migrate-legacy", {})).json() as { connection: PublicConnectionSummary };
    const { rpc } = await authorize(formatConnectionScopeGrant(c.connectionId, c.connectionGeneration, "zotero:read"));
    const originalConnection = await store.getConnection(c.connectionId);
    const inventory = (await rpc()).tools;
    for (const name of ["zotero_search_items", "zotero_list_collections", "zotero_get_item"]) {
      expect(inventory.find((tool: { name: string }) => tool.name === c.toolPrefix + name))
        .toMatchObject({ annotations: { readOnlyHint: true, destructiveHint: false } });
    }
    const call = (tool: string, args: object) => rpc(c.toolPrefix + "zotero_" + tool, args);
    const item = { key: "ITEM0001", version: 5, data: {
      key: "ITEM0001", version: 5, title: "Graphene", itemType: "journalArticle"
    } };
    for (const [tool, args, data] of [
      ["search_items", { query: { limit: 1 } }, [item]],
      ["get_item", { path: { itemKey: item.key } }, item],
      ["list_collections", {}, [{ key: item.key, version: 5, data: { name: "Research" } }]]
    ] as const) {
      const result = JSON.parse((await call(tool, args)).content[0].text);
      expect(result.untrustedContent).toBe(true);
      expect(result.data).toEqual(data);
      if (tool === "list_collections") {
        expect(result).not.toHaveProperty("citationMetadata");
      } else {
        expect(result.citationMetadata).toEqual({
          schemaVersion: 1, library: "users/777", items: [{
            key: item.key, version: 5, itemType: "journalArticle",
            creators: [{ creatorType: "author", lastName: "Lee" }], DOI: "10.1234/graphene",
            publicationTitle: "Fixture Materials Journal", volume: "12", issue: "3", pages: "1–9"
          }]
        });
        expect(result.citationMetadata.items[0]).not.toHaveProperty("links");
        expect(result.citationMetadata.items[0]).not.toHaveProperty("relations");
      }
    }
    const afterRead = await store.getConnection(c.connectionId);
    expect(afterRead?.connectionGeneration).toBe(originalConnection?.connectionGeneration);
    expect(afterRead?.compiledIr).toEqual(originalConnection?.compiledIr);
    for (const q of ["version", "oversize", "library", "citation_type", "citation_oversize"]) {
      const bad = await call("search_items", { query: { q } });
      expect(bad.isError).toBe(true);
      expect(bad.content[0].text).toContain("upstream_response_schema_mismatch");
    }
    expect((await call("get_item", { path: { itemKey: "OTHER001" } })).isError).toBe(true);
    const echo = await call("search_items", { query: { q: "credential_echo" } });
    expect(echo.isError).toBe(true);
    expect(echo.content[0].text).not.toContain("upstream-key");
    expect(sent.every(r => r.method === "GET")).toBe(true);
  } finally {
    driver.close();
  }
});

it("preserves custom Zotero read contracts without attaching the built-in citation sidecar", async () => {
  const { createZoteroDeclarativeOpenApiSpec, createZoteroDeclarativeReadPolicy } = await import(
    "../src/services/zotero/declarative-spec.js"
  );
  const { driver, post, authorize, sent } = await harness(true);
  try {
    const spec = createZoteroDeclarativeOpenApiSpec("777");
    const schemas = (spec.components as {
      schemas: Record<string, { properties: Record<string, unknown> }>
    }).schemas;
    schemas.ZoteroItemData!.properties.DOI = { type: "string", maxLength: 2048 };
    schemas.ZoteroItemData!.properties.publicationTitle = { type: "string", maxLength: 2000 };
    const base = createZoteroDeclarativeReadPolicy("777");
    const res = await post("/admin/connections", {
      alias: "library", providerSubject: "zotero:777", spec,
      policy: { ...base, operations: base.operations.filter(op => op.operationKey === "searchItems") },
      initialCredential: { apiKey: "upstream-key", grantedScopes: ["zotero:read"] }
    });
    expect(res.status).toBe(201);
    const { connection } = await res.json() as { connection: PublicConnectionSummary };
    const { rpc } = await authorize(formatConnectionScopeGrant(connection.connectionId, connection.connectionGeneration, "zotero:read"));
    const call = (q?: string) => rpc(connection.toolPrefix + "zotero_search_items", {
      query: { limit: 1, ...(q ? { q } : {}) }
    });
    const success = await call("custom_contract");
    expect(success.isError).toBeFalsy();
    const result = JSON.parse(success.content[0].text);
    expect(result.data).toEqual([{
      key: "ITEM0001", version: 5, data: {
        key: "ITEM0001", version: 5, title: "Graphene", itemType: "journalArticle",
        DOI: "10.1234/graphene", publicationTitle: "Fixture Materials Journal"
      }
    }]);
    expect(result).not.toHaveProperty("citationMetadata");
    const mismatch = await call();
    expect(mismatch.isError).toBe(true);
    expect(mismatch.content[0].text).toContain("upstream_response_schema_mismatch");
    expect(JSON.parse(mismatch.content[0].text)).not.toHaveProperty("citationMetadata");
    expect(sent).toHaveLength(2);
    expect(sent.every(request => request.method === "GET")).toBe(true);
  } finally {
    driver.close();
  }
});
