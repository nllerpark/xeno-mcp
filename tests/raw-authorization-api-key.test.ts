import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  applyOutboundCredentialHeader,
  CompiledApiServiceAdapter,
  compileOpenApiToIR,
  createCompiledEgressTransport,
  createXenoApp,
  formatConnectionScopeGrant,
  genericApiKeyHeaderAllowedProved,
  isRawAuthorizationCredentialProved,
  matchesRawAuthorizationSchemeProved,
  NodeSqliteDriver,
  rawAuthorizationHeaderProved,
  RecordSecretStore,
  RedactingLogger,
  redactValue,
  sanitizeRawAuthorizationError,
  SqlAtomicStateStore,
  WebCryptoProvider,
  XenoError,
  type CompilerPolicy,
  type HttpTransport,
  type PublicConnectionSummary
} from "../src/index.js";

const profileDir = "examples/api/clickup-readonly";
const spec = () => JSON.parse(readFileSync(`${profileDir}/openapi.json`, "utf8"));
const policy = (): CompilerPolicy => JSON.parse(readFileSync(`${profileDir}/policy.json`, "utf8"));
const apiKey = "pk_SYNTHETIC_ONLY_A-123";
const otherKey = "opaque.synthetic.B~456";
const origin = "https://raw-auth.example";
const now = 1_800_000_000_000;
const scope = "clickup:read";
const userTool = "clickup_get_authorized_user";
const userUrl = "https://api.clickup.com/api/v2/user";

async function setupOwner(store: SqlAtomicStateStore, crypto: WebCryptoProvider) {
  await store.bindOperatorOwner({
    service: "clickup", accountId: "test", displayName: "Test Owner",
    resourceScopeId: "service/clickup", nowMs: now,
    sessionIdHash: await crypto.sha256Hex("synthetic-session"), sessionExpiresAtMs: now + 60_000
  });
}

async function mintToken(store: SqlAtomicStateStore, crypto: WebCryptoProvider, token: string, scopes: string[], resource = `${origin}/mcp`) {
  const owner = (await store.getOwner())!;
  const challenge = await crypto.sha256Base64Url("v".repeat(48));
  const codeHash = await crypto.sha256Hex(`code-${token}`);
  await store.saveAuthorizationCode({
    codeHash, ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId, libraryId: owner.libraryId,
    clientId: "raw-client", redirectUri: "https://client.example/cb", resource, scopes,
    codeChallenge: challenge, codeChallengeMethod: "S256", revocationGeneration: owner.revocationGeneration,
    createdAtMs: now - 1000, expiresAtMs: now + 60_000, spent: false
  });
  const minted = await store.consumeCodeAndMintTokens({
    codeHash, clientId: "raw-client", redirectUri: "https://client.example/cb", resource,
    presentedChallenge: challenge, nowMs: now - 1, familyId: `family-${token}`,
    newAccessToken: { tokenHash: await crypto.sha256Hex(token), createdAtMs: now - 1, expiresAtMs: now + 60_000 },
    newRefreshToken: { tokenHash: await crypto.sha256Hex(`refresh-${token}`), createdAtMs: now - 1, expiresAtMs: now + 120_000 }
  });
  expect(minted).toBeTruthy();
}

function rpc(app: ReturnType<typeof createXenoApp>, token: string, name: string, args: Record<string, unknown> = {}, resource = `${origin}/mcp`) {
  return app.fetch(new Request(resource, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })
  }));
}

describe("Raw Authorization API key", () => {
  it("compiles the narrow ClickUp profile and a provider-neutral Swagger 2 header scheme", () => {
    const ir = compileOpenApiToIR(spec(), policy());
    expect(ir.auth).toEqual(policy().auth);
    expect(ir.readScopes).toEqual([scope]);
    expect(ir.writeScopes).toEqual([]);
    expect(ir.operations.every((op) => op.method === "GET" && op.noAutoReplay)).toBe(true);
    expect(ir.operations.filter(op => op.responseSchema)).toHaveLength(2);
    expect(ir.operations).toHaveLength(11);
    expect(ir.egressRules).toEqual([{ origin: "https://api.clickup.com", exactPaths: ["/api/v2/team", "/api/v2/user"], pathPrefixes: ["/api/v2/folder/", "/api/v2/list/", "/api/v2/space/", "/api/v2/task/", "/api/v2/team/"] }]);
    expect(ir.oauthTokenEgressRules).toEqual([]);
    expect(new CompiledApiServiceAdapter(ir).requiredSecretRefs).toEqual(["CLICKUP_API_TOKEN"]);
    const swagger = {
      swagger: "2.0", info: { title: "Generic", version: "1" }, host: "api.generic.example", schemes: ["https"],
      securityDefinitions: { custom: { type: "apiKey", in: "header", name: "aUtHoRiZaTiOn" } },
      security: [{ custom: [] }], paths: { "/ping": { get: { operationId: "ping", responses: { "200": { description: "OK" } } } } }
    };
    const generic = compileOpenApiToIR(swagger, {
      serviceId: "generic", baseOrigin: "https://api.generic.example",
      auth: { type: "apiKeyAuthorization", schemeName: "custom", secretRef: "GENERIC_KEY" },
      operations: [{ operationKey: "ping", effect: "read" }]
    });
    expect(generic.auth.type).toBe("apiKeyAuthorization");
  });

  it("rejects scheme mismatches, malformed requirements, raw policy values, header smuggling, origin overrides and writes", () => {
    for (const scheme of [
      { type: "http", scheme: "bearer", in: "header", name: "Authorization" },
      { type: "apiKey", in: "query", name: "Authorization" },
      { type: "apiKey", in: "cookie", name: "Authorization" },
      { type: "apiKey", in: "header", name: "X-Authorization" },
      { type: "apiKey", in: "header", name: "Authorization\n" },
      { type: "apiKey", in: "header", name: "Authorization", $ref: "#/components/securitySchemes/Other" }
    ]) {
      const doc = spec(); doc.components.securitySchemes.Authorization_Token = scheme;
      expect(() => compileOpenApiToIR(doc, policy())).toThrow();
    }
    for (const requirement of [[], [{}], [{ Authorization_Token: [] }, {}], [{ Authorization_Token: [], other: [] }],
      [{ Authorization_Token: ["read"] }], [{ Authorization_Token: "" }], [{ Authorization_Token: null }]]) {
      const doc = spec(); doc.security = requirement;
      expect(() => compileOpenApiToIR(doc, policy())).toThrow();
    }
    for (const auth of [
      { type: "apiKeyHeader", schemeName: "Authorization_Token", secretRef: "CLICKUP_API_TOKEN", headerName: "aUtHoRiZaTiOn" },
      { type: "bearer", schemeName: "Authorization_Token", secretRef: "CLICKUP_API_TOKEN" },
      { ...policy().auth, secretRef: apiKey }, { ...policy().auth, secretRef: 42 },
      { ...policy().auth, headerName: "X-Other" }, { ...policy().auth, prefix: "Bearer " }, { ...policy().auth, apiKey }
    ]) expect(() => compileOpenApiToIR(spec(), { ...policy(), auth } as CompilerPolicy)).toThrow();
    for (const name of ["Authorization", "aUtHoRiZaTiOn", "Proxy-Authorization"]) {
      expect(() => compileOpenApiToIR(spec(), { ...policy(), staticHeaders: { [name]: "injected" } })).toThrow();
    }
    const headerParam = spec();
    headerParam.paths["/v2/user"].get.parameters = [{ name: "Authorization", in: "header", schema: { type: "string" } }];
    expect(() => compileOpenApiToIR(headerParam, policy())).toThrow();
    const override = spec(); override.paths["/v2/user"].get.servers = [{ url: "https://evil.example" }];
    expect(() => compileOpenApiToIR(override, policy())).toThrow();
    expect(() => compileOpenApiToIR(spec(), { ...policy(), baseOrigin: "https://evil.example" })).toThrow();
    const write = spec(); write.paths["/v2/user"].post = { ...write.paths["/v2/user"].get, operationId: "writeUser" };
    expect(() => compileOpenApiToIR(write, { ...policy(), operations: [{ operationKey: "writeUser", effect: "read" }] })).toThrow();
    expect(() => compileOpenApiToIR(write, { ...policy(), operations: [{ operationKey: "writeUser", effect: "write" }] })).toThrow();
  });

  it("uses the emitted exact-header gate and rejects malformed values or collisions without mutation", async () => {
    expect(matchesRawAuthorizationSchemeProved("apiKey", "header", "AUTHORIZATION", [])).toBe(true);
    expect(genericApiKeyHeaderAllowedProved("AUTHORIZATION")).toBe(false);
    expect(rawAuthorizationHeaderProved(apiKey, true)).toBeNull();
    expect(rawAuthorizationHeaderProved(apiKey, false)).toEqual(["Authorization", apiKey]);
    for (const bad of ["", " ", "Bearer token", "a b", "a,b", " a", "a ", "a\r", "a\n", "a\t", "a\0", "a\x7f", "é", "a".repeat(4097), 17, null]) {
      expect(isRawAuthorizationCredentialProved(bad)).toBe(false);
      const headers = { Accept: "application/json" };
      expect(() => applyOutboundCredentialHeader(headers, { type: "apiKeyAuthorization", apiKey: bad as string })).toThrow(/malformed/);
      expect(headers).toEqual({ Accept: "application/json" });
    }
    const existing = { authorization: "injected" };
    expect(() => applyOutboundCredentialHeader(existing, { type: "apiKeyAuthorization", apiKey })).toThrow();
    expect(existing).toEqual({ authorization: "injected" });
    expect(() => applyOutboundCredentialHeader({}, { type: "apiKeyHeader", headerName: "AUTHORIZATION", apiKey })).toThrow();
    const headers: Record<string, string> = {};
    applyOutboundCredentialHeader(headers, { type: "apiKeyAuthorization", apiKey: otherKey });
    expect(headers).toEqual({ Authorization: otherKey });
    const secrets = new RecordSecretStore({ TEST_KEY: "\nsynthetic\r" });
    expect(await secrets.get("TEST_KEY", { raw: true })).toBe("\nsynthetic\r");
    expect(await secrets.get("TEST_KEY")).toBe("synthetic");
    const lines: string[] = [];
    new RedactingLogger((_level, line) => lines.push(line), () => [apiKey, "abc"]).info("probe", { message: apiKey, abc: "abc", Authorization: otherKey });
    expect(lines[0]).not.toContain(apiKey);
    expect(lines[0]).not.toContain(otherKey);
    expect(lines[0]).not.toContain("abc");
    const escapedKey = 'synthetic"\\credential;tail';
    const escaped = JSON.stringify(escapedKey).slice(1, -1);
    const reflected = sanitizeRawAuthorizationError(new XenoError("transport_error", `reflected ${escaped}`, 502), escapedKey);
    expect(reflected).toMatchObject({ code: "upstream_credential_echo" });
    expect(redactValue(`value ${escaped}`, [escapedKey])).not.toContain(escaped);
    expect(redactValue("Authorization: secret;tail")).not.toContain("tail");
    expect(redactValue(JSON.stringify({ Authorization: escapedKey }))).not.toContain("credential");
    expect(redactValue("abc-long", ["abc", "abc-long"])).toBe("[REDACTED]");
    const error = new Error("synthetic");
    error.name = apiKey;
    expect(redactValue(error, [apiKey])).toEqual({ name: "[REDACTED]", message: "synthetic" });
  });

  it("generates both host secret reference bindings and a credential-free IR", () => {
    const out = mkdtempSync(join(tmpdir(), "xeno-raw-auth-wizard-"));
    try {
      const log = execFileSync(process.execPath, ["scripts/compile-wizard.mjs", "--spec", `${profileDir}/openapi.json`, "--policy", `${profileDir}/policy.json`, "--out", out], { encoding: "utf8" });
      expect(log).toContain("CLICKUP_API_TOKEN");
      for (const name of ["compiled-ir.json", "node-entrypoint.mjs", "worker-entrypoint.ts"]) {
        const content = readFileSync(join(out, name), "utf8");
        expect(content).toContain("CLICKUP_API_TOKEN");
        expect(content).not.toContain(apiKey);
      }
      expect(readFileSync("public/compiler.html", "utf8")).toContain('value="apiKeyAuthorization"');
    } finally { rmSync(out, { recursive: true, force: true }); }
  });

  it("dispatches raw credentials over MCP through strict pinned transport, rejects invalid input and credentials, echoes and redirects without replay", async () => {
    const driver = new NodeSqliteDriver(":memory:");
    try {
      const store = new SqlAtomicStateStore(driver);
      const crypto = new WebCryptoProvider();
      const ir = compileOpenApiToIR(spec(), policy());
      let credential: string | undefined = apiKey;
      let lookups = 0;
      let calls = 0;
      let behavior: "ok" | "echo" | "redirect" | "error" | "schema" = "ok";
      const logs: string[] = [];
      const http = createCompiledEgressTransport(ir, { fetchImpl: async (url, init) => {
        calls++;
        expect([userUrl, "https://api.clickup.com/api/v2/team"]).toContain(String(url));
        expect(init?.redirect).toBe("manual");
        expect(new Headers(init?.headers).get("authorization")).toBe(apiKey);
        if (String(url).endsWith("/team")) {
          return Response.json({ teams: [{ id: "1", name: "Synthetic Workspace", color: "#000", avatar: "", members: [{ user: { id: 1 } }] }] });
        }
        if (behavior === "redirect") return new Response(null, { status: 302, headers: { Location: "https://evil.example" } });
        if (behavior === "error") throw new XenoError("synthetic_transport_error", `reflected ${apiKey}`, 502);
        if (behavior === "schema") return Response.json({ user: { id: "wrong" } });
        return Response.json({ user: { id: 1, username: behavior === "echo" ? apiKey : "Synthetic User" } });
      } });
      const app = createXenoApp({ hostName: "raw-mock", publicOrigin: origin, store, crypto,
        clock: { nowMs: () => now }, http, logger: new RedactingLogger((_level, line) => logs.push(line)),
        secrets: { async get(ref) { if (ref === "CLICKUP_API_TOKEN") { lookups++; return credential; } } },
        serviceAdapter: new CompiledApiServiceAdapter(ir) });
      await setupOwner(store, crypto);
      await mintToken(store, crypto, "synthetic-downstream", [scope]);
      const call = (args = {}) => rpc(app, "synthetic-downstream", userTool, args);
      expect(await (await rpc(app, "invalid-downstream", userTool)).text()).toContain("invalid_token");
      expect(lookups).toBe(0);
      expect(await (await call({ Authorization: "injected" })).text()).toMatch(/invalid|unrecognized/i);
      expect(calls).toBe(0);
      expect(await (await call()).text()).toContain("Synthetic User");
      expect(calls).toBe(1);
      expect(await (await rpc(app, "synthetic-downstream", "clickup_get_authorized_workspaces")).text()).toContain("Synthetic Workspace");
      expect(calls).toBe(2);
      for (const [mode, code] of [["echo", "upstream_credential_echo"], ["redirect", "upstream_redirect_blocked"], ["error", "upstream_credential_echo"], ["schema", "upstream_response_schema_mismatch"]] as const) {
        behavior = mode;
        const before = calls;
        const body = await (await call()).text();
        expect(body).toContain(code);
        expect(body).not.toContain(apiKey);
        expect(calls).toBe(before + 1);
      }
      for (const bad of [undefined, "\n" + apiKey, "Bearer " + apiKey]) {
        credential = bad;
        const before = calls;
        expect(await (await call()).text()).toMatch(/provider_secret_missing|invalid_outbound_credential/);
        expect(calls).toBe(before);
      }
      expect(logs.join("\n")).not.toContain(apiKey);
      await expect(http.send({ url: "https://evil.example/api/v2/user", method: "GET" })).rejects.toThrow(/allowlisted/);
    } finally { driver.close(); }
  });

  it("keeps encrypted per-connection raw keys isolated and validates reconnects and scopes", async () => {
    const driver = new NodeSqliteDriver(":memory:");
    try {
      const store = new SqlAtomicStateStore(driver);
      const crypto = new WebCryptoProvider();
      const seen: string[] = [];
      let echo = false;
      const http: HttpTransport = { async send(req) {
        expect(req.url).toBe(userUrl);
        const key = new Headers(req.headers).get("authorization")!;
        seen.push(key);
        return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ user: { id: 1, username: echo ? key : "Connection User" } }) };
      } };
      const app = createXenoApp({ hostName: "raw-control-plane", publicOrigin: origin, store, crypto,
        clock: { nowMs: () => now }, http, logger: new RedactingLogger(() => {}),
        secrets: new RecordSecretStore({ XENO_STORAGE_KEY: "55".repeat(32), CLICKUP_API_TOKEN: otherKey }) });
      await setupOwner(store, crypto);
      const admin = (path: string, body: unknown) => app.fetch(new Request(`${origin}${path}`, { method: "POST", headers: {
        Cookie: "xeno_owner_session=synthetic-session", Origin: origin, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1"
      }, body: JSON.stringify(body) }));
      const add = (alias: string, initialCredential?: unknown) => admin("/admin/connections", { alias, providerSubject: alias, spec: spec(), policy: policy(), initialCredential });
      expect((await add("invalid", { apiKey: "Bearer " + apiKey, grantedScopes: [scope] })).status).toBe(400);
      expect((await add("invalid", false)).status).toBe(400);
      const resA = await add("raw_a", { apiKey, grantedScopes: [scope] });
      expect(resA.status).toBe(201);
      const textA = await resA.text();
      expect(textA).not.toContain(apiKey);
      const a = (JSON.parse(textA) as { connection: PublicConnectionSummary }).connection;
      expect(a.authMode).toBe("api_key_authorization");
      expect(a.hasCredential).toBe(true);
      const row = (await store.getConnection(a.connectionId))!;
      expect(row.encryptedCredentialJson).toMatch(/^v2:/);
      expect(JSON.stringify(row)).not.toContain(apiKey);
      const resB = await add("raw_b");
      expect(resB.status).toBe(201);
      const b = (await resB.json() as { connection: PublicConnectionSummary }).connection;
      expect(b.hasCredential).toBe(false);
      const pathA = `${origin}/mcp/c/${a.connectionId}`;
      const pathB = `${origin}/mcp/c/${b.connectionId}`;
      await mintToken(store, crypto, "raw-token-a", [formatConnectionScopeGrant(a.connectionId, a.connectionGeneration, scope)], pathA);
      await mintToken(store, crypto, "raw-token-b", [formatConnectionScopeGrant(b.connectionId, b.connectionGeneration, scope)], pathB);
      expect(await (await rpc(app, "raw-token-a", userTool, {}, pathA)).text()).toContain("Connection User");
      expect(await (await rpc(app, "raw-token-b", userTool, {}, pathB)).text()).toContain("Connection User");
      expect((await rpc(app, "raw-token-a", userTool, {}, pathB)).status).toBe(401);
      expect(seen).toEqual([apiKey, otherKey]);
      echo = true;
      const echoed = await (await rpc(app, "raw-token-a", userTool, {}, pathA)).text();
      expect(echoed).toContain("upstream_credential_echo");
      expect(echoed).not.toContain(apiKey);
      const reconnect = `/admin/connections/${a.connectionId}/reconnect`;
      expect((await admin(reconnect, { startOAuth: true })).status).toBe(400);
      expect((await admin(reconnect, { presentedSubject: "raw_a", presentedScopes: [scope], credential: { apiKey: "bad\n", grantedScopes: [scope] } })).status).toBe(400);
      expect((await admin(reconnect, { presentedSubject: "raw_a", presentedScopes: [scope], credential: { apiKey: otherKey, grantedScopes: [scope] } })).status).toBe(200);
      echo = false;
      const beforeStale = seen.length;
      const stale = await rpc(app, "raw-token-a", userTool, {}, pathA);
      expect(await stale.text()).toMatch(/not found|unknown tool|error/i);
      expect(seen).toHaveLength(beforeStale);
      const next = (await store.getConnection(a.connectionId))!;
      await mintToken(store, crypto, "raw-token-next", [formatConnectionScopeGrant(a.connectionId, next.connectionGeneration, scope)], pathA);
      expect(await (await rpc(app, "raw-token-next", userTool, {}, pathA)).text()).toContain("Connection User");
      expect(seen.at(-1)).toBe(otherKey);
    } finally { driver.close(); }
  });
});
