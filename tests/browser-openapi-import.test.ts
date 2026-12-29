import { build } from "esbuild";
import { browserLifecycle } from "./fixtures/browser-lifecycle.js";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { tmpdir } from "node:os";
import YAML from "yaml";
import { describe, expect, it } from "vitest";
import { compileOpenApiToIR, formatConnectionScopeGrant, NodeDnsPinnedHttpTransport, RecordSecretStore, RedactingLogger, startNodeXenoHost } from "../src/index.js";
import { inspectOpenApiForImport } from "../src/compiler/compile.js";
import { describeResponseIssues } from "../src/compiler/response-diagnostics.js";
import { compiledSchemaToZod } from "../src/compiler/schema.js";
import { API_TEMPLATE_CATALOG, createApiTemplate, type TemplateAuth, type TemplateDialect } from "../src/compiler/templates.js";
import { prepareImport } from "../src/server/openapi-import.js";
import { registeredClickUpResponseSchema } from "../src/services/clickup/response-contracts.js";

const credential = "pk_SYNTHETIC_IMPORT_ONLY_456";
const storageKey = "33".repeat(32);
const bootstrapToken = "xeno_boot_synthetic_direct_install_1234567890";
const readSpec = readFileSync("examples/api/clickup-readonly/openapi.json", "utf8");
const crudSpec = readFileSync("examples/api/clickup-task-crud/openapi.json", "utf8");
const combinedSpec = readFileSync("examples/api/clickup-combined/openapi.json", "utf8");
const legacyAuthorization = JSON.parse(readFileSync("tests/fixtures/clickup/legacy-authorization-openapi.json", "utf8"));
const authorizationResponses = JSON.parse(readFileSync("tests/fixtures/clickup/authorization-responses.json", "utf8"));
const combined = JSON.parse(combinedSpec);
const legacyCombinedSpec = JSON.stringify({
  ...combined, components: legacyAuthorization.components, paths: { ...combined.paths, ...legacyAuthorization.paths }
});
const platformExamples = [
  { directory: "cloudflare", url: "https://api.cloudflare.com/client/v4/zones?page=1", args: { query: { page: 1 } } },
  { directory: "google-workspace", url: "https://www.googleapis.com/drive/v3/files?pageSize=10", args: { query: { pageSize: 10 } } },
  { directory: "microsoft-graph", url: "https://graph.microsoft.com/v1.0/me", args: {} },
  { directory: "gcp", url: "https://cloudresourcemanager.googleapis.com/v3/projects/123456", args: { path: { project: "123456" } } }
];
const doc = () => JSON.parse(crudSpec);
const operation = (operationKey: string, effect = "read", explicitWriteApproval = false, explicitDestructiveApproval = false) => ({ operationKey, effect, explicitWriteApproval, explicitDestructiveApproval });
const registration = (spec = crudSpec) => ({
  spec, alias: "clickup_test", serviceId: "clickup", providerSubject: "synthetic-account",
  baseOrigin: "https://api.clickup.com", basePath: "/api", confirmDestination: true,
  allowWrite: false, allowDestructive: false, operations: [operation("GET /v2/task/{task_id}")], credential
});
const compile = (body: unknown) => { const input = prepareImport(body); return compileOpenApiToIR(input.specInput, input.policy); };
const swagger = {
  swagger: "2.0", host: "api.clickup.com", schemes: ["https"], basePath: "/api", info: { title: "Test", version: "1" },
  securityDefinitions: { key: { type: "apiKey", in: "header", name: "Authorization" } }, security: [{ key: [] }],
  paths: { "/v2/task/{task_id}": { get: { parameters: [{ name: "task_id", in: "path", required: true, type: "string" }], responses: { "200": { description: "Ok" } } } } }
};

describe("direct OpenAPI import discovery and compilation", () => {
  it("reads both serializations and all three versions, preserving exact operation identity and auth", () => {
    for (const version of ["3.0.3", "3.1.0", "2.0"]) {
      const d = version === "2.0" ? swagger : { ...doc(), openapi: version };
      for (const spec of [JSON.stringify(d), YAML.stringify(d)]) {
        const inspected = inspectOpenApiForImport(spec);
        expect(inspected.baseOrigin).toBe("https://api.clickup.com");
        expect(inspected.operations.find(o => o.operationKey === "GET /v2/task/{task_id}")?.auth?.type).toBe("apiKeyAuthorization");
        const ir = compile(registration(spec));
        expect(ir.operations).toHaveLength(1);
        expect(ir.operations[0]?.pathTemplate).toBe("/api/v2/task/{task_id}");
        expect(JSON.stringify(ir)).not.toContain(credential);
      }
    }
    for (const scheme of [{ type: "http", scheme: "bearer" }, { type: "apiKey", in: "header", name: "X-Key" }]) {
      const d = doc(); d.components.securitySchemes.Authorization_Token = scheme;
      expect(compile(registration(JSON.stringify(d))).auth.type).toBe(scheme.type === "http" ? "bearer" : "apiKeyHeader");
    }
    const noAuth = doc(); noAuth.security = [];
    const { credential: _, ...anonymous } = registration(JSON.stringify(noAuth));
    expect(compile(anonymous).auth.type).toBe("none");
  });

  it("rejects adversarial destinations, references, auth ambiguity, selector collisions and permission bypasses", () => {
    for (const url of ["http://api.clickup.com", "https://127.0.0.1", "https://example.internal", "https://user:pass@example.com", "https://{host}.example.com"]) {
      const d = doc(); d.servers = [{ url }]; expect(() => compile(registration(JSON.stringify(d)))).toThrow();
    }
    for (const security of [[{ Authorization_Token: [] }, {}], [{ Authorization_Token: [], other: [] }], [{ Authorization_Token: ["scope"] }], null]) {
      const d = doc(); d.security = security; expect(() => compile(registration(JSON.stringify(d)))).toThrow();
    }
    const remote = doc(); remote.components.schemas = { Evil: { $ref: "https://evil.example/schema" } };
    expect(() => inspectOpenApiForImport(JSON.stringify(remote))).toThrow(/Remote/);
    expect(() => inspectOpenApiForImport("x: &x [*x]")).toThrow();
    expect(() => inspectOpenApiForImport('{"openapi":"3.0.3","openapi":"3.1.0"}')).toThrow();
    expect(() => inspectOpenApiForImport("a: " + "x".repeat(512 * 1024))).toThrow();
    const collision = doc(); collision.paths["/v2/task/{task_id}"].put.operationId = "GET /v2/task/{task_id}";
    expect(() => compile(registration(JSON.stringify(collision)))).toThrow(/collides/);
    expect(() => compile({ ...registration(), baseOrigin: "https://evil.example" })).toThrow();
    expect(() => compile({ ...registration(), confirmDestination: false })).toThrow();
    expect(() => compile({ ...registration(), credential: "Bearer invalid" })).toThrow();
    expect(() => compile({ ...registration(), operations: [operation("PUT /v2/task/{task_id}")] })).toThrow();
    expect(() => compile({ ...registration(), allowWrite: true, operations: [operation("PUT /v2/task/{task_id}", "write")] })).toThrow();
    expect(() => compile({ ...registration(), allowWrite: true, operations: [operation("DELETE /v2/task/{task_id}", "write", true, true)] })).toThrow();
    const approved = { ...registration(), allowWrite: true, allowDestructive: true, operations: [operation("DELETE /v2/task/{task_id}", "write", true, true)] };
    expect(compile(approved).operations[0]?.fixedDeleteJsonContentType).toBe(true);
    expect(() => compile({ ...approved, operations: [operation("DELETE /v2/task/{task_id}", "write", true, false)] })).toThrow();
    const header = doc(); header.paths["/v2/task/{task_id}"].delete.parameters[1].schema.const = "text/plain";
    expect(() => compile({ ...approved, spec: JSON.stringify(header) })).toThrow();
    const unsupported = doc(); unsupported.components.securitySchemes.Authorization_Token = { type: "oauth2", flows: {} };
    expect(inspectOpenApiForImport(JSON.stringify(unsupported)).operations.every(o => o.auth === null)).toBe(true);
    expect(() => compile({ ...registration(), operations: [], url: "https://evil.example/spec" })).toThrow();
    expect(() => compile({ ...approved, allowWrite: false })).toThrow();
    expect(() => compile({ ...approved, operations: [operation("DELETE /v2/task/{task_id}", "write", false, true)] })).toThrow();
    expect(() => compile({ ...registration(), allowWrite: false, operations: [operation("GET /v2/task/{task_id}", "write", true)] })).toThrow();
    expect(() => compile({ ...registration(), allowWrite: true, operations: [operation("GET /v2/task/{task_id}", "write", false)] })).toThrow();
  });

  it("compiles the combined ClickUp profile with 11 reads, two writes and one DELETE", () => {
    const preview = inspectOpenApiForImport(combinedSpec);
    expect(preview.operations.filter(op => op.effect === "read")).toHaveLength(11);
    expect(preview.operations.filter(op => op.effect === "write" && !op.destructive)).toHaveLength(2);
    expect(preview.operations.filter(op => op.destructive)).toHaveLength(1);
    const full = compileOpenApiToIR(combinedSpec, JSON.parse(readFileSync("examples/api/clickup-combined/policy.json", "utf8")));
    expect(full.operations).toHaveLength(14);
    const read = compile({ ...registration(combinedSpec), operations: preview.operations.filter(op => op.effect === "read").map(op => operation(op.operationKey)) });
    expect(read.operations).toHaveLength(11);
  });

  it("compiles all 13 credential-free dialect/auth templates with drift and browser capability checks", () => {
    expect(API_TEMPLATE_CATALOG).toHaveLength(13);
    for (const entry of API_TEMPLATE_CATALOG) {
      const { dialect, auth, browserImport } = entry;
      const directory = `templates/api/${auth}/${dialect}`;
      const spec = readFileSync(`${directory}/openapi.json`, "utf8");
      const policy = JSON.parse(readFileSync(`${directory}/policy.json`, "utf8"));
      expect({ spec: JSON.parse(spec), policy }).toEqual(createApiTemplate(dialect, auth));
      const ir = compileOpenApiToIR(spec, policy);
      expect(ir.operations).toHaveLength(1);
      expect(ir.operations[0]).toMatchObject({ method: "GET", effect: "read", pathTemplate: "/v1/records" });
      expect(ir.writeScopes).toEqual([]);
      expect(ir.auth.type).toBe(policy.auth.type);
      const preview = inspectOpenApiForImport(spec);
      if (browserImport) {
        const { credential: _, ...withoutCredential } = registration(spec);
        const input = { ...withoutCredential, serviceId: policy.serviceId, baseOrigin: preview.baseOrigin, basePath: preview.basePath,
          operations: [operation("GET /records")], ...(auth === "none" ? {} : { credential }) };
        expect(compile(input).auth.type).toBe(ir.auth.type);
      } else {
        expect(preview.operations[0]).toMatchObject({ auth: null, unsupportedReason: "oauth2_browser_import_unsupported" });
        expect(ir.oauthTokenEgressRules).toHaveLength(1);
      }
    }
    for (const [dialect, auth] of [["swagger-2.0", "bearer"], ["swagger-2.0", "oauth2-code-pkce"], ["openapi-3.1", "oauth1a"]]) {
      expect(() => createApiTemplate(dialect as TemplateDialect, auth as TemplateAuth)).toThrow(/Unsupported/);
    }
  });

  it("rejects unsupported auth instead of generating apparent compatibility", () => {
    const { spec, policy } = createApiTemplate("openapi-3.1", "bearer");
    for (const scheme of [
      { type: "http", scheme: "basic" }, { type: "http", scheme: "digest" },
      { type: "apiKey", in: "query", name: "key" }, { type: "apiKey", in: "cookie", name: "key" },
      { type: "mutualTLS" }, { type: "openIdConnect", openIdConnectUrl: "https://auth.example.com/discovery" },
      { type: "oauth2", flows: { clientCredentials: { tokenUrl: "https://auth.example.com/token", scopes: {} } } },
      { type: "oauth1" }, { type: "apiKey", in: "header", name: "Host" }
    ]) {
      const input = { ...spec, components: { securitySchemes: { ApiAuth: scheme } } };
      expect(inspectOpenApiForImport(JSON.stringify(input)).operations[0]?.auth).toBeNull();
      expect(() => compileOpenApiToIR(input, policy)).toThrow();
    }
    const oauth = createApiTemplate("openapi-3.0", "oauth2-code-pkce");
    const modified = { ...oauth.spec, components: { securitySchemes: { ApiAuth: { type: "oauth2", flows: { implicit: { authorizationUrl: "https://auth.example.com/authorize", scopes: {} } } } } } };
    expect(() => compileOpenApiToIR(modified, oauth.policy)).toThrow();
  });

  it("generates deployable host artifacts from every generic template and runnable platform profile", () => {
    const directory = mkdtempSync(join(tmpdir(), "xeno-generic-artifacts-"));
    const profiles = [
      ...API_TEMPLATE_CATALOG.map(({ dialect, auth }) => `templates/api/${auth}/${dialect}`),
      ...platformExamples.map(example => `examples/api/${example.directory}`),
      "examples/api/clickup-combined"
    ];
    try {
      for (const [index, profile] of profiles.entries()) {
        const out = join(directory, String(index));
        execFileSync(process.execPath, ["scripts/compile-wizard.mjs", "--spec", `${profile}/openapi.json`, "--policy", `${profile}/policy.json`, "--out", out], { stdio: "pipe" });
        const ir = JSON.parse(readFileSync(join(out, "compiled-ir.json"), "utf8"));
        expect(ir.operations).toHaveLength(profile.endsWith("clickup-combined") ? 14 : 1);
        expect(readFileSync(join(out, "wrangler.compiled.jsonc"), "utf8")).toContain("XenoLedgerDO");
      }
    } finally { rmSync(directory, { recursive: true, force: true }); }
  });
});

it("generates fresh independent deployment secrets and serves a documentation-only landing", () => {
  const generate = () => {
    const dir = mkdtempSync(join(tmpdir(), "xeno-install-secret-test-"));
    try {
      const output = execFileSync(process.execPath, ["scripts/generate-install-secrets.mjs", join(dir, "private")], { encoding: "utf8" });
      const secrets = JSON.parse(readFileSync(join(dir, "private/secrets.json"), "utf8"));
      const { bootstrapToken: token, resetToken } = JSON.parse(readFileSync(join(dir, "private/operator-tokens.json"), "utf8"));
      expect(secrets.XENO_BOOTSTRAP_TOKEN_HASH).toBe(createHash("sha256").update(token).digest("hex"));
      expect(secrets.XENO_ADMIN_RESET_TOKEN_HASH).toBe(createHash("sha256").update(resetToken).digest("hex"));
      expect(resetToken).not.toBe(token);
      expect(output).not.toContain(token);
      expect(output).not.toContain(resetToken);
      return { storage: secrets.XENO_STORAGE_KEY, token, resetToken };
    } finally { rmSync(dir, { recursive: true, force: true }); }
  };
  const first = generate(), second = generate();
  expect(first.storage).not.toBe(second.storage);
  expect(first.token).not.toBe(second.token);
  const landing = readFileSync("public/index.html", "utf8");
  expect(landing).not.toMatch(/<(?:form|input|script)\b/i);
  const bindings = JSON.parse(readFileSync("package.json", "utf8")).cloudflare.bindings;
  expect(Object.keys(bindings).sort()).toEqual(["XENO_ADMIN_RESET_TOKEN_HASH", "XENO_BOOTSTRAP_TOKEN_HASH", "XENO_OWNER_MODE", "XENO_PUBLIC_ORIGIN", "XENO_STORAGE_KEY"]);
});

type Dispatch = (path: string, init?: RequestInit) => Promise<Response>;
const hash = (s: string) => createHash("sha256").update(s).digest("hex");
const extract = (html: string, name: string) => new RegExp(`name="${name}" value="([^"]+)"`).exec(html)![1]!;
const cookieFor = (res: Response, name: string) => res.headers.getSetCookie().find(c => c.startsWith(name + "="))!.split(";")[0]!;
function post(dispatch: Dispatch, origin: string, ownerCookie: string, path: string, body: unknown, overrides = {}) {
  return dispatch(path, { method: "POST", headers: { Origin: origin, Cookie: ownerCookie, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1", ...overrides }, body: JSON.stringify(body) });
}
async function enroll(dispatch: Dispatch, origin: string) {
  expect(await (await dispatch("/health")).json()).toMatchObject({ enrolled: false });
  expect((await dispatch("/admin/enroll?bootstrap_token=invalid")).status).toBe(400);
  const submit = async (token: string, suppliedOrigin = origin, withCsrf = true) => {
    const start = await dispatch("/admin/enroll");
    expect(start.status).toBe(200);
    const html = await start.text();
    expect(html).toContain("Create administrator");
    return dispatch("/admin/enroll", { method: "POST", headers: { Origin: suppliedOrigin, Cookie: cookieFor(start, "xeno_form_bind"), "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ csrf_token: withCsrf ? extract(html, "csrf_token") : "invalid", bootstrap_token: token }) });
  };
  expect((await submit(bootstrapToken, "https://evil.example")).status).toBe(403);
  expect((await submit(bootstrapToken, origin, false)).status).toBe(403);
  expect((await submit("xeno_boot_invalid_token_123456789")).status).toBe(403);
  expect(await (await dispatch("/health")).json()).toMatchObject({ enrolled: false });
  const finish = await submit(bootstrapToken);
  expect(finish.status).toBe(200);
  expect(finish.headers.get("cache-control")).toContain("no-store");
  expect(await finish.text()).toMatch(/id="xeno-recovery-code"[^>]*>xeno_rec_/);
  expect((await dispatch("/admin/enroll", { method: "POST", headers: { "X-Xeno-Bootstrap-Token": bootstrapToken } })).status).toBe(409);
  expect(await (await dispatch("/health")).json()).toMatchObject({ enrolled: true, ownerMode: "independent" });
  const ownerCookie = cookieFor(finish, "xeno_owner_session");
  const dashboard = await dispatch("/admin", { headers: { Cookie: ownerCookie } });
  expect(await dashboard.text()).toContain("Connected Services (0)");
  return ownerCookie;
}
async function mint(dispatch: Dispatch, origin: string, ownerCookie: string, scope: string, resource: string) {
  const reg = await dispatch("/oauth/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://client.example/cb"] }) });
  const client = (await reg.json()).client_id;
  const verifier = "v".repeat(48), challenge = createHash("sha256").update(verifier).digest("base64url");
  const query = new URLSearchParams({ response_type: "code", client_id: client, redirect_uri: "https://client.example/cb", code_challenge: challenge, code_challenge_method: "S256", scope, resource });
  const consent = await dispatch(`/oauth/authorize?${query}`, { headers: { Cookie: ownerCookie } });
  expect(consent.status).toBe(200);
  const html = await consent.text();
  const approve = await dispatch("/oauth/authorize/decision", { method: "POST", redirect: "manual", headers: { Cookie: ownerCookie, Origin: origin, "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ tx_id: extract(html, "tx_id"), csrf_token: extract(html, "csrf_token"), decision: "approve" }) });
  expect(approve.status).toBe(303);
  const token = await dispatch("/oauth/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code: new URL(approve.headers.get("location")!).searchParams.get("code")!, client_id: client, redirect_uri: "https://client.example/cb", code_verifier: verifier, resource }) });
  expect(token.status).toBe(200);
  return (await token.json()).access_token as string;
}
function call(dispatch: Dispatch, path: string, token: string, name: string, args: unknown) {
  return dispatch(path, { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) });
}

it("reproduces old ClickUp success validation failures and keeps the corrected responses closed and bounded", () => {
  const policy = JSON.parse(readFileSync("examples/api/clickup-combined/policy.json", "utf8"));
  const legacy = compileOpenApiToIR(legacyCombinedSpec, policy);
  const importedLegacy = prepareImport({
    ...registration(legacyCombinedSpec), operations: [operation("GET /v2/user"), operation("GET /v2/team")]
  });
  const registered = compileOpenApiToIR(importedLegacy.specInput, importedLegacy.policy);
  const corrected = compileOpenApiToIR(combinedSpec, policy);
  const standalone = compileOpenApiToIR(readSpec, JSON.parse(readFileSync("examples/api/clickup-readonly/policy.json", "utf8")));
  expect(corrected.operations.map(({ responseSchema: _schema, ...operation }) => operation))
    .toEqual(legacy.operations.map(({ responseSchema: _schema, ...operation }) => operation));
  for (const [id, fixture, expectedIssue] of [
    ["GetAuthorizedUser", authorizationResponses.user, "$.user.profilePicture expected string, got null"],
    ["GetAuthorizedTeams", authorizationResponses.teams, "$.teams[].members[].user.* unexpected field"]
  ] as const) {
    const original = legacy.operations.find(op => op.operationId === id)!.responseSchema!;
    const bad = compiledSchemaToZod(original).safeParse(fixture);
    expect(bad.success).toBe(false);
    if (!bad.success) expect(describeResponseIssues(bad.error, fixture)).toContain(expectedIssue);
    const updated = corrected.operations.find(op => op.operationId === id)!.responseSchema!;
    const registeredOp = registered.operations.find(op => op.operationId === id)!;
    expect(registeredClickUpResponseSchema(registered, registeredOp)).toEqual(updated);
    const custom = { ...registeredOp, responseSchema: { ...original, description: "custom response contract" } };
    expect(registeredClickUpResponseSchema(registered, custom)).toBe(custom.responseSchema);
    expect(registeredClickUpResponseSchema({ ...registered, baseOrigin: "https://other.example" }, registeredOp)).toEqual(original);
    expect(registeredClickUpResponseSchema(registered, { ...registeredOp, responseSchema: null })).toBeNull();
    expect(registeredClickUpResponseSchema(legacy, legacy.operations.find(op => op.operationId === id)!)).toEqual(original);
    expect(updated).toEqual(standalone.operations.find(op => op.operationId === id)!.responseSchema);
    const validator = compiledSchemaToZod(updated);
    expect(validator.parse(fixture)).toEqual(fixture);
    expect(validator.safeParse(authorizationResponses.error).success).toBe(false);
  }
  const userValidator = compiledSchemaToZod(corrected.operations.find(op => op.operationId === "GetAuthorizedUser")!.responseSchema!);
  expect(userValidator.safeParse({ user: { profilePicture: "x".repeat(2049) } }).success).toBe(false);
  expect(userValidator.safeParse({ user: { week_start_day: "1" } }).success).toBe(false);
  expect(userValidator.safeParse({ user: { global_font_support: 0 } }).success).toBe(false);
  expect(userValidator.safeParse({ user: { week_start_day: null, global_font_support: null } }).success).toBe(true);
  const teamsValidator = compiledSchemaToZod(corrected.operations.find(op => op.operationId === "GetAuthorizedTeams")!.responseSchema!);
  const [team] = authorizationResponses.teams.teams;
  expect(teamsValidator.safeParse({ teams: Array(201).fill(team) }).success).toBe(false);
  expect(teamsValidator.safeParse({ teams: [{ ...team, members: Array(201).fill(team.members[0]) }] }).success).toBe(false);
  expect(teamsValidator.safeParse({ teams: [{ ...team, id: 12001 }] }).success).toBe(false);
  expect(teamsValidator.safeParse({ teams: [{ ...team, members: [{ user: { custom_role: { id: 1, name: "Test", extra: 1 } } }] }] }).success).toBe(false);
});

const lifecycleCredentials = ["pk_SYNTHETIC_ORIGINAL", "pk_SYNTHETIC_REPLACEMENT", "pk_SYNTHETIC_SECOND_ACCOUNT"];
type AuthorizationMock = {
  mode: "success" | "httpError" | "errorEnvelope" | "malformed" | "wrongType";
  lifecycleRequests: number[];
};

async function exerciseConnectionLifecycle(
  dispatch: Dispatch, origin: string, cookie: string, mock: AuthorizationMock,
  getStoredRecord?: (connectionId: string) => Promise<unknown>
) {
  const alias = "clickup_personal";
  const register = (name: string, account: string, credentialIndex: number) => post(
    dispatch, origin, cookie, "/admin/connections/import", {
      ...registration(combinedSpec), alias: name, providerSubject: account,
      operations: [operation("GET /v2/user")], credential: lifecycleCredentials[credentialIndex]
    }
  );
  const issueGrant = (conn: { connectionId: string; connectionGeneration: number }) => mint(
    dispatch, origin, cookie, formatConnectionScopeGrant(conn.connectionId, conn.connectionGeneration, "clickup:read"),
    `${origin}/mcp`
  );
  const callUser = (token: string, name: string) => call(dispatch, "/mcp", token, `${name}__clickup_get_authorized_user`, {});
  const first = await register(alias, "personal", 0);
  expect(first.status).toBe(201);
  const original = (await first.json()).connection;
  const oldGrant = await issueGrant(original);
  expect(await (await callUser(oldGrant, alias)).text()).toContain("untrustedContent");
  const remove = await post(dispatch, origin, cookie, `/admin/connections/${original.connectionId}/delete`, {});
  expect(remove.status).toBe(200);
  expect(await (await dispatch("/admin", { headers: { Cookie: cookie } })).text()).toContain("Connected Services (0)");
  expect(mock.lifecycleRequests).toEqual([0]);

  const contenders = await Promise.all([register(alias, "personal", 1), register(alias, "personal", 1)]);
  expect(contenders.map(res => res.status).sort()).toEqual([201, 409]);
  const replacement = (await contenders.find(res => res.status === 201)!.json()).connection;
  expect(replacement.connectionId).not.toBe(original.connectionId);
  expect(replacement.connectionGeneration).toBe(1);
  const collision = await contenders.find(res => res.status === 409)!.text();
  expect(JSON.parse(collision)).toMatchObject({ error: "connection_alias_conflict", stage: "store" });
  expect(collision).not.toMatch(/SQLite|UNIQUE|personal|pk_SYNTHETIC/);
  if (getStoredRecord) {
    expect(await getStoredRecord(original.connectionId)).toMatchObject({
      alias, status: "deleted", encryptedCredentialJson: null, credentialExpiresAtMs: null,
      connectionGeneration: original.connectionGeneration + 1
    });
  }

  const secondAlias = "clickup_other";
  const distinct = await register(secondAlias, "second-account", 2);
  expect(distinct.status).toBe(201);
  const other = (await distinct.json()).connection;
  const list = await dispatch("/admin/connections", { headers: { Cookie: cookie } });
  expect((await list.json()).connections.map((conn: { connectionId: string }) => conn.connectionId).sort())
    .toEqual([replacement.connectionId, other.connectionId].sort());
  expect(mock.lifecycleRequests).toEqual([0]);

  const replacementGrant = await issueGrant(replacement);
  const otherGrant = await issueGrant(other);
  expect(await (await callUser(oldGrant, alias)).text()).not.toContain("untrustedContent");
  expect(await (await callUser(replacementGrant, secondAlias)).text()).not.toContain("untrustedContent");
  expect(await (await callUser(otherGrant, alias)).text()).not.toContain("untrustedContent");
  expect(mock.lifecycleRequests).toEqual([0]);
  expect(await (await callUser(replacementGrant, alias)).text()).toContain("untrustedContent");
  expect(await (await callUser(otherGrant, secondAlias)).text()).toContain("untrustedContent");
  expect(mock.lifecycleRequests).toEqual([0, 1, 2]);

  const disable = await post(dispatch, origin, cookie, `/admin/connections/${replacement.connectionId}/disable`, {});
  expect(disable.status).toBe(200);
  expect((await register(alias, "personal", 1)).status).toBe(409);
  expect(await (await callUser(replacementGrant, alias)).text()).not.toContain("untrustedContent");
  expect(await (await callUser(otherGrant, secondAlias)).text()).toContain("untrustedContent");
  const enable = await post(dispatch, origin, cookie, `/admin/connections/${replacement.connectionId}/enable`, {});
  expect(enable.status).toBe(200);
  expect(await (await callUser(replacementGrant, alias)).text()).not.toContain("untrustedContent");
  expect(mock.lifecycleRequests).toEqual([0, 1, 2, 2]);

  // Reuse the alias again while a sibling with the same ClickUp spec stays live.
  const renewedGrant = await issueGrant({ ...replacement, connectionGeneration: replacement.connectionGeneration + 1 });
  expect(await (await callUser(renewedGrant, alias)).text()).toContain("untrustedContent");
  expect((await post(dispatch, origin, cookie, `/admin/connections/${replacement.connectionId}/delete`, {})).status).toBe(200);
  const reused = await register(alias, "personal", 0);
  expect(reused.status).toBe(201);
  const current = (await reused.json()).connection;
  expect(new Set([original, replacement, other, current].map(conn => conn.connectionId)).size).toBe(4);
  expect(await (await callUser(renewedGrant, alias)).text()).not.toContain("untrustedContent");
  expect(await (await callUser(oldGrant, alias)).text()).not.toContain("untrustedContent");
  expect(await (await callUser(otherGrant, secondAlias)).text()).toContain("untrustedContent");
  expect(await (await callUser(await issueGrant(current), alias)).text()).toContain("untrustedContent");
  expect(mock.lifecycleRequests).toEqual([0, 1, 2, 2, 1, 2, 0]);
  for (const conn of [current, other]) {
    const cleanup = await post(dispatch, origin, cookie, `/admin/connections/${conn.connectionId}/delete`, {});
    expect(cleanup.status).toBe(200);
  }
}

async function exerciseClickUpResponses(
  dispatch: Dispatch, origin: string, cookie: string, mock: AuthorizationMock, seen: string[],
  getStoredRecord?: (connectionId: string) => Promise<unknown>
) {
  const beforeRegistration = seen.length;
  const legacyPreview = inspectOpenApiForImport(legacyCombinedSpec);
  const old = await post(dispatch, origin, cookie, "/admin/connections/import", {
    ...registration(legacyCombinedSpec), alias: "legacy_clickup", allowWrite: true, allowDestructive: true,
    operations: legacyPreview.operations.map(op => operation(op.operationKey,
      op.method === "GET" ? "read" : "write", op.method !== "GET", op.method === "DELETE"))
  });
  expect(old.status).toBe(201);
  const legacyConnection = (await old.json()).connection;
  expect(legacyConnection).toMatchObject({ toolCount: 14, hasCredential: true });
  const original = await getStoredRecord?.(legacyConnection.connectionId);
  expect(seen).toHaveLength(beforeRegistration);
  const connections = (await (await dispatch("/admin/connections", { headers: { Cookie: cookie } })).json()).connections;
  const browserConnection = connections.find((conn: { alias: string }) => conn.alias === "browser_upload");
  expect(browserConnection).toMatchObject({ toolCount: 14, hasCredential: true });
  for (const conn of [legacyConnection, browserConnection]) {
    const path = `/mcp/c/${conn.connectionId}`;
    const scope = formatConnectionScopeGrant(conn.connectionId, conn.connectionGeneration, "clickup:read");
    const token = await mint(dispatch, origin, cookie, scope, origin + path);
    const tools = await dispatch(path, {
      method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
    });
    expect(tools.status).toBe(200);
    const names = (await tools.json()).result.tools.map((tool: { name: string }) => tool.name);
    expect(names).toContain("read_batch");
    expect(names.filter((name: string) => name !== "read_batch")).toHaveLength(conn.toolCount);
    for (const [operationId, fixture] of [["get_authorized_user", authorizationResponses.user], ["get_authorized_teams", authorizationResponses.teams]] as const) {
      const name = names.find((toolName: string) => toolName.endsWith(operationId));
      expect(name).toBeTruthy();
      const invoke = async (mode: AuthorizationMock["mode"]) => {
        mock.mode = mode;
        const before = seen.length;
        const res = await call(dispatch, path, token, name, {});
        const output = await res.text();
        expect(output).not.toContain(credential);
        expect(seen.slice(before)).toEqual(["GET"]);
        return JSON.parse(JSON.parse(output).result.content[0].text);
      };
      expect(await invoke("success")).toMatchObject({ status: 200, untrustedContent: true, data: fixture });
      const httpError = await invoke("httpError");
      expect(httpError.error).not.toBe("upstream_response_schema_mismatch");
      expect(httpError.message).toContain("HTTP 400");
      expect(JSON.stringify(httpError)).not.toContain("OAUTH_019");
      expect(await invoke("errorEnvelope")).toMatchObject({ error: "upstream_response_schema_mismatch" });
      expect(await invoke("malformed")).toMatchObject({ error: "upstream_invalid_json" });
      const rejected = await invoke("wrongType");
      expect(rejected).toMatchObject({ error: "upstream_response_schema_mismatch" });
      expect(rejected.message).toContain("HTTP 200");
      expect(rejected.message).toContain(operationId.endsWith("teams")
        ? "$.teams[].id expected string, got integer" : "$.user.id expected number, got string");
      expect(rejected.message).toContain("$.* unexpected field");
      expect(JSON.stringify(rejected)).not.toMatch(/example\.invalid|synthetic-provider-value/);
    }
  }
  mock.mode = "success";
  expect(await getStoredRecord?.(legacyConnection.connectionId)).toEqual(original);
}
async function exercise(dispatch: Dispatch, origin: string, ownerCookie: string, seen: string[]) {
  const inspect = "/admin/connections/import/inspect", register = "/admin/connections/import";
  expect((await post(dispatch, origin, "", inspect, { spec: crudSpec })).status).toBe(401);
  expect((await post(dispatch, origin, ownerCookie, inspect, { spec: crudSpec }, { Origin: "https://evil.example" })).status).toBe(403);
  expect((await post(dispatch, origin, ownerCookie, inspect, { spec: crudSpec }, { "X-Xeno-Control-Plane": "0" })).status).toBe(403);
  const dashboard = await dispatch("/admin", { headers: { Cookie: ownerCookie } });
  expect(await dashboard.text()).toContain("import-file");
  expect(dashboard.headers.get("content-security-policy")).toContain("script-src 'self'");
  const preview = await post(dispatch, origin, ownerCookie, inspect, { spec: YAML.stringify(doc()) });
  expect(preview.status).toBe(200);
  const previewText = await preview.text();
  expect(previewText).toContain("apiKeyAuthorization");
  expect(JSON.parse(previewText)).toMatchObject({ stage: "complete", requestId: preview.headers.get("x-xeno-request-id") });
  expect(preview.headers.get("x-xeno-request-id")).toMatch(/^imp_[A-Za-z0-9_-]{16}$/);
  for (const denied of [
    { ...registration(), operations: [operation("PUT /v2/task/{task_id}")] },
    { ...registration(), allowWrite: true, operations: [operation("PUT /v2/task/{task_id}", "write")] },
    { ...registration(), allowWrite: true, allowDestructive: true, operations: [operation("DELETE /v2/task/{task_id}", "write", true)] },
    { ...registration(), confirmDestination: false },
    { ...registration(), basePath: "/wrong" }
  ]) {
    expect((await post(dispatch, origin, ownerCookie, register, denied)).status).toBe(400);
  }
  const unchanged = await dispatch("/admin", { headers: { Cookie: ownerCookie } });
  expect(await unchanged.text()).toContain("Connected Services (0)");
  const malformed = await post(dispatch, origin, ownerCookie, register, {
    ...registration(), alias: "clickup__work", confirmDestination: false,
    operations: [{ ...operation("GET /v2/task/{task_id}"), explicitWriteApproval: credential }],
    [credential]: credential
  }, { "X-Xeno-Request-Id": credential });
  expect(malformed.status).toBe(400);
  const malformedText = await malformed.text();
  expect(malformedText.includes(credential)).toBe(false);
  expect(JSON.parse(malformedText)).toMatchObject({ stage: "validate", requestId: malformed.headers.get("x-xeno-request-id") });
  expect(malformed.headers.get("x-xeno-request-id")).toMatch(/^imp_[A-Za-z0-9_-]{16}$/);
  expect(JSON.parse(malformedText).issues.map((issue: { path: string }) => issue.path)).toEqual([
    "alias", "confirmDestination", "operations[0].explicitWriteApproval", "body"
  ]);
  const created = await post(dispatch, origin, ownerCookie, register, { ...registration(), allowWrite: true, allowDestructive: true, operations: [operation("GET /v2/task/{task_id}"), operation("POST /v2/list/{list_id}/task", "write", true), operation("PUT /v2/task/{task_id}", "write", true), operation("DELETE /v2/task/{task_id}", "write", true, true)] });
  expect(created.status).toBe(201);
  const text = await created.text(); expect(text).not.toContain(credential);
  const conn = JSON.parse(text).connection;
  expect(conn.toolCount).toBe(4); expect(conn.hasCredential).toBe(true);
  expect(seen).toEqual([]);
  const scopes = (effect: string) => formatConnectionScopeGrant(conn.connectionId, conn.connectionGeneration, `clickup:${effect}`);
  const readToken = await mint(dispatch, origin, ownerCookie, scopes("read"), `${origin}/mcp`);
  const resource = `${origin}/mcp/c/${conn.connectionId}`;
  const writeToken = await mint(dispatch, origin, ownerCookie, scopes("write"), resource);
  expect(await (await call(dispatch, "/mcp", readToken, "clickup_test__clickup_get_task", { path: { task_id: "abc" } })).text()).toContain("mock-task");
  const before = seen.length;
  expect(await (await call(dispatch, "/mcp", readToken, "clickup_test__clickup_update_task", { path: { task_id: "abc" }, body: { name: "updated" } })).text()).toMatch(/error|denied/i);
  expect(seen.length).toBe(before);
  const p = `/mcp/c/${conn.connectionId}`;
  for (const [name, args] of [["clickup_create_task", { path: { list_id: "123" }, body: { name: "created" } }], ["clickup_update_task", { path: { task_id: "abc" }, body: { name: "updated" } }], ["clickup_delete_task", { path: { task_id: "abc" } }]] as const) {
    const result = await (await call(dispatch, p, writeToken, name, args)).text();
    expect(result).toContain("untrustedContent"); expect(result).not.toContain(credential);
  }
  expect(seen).toEqual(["GET", "POST", "PUT", "DELETE"]);
  const list = await dispatch("/admin/connections", { headers: { Cookie: ownerCookie } });
  expect(await list.text()).not.toContain(credential);
  return conn;
}

async function exerciseClickUpCooldown(
  dispatch: Dispatch, origin: string, cookie: string,
  conn: { connectionId: string; connectionGeneration: number }, seen: string[]
) {
  const readToken = await mint(dispatch, origin, cookie,
    formatConnectionScopeGrant(conn.connectionId, conn.connectionGeneration, "clickup:read"), origin + "/mcp");
  const rateLimited = await call(dispatch, "/mcp", readToken, "clickup_test__clickup_get_task", { path: { task_id: "rate_limited" } });
  expect(await rateLimited.text()).toContain("HTTP 429");
  const beforeCooldown = seen.length;
  const blocked = await call(dispatch, "/mcp", readToken, "clickup_test__clickup_get_task", { path: { task_id: "abc" } });
  expect(await blocked.text()).toContain("upstream_backoff_active");
  expect(seen).toHaveLength(beforeCooldown);
  const batch = await call(dispatch, "/mcp", readToken, "clickup_test__read_batch", {
    nodes: [{ id: "task", operation: "clickup_task", target: "abc" }]
  });
  expect(await batch.text()).toContain("upstream_backoff_active");
  expect(seen).toHaveLength(beforeCooldown);
}

async function collectMock(request: { url: string; method: string; headers: HeadersInit | undefined }, seen: string[], mock: AuthorizationMock) {
  const platform = platformExamples.find(example => example.url === request.url);
  if (platform) {
    expect(request.method).toBe("GET");
    expect(new Headers(request.headers).get("authorization")).toBe(`Bearer ${credential}`);
    seen.push(platform.directory);
    return Response.json({ example: "mock-provider" });
  }
  expect(new URL(request.url).origin).toBe("https://api.clickup.com");
  const authorization = new Headers(request.headers).get("authorization");
  const lifecycleCredential = lifecycleCredentials.findIndex(value => value === authorization);
  if (lifecycleCredential >= 0) {
    expect(request.method).toBe("GET");
    expect(new URL(request.url).pathname).toBe("/api/v2/user");
    mock.lifecycleRequests.push(lifecycleCredential);
    if (lifecycleCredential === 2) return Response.json({ user: { ...authorizationResponses.user.user, id: 2002 } });
    return Response.json(authorizationResponses.user);
  }
  expect(authorization).toBe(credential);
  seen.push(request.method);
  const path = new URL(request.url).pathname;
  if (path === "/api/v2/user" || path === "/api/v2/team") {
    expect(request.method).toBe("GET");
    if (mock.mode === "httpError") return Response.json(authorizationResponses.error, { status: 400 });
    if (mock.mode === "errorEnvelope") return Response.json(authorizationResponses.error);
    if (mock.mode === "malformed") return new Response("synthetic-provider-value", { status: 200 });
    const isUser = path.endsWith("/user");
    if (mock.mode === "wrongType") {
      return Response.json({
        ...(isUser ? { user: { id: "synthetic-provider-value" } } : {
          teams: [{ ...authorizationResponses.teams.teams[0], id: 12001 }]
        }),
        "unknown@example.invalid": true
      });
    }
    return Response.json(isUser ? authorizationResponses.user : authorizationResponses.teams);
  }
  if (new URL(request.url).pathname.endsWith("/rate_limited")) {
    return Response.json({}, { status: 429, headers: { Backoff: "0", "Retry-After": "60" } });
  }
  if (request.method === "DELETE") expect(new Headers(request.headers).get("content-type")).toBe("application/json");
  return request.method === "DELETE" ? new Response(null, { status: 204 }) : Response.json({ id: "mock-task" });
}

async function exercisePlatformExamples(dispatch: Dispatch, origin: string, cookie: string, seen: string[]) {
  const prior = seen.length;
  for (const example of platformExamples) {
    const directory = `examples/api/${example.directory}`;
    const spec = readFileSync(`${directory}/openapi.json`, "utf8");
    const policy = JSON.parse(readFileSync(`${directory}/policy.json`, "utf8"));
    const ir = compileOpenApiToIR(spec, policy);
    expect(ir.operations).toHaveLength(1);
    expect(ir.writeScopes).toEqual([]);
    const preview = inspectOpenApiForImport(spec);
    const created = await post(dispatch, origin, cookie, "/admin/connections/import", {
      ...registration(spec), alias: `demo_${policy.serviceId.replaceAll("-", "_")}`, serviceId: policy.serviceId,
      baseOrigin: preview.baseOrigin, basePath: preview.basePath,
      operations: [operation(preview.operations[0]!.operationKey)]
    });
    expect(created.status).toBe(201);
    const result = await created.text();
    expect(result.includes(credential)).toBe(false);
    const conn = JSON.parse(result).connection;
    expect(conn).toMatchObject({ toolCount: 1, hasCredential: true });
    const path = `/mcp/c/${conn.connectionId}`;
    const token = await mint(dispatch, origin, cookie, formatConnectionScopeGrant(conn.connectionId, conn.connectionGeneration, `${policy.serviceId}:read`), origin + path);
    const reply = await (await call(dispatch, path, token, ir.operations[0]!.toolName, example.args)).text();
    expect(reply).toContain("mock-provider");
    expect(reply).toContain("untrustedContent");
    expect(reply.includes(credential)).toBe(false);
  }
  expect(seen.slice(prior)).toEqual(platformExamples.map(example => example.directory));
}

it("registers and calls newly imported connections over the actual Node host without redeployment", async () => {
  const probe = http.createServer(); await new Promise<void>((r, reject) => { probe.once("error", reject); probe.listen(0, "127.0.0.1", r); });
  const port = (probe.address() as AddressInfo).port; await new Promise<void>(r => probe.close(() => r()));
  const origin = `http://127.0.0.1:${port}`, seen: string[] = [];
  const authorizationMock: AuthorizationMock = { mode: "success", lifecycleRequests: [] };
  const diagnosticLog: string[] = [];
  let configuredSecrets = new RecordSecretStore({});
  const running = await startNodeXenoHost({ port, host: "127.0.0.1", publicOrigin: origin, dbPath: ":memory:", ownerAuthMode: "independent", secrets: { get: (name, options) => configuredSecrets.get(name, options) }, logger: new RedactingLogger((_level, line) => diagnosticLog.push(line)), connectionHttp: rules => new NodeDnsPinnedHttpTransport({ rules, resolveIps: async () => ["8.8.8.8"], pinnedRequester: async ({ request, pinnedIp }) => {
    expect(pinnedIp).toBe("8.8.8.8");
    const res = await collectMock(request, seen, authorizationMock); return { status: res.status, headers: res.headers, bodyText: await res.text() };
  } }) });
  try {
    const dispatch: Dispatch = (path, init) => fetch(origin + path, { ...init, redirect: "manual" });
    const submitToken = (token: string) => dispatch("/admin/enroll", { method: "POST", headers: { "X-Xeno-Bootstrap-Token": token } });
    expect((await submitToken(bootstrapToken)).status).toBe(403);
    const staleToken = "xeno_boot_old_configured_token_123456";
    configuredSecrets = new RecordSecretStore({ XENO_STORAGE_KEY: "invalid-key", XENO_BOOTSTRAP_TOKEN_HASH: hash(staleToken) });
    expect((await submitToken(staleToken)).status).toBe(500);
    configuredSecrets = new RecordSecretStore({ XENO_STORAGE_KEY: storageKey, XENO_BOOTSTRAP_TOKEN_HASH: hash(bootstrapToken) });
    expect((await submitToken(staleToken)).status).toBe(403);
    const cookie = await enroll(dispatch, origin);
    await exerciseConnectionLifecycle(dispatch, origin, cookie, authorizationMock, id => running.store.getConnection(id));
    const conn = await exercise(dispatch, origin, cookie, seen);
    const row = await running.store.getConnection(conn.connectionId);
    expect(row?.encryptedCredentialJson).toBeTruthy(); expect(JSON.stringify(row)).not.toContain(credential);
    await browserImport(running.app.fetch, origin, cookie);
    expect(authorizationMock.lifecycleRequests.slice(-4)).toEqual([0, 2, 0, 1]);
    await exerciseClickUpResponses(dispatch, origin, cookie, authorizationMock, seen, id => running.store.getConnection(id));
    expect((await running.store.listConnections((await running.store.getOwner())!.principal)).some(c => c.alias === "browser_upload")).toBe(true);
    await exercisePlatformExamples(dispatch, origin, cookie, seen);
    await exerciseClickUpCooldown(dispatch, origin, cookie, conn, seen);
    const logs = diagnosticLog.map(line => JSON.parse(line));
    const traces = logs.filter(row => row.event === "import_request").map(row => row.fields);
    expect(traces.length).toBeGreaterThan(0);
    const finished = traces.find(row => row.stage === "complete" && row.httpStatus === 201);
    expect(traces.filter(row => row.requestId === finished.requestId).map(row => row.stage)).toEqual(["auth", "validate", "store", "complete"]);
    const inspected = traces.find(row => row.operation === "inspect" && row.stage === "complete");
    expect(traces.filter(row => row.requestId === inspected.requestId).map(row => row.stage)).toEqual(["auth", "inspect", "complete"]);
    expect(traces.some(row => row.stage === "validate" && row.outcome === "rejected" && row.issues?.some((issue: { path: string }) => issue.path === "alias"))).toBe(true);
    for (const trace of traces) {
      expect(Object.keys(trace).every(key => ["requestId", "operation", "stage", "outcome", "httpStatus", "operationCount", "issues"].includes(key))).toBe(true);
      expect(trace.requestId).toMatch(/^imp_[A-Za-z0-9_-]{16}$/);
      expect((trace.issues ?? []).length).toBeLessThanOrEqual(16);
      for (const issue of trace.issues ?? []) expect(Object.keys(issue).sort()).toEqual(["code", "path"]);
    }
    const logged = JSON.stringify(traces);
    for (const sensitive of [credential, ...lifecycleCredentials, cookie, "synthetic-account", "api.clickup.com", "clickup_test"]) expect(logged).not.toContain(sensitive);
    expect(logs.some(row => row.event === "request_rejected" && row.fields?.code === "invalid_import")).toBe(false);
  } finally { await running.close(); }
}, 90_000);

it("registers and dispatches imported connections over the production Worker and durable SQLite", async () => {
  const temp = mkdtempSync(join(tmpdir(), "xeno-import-worker-"));
  const seen: string[] = [], origin = "https://xeno-import.example";
  const authorizationMock: AuthorizationMock = { mode: "success", lifecycleRequests: [] };
  let mf: Miniflare | undefined;
  try {
    const bundle = await build({ entryPoints: ["src/hosts/cloudflare/worker.ts"], bundle: true, write: false, format: "esm", platform: "browser", target: "es2022", conditions: ["workerd", "worker", "browser"], external: ["node:*", "cloudflare:*"] });
    const options = convertV4MiniflareOptions({ host: "127.0.0.1", port: 0, cf: false, telemetry: { enabled: false }, resourcePersistencePath: join(temp, "state"), resourceTmpPath: join(temp, "runtime"), workers: [{ name: "xeno-import", modules: true, script: bundle.outputFiles[0]!.text, compatibilityDate: "2026-01-15", compatibilityFlags: ["nodejs_compat"], durableObjects: { XENO_LEDGER: { className: "XenoLedgerDO", useSQLite: true } }, bindings: { XENO_PUBLIC_ORIGIN: origin, XENO_OWNER_MODE: "independent", XENO_BOOTSTRAP_TOKEN_HASH: hash(bootstrapToken), XENO_STORAGE_KEY: storageKey }, outboundService: async (request) => collectMock(request, seen, authorizationMock) }] });
    options.enableDevRegistry = false; mf = new Miniflare(options); await mf.ready;
    expect((await mf.dispatchFetch("https://hostile.example/health")).status).toBe(421);
    const dispatch: Dispatch = (path, init) => mf!.dispatchFetch(origin + path, init as never) as unknown as Promise<Response>;
    const ownerCookie = await enroll(dispatch, origin);
    await exerciseConnectionLifecycle(dispatch, origin, ownerCookie, authorizationMock);
    const conn = await exercise(dispatch, origin, ownerCookie, seen);
    const beforeBrowser = seen.length;
    await browserImport(async request => {
      const url = new URL(request.url);
      return dispatch(url.pathname + url.search, {
        method: request.method, headers: request.headers, redirect: request.redirect,
        ...(request.body ? { body: await request.arrayBuffer() } : {})
      });
    }, origin, ownerCookie, "json");
    expect(seen).toHaveLength(beforeBrowser);
    const connections = await (await dispatch("/admin/connections", { headers: { Cookie: ownerCookie } })).json();
    expect(connections.connections.find((c: { alias: string }) => c.alias === "browser_upload")).toMatchObject({ toolCount: 14, hasCredential: true });
    expect(authorizationMock.lifecycleRequests.slice(-4)).toEqual([0, 2, 0, 1]);
    await exerciseClickUpResponses(dispatch, origin, ownerCookie, authorizationMock, seen);
    await exercisePlatformExamples(dispatch, origin, ownerCookie, seen);
    await exerciseClickUpCooldown(dispatch, origin, ownerCookie, conn, seen);
  } finally { if (mf) await mf.dispose(); rmSync(temp, { recursive: true, force: true }); }
}, 90_000);

// Run production dashboard JS in a real browser. Test harness serves only a same-origin driver
// script; the dashboard's production CSP and application script are kept intact.
async function browserImport(appFetch: (req: Request) => Promise<Response>, origin: string, ownerCookie: string, uploadFormat: "yaml" | "json" = "yaml") {
  const profile = mkdtempSync(join(tmpdir(), "xeno-import-firefox-"));
  const mobile = uploadFormat === "json";
  const edited = JSON.parse(combinedSpec);
  delete edited.paths["/v2/space/{space_id}/list"];
  edited.paths["/v2/xeno-synthetic"] = { get: { operationId: "SyntheticRead", responses: { "200": { description: "Synthetic" } } } };
  edited.paths["/v2/task/{task_id}"].get.responses["200"].content = {
    "application/json": { schema: { type: "object", properties: { xeno_synthetic: { type: "boolean" } } } }
  };
  const updateBody = edited.paths["/v2/task/{task_id}"].put.requestBody.content["application/json"].schema;
  updateBody.properties.xeno_synthetic = { type: "boolean" };
  const editedSpecification = mobile ? JSON.stringify(edited) : YAML.stringify(edited);
  writeFileSync(join(profile, "user.js"), `user_pref("layout.css.prefers-color-scheme.content-override", ${mobile ? 0 : 1});`);
  const uploadText = uploadFormat === "json" ? combinedSpec : YAML.stringify(JSON.parse(combinedSpec));
  const browserScript = `document.addEventListener('DOMContentLoaded', async () => {
    const appearance = document.querySelector('[data-icon-editor]');
    if (appearance) {
      try {
        if (new URL(location.href).searchParams.get('setup') !== '1' ||
            document.querySelector('h1')?.textContent !== 'Connection added') {
          throw new Error('new connections offer the optional appearance step');
        }
        const picker = appearance.querySelector('input[type=file]');
        const skip = [...appearance.querySelectorAll('a')].find(link => link.textContent === 'Skip for now');
        if (!picker?.accept.includes('image/png') || !skip?.getAttribute('href')?.startsWith('/admin#conn_') ||
            document.documentElement.scrollWidth > innerWidth) {
          throw new Error('appearance supports an image or an accessible skip at this viewport');
        }
        skip.click();
      } catch (error) { await fetch('/test-failure', { method: 'POST', body: error.message }); }
      return;
    }
    const el = id => document.getElementById('import-' + id);
    const until = pred => new Promise(resolve => { if (pred()) return resolve(); const observer = new MutationObserver(() => { if (pred()) { observer.disconnect(); resolve(); } }); observer.observe(document.body, { childList: true, subtree: true, attributes: true, characterData: true }); });
    document.getElementById('xeno-api-import').open = true;
    const assert = (condition, message) => { if (!condition) throw new Error(message); };
    const originalFetch = window.fetch.bind(window);
    const originalTimeout = window.setTimeout.bind(window);
    let injectedFailure = null;
    let registrationRequests = 0;
    let lifecycleRegistrations = 0;
    let duplicateRequests = 0;
    let contractRequests = 0;
    window.setTimeout = (callback, delay, ...args) => originalTimeout(callback, injectedFailure === 'timeout' && delay === 30000 ? 10 : delay, ...args);
    window.fetch = (path, options) => {
      if (path.endsWith('/duplicate')) duplicateRequests++;
      if (path === '/admin/connections/config/register') {
        lifecycleRegistrations++;
        if (injectedFailure === 'session') return Promise.resolve(new Response(null, { status: 401 }));
        if (injectedFailure === 'review') {
          const body = JSON.parse(options.body);
          body.review = 'invalidated';
          return originalFetch(path, { ...options, body: JSON.stringify(body) });
        }
      }
      if (path.endsWith('/contract-apply')) contractRequests++;
      if (path === '/admin/connections/import') {
        registrationRequests++;
        if (injectedFailure === 'session') return Promise.resolve(new Response(JSON.stringify({ error: 'owner_authentication_required' }), { status: 401, headers: { 'Content-Type': 'application/json', 'X-Xeno-Request-Id': 'imp_0123456789abcdef' } }));
        if (injectedFailure === 'network') return Promise.reject(new TypeError('synthetic network failure'));
        if (injectedFailure === 'html') return Promise.resolve(new Response('<html>private upstream text</html>', { status: 502, headers: { 'Content-Type': 'text/html' } }));
        if (injectedFailure === 'json') return Promise.resolve(new Response('{broken', { status: 200, headers: { 'Content-Type': 'application/json', 'X-Xeno-Request-Id': 'imp_0123456789abcdef' } }));
        if (injectedFailure === 'timeout') return new Promise((resolve, reject) => options.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true }));
      }
      return originalFetch(path, options);
    };
    try {
      if (!document.body.textContent.includes('browser_template')) {
        el('template-panel').open = true;
        el('template-server').value = 'https://api.template.example/v1';
        el('template-path').value = '/records';
        el('template-dialect').value = 'openapi-3.1'; el('template-dialect').dispatchEvent(new Event('change'));
        assert([...el('template-auth').options].some(item => item.value === 'bearer'), 'OpenAPI supports bearer');
        assert(![...el('template-auth').options].some(item => item.value.includes('oauth2')), 'browser offers no OAuth acquisition');
        el('template-auth').value = 'bearer'; el('template-generate').click();
        assert(JSON.parse(el('spec').value).components.securitySchemes.ApiAuth.scheme === 'bearer', 'generated bearer specification');
        el('inspect').click(); await until(() => !el('review').hidden && !el('inspect').disabled);
        el('read-all').click(); el('confirm').click();
        el('template-dialect').value = 'swagger-2.0'; el('template-dialect').dispatchEvent(new Event('change'));
        assert(![...el('template-auth').options].some(item => item.value === 'bearer'), 'Swagger excludes bearer');
        el('template-auth').value = 'api-key-header'; el('template-generate').click();
        assert(el('review').hidden && el('register').disabled, 'template change clears all approvals');
        const spec = JSON.parse(el('spec').value);
        assert(spec.swagger === '2.0' && spec.securityDefinitions.ApiAuth.name === 'X-API-Key', 'generated Swagger API key specification');
        assert(!el('spec').value.includes(${JSON.stringify(credential)}), 'credential-free specification');
        el('inspect').click(); await until(() => !el('review').hidden && !el('inspect').disabled);
        assert(!el('read-all').checked && !el('confirm').checked, 'requires new explicit destination and operation approval');
        el('read-all').click(); el('confirm').click();
        el('service').value = 'template_api'; el('alias').value = 'browser_template'; el('subject').value = 'synthetic-account'; el('credential').value = ${JSON.stringify(credential)};
        el('register').click();
        return;
      }
      const lc = name => document.getElementById('lc-' + name);
      assert(matchMedia('(prefers-color-scheme: dark)').matches === ${mobile}, 'expected theme');
      const luminance = color => {
        const [r,g,b] = color.match(/[0-9]+/g).slice(0,3).map(v => Number(v) / 255)
          .map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4);
        return .2126 * r + .7152 * g + .0722 * b;
      };
      const surface = getComputedStyle(document.querySelector('article.service')).backgroundColor;
      assert((luminance(surface) < .15) === ${mobile}, 'surface follows system theme');
      for (const element of document.querySelectorAll('.state, .service-tools button, .heading a, .muted, .filters label')) {
        const style = getComputedStyle(element);
        let background = style.backgroundColor;
        for (let parent = element.parentElement; background === 'rgba(0, 0, 0, 0)' && parent; parent = parent.parentElement) {
          background = getComputedStyle(parent).backgroundColor;
        }
        const values = [luminance(background), luminance(style.color)].sort((a,b) => a-b);
        assert((values[1]+.05)/(values[0]+.05) >= 4.5, 'connection text contrast');
      }
      assert(matchMedia('(max-width:680px)').matches === ${mobile}, 'expected responsive width ' + innerWidth);
      assert(document.documentElement.scrollWidth <= innerWidth, 'no dashboard horizontal overflow');
      ${browserLifecycle(lifecycleCredentials, editedSpecification, mobile)}
      if (!document.body.textContent.includes('browser_copy')) {
        const search = lc('search');
        document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }));
        assert(document.activeElement === search && search.type === 'search', 'keyboard accessible search');
        search.value = 'BROWSER_TEMPLATE'; search.dispatchEvent(new Event('input'));
        assert(document.querySelectorAll('.service:not([hidden])').length === 1, 'case-insensitive search');
        lc('filter').value = 'disabled'; lc('filter').dispatchEvent(new Event('change'));
        assert(lc('count').textContent.includes('No matches'), 'empty status filter');
        search.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
        assert(search.value === '' && lc('filter').value === 'disabled', 'Escape clears the search and keeps the status filter');
        lc('filter').value = ''; lc('filter').dispatchEvent(new Event('change'));
        const duplicate = document.querySelector('[data-alias="browser_template"] [data-action="duplicate"]');
        duplicate.focus(); duplicate.click();
        await until(() => !lc('close').disabled);
        assert(lc('panel').open && !lc('review').hidden && lc('operations').children.length === 1, 'duplicate review');
        assert(lc('panel').scrollWidth <= lc('panel').clientWidth, 'dialog fits viewport');
        assert(!lc('confirm').checked && lc('key').value === '' && lc('auth').hidden, 'no automatic credentials or approvals');
        lc('next').click();
        assert(lc('status').textContent.includes('Review the destination'), 'approval required');
        lc('confirm').click(); lc('next').click();
        assert(document.activeElement === lc('alias') && lc('alias').value && lc('alias').value !== 'browser_template', 'fresh editable alias');
        assert(!lc('subject').value, 'source identity omitted');
        const checkActions = () => {
          const bounds = lc('panel').getBoundingClientRect();
          assert(bounds.left >= 0 && bounds.right <= innerWidth && bounds.top >= 0 && bounds.bottom <= innerHeight, 'dialog inside viewport');
          assert(lc('content').scrollWidth <= lc('content').clientWidth, 'no credential form overflow');
          for (const control of [lc('submit'), lc('back')]) {
            const box = control.getBoundingClientRect();
            assert(box.height >= 44 && box.left >= bounds.left && box.right <= bounds.right, 'usable credential action');
          }
        };
        checkActions();
        lc('key').value = 'discard-on-back'; lc('back').click();
        assert(!lc('key').value && !lc('review').hidden, 'back clears credential');
        const reviewed = lc('spec').textContent;
        const invalidateReview = async () => {
          lc('confirm').checked = true; lc('next').click();
          lc('subject').value = 'discard-on-expiration'; lc('key').value = 'discard-this-key';
          const before = lifecycleRegistrations;
          injectedFailure = 'review'; lc('submit').click(); await until(() => !lc('close').disabled);
          injectedFailure = null;
          assert(lc('fields').hidden && !lc('retry').hidden && !lc('key').value && !lc('subject').value, 'invalid review discards credentials');
          assert(document.activeElement === lc('retry'), 'focus review recovery');
          lc('retry').click(); await until(() => !lc('close').disabled);
          assert(!lc('fields').hidden && !lc('review').hidden && lc('auth').hidden && !lc('confirm').checked, 'fresh review requires new approval');
          assert(lc('spec').textContent === reviewed && lifecycleRegistrations === before + 1, 'review never repeats registration');
        };
        await invalidateReview();
        assert(duplicateRequests === 2, 'duplicate recovery rechecks the original connection');
        const closed = new Promise(resolve => lc('panel').addEventListener('close', resolve, { once: true }));
        lc('close').click(); await closed;
        assert(document.activeElement === duplicate, 'dialog returns focus');
        assert(!row('browser_template').querySelector('[data-action="reauthenticate"]'), 'unverified account requires a new connection');
        let blob;
        const create = URL.createObjectURL;
        URL.createObjectURL = value => { blob = value; return create(value); };
        await act('browser_template', 'export');
        URL.createObjectURL = create;
        assert(lc('download').download.endsWith('.json') && lc('download').href.startsWith('blob:'), 'download link');
        const config = await blob.text();
        assert(JSON.stringify(JSON.parse(reviewed)) === config, 'export matches reviewed configuration');
        assert(!/pk_SYNTHETIC|browser_template|synthetic-account|secretRef|credential|token|grant|conn_/i.test(config), 'no secrets, identity or grants in download');
        await dismiss();
        assert(!lc('download').hasAttribute('href'), 'download cleared on close');
        lc('import').open = true;
        const upload = async contents => {
          const input = new DataTransfer();
          input.items.add(new File([contents], 'template.json', { type: 'application/json' }));
          lc('file').files = input.files; lc('file').dispatchEvent(new Event('change'));
          await until(() => !lc('close').disabled);
        };
        await upload(new Uint8Array([0xff, 0xfe]));
        assert(lc('fields').hidden && lc('status').textContent.includes('UTF-8'), 'invalid encoding rejected');
        await dismiss();
        await upload(JSON.stringify({ ...JSON.parse(config), accessToken: 'forbidden-secret' }));
        assert(lc('fields').hidden && lc('status').textContent.includes('Invalid or unsupported'), 'no registration from credential-bearing file');
        assert(!lc('panel').textContent.includes('forbidden-secret'), 'invalid input never echoed');
        await dismiss();
        await upload(config);
        await invalidateReview();
        assert(duplicateRequests === 2, 'import recovery reviews the selected file');
        lc('confirm').click(); lc('next').click(); checkActions();
        lc('subject').value = 'expired-label'; lc('key').value = 'expired-secret';
        injectedFailure = 'session'; lc('submit').click(); await until(() => !lc('close').disabled);
        injectedFailure = null;
        assert(lc('fields').hidden && lc('retry').hidden && !lc('key').value && !lc('subject').value, 'expired session clears registration');
        assert(lc('status').querySelector('a').getAttribute('href') === '/admin/login', 'owner sign-in recovery');
        await dismiss();
        await upload(config);
        assert(!lc('fields').hidden && !lc('confirm').checked, 'fresh import review');
        lc('confirm').click(); lc('next').click(); lc('alias').value = 'browser_copy';
        lc('subject').value = 'import-account'; lc('submit').click();
        assert(lc('status').textContent.includes('fresh credential'), 'fresh key required on import');
        lc('key').value = 'synthetic-fresh-key'; lc('submit').click();
        assert(lc('key').value === '', 'submitted credential cleared');
        return;
      }
      el('spec').value = ${JSON.stringify(readSpec)}; el('spec').dispatchEvent(new Event('input')); el('inspect').click();
      await until(() => !el('review').hidden && !el('inspect').disabled);
      assert(el('write-all').disabled && el('delete-all').disabled, 'read-only categories');
      el('read-all').click(); el('confirm').click();
      const combined = ${JSON.stringify(uploadText)};
      const files = new DataTransfer(); files.items.add(new File([combined], 'spec.${uploadFormat}', {type:'application/${uploadFormat}'})); el('file').files = files.files; el('file').dispatchEvent(new Event('change'));
      await until(() => !el('inspect').disabled && el('spec').value === combined);
      el('inspect').click(); await until(() => !el('review').hidden && !el('inspect').disabled);
      assert(!el('advanced').open && !el('confirm').checked && el('register').disabled, 'new spec clears approvals');
      assert(el('read-count').textContent === '0 of 11' && el('write-count').textContent === '0 of 2' && el('delete-count').textContent === '0 of 1', 'default counts');
      el('read-all').click();
      assert(el('read-count').textContent === '11 of 11' && el('write-count').textContent === '0 of 2', 'read bulk selection');
      assert(el('selection-count').textContent.includes('Approve the HTTPS destination.'), 'disabled register explains the destination blocker');
      el('advanced').open = true;
      const first = el('operations').querySelector('input[type=checkbox]');
      first.click(); assert(el('read-all').indeterminate, 'partial group selection');
      first.click(); assert(el('read-all').checked, 'full group selection');
      const reclassify = first.parentElement.parentElement.querySelectorAll('input')[1];
      reclassify.click(); assert(!first.checked && el('write-count').textContent === '0 of 3', 'no automatic reclassification approval');
      reclassify.click(); first.click();
      el('write-all').click(); el('delete-all').click(); el('confirm').click();
      assert(el('register').disabled && !el('delete-confirmation').hidden, 'destructive confirmation required');
      el('delete-confirm').click(); assert(!el('register').disabled, 'explicit destructive confirmation');
      el('delete-all').click(); el('delete-all').click();
      assert(!el('delete-confirm').checked && el('register').disabled, 'DELETE reselection invalidates confirmation');
      el('delete-confirm').click();
      el('auth').dispatchEvent(new Event('change'));
      assert(!el('confirm').checked && !el('read-all').checked && !el('write-all').checked && !el('delete-all').checked, 'authentication reinspection clears selection');
      el('read-all').click(); el('write-all').click(); el('delete-all').click(); el('delete-confirm').click(); el('confirm').click();
      el('service').value = 'clickup '; el('alias').value = 'clickup-work'; el('subject').value = 'browser-account'; el('credential').value = ${JSON.stringify(credential)};
      const beforeLocalValidation = registrationRequests;
      el('register').click();
      await until(() => !el('inspect').disabled && el('status').textContent.includes('alias:'));
      assert(registrationRequests === beforeLocalValidation, 'invalid alias is rejected before submitting');
      assert(el('credential').value === ${JSON.stringify(credential)}, 'local metadata validation preserves the password field');
      assert(el('selection-count').textContent.startsWith('14 selected'), 'all approvals remain selected after rejected metadata');
      el('alias').value = 'browser_upload ';
      const inspectedSpec = el('spec').value;
      el('spec').value += ' ';
      el('register').click();
      assert(el('status').textContent.includes('specification changed'), 'snapshot mismatch explains why registration is blocked');
      assert(registrationRequests === beforeLocalValidation && el('credential').value === ${JSON.stringify(credential)}, 'snapshot mismatch neither submits nor clears the key');
      el('spec').value = inspectedSpec;
      el('confirm').dispatchEvent(new Event('change'));
      for (const [mode, expected] of [['session', 'Sign in to XENO again'], ['network', 'could not reach'], ['html', 'non-JSON'], ['json', 'unreadable JSON'], ['timeout', 'timed out']]) {
        injectedFailure = mode;
        el('credential').value = ${JSON.stringify(credential)};
        const before = registrationRequests;
        el('register').click();
        if (mode === 'timeout') {
          el('register').dispatchEvent(new Event('click'));
          assert(el('status').textContent.includes('already in progress'), 'concurrent click explains busy state');
        }
        await until(() => !el('inspect').disabled && el('status').textContent.includes(expected));
        assert(registrationRequests === before + 1, 'failed requests are never automatically retried');
        assert(el('credential').value === '', 'submitted key is cleared from the password field');
        if (mode === 'session') {
          const login = el('status').querySelector('a');
          assert(login && login.getAttribute('href') === '/admin/login' && login.target === '_blank' && login.rel === 'noopener', 'missing session offers a fixed same-origin login in a separate tab');
          assert(!el('status').textContent.includes('may already exist'), 'authentication rejection has no ambiguous storage claim');
        } else {
          assert(el('status').textContent.includes('Check Connected Services'), 'ambiguous mutation outcome asks for state verification');
        }
        assert(!el('status').textContent.includes('private upstream text'), 'raw non-JSON body is not displayed');
        if (mode === 'json') assert(el('status').textContent.includes('imp_0123456789abcdef'), 'safe server correlation is visible');
      }
      injectedFailure = null;
      window.fetch = originalFetch; window.setTimeout = originalTimeout;
      el('credential').value = ${JSON.stringify(credential)};
      el('register').click();
    } catch (error) { await fetch('/test-failure', { method: 'POST', body: error.message }); }
  });`;
  let finish!: (status: number) => void;
  const completion = new Promise<number>(r => { finish = r; });
  const dispatch: Dispatch = (path, init) => appFetch(new Request(origin + path, init));
  const listConnections = async () => (await (await dispatch("/admin/connections", {
    headers: { Cookie: ownerCookie }
  })).json()).connections;
  const listTools = async (path: string, token: string) => dispatch(path, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
  });
  let contractMutations = 0;
  const appearanceVisits = new Set<string>();
  const proxy = http.createServer(async (req, res) => {
    try {
      if (req.url === "/test-driver.js") { res.writeHead(200, { "Content-Type": "application/javascript" }); res.end(browserScript); return; }
      const chunks: Buffer[] = []; for await (const chunk of req) chunks.push(chunk);
      if (req.url === "/test-lifecycle-complete") {
        expect(contractMutations).toBe(2);
        expect(appearanceVisits.size).toBe(4);
        res.end(); finish(201); return;
      }
      if (req.url === "/test-failure") throw new Error(Buffer.concat(chunks).toString());
      let templateRegistration = false;
      if (req.url === "/admin/connections/import") {
        const payload = JSON.parse(Buffer.concat(chunks).toString());
        templateRegistration = payload.alias === "browser_template";
        if (templateRegistration) {
          expect({ confirmDestination: payload.confirmDestination, allowWrite: payload.allowWrite, allowDestructive: payload.allowDestructive }).toEqual({ confirmDestination: true, allowWrite: false, allowDestructive: false });
          expect(payload.operations).toEqual([operation("GET /records")]);
          expect(payload.credential === credential).toBe(true);
        } else {
          expect({ serviceId: payload.serviceId, confirmDestination: payload.confirmDestination, allowWrite: payload.allowWrite, allowDestructive: payload.allowDestructive }).toEqual({ serviceId: "clickup", confirmDestination: true, allowWrite: true, allowDestructive: true });
          expect(payload.operations).toHaveLength(14);
          expect(payload.operations.filter((op: any) => op.explicitWriteApproval)).toHaveLength(3);
          expect(payload.operations.filter((op: any) => op.explicitDestructiveApproval)).toHaveLength(1);
        }
      }
      const headers = new Headers(); for (const [name, value] of Object.entries(req.headers)) if (typeof value === "string" && name !== "host") headers.set(name, value);
      headers.set("host", new URL(origin).host); headers.set("cookie", ownerCookie); if (headers.has("origin")) headers.set("origin", origin);
      const applying = /^\/admin\/connections\/(conn_[0-9a-f]{16})\/contract-apply$/.exec(req.url ?? "");
      const old = applying && (await listConnections()).find((conn: { connectionId: string }) => conn.connectionId === applying[1]);
      const mcpPath = old && `/mcp/c/${old.connectionId}`;
      const grant = (generation: number) => mint(dispatch, origin, ownerCookie,
        formatConnectionScopeGrant(old.connectionId, generation, "clickup:read"), origin + mcpPath);
      const oldGrant = old && await grant(old.connectionGeneration);
      if (oldGrant) expect(await (await listTools(mcpPath, oldGrant)).text()).toContain("clickup_get_authorized_user");
      const response = await appFetch(new Request(origin + req.url, { method: req.method, headers, ...(req.method === "POST" ? { body: Buffer.concat(chunks) } : {}) }));
      let responseText = await response.text();
      if (oldGrant) {
        const outcome = JSON.parse(responseText);
        expect(response.status, outcome.error).toBe(200);
        contractMutations++;
        const { connection } = outcome;
        expect(connection).toMatchObject({
          connectionId: old.connectionId, alias: old.alias, providerSubject: old.providerSubject,
          credentialVersion: old.credentialVersion, hasCredential: true,
          connectionGeneration: old.connectionGeneration + 1
        });
        expect(responseText).not.toContain(credential);
        expect(await (await listTools(mcpPath, oldGrant)).text()).not.toContain("clickup_get_authorized_user");
        const currentTools = await (await listTools(mcpPath, await grant(connection.connectionGeneration))).text();
        expect(currentTools).toContain("clickup_get_authorized_user");
        expect(currentTools.includes("clickup_synthetic_read")).toBe(contractMutations === 1);
      }
      const page = new URL(req.url!, origin);
      const appearance = /^\/admin\/connections\/(conn_[0-9a-f]{16})\/appearance$/.exec(page.pathname);
      if (appearance && response.status === 200) {
        expect(page.searchParams.get("setup")).toBe("1");
        appearanceVisits.add(appearance[1]!);
      }
      if ((req.url === "/admin" || appearance) && response.status === 200) {
        responseText = responseText.replace("</body>", '<script src="/test-driver.js" defer></script></body>');
      }
      const outHeaders = Object.fromEntries(response.headers); delete outHeaders["content-length"]; res.writeHead(response.status, outHeaders); res.end(responseText);
      if (req.url === "/admin/connections/import") {
        if (templateRegistration) {
          expect(response.status).toBe(201);
          expect(JSON.parse(responseText).connection.toolCount).toBe(1);
        } else if (response.status === 400) {
          expect(JSON.parse(responseText)).toMatchObject({ error: "invalid_import", issues: [{ path: "alias", code: "custom" }] });
          expect(responseText.includes(credential)).toBe(false);
        } else {
          expect(JSON.parse(responseText).connection.toolCount).toBe(14);
          expect(response.status).toBe(201);
        }
      }
    } catch (error) { console.error("Browser regression:", error); res.writeHead(500); res.end(); finish(500); }
  });
  await new Promise<void>((r, reject) => { proxy.once("error", reject); proxy.listen(0, "127.0.0.1", r); });
  const ff = spawn("/Applications/Firefox.app/Contents/MacOS/firefox", ["--headless", "--no-remote", "--width", mobile ? "390" : "1280", "--height", "920", "--profile", profile, `http://127.0.0.1:${(proxy.address() as AddressInfo).port}/admin`], { stdio: "ignore" });
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const status = await Promise.race([completion, new Promise<number>((resolve, reject) => { timer = setTimeout(() => reject(new Error("Browser import timed out")), 25_000); ff.once("error", reject); ff.once("exit", () => resolve(-1)); })]);
    expect(status).toBe(201);
  } finally {
    clearTimeout(timer); if (ff.exitCode === null && ff.signalCode === null && ff.pid) { const exit = new Promise(r => ff.once("exit", r)); ff.kill("SIGKILL"); await exit; }
    proxy.closeAllConnections(); await new Promise<void>(r => proxy.close(() => r())); rmSync(profile, { recursive: true, force: true });
  }
}
