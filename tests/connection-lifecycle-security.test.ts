import { afterEach, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { createApiTemplate } from "../src/compiler/templates.js";
import { IMPORT_VAULT_SECRET_REF } from "../src/compiler/compile.js";
import { buildConnectionCredentialAad, WebCryptoProvider } from "../src/core/crypto.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { fixtureHost, mcpOrigin, origin } from "./fixtures/integrations/host.js";

const accessToken = "source-access-1437";
const refreshToken = "source-refresh-7901";
const scope = "example-api:read";
const base = "/admin/connections";
const providerSubject = "sensitive_subject";
const old = { accessToken, refreshToken, grantedScopes: [scope], actualGrantedScopes: ["private-grant"] };

async function setup(wrapSecrets?: Parameters<typeof fixtureHost>[1]) {
  const db = new NodeSqliteDriver(":memory:");
  const send = fixtureHost(db, wrapSecrets);
  const store = new SqlAtomicStateStore(db);
  const session = (await (await send(new Request(origin + "/__test"))).json()).session;
  const post = (path: string, body: unknown = {}) => send(new Request(origin + base + path, {
    method: "POST", headers: { Cookie: session, Origin: origin, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1" },
    body: JSON.stringify(body)
  }));
  const add = async (profile: ReturnType<typeof createApiTemplate>, initialCredential?: unknown) => {
    const response = await post("", { ...profile, alias: "private_alias", displayName: "Sensitive Name", providerSubject, initialCredential });
    expect(response.status).toBe(201);
    return (await store.getConnection((await response.json()).connection.connectionId))!;
  };
  return { db, send, store, post, add };
}

const releaseActions = ["export", "duplicate"] as const;
const hostRef = "EXAMPLE_API_CREDENTIAL";

async function expectReleaseRejected(host: Awaited<ReturnType<typeof setup>>, id: string, forbidden?: string) {
  for (const action of releaseActions) {
    const result = await host.post(`/${id}/${action}`);
    expect(result.status).toBe(409);
    const response = await result.text();
    if (forbidden) expect(response.includes(forbidden)).toBe(false);
    expect(Object.keys(JSON.parse(response)).sort()).toEqual(["error", "error_description"]);
    expect(JSON.parse(response).error).toBe("configuration_not_portable");
  }
}

describe("connection portability and credential isolation", () => {
  let host: Awaited<ReturnType<typeof setup>>;
  afterEach(() => host.db.close());

  it("round-trips List records, Unicode, an empty explicit ID and the implicit ID at the server base path", async () => {
    host = await setup();
    const { spec, policy } = createApiTemplate("openapi-3.1", "none");
    const longId = "操作 📋 / report + " + "a".repeat(180);
    const paths = {
      "/records": { get: { operationId: "  List records  ", summary: "A discarded description" } },
      "/reports": { get: { operationId: longId } },
      "/empty": { get: { operationId: "" } },
      "/": { get: {} },
      "/canonical": { get: { operationId: "GET /canonical" } }
    };
    const source = await host.add({ spec: { ...spec, paths }, policy: { ...policy, operations: [
      { operationKey: "List records", effect: "read" },
      { operationKey: longId, effect: "read", toolName: "report_records" },
      { operationKey: "GET /empty", effect: "read" },
      { operationKey: "GET /", effect: "read", toolName: "read_base" },
      { operationKey: "GET /canonical", effect: "read" }
    ] } });
    const results = [];
    for (const action of releaseActions) {
      const response = await host.post(`/${source.connectionId}/${action}`);
      expect(response.status).toBe(200);
      results.push(await response.json());
    }
    const [{ configuration }, duplicate] = results;
    expect(duplicate.configuration).toBe(configuration);
    const ops = JSON.parse(configuration).operations;
    expect(Object.fromEntries(ops.map((op: { path: string; operationId?: string }) => [op.path, op.operationId])))
      .toEqual({ "/records": "List records", "/reports": longId, "/empty": "", "/": undefined, "/canonical": undefined });
    const review = await host.post("/config/review", { configuration });
    expect(review.status).toBe(200);
    const copy = await host.post("/config/register", { configuration, review: duplicate.review,
      alias: "records_copy", providerSubject: "fresh_account", confirm: true });
    expect(copy.status).toBe(201);
    const rebuilt = (await host.store.getConnection((await copy.json()).connection.connectionId))!;
    const contract = (conn: typeof source) => conn.compiledIr.operations.map(({ description, ...operation }) => operation);
    expect(contract(rebuilt)).toEqual(contract(source));
    expect(rebuilt.compiledIr.egressRules).toEqual(source.compiledIr.egressRules);
  });

  it("rejects a compiler-supported ID containing a bidi control at the release boundary", async () => {
    host = await setup();
    const { spec, policy } = createApiTemplate("openapi-3.1", "none");
    const source = await host.add({ spec: { ...spec, paths: { "/records": { get: { operationId: "List\u202erecords" } } } }, policy });
    await expectReleaseRejected(host, source.connectionId);
  });

  it("fails closed when rebinding changes the effective legacy ClickUp response schema", async () => {
    host = await setup();
    const spec = JSON.parse(readFileSync("tests/fixtures/clickup/legacy-authorization-openapi.json", "utf8"));
    const policy = JSON.parse(readFileSync("examples/api/clickup-combined/policy.json", "utf8"));
    const source = await host.add({ spec, policy: { ...policy, operations: [
      { operationKey: "GET /v2/user", effect: "read" }
    ] } }, { apiKey: "synthetic-legacy-clickup", grantedScopes: ["clickup:read"] });
    await expectReleaseRejected(host, source.connectionId);
  });

  it("projects only declarative fields, binds fresh vault data and never transfers an existing MCP grant", async () => {
    host = await setup();
    const { add, store, send, post } = host;
    const source = await add(createApiTemplate("openapi-3.1", "bearer"), old);
    const { token } = await (await send(new Request(origin + "/__grant", {
      method: "POST", body: JSON.stringify({ id: source.connectionId, scope })
    }))).json();
    const list = (id: string) => send(new Request(mcpOrigin + "/mcp/c/" + id, {
      method: "POST", headers: {
        Authorization: "Bearer " + token, "Content-Type": "application/json", Accept: "application/json, text/event-stream"
      }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
    }));
    const path = "/" + source.connectionId;
    const exported = await post(path + "/export");
    expect(exported.headers.get("cache-control")).toBe("no-store");
    const { configuration } = await exported.json();
    const duplicate = await (await post(path + "/duplicate")).json();
    expect(duplicate.configuration).toEqual(configuration);
    for (const secret of [source.alias, source.displayName, source.connectionId, source.ownerPrincipal, providerSubject,
      source.encryptedCredentialJson!, accessToken, refreshToken, token, "EXAMPLE_API_CREDENTIAL", "private-grant",
      "accessToken", "refreshToken", "grantedScopes", "approvedScopes", "secretRef", "credentialVersion", "connectionGeneration"]) {
      expect(configuration).not.toContain(secret);
      expect(JSON.stringify(duplicate.summary)).not.toContain(secret);
    }
    const imported = await (await post("/config/review", { configuration })).json();
    for (const [index, { review }] of [duplicate, imported].entries()) {
      const fields = { configuration, review, alias: "fresh_" + index, providerSubject: "new_account_" + index, confirm: true };
      const register = (extra: object) => post("/config/register", { ...fields, ...extra });
      for (const invalid of [{}, { oauth: true }, { credential: "" }, { accessToken }, { credential: "new-key", grants: [scope] }]) {
        expect((await register(invalid)).status).toBe(400);
      }
      const fresh = "fresh-bearer-" + index;
      const result = await register({ credential: fresh });
      expect(result.status).toBe(201);
      const { connection } = await result.json();
      expect(connection).toMatchObject({ alias: fields.alias, providerSubject: fields.providerSubject, connectionGeneration: 1 });
      expect(connection.connectionId).not.toBe(source.connectionId);
      const stored = (await store.getConnection(connection.connectionId))!;
      expect(stored.compiledIr.auth).toMatchObject({ secretRef: IMPORT_VAULT_SECRET_REF });
      const payload = await new WebCryptoProvider().decryptSecretWithAad(
        stored.encryptedCredentialJson!, "51".repeat(32), buildConnectionCredentialAad(stored));
      expect(JSON.parse(payload)).toEqual({ accessToken: fresh, grantedScopes: [scope] });
      expect((await list(stored.connectionId)).status).toBe(401);
    }
    expect((await (await list(source.connectionId)).json()).result.tools).toHaveLength(1);
    expect(await store.getConnection(source.connectionId)).toEqual(source);
  });

  it.each(["api-key-header", "raw-authorization", "bearer"] as const)(
    "refuses to rotate generic %s credentials even with the original subject and a lookalike user route", async kind => {
      host = await setup();
      const { add, store, post } = host;
      const { spec, policy } = createApiTemplate("openapi-3.1", kind);
      const profile = {
        spec: { ...spec, paths: { "/user": { get: { operationId: "GetAuthorizedUser" } } } },
        policy: { ...policy, operations: [{ operationKey: "GET /user", effect: "read" as const }] }
      };
      const key = kind === "bearer" ? "accessToken" : "apiKey";
      const source = await add(profile, { [key]: "private-key", grantedScopes: [scope] });
      const path = "/" + source.connectionId;
      const request = { expectedGeneration: 1, expectedVersion: 1, credential: "replacement-key" };
      const legacy = { presentedSubject: providerSubject, presentedScopes: [scope],
        credential: { [key]: request.credential, grantedScopes: [scope] } };
      for (const response of [await post(path + "/reauthenticate", request), await post(path + "/reconnect", legacy)]) {
        expect(response.status).toBe(409);
        expect(await response.json()).toMatchObject({ error: "new_connection_required" });
      }
      expect((await post(path + "/reauthenticate", { ...request, providerSubject })).status).toBe(400);
      const oauth = await post(path + "/reconnect", { startOAuth: true, issuer: "https://untrusted.example" });
      expect(oauth.status).toBe(400);
      expect(await oauth.json()).toMatchObject({ error: "unsupported_auth_policy" });
      expect(oauth.headers.has("set-cookie")).toBe(false);
      expect(await store.getConnection(source.connectionId)).toEqual(source);
    });

  it("rotates a GitHub bearer only after both approved reads identify the same numeric account", async () => {
    host = await setup();
    const { spec, policy } = createApiTemplate("openapi-3.1", "bearer");
    const baseOrigin = "https://api.github.com";
    const source = await host.add({
      spec: { ...spec, servers: [{ url: baseOrigin }], paths: { "/user": { get: { operationId: "CurrentUser" } } } },
      policy: { ...policy, baseOrigin, basePath: "", operations: [{ operationKey: "GET /user", effect: "read" }] }
    }, { accessToken: "mock-gh", grantedScopes: [scope] });
    const rotate = (credential: string) => host.post("/" + source.connectionId + "/reauthenticate", {
      credential, expectedVersion: 1, expectedGeneration: 1
    });
    expect((await rotate("another-gh")).status).toBe(403);
    expect((await rotate("malformed-gh")).status).toBe(409);
    expect((await rotate("ambiguous-gh")).status).toBe(409);
    expect((await rotate("invalid-gh")).status).toBe(409);
    expect(await host.store.getConnection(source.connectionId)).toEqual(source);
    expect((await rotate("rotated-gh")).status).toBe(200);
    const current = (await host.store.getConnection(source.connectionId))!;
    expect(current).toMatchObject({ alias: source.alias, providerSubject, connectionGeneration: 2, credentialVersion: 2 });
    const plaintext = await new WebCryptoProvider().decryptSecretWithAad(
      current.encryptedCredentialJson!, "51".repeat(32), buildConnectionCredentialAad(current));
    expect(JSON.parse(plaintext)).toEqual({ accessToken: "rotated-gh", grantedScopes: [scope] });
  });

  it.each([accessToken, refreshToken, providerSubject])("refuses export or duplication of a private literal in a schema (%#)", async value => {
    host = await setup();
    const { spec, policy } = createApiTemplate("openapi-3.1", "bearer");
    const schema = { type: "string", enum: ["other", "prefix-" + value] };
    const get = { operationId: "listRecords", responses: { "200": { content: { "application/json": { schema } } } } };
    const source = await host.add({ spec: { ...spec, paths: { "/records": { get } } }, policy }, old);
    await expectReleaseRejected(host, source.connectionId, value);
  });

  it.each(["bearer", "api-key-header", "raw-authorization"] as const)(
    "checks the effective %s host binding even without a vault envelope", async kind => {
      const synthetic = "fixture-host-private-é";
      const raw = kind === "raw-authorization" ? synthetic : ` ${synthetic} `;
      const modes: boolean[] = [];
      host = await setup(baseStore => ({ get: async (name, options) => {
        if (name !== hostRef) return baseStore.get(name, options);
        modes.push(options?.raw === true);
        return options?.raw ? raw : raw.trim();
      } }));
      const template = createApiTemplate("openapi-3.1", kind);
      const clean = await host.add(template);
      for (const action of releaseActions) expect((await host.post(`/${clean.connectionId}/${action}`)).status).toBe(200);
      expect(modes.includes(false)).toBe(kind !== "raw-authorization");
      expect(modes.includes(true)).toBe(true);
      await host.store.deleteConnectionAtomic(clean.connectionId, clean.ownerPrincipal, Date.now());

      // Mix unreserved escapes, lower-case UTF-8 escapes and malformed percent text around a JSON property key.
      const disguised = "prefix%zz%66ixture-host-private-%c3%a9-suffix";
      const schema = { type: "object", properties: { [disguised]: { type: "boolean" } }, additionalProperties: false };
      const get = { operationId: "List records", responses: { "200": { content: { "application/json": { schema } } } } };
      const source = await host.add({ ...template, spec: { ...template.spec, paths: { "/records": { get } } } });
      expect(source.encryptedCredentialJson).toBeNull();
      await expectReleaseRejected(host, source.connectionId, disguised);
    });

  it("checks the duplicate summary and a shadowed host binding before disclosure", async () => {
    const synthetic = "GET /v1/records";
    host = await setup(baseStore => ({ get: (name, options) => name === hostRef
      ? Promise.resolve(synthetic) : baseStore.get(name, options) }));
    const source = await host.add(createApiTemplate("openapi-3.1", "raw-authorization"),
      { apiKey: "fixture-preferred-vault-key", grantedScopes: [scope] });
    expect(source.encryptedCredentialJson !== null).toBe(true);
    await expectReleaseRejected(host, source.connectionId, synthetic);
  });

  it("rejects a host-bound secret embedded in an operation ID that otherwise round-trips", async () => {
    const synthetic = "fixture-host-operation-key";
    host = await setup(store => ({ get: (name, options) => name === hostRef
      ? Promise.resolve(synthetic) : store.get(name, options) }));
    const { spec, policy } = createApiTemplate("openapi-3.1", "bearer");
    const get = { operationId: `List records (${synthetic})` };
    const source = await host.add({ spec: { ...spec, paths: { "/records": { get } } }, policy });
    await expectReleaseRejected(host, source.connectionId, synthetic);
  });

  it("rejects a release when credential state changes during the host read", async () => {
    let mutate: (() => void) | undefined;
    host = await setup(store => ({ get: async (name, options) => {
      if (name !== hostRef) return store.get(name, options);
      if (!options?.raw) mutate?.();
      return "fixture-host-freshness-key";
    } }));
    const source = await host.add(createApiTemplate("openapi-3.1", "bearer"));
    mutate = () => host.db.run("UPDATE service_connections SET credential_version = credential_version + 1 WHERE connection_id = ?",
      [source.connectionId]);
    await expectReleaseRejected(host, source.connectionId);
    mutate = undefined;
    for (const action of releaseActions) expect((await host.post(`/${source.connectionId}/${action}`)).status).toBe(200);
  });

  it.each(["missing host", "throwing host", "unreadable vault"] as const)(
    "fails closed for a %s source with a fixed error response", async scenario => {
      const marker = "synthetic-private-lookup-error";
      host = await setup(baseStore => ({ get: async (name, options) => {
        if (name !== hostRef) return baseStore.get(name, options);
        if (scenario === "throwing host") throw new Error(marker);
        return undefined;
      } }));
      const source = await host.add(createApiTemplate("openapi-3.1", "bearer"), scenario === "unreadable vault" ? old : undefined);
      if (scenario === "unreadable vault") host.db.run(
        "UPDATE service_connections SET encrypted_credential_json = ? WHERE connection_id = ?", [marker, source.connectionId]);
      await expectReleaseRejected(host, source.connectionId, marker);
    });

  it("requires the vault for a vault-only connection even if its reserved ref has a host binding", async () => {
    let reservedReads = 0;
    host = await setup(store => ({ get: async (name, options) => {
      if (name !== IMPORT_VAULT_SECRET_REF) return store.get(name, options);
      reservedReads++;
      return "fixture-reserved-binding-key";
    } }));
    const { spec, policy } = createApiTemplate("openapi-3.1", "bearer");
    const source = await host.add({ spec, policy: { ...policy,
      auth: { type: "bearer", schemeName: "ApiAuth", secretRef: IMPORT_VAULT_SECRET_REF } } }, old);
    host.db.run("UPDATE service_connections SET encrypted_credential_json = NULL WHERE connection_id = ?", [source.connectionId]);
    await expectReleaseRejected(host, source.connectionId);
    expect(reservedReads).toBe(0);
  });
});
