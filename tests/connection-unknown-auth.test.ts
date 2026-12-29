import { describe, expect, it } from "vitest";
import {
  compileOpenApiToIR, createXenoApp, formatConnectionScopeGrant, NodeSqliteDriver,
  RecordSecretStore, RedactingLogger, SqlAtomicStateStore, WebCryptoProvider,
  type CompiledServiceIR, type HttpTransport, type ServiceConnectionRecord
} from "../src/index.js";

const ORIGIN = "https://unknown-auth.example";
const PROVIDER = "https://provider.example";
const NOW = 1_800_000_000_000;
const UNKNOWN_AUTH = "SYNTHETIC_UNSUPPORTED_AUTH_STRATEGY";
const SCOPE = "probe:read";

describe("stored connection authentication strategy", () => {
  it("marks approved GET/HEAD reads, keeps write-effect GET unmarked, and blocks unknown saved auth before dispatch", async () => {
    const driver = new NodeSqliteDriver(":memory:");
    try {
      const store = new SqlAtomicStateStore(driver);
      const crypto = new WebCryptoProvider();
      const requests: Array<{ url: string; method: string; hasAuthorization: boolean }> = [];
      let transportCreations = 0;
      const http: HttpTransport = { async send(request) {
        request.beforeDispatch?.();
        requests.push({ url: request.url, method: request.method,
          hasAuthorization: new Headers(request.headers).has("authorization") });
        return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ ok: true }) };
      } };
      const app = createXenoApp({
        hostName: "unknown-auth-regression", publicOrigin: ORIGIN, store, crypto,
        clock: { nowMs: () => NOW }, logger: new RedactingLogger(() => {}),
        secrets: new RecordSecretStore({ XENO_STORAGE_KEY: "55".repeat(32) }),
        http, connectionHttp(rules) {
          transportCreations++;
          expect(rules).toEqual([{ origin: PROVIDER, exactPaths: ["/ping"] }]);
          return http;
        }
      });
      const bound = await store.bindOperatorOwner({
        service: "probe", accountId: "synthetic", displayName: "Synthetic owner",
        resourceScopeId: "service/probe", nowMs: NOW,
        sessionIdHash: await crypto.sha256Hex("synthetic-owner-session"),
        sessionExpiresAtMs: NOW + 60_000
      });
      expect(bound.ok).toBe(true);
      const owner = (await store.getOwner())!;
      const ir = compileOpenApiToIR({
        openapi: "3.1.0", info: { title: "Synthetic public probe", version: "1" },
        servers: [{ url: PROVIDER }],
        paths: { "/ping": { get: { operationId: "Ping",
          responses: { "200": { description: "Synthetic response" } } },
          head: { operationId: "ProbeHeaders", responses: { "200": { description: "Synthetic headers" } } } } }
      }, {
        serviceId: "probe", baseOrigin: PROVIDER, auth: { type: "none" },
        operations: [{ operationKey: "Ping", effect: "read" }, { operationKey: "ProbeHeaders", effect: "read" }]
      });
      const connections: ServiceConnectionRecord[] = [];
      for (const [index, alias, auth] of [
        [1, "public_probe", { type: "none" }],
        [2, "future_probe", { type: UNKNOWN_AUTH }]
      ] as const) {
        // Model a future/corrupt persisted IR; normal compilation rejects unknown types.
        // No real credential or external request is involved.
        connections.push(await store.createConnection({
          connectionId: "conn_" + String(index).padStart(16, "0"),
          ownerPrincipal: owner.principal, alias, providerId: "probe",
          displayName: "Synthetic probe", providerSubject: "synthetic", authMode: "none",
          compiledIr: { ...ir, auth } as unknown as CompiledServiceIR,
          approvedScopes: [SCOPE], encryptedCredentialJson: null,
          credentialExpiresAtMs: null, nowMs: NOW
        }));
      }
      const readNamedWriteIr = compileOpenApiToIR({
        openapi: "3.1.0", info: { title: "Synthetic effectful GET", version: "1" },
        servers: [{ url: PROVIDER }],
        paths: { "/read-records": { get: { operationId: "ReadRecords",
          responses: { "200": { description: "Synthetic response" } } } } }
      }, {
        serviceId: "probe", baseOrigin: PROVIDER, auth: { type: "none" }, allowWrite: true,
        operations: [{ operationKey: "ReadRecords", effect: "write", explicitWriteApproval: true }]
      });
      const writeConn = await store.createConnection({
        connectionId: "conn_0000000000000003", ownerPrincipal: owner.principal,
        alias: "read_named_write", providerId: "probe", displayName: "Synthetic effectful GET",
        providerSubject: "synthetic", authMode: "none", compiledIr: readNamedWriteIr,
        approvedScopes: [...readNamedWriteIr.supportedScopes], encryptedCredentialJson: null,
        credentialExpiresAtMs: null, nowMs: NOW
      });
      connections.push(writeConn);

      async function mint(token: string, resource: string, scopes: string[]) {
        const codeHash = await crypto.sha256Hex("code-" + token);
        const challenge = await crypto.sha256Base64Url("v".repeat(48));
        await store.saveAuthorizationCode({
          codeHash, ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId, libraryId: owner.libraryId,
          clientId: "synthetic-client", redirectUri: "https://client.example/cb", resource, scopes,
          codeChallenge: challenge, codeChallengeMethod: "S256", revocationGeneration: owner.revocationGeneration,
          createdAtMs: NOW - 1000, expiresAtMs: NOW + 60_000, spent: false
        });
        const minted = await store.consumeCodeAndMintTokens({
          codeHash, clientId: "synthetic-client", redirectUri: "https://client.example/cb", resource,
          presentedChallenge: challenge, nowMs: NOW - 1, familyId: "family-" + token,
          newAccessToken: { tokenHash: await crypto.sha256Hex(token), createdAtMs: NOW - 1, expiresAtMs: NOW + 60_000 },
          newRefreshToken: { tokenHash: await crypto.sha256Hex("refresh-" + token), createdAtMs: NOW - 1, expiresAtMs: NOW + 120_000 }
        });
        expect(minted.ok).toBe(true);
      }
      const grants = (conn: ServiceConnectionRecord) => conn.approvedScopes.map(scope =>
        formatConnectionScopeGrant(conn.connectionId, conn.connectionGeneration, scope));
      async function call(resource: string, token: string, name: string) {
        const response = await app.fetch(new Request(resource, {
          method: "POST", headers: { authorization: "Bearer " + token,
            "content-type": "application/json", accept: "application/json, text/event-stream" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
            params: { name, arguments: {} } })
        }));
        expect(response.status).toBe(200);
        return await response.json() as { result: { isError?: boolean; content: Array<{ text: string }> } };
      }
      const publicConn = connections[0]!;
      const futureConn = connections[1]!;
      const unifiedResource = ORIGIN + "/mcp";
      const isolatedResource = ORIGIN + "/mcp/c/" + futureConn.connectionId;
      await mint("synthetic-unified-token", unifiedResource, connections.flatMap(grants));
      await mint("synthetic-isolated-token", isolatedResource, grants(futureConn));

      const listing = await app.fetch(new Request(unifiedResource, {
        method: "POST", headers: { authorization: "Bearer synthetic-unified-token",
          "content-type": "application/json", accept: "application/json, text/event-stream" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })
      }));
      expect(listing.status).toBe(200);
      const tools = (await listing.json() as { result: { tools: Array<{
        name: string; annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean }
      }> } }).result.tools;
      for (const read of ir.operations) {
        const tool = tools.find(tool => tool.name === publicConn.alias + "__" + read.toolName);
        expect(tool?.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
      }
      const writeTool = tools.find(tool => tool.name === writeConn.alias + "__" + readNamedWriteIr.operations[0]!.toolName);
      expect(writeTool).toBeDefined();
      expect(writeTool?.annotations?.readOnlyHint).not.toBe(true);
      expect(writeTool?.annotations?.destructiveHint).not.toBe(false);
      expect(requests).toHaveLength(0);
      expect(transportCreations).toBe(0);

      const getTool = ir.operations.find(op => op.operationId === "Ping")!.toolName;
      const supported = await call(unifiedResource, "synthetic-unified-token", publicConn.alias + "__" + getTool);
      expect(supported.result.isError).not.toBe(true);
      expect(JSON.parse(supported.result.content[0]!.text).data).toEqual({ ok: true });
      expect(requests).toEqual([{ url: PROVIDER + "/ping", method: "GET", hasAuthorization: false }]);
      const before = { dispatches: requests.length, transports: transportCreations };

      for (const [resource, token, name] of [
        [unifiedResource, "synthetic-unified-token", futureConn.alias + "__" + getTool],
        [isolatedResource, "synthetic-isolated-token", getTool]
      ]) {
        const rejected = await call(resource!, token!, name!);
        expect(rejected.result.isError).toBe(true);
        expect(JSON.parse(rejected.result.content[0]!.text)).toEqual({
          error: "unsupported_outbound_auth", message: "Unsupported outbound credential strategy"
        });
        expect(JSON.stringify(rejected)).not.toContain(UNKNOWN_AUTH);
        expect({ dispatches: requests.length, transports: transportCreations }).toEqual(before);
      }
    } finally { driver.close(); }
  });
});
