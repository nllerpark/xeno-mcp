/**
 * XENO / XENOMORPH — Compiler security audit regressions (GET side-effect upgrade, ReDoS screening,
 * IP/local DNS SSRF rejection, CRLF header injection defense, and strict response schema validation).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { afterEach, describe, expect, it } from "vitest";
import {
  CompiledApiServiceAdapter,
  compileOpenApiToIR,
  CompilerError,
  createCompiledEgressTransport,
  validateSafeRegexPattern
} from "../src/compiler/index.js";
import { compiledSchemaToZod } from "../src/compiler/schema.js";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { RecordSecretStore, RedactingLogger } from "../src/core/runtime.js";
import { applyOutboundCredentialHeader } from "../src/core/upstream-oauth2.js";
import { type RunningNodeHost, startNodeXenoHost } from "../src/hosts/node/server.js";

const statusPolicy = {
  serviceId: "strictapi",
  baseOrigin: "https://api.strict.example",
  auth: { type: "none" },
  operations: [{ operationKey: "getStatus", effect: "read" }]
} as const;

function compileStatusResponse(schema: object, schemas: Record<string, object> = {}, openapi = "3.1.0") {
  return compileOpenApiToIR({
    openapi,
    info: { title: "Strict Response API", version: "1.0" },
    servers: [{ url: `${statusPolicy.baseOrigin}/v1` }],
    components: { schemas },
    paths: { "/status": { get: { operationId: "getStatus", responses: {
      "200": { description: "Status payload", content: { "application/json": { schema } } }
    } } } }
  }, statusPolicy);
}

describe("Compiler Security Audit & Strict Response Validation", () => {
  const hosts: RunningNodeHost[] = [];

  afterEach(async () => {
    while (hosts.length > 0) {
      await hosts.pop()!.close();
    }
  });

  it("allows operators to upgrade side-effecting GET endpoints to effect='write' requiring explicitWriteApproval", () => {
    const spec = {
      openapi: "3.1.0",
      info: { title: "Legacy GET Trigger", version: "1.0" },
      servers: [{ url: "https://api.legacy-get.example/v1" }],
      paths: {
        "/trigger": {
          get: {
            operationId: "triggerJob",
            responses: { "200": { description: "triggered" } }
          }
        }
      }
    };

    // Upgrading GET to write without write approval is rejected (read-only default)
    expect(() =>
      compileOpenApiToIR(spec, {
        serviceId: "legacyget",
        baseOrigin: "https://api.legacy-get.example",
        auth: { type: "none" },
        operations: [{ operationKey: "triggerJob", effect: "write" }]
      })
    ).toThrowError(CompilerError);

    // With explicit allowWrite + explicitWriteApproval, GET compiles with write scope
    const ir = compileOpenApiToIR(spec, {
      serviceId: "legacyget",
      baseOrigin: "https://api.legacy-get.example",
      allowWrite: true,
      auth: { type: "none" },
      operations: [{ operationKey: "triggerJob", effect: "write", explicitWriteApproval: true }]
    });
    expect(ir.operations[0]?.effect).toBe("write");
    expect(ir.operations[0]?.requiredScope).toBe("legacyget:write");
    expect(ir.readScopes).toEqual([]);
    expect(ir.writeScopes).toEqual(["legacyget:write"]);
  });

  it("rejects catastrophic ReDoS regex patterns, raw IP/local DNS SSRF origins, and CRLF header injections", () => {
    // 1. ReDoS patterns rejected at compile time
    for (const badPattern of [
      "(a+)+$",
      "([a-z]+)*$",
      "(a|aa)+$",
      "(foo|bar){1,10}",
      "(a)\\1",
      "(?=abc)a+",
      "a++",
      "a{1,5000}",
      "a".repeat(200)
    ]) {
      expect(() => validateSafeRegexPattern(badPattern, "test")).toThrowError(CompilerError);
    }
    // Safe bounded regex passes
    expect(validateSafeRegexPattern("^[A-Za-z0-9_-]{1,32}$", "test")).toBe("^[A-Za-z0-9_-]{1,32}$");

    // 2. Raw IPv4/IPv6/decimal IP and .local/.localhost/.internal origins rejected at compile time
    const minimalSpec = (origin: string) => ({
      openapi: "3.1.0",
      info: { title: "SSRF", version: "1.0" },
      servers: [{ url: `${origin}/v1` }],
      paths: { "/ping": { get: { operationId: "ping", responses: { "200": { description: "ok" } } } } }
    });
    for (const badOrigin of [
      "https://127.0.0.1",
      "https://169.254.169.254",
      "https://[::1]",
      "https://metadata.internal",
      "https://api.localhost",
      "https://printer.local"
    ]) {
      expect(() =>
        compileOpenApiToIR(minimalSpec(badOrigin), {
          serviceId: "ssrf",
          baseOrigin: badOrigin,
          auth: { type: "none" },
          operations: [{ operationKey: "ping", effect: "read" }]
        })
      ).toThrowError(CompilerError);
    }

    // 3. CRLF / control-char header injection rejected in staticHeaders and outbound credentials
    expect(() =>
      compileOpenApiToIR(minimalSpec("https://api.safe.example"), {
        serviceId: "safe",
        baseOrigin: "https://api.safe.example",
        auth: { type: "none" },
        staticHeaders: { "X-Api-Version": "3\r\nX-Injected: evil" },
        operations: [{ operationKey: "ping", effect: "read" }]
      })
    ).toThrowError(CompilerError);

    expect(() =>
      applyOutboundCredentialHeader({}, { type: "bearer", token: "abc\r\nX-Injected: 1" })
    ).toThrow(/control-character|malformed/i);

    expect(() =>
      applyOutboundCredentialHeader(
        {},
        { type: "apiKeyHeader", headerName: "X-Key", apiKey: "secret\nEvil: 1" }
      )
    ).toThrow(/control-character|malformed/i);
  });

  it.each([
    ["const", { type: ["string", "null"], const: "ready" }],
    ["exclusiveMinimum", { type: ["integer", "null"], exclusiveMinimum: 10 }],
    ["exclusiveMaximum", { type: ["null", "number"], exclusiveMaximum: 10 }],
    ["multipleOf", { type: ["number", "null"], multipleOf: 2 }],
    ["enum", { type: ["boolean", "null"], enum: [true, null] }],
    ["minProperties", { type: ["object", "null"], properties: { id: { type: "integer" } }, minProperties: 1 }],
    ["propertyNames", { type: ["object", "null"], properties: { id: { type: "integer" } }, propertyNames: { minLength: 3 } }],
    ["format", { type: ["string", "null"], format: "date-time" }]
  ] as const)("rejects unsupported %s on nullable OpenAPI 3.1 responses", (keyword, schema) => {
    expect(() => compileStatusResponse(schema)).toThrowError(`unsupported keyword '${keyword}'`);
  });

  it("rejects silently dropped assertions around nullable response fields and local references", () => {
    const status = { type: ["string", "null"], minLength: 1 };
    expect(() => compileStatusResponse({ $ref: "#/components/schemas/Status", const: "ready" }, { Status: status }))
      .toThrowError("unsupported keyword 'const'");
    expect(() => compileStatusResponse({ $ref: "#/components/schemas/Status", ...status }, { Status: { type: "string" } }))
      .toThrowError("unsupported keyword 'type'");
    expect(() => compileStatusResponse({
      type: "object", properties: { status, id: { type: "integer", exclusiveMinimum: 10 } }
    })).toThrowError("unsupported keyword 'exclusiveMinimum'");
    expect(() => compileStatusResponse({
      type: ["object", "null"], properties: { status: { type: "string", enum: [""], minLength: 1 } }
    })).toThrowError("unsupported keyword 'enum'");
  });

  it("allows response annotations and enforces constraints on the non-null value through local references", () => {
    const status = { type: ["null", "string"], minLength: 1, maxLength: 5, pattern: "^[a-z]+$", examples: ["ready", null] };
    const ir = compileStatusResponse({ $ref: "#/components/schemas/Status", description: "Readiness" }, { Status: status });
    const validator = compiledSchemaToZod(ir.operations[0]!.responseSchema!);
    expect(validator.parse(null)).toBeNull();
    expect(validator.parse("ready")).toBe("ready");
    for (const value of ["", "longer", "R3ADY", 123, undefined]) {
      expect(validator.safeParse(value).success).toBe(false);
    }
    expect(() => compileStatusResponse(status, {}, "3.0.3")).toThrowError("unsupported OpenAPI 3.1 multi-type array");
    const ordinary = compileStatusResponse({ type: "string", format: "date-time" });
    expect(ordinary.operations[0]?.responseSchema).toMatchObject({ kind: "string" });
  });

  it("keeps nullable type arrays out of request schemas", () => {
    expect(() => compileOpenApiToIR({
      openapi: "3.1.0",
      info: { title: "Strict Response API", version: "1.0" },
      servers: [{ url: `${statusPolicy.baseOrigin}/v1` }],
      paths: { "/status": { get: {
        operationId: "getStatus",
        parameters: [{ name: "filter", in: "query", schema: { type: ["string", "null"] } }],
        responses: { "200": { description: "Status payload" } }
      } } }
    }, statusPolicy)).toThrowError("unsupported OpenAPI 3.1 multi-type array");
  });

  it("validates upstream JSON responses against compiled strict response schemas and rejects unexpected shapes", async () => {
    const ir = compileStatusResponse({
      type: ["object", "null"],
      additionalProperties: false,
      required: ["healthy", "version"],
      properties: {
        healthy: { type: "boolean" },
        version: { type: "integer", minimum: 1 }
      }
    });
    expect(ir.operations[0]?.responseSchema).not.toBeNull();

    let nextPayload: unknown = { healthy: true, version: 3 };
    const port = 24000 + Math.floor(Math.random() * 800);
    const origin = `http://127.0.0.1:${port}`;
    const crypto = new WebCryptoProvider();

    const host = await startNodeXenoHost({
      publicOrigin: origin,
      dbPath: ":memory:",
      host: "127.0.0.1",
      port,
      serviceAdapter: new CompiledApiServiceAdapter(ir),
      secrets: new RecordSecretStore({}),
      http: createCompiledEgressTransport(ir, {
        fetchImpl: async () =>
          new Response(JSON.stringify(nextPayload), {
            status: 200,
            headers: { "Content-Type": "application/json" }
          })
      }),
      logger: new RedactingLogger(() => {})
    });
    hosts.push(host);

    const now = Date.now();
    await host.store.bindOperatorOwner({
      service: "strictapi",
      accountId: "primary",
      displayName: "operator",
      resourceScopeId: "service/strictapi",
      nowMs: now,
      sessionIdHash: await crypto.sha256Hex("s"),
      sessionExpiresAtMs: now + 60_000
    });
    const code = crypto.randomToken("xeno_ac_", 24);
    const ch = await crypto.sha256Base64Url("v".repeat(50));
    await host.store.saveAuthorizationCode({
      codeHash: await crypto.sha256Hex(code),
      ownerPrincipal: "operator:strictapi:primary",
      zoteroUserId: "primary",
      libraryId: "service/strictapi",
      clientId: "c1",
      redirectUri: "https://client.example/cb",
      resource: `${origin}/mcp`,
      scopes: ["strictapi:read"],
      codeChallenge: ch,
      codeChallengeMethod: "S256",
      revocationGeneration: 1,
      createdAtMs: now,
      expiresAtMs: now + 120_000,
      spent: false
    });
    const token = crypto.randomToken("xeno_at_", 24);
    await host.store.consumeCodeAndMintTokens({
      codeHash: await crypto.sha256Hex(code),
      clientId: "c1",
      redirectUri: "https://client.example/cb",
      resource: `${origin}/mcp`,
      presentedChallenge: ch,
      nowMs: now,
      familyId: "f1",
      newAccessToken: { tokenHash: await crypto.sha256Hex(token), createdAtMs: now, expiresAtMs: now + 900_000 },
      newRefreshToken: { tokenHash: await crypto.sha256Hex("rt"), createdAtMs: now, expiresAtMs: now + 3_600_000 }
    });

    const client = new Client({ name: "strict-resp-client", version: "1.0.0" });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`${origin}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${token}` } }
      })
    );

    // Valid response succeeds
    const okRes = await client.callTool({ name: "strictapi_get_status", arguments: {} });
    expect(okRes.isError).toBeFalsy();

    // Unexpected extra field or wrong type in upstream response fails closed
    nextPayload = { healthy: true, version: 3, leakedInternalSecret: "oops" };
    const badRes = await client.callTool({ name: "strictapi_get_status", arguments: {} });
    expect(badRes.isError).toBe(true);
    expect((badRes.content as Array<{ text: string }>)[0]!.text).toContain(
      "upstream_response_schema_mismatch"
    );

    // Explicit JSON null is a valid response, while an empty body is missing JSON.
    nextPayload = null;
    const nullRes = await client.callTool({ name: "strictapi_get_status", arguments: {} });
    expect(nullRes.isError).toBeFalsy();
    expect(JSON.parse((nullRes.content as Array<{ text: string }>)[0]!.text).data).toBeNull();
    nextPayload = undefined;
    const emptyRes = await client.callTool({ name: "strictapi_get_status", arguments: {} });
    expect(emptyRes.isError).toBe(true);
    expect((emptyRes.content as Array<{ text: string }>)[0]!.text).toContain(
      "upstream_response_schema_mismatch"
    );

    await client.close();
  });
});
