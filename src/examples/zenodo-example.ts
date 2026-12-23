/**
 * XENO / XENOMORPH — Fourth Reference Example: Zenodo REST API (Production Read-Only + Opt-In Sandbox).
 *
 * Built strictly from public Zenodo REST API documentation:
 *   - Production (`https://zenodo.org/api`): read-only default (`deposit:read` or bearer secret ref);
 *     publishing / DOI minting on production is STRICTLY FORBIDDEN fail-closed.
 *   - Sandbox (`https://sandbox.zenodo.org/api`): separate explicit opt-in integration target
 *     supporting draft JSON metadata creation/update (`deposit:write`) and explicit opt-in
 *     publication (`deposit:actions`, `sandboxOptIn: true`, `allowPublishDoi: true`, `noAutoReplay: true`).
 *   - Unsupported `multipart/form-data` binary file uploads are explicitly rejected fail-closed
 *     until verified (`createZenodoUnsupportedMultipartUploadSpec`).
 *   - Secret references ONLY; zero real credentials or external writes.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { compileOpenApiToIR } from "../compiler/compile.js";
import {
  CompilerError,
  type CompiledServiceIR,
  type CompilerPolicy
} from "../compiler/ir.js";
import { verifyZenodoPublishHelper } from "../verified/proved-helpers.js";

export const ZENODO_PROD_ORIGIN = "https://zenodo.org";
export const ZENODO_SANDBOX_ORIGIN = "https://sandbox.zenodo.org";
export const ZENODO_API_BASE_PATH = "/api";

export const ZENODO_PROD_AUTH_URL = "https://zenodo.org/oauth/authorize";
export const ZENODO_PROD_TOKEN_URL = "https://zenodo.org/oauth/token";

export const ZENODO_SANDBOX_AUTH_URL = "https://sandbox.zenodo.org/oauth/authorize";
export const ZENODO_SANDBOX_TOKEN_URL = "https://sandbox.zenodo.org/oauth/token";

export type ZenodoTarget = "production" | "sandbox";
export type ZenodoAuthMode = "oauth2" | "bearer";

/**
 * Declarative OpenAPI 3.1 specification for Zenodo's JSON REST subset.
 * Supports either OAuth 2.0 Authorization Code PKCE or personal access token Bearer auth.
 */
export function createZenodoOpenApiSpec(options?: {
  target?: ZenodoTarget;
  authMode?: ZenodoAuthMode;
}): Record<string, unknown> {
  const target: ZenodoTarget = options?.target ?? "production";
  const authMode: ZenodoAuthMode = options?.authMode ?? "oauth2";
  const origin = target === "sandbox" ? ZENODO_SANDBOX_ORIGIN : ZENODO_PROD_ORIGIN;
  const authUrl = target === "sandbox" ? ZENODO_SANDBOX_AUTH_URL : ZENODO_PROD_AUTH_URL;
  const tokenUrl = target === "sandbox" ? ZENODO_SANDBOX_TOKEN_URL : ZENODO_PROD_TOKEN_URL;

  const securitySchemes =
    authMode === "oauth2"
      ? {
          zenodoOAuth2: {
            type: "oauth2",
            flows: {
              authorizationCode: {
                authorizationUrl: authUrl,
                tokenUrl,
                scopes: {
                  "deposit:read": "Read Zenodo records and draft depositions",
                  "deposit:write": "Create and update Zenodo draft deposition metadata",
                  "deposit:actions": "Publish a Zenodo Sandbox deposition and mint a sandbox DOI"
                }
              }
            }
          }
        }
      : {
          zenodoBearer: {
            type: "http",
            scheme: "bearer"
          }
        };

  const secFor = (scopes: string[]) =>
    authMode === "oauth2" ? [{ zenodoOAuth2: scopes }] : [{ zenodoBearer: [] }];

  return {
    openapi: "3.1.0",
    info: {
      title:
        target === "sandbox"
          ? "Zenodo Sandbox REST API (Opt-In Least-Privilege JSON Subset)"
          : "Zenodo Production REST API (Read-Only Least-Privilege JSON Subset)",
      version: "1.0.0"
    },
    servers: [{ url: `${origin}${ZENODO_API_BASE_PATH}` }],
    components: {
      securitySchemes,
      schemas: {
        ZenodoCreator: {
          type: "object",
          additionalProperties: false,
          required: ["name"],
          properties: {
            name: { type: "string", minLength: 1, maxLength: 256 },
            affiliation: { type: "string", maxLength: 256 }
          }
        },
        ZenodoMetadata: {
          type: "object",
          additionalProperties: false,
          required: ["title", "upload_type"],
          properties: {
            title: { type: "string", minLength: 1, maxLength: 500 },
            upload_type: {
              type: "string",
              enum: ["publication", "dataset", "software", "poster", "presentation", "other"]
            },
            description: { type: "string", maxLength: 20000 },
            creators: {
              type: "array",
              maxItems: 50,
              items: { $ref: "#/components/schemas/ZenodoCreator" }
            }
          }
        },
        ZenodoRecord: {
          type: "object",
          additionalProperties: false,
          required: ["id", "title"],
          properties: {
            id: { type: "integer", minimum: 1 },
            doi: { type: "string", maxLength: 256 },
            title: { type: "string", maxLength: 500 },
            state: { type: "string", maxLength: 64 }
          }
        },
        ZenodoRecordSearchResult: {
          type: "object",
          additionalProperties: false,
          required: ["hits"],
          properties: {
            hits: {
              type: "object",
              additionalProperties: false,
              required: ["total", "hits"],
              properties: {
                total: { type: "integer", minimum: 0 },
                hits: {
                  type: "array",
                  maxItems: 100,
                  items: { $ref: "#/components/schemas/ZenodoRecord" }
                }
              }
            }
          }
        },
        ZenodoDeposition: {
          type: "object",
          additionalProperties: false,
          required: ["id", "state", "submitted"],
          properties: {
            id: { type: "integer", minimum: 1 },
            state: { type: "string", enum: ["unsubmitted", "inprogress", "done", "error"] },
            submitted: { type: "boolean" },
            doi: { type: "string", maxLength: 256 },
            title: { type: "string", maxLength: 500 }
          }
        },
        ZenodoDepositionList: {
          type: "array",
          maxItems: 100,
          items: { $ref: "#/components/schemas/ZenodoDeposition" }
        },
        ZenodoDepositionInput: {
          type: "object",
          additionalProperties: false,
          required: ["metadata"],
          properties: {
            metadata: { $ref: "#/components/schemas/ZenodoMetadata" }
          }
        }
      }
    },
    paths: {
      "/records": {
        get: {
          operationId: "searchRecords",
          summary: "Search published Zenodo records",
          security: secFor(["deposit:read"]),
          parameters: [
            { name: "q", in: "query", required: false, schema: { type: "string", maxLength: 500 } },
            {
              name: "size",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1, maximum: 100 }
            },
            {
              name: "page",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1, maximum: 1000 }
            }
          ],
          responses: {
            "200": {
              description: "Search results",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ZenodoRecordSearchResult" }
                }
              }
            }
          }
        }
      },
      "/records/{recordId}": {
        get: {
          operationId: "getRecord",
          summary: "Fetch a single published Zenodo record by numeric ID",
          security: secFor(["deposit:read"]),
          parameters: [
            {
              name: "recordId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 32, pattern: "^[0-9]+$" }
            }
          ],
          responses: {
            "200": {
              description: "Record",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ZenodoRecord" }
                }
              }
            }
          }
        }
      },
      "/deposit/depositions": {
        get: {
          operationId: "listDepositions",
          summary: "List depositions owned by the authenticated Zenodo user",
          security: secFor(["deposit:read"]),
          parameters: [
            {
              name: "size",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1, maximum: 100 }
            }
          ],
          responses: {
            "200": {
              description: "Depositions",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ZenodoDepositionList" }
                }
              }
            }
          }
        },
        post: {
          operationId: "createDeposition",
          summary: "Create a new unsubmitted Zenodo draft deposition (JSON metadata only)",
          security: secFor(["deposit:write"]),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ZenodoDepositionInput" }
              }
            }
          },
          responses: {
            "201": {
              description: "Created draft deposition",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ZenodoDeposition" }
                }
              }
            }
          }
        }
      },
      "/deposit/depositions/{depositionId}": {
        get: {
          operationId: "getDeposition",
          summary: "Retrieve a single Zenodo deposition by ID",
          security: secFor(["deposit:read"]),
          parameters: [
            {
              name: "depositionId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 32, pattern: "^[0-9]+$" }
            }
          ],
          responses: {
            "200": {
              description: "Deposition",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ZenodoDeposition" }
                }
              }
            }
          }
        },
        put: {
          operationId: "updateDeposition",
          summary: "Update JSON metadata of an unsubmitted Zenodo draft deposition",
          security: secFor(["deposit:write"]),
          parameters: [
            {
              name: "depositionId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 32, pattern: "^[0-9]+$" }
            }
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ZenodoDepositionInput" }
              }
            }
          },
          responses: {
            "200": {
              description: "Updated draft deposition",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ZenodoDeposition" }
                }
              }
            }
          }
        }
      },
      "/deposit/depositions/{depositionId}/actions/publish": {
        post: {
          operationId: "publishDeposition",
          summary:
            "Publish a Zenodo Sandbox draft deposition and mint a sandbox DOI (FORBIDDEN on production)",
          security: secFor(["deposit:actions"]),
          parameters: [
            {
              name: "depositionId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 32, pattern: "^[0-9]+$" }
            }
          ],
          responses: {
            "202": {
              description: "Published deposition with minted sandbox DOI",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ZenodoDeposition" }
                }
              }
            }
          }
        }
      }
    }
  };
}

/**
 * Spec demonstrating unsupported Zenodo `multipart/form-data` binary file upload.
 * Must be rejected fail-closed by `compileOpenApiToIR` until verified multipart support exists.
 */
export function createZenodoUnsupportedMultipartUploadSpec(
  target: ZenodoTarget = "sandbox",
  authMode: ZenodoAuthMode = "oauth2"
): Record<string, unknown> {
  const base = createZenodoOpenApiSpec({ target, authMode });
  const paths = base.paths as Record<string, Record<string, unknown>>;
  paths["/deposit/depositions/{depositionId}/files"] = {
    post: {
      operationId: "uploadDepositionFile",
      summary: "Upload a binary file to a Zenodo deposition using multipart/form-data (UNSUPPORTED)",
      security: authMode === "oauth2" ? [{ zenodoOAuth2: ["deposit:write"] }] : [{ zenodoBearer: [] }],
      parameters: [
        {
          name: "depositionId",
          in: "path",
          required: true,
          schema: { type: "string", minLength: 1, maxLength: 32, pattern: "^[0-9]+$" }
        }
      ],
      requestBody: {
        required: true,
        content: {
          "multipart/form-data": {
            schema: {
              type: "object",
              additionalProperties: false,
              required: ["name"],
              properties: {
                name: { type: "string", minLength: 1, maxLength: 256 }
              }
            }
          }
        }
      },
      responses: {
        "201": { description: "Uploaded file" }
      }
    }
  };
  return base;
}

/**
 * Default read-only production Zenodo policy (`https://zenodo.org/api`, zero writes, NEVER publishes/mints DOI).
 */
export function createZenodoProductionReadPolicy(options?: {
  authMode?: ZenodoAuthMode;
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  tokenSecretRef?: string;
}): CompilerPolicy {
  const authMode: ZenodoAuthMode = options?.authMode ?? "oauth2";
  return {
    serviceId: "zenodo",
    baseOrigin: ZENODO_PROD_ORIGIN,
    basePath: ZENODO_API_BASE_PATH,
    allowWrite: false,
    respectBackoffHeaders: true,
    auth:
      authMode === "oauth2"
        ? {
            type: "oauth2AuthorizationCode",
            schemeName: "zenodoOAuth2",
            issuer: ZENODO_PROD_ORIGIN,
            authorizationUrl: ZENODO_PROD_AUTH_URL,
            tokenUrl: ZENODO_PROD_TOKEN_URL,
            clientIdSecretRef: options?.clientIdSecretRef ?? "ZENODO_CLIENT_ID",
            ...(options?.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
            allowedScopes: ["deposit:read"],
            requireIssParam: false
          }
        : {
            type: "bearer",
            schemeName: "zenodoBearer",
            secretRef: options?.tokenSecretRef ?? "ZENODO_ACCESS_TOKEN"
          },
    operations: [
      { operationKey: "searchRecords", effect: "read" },
      { operationKey: "getRecord", effect: "read" },
      { operationKey: "listDepositions", effect: "read" },
      { operationKey: "getDeposition", effect: "read" }
    ]
  };
}

/**
 * Opt-in Zenodo Sandbox draft-only write policy (`https://sandbox.zenodo.org/api`).
 * Permits draft creation/update (`deposit:write`), but NEVER permits DOI publication (`deposit:actions`).
 */
export function createZenodoSandboxDraftPolicy(options: {
  sandboxOptIn: true;
  authMode?: ZenodoAuthMode;
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  tokenSecretRef?: string;
}): CompilerPolicy {
  if (options.sandboxOptIn !== true) {
    throw new CompilerError(
      "sandbox_opt_in_required",
      "Zenodo Sandbox requires explicit sandboxOptIn: true"
    );
  }
  const authMode: ZenodoAuthMode = options.authMode ?? "oauth2";
  return {
    serviceId: "zenodo-sandbox",
    baseOrigin: ZENODO_SANDBOX_ORIGIN,
    basePath: ZENODO_API_BASE_PATH,
    allowWrite: true,
    respectBackoffHeaders: true,
    auth:
      authMode === "oauth2"
        ? {
            type: "oauth2AuthorizationCode",
            schemeName: "zenodoOAuth2",
            issuer: ZENODO_SANDBOX_ORIGIN,
            authorizationUrl: ZENODO_SANDBOX_AUTH_URL,
            tokenUrl: ZENODO_SANDBOX_TOKEN_URL,
            clientIdSecretRef: options.clientIdSecretRef ?? "ZENODO_SANDBOX_CLIENT_ID",
            ...(options.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
            allowedScopes: ["deposit:read", "deposit:write"],
            requireIssParam: false
          }
        : {
            type: "bearer",
            schemeName: "zenodoBearer",
            secretRef: options.tokenSecretRef ?? "ZENODO_SANDBOX_ACCESS_TOKEN"
          },
    operations: [
      { operationKey: "searchRecords", effect: "read" },
      { operationKey: "getRecord", effect: "read" },
      { operationKey: "listDepositions", effect: "read" },
      { operationKey: "getDeposition", effect: "read" },
      { operationKey: "createDeposition", effect: "write", explicitWriteApproval: true },
      { operationKey: "updateDeposition", effect: "write", explicitWriteApproval: true }
    ]
  };
}

/**
 * Opt-in Zenodo Sandbox publication policy (`https://sandbox.zenodo.org/api` ONLY).
 * Requires BOTH `sandboxOptIn: true` AND `allowPublishDoi: true`, verified via the Lean-proved
 * emitted helper `verifyZenodoPublishHelper`. NEVER targets production `https://zenodo.org`.
 */
export function createZenodoSandboxPublishPolicy(options: {
  sandboxOptIn: boolean;
  allowPublishDoi: boolean;
  authMode?: ZenodoAuthMode;
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  tokenSecretRef?: string;
}): CompilerPolicy {
  const authMode: ZenodoAuthMode = options.authMode ?? "oauth2";
  const gate = verifyZenodoPublishHelper({
    isSandboxOrigin: true,
    sandboxOptIn: options.sandboxOptIn === true,
    allowPublishDoi: options.allowPublishDoi === true,
    explicitWriteApproval: true,
    noAutoReplay: true,
    hasDepositActionsScope: true,
    downstreamWriteAuthorized: true
  });
  if (!gate.accept) {
    throw new CompilerError(
      gate.reason,
      `Zenodo Sandbox publication policy rejected by proved helper (${gate.reason})`
    );
  }
  return {
    serviceId: "zenodo-sandbox",
    baseOrigin: ZENODO_SANDBOX_ORIGIN,
    basePath: ZENODO_API_BASE_PATH,
    allowWrite: true,
    respectBackoffHeaders: true,
    auth:
      authMode === "oauth2"
        ? {
            type: "oauth2AuthorizationCode",
            schemeName: "zenodoOAuth2",
            issuer: ZENODO_SANDBOX_ORIGIN,
            authorizationUrl: ZENODO_SANDBOX_AUTH_URL,
            tokenUrl: ZENODO_SANDBOX_TOKEN_URL,
            clientIdSecretRef: options.clientIdSecretRef ?? "ZENODO_SANDBOX_CLIENT_ID",
            ...(options.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
            allowedScopes: ["deposit:read", "deposit:write", "deposit:actions"],
            requireIssParam: false
          }
        : {
            type: "bearer",
            schemeName: "zenodoBearer",
            secretRef: options.tokenSecretRef ?? "ZENODO_SANDBOX_ACCESS_TOKEN"
          },
    operations: [
      { operationKey: "searchRecords", effect: "read" },
      { operationKey: "getRecord", effect: "read" },
      { operationKey: "listDepositions", effect: "read" },
      { operationKey: "getDeposition", effect: "read" },
      { operationKey: "createDeposition", effect: "write", explicitWriteApproval: true },
      { operationKey: "updateDeposition", effect: "write", explicitWriteApproval: true },
      { operationKey: "publishDeposition", effect: "write", explicitWriteApproval: true }
    ]
  };
}

/**
 * Compile a Zenodo OpenAPI spec + policy while enforcing the Lean-proved `verifyZenodoPublishHelper`
 * safety invariant: `publishDeposition` (DOI minting) is ALWAYS rejected on production `https://zenodo.org`,
 * and requires explicit `sandboxOptIn: true` + `allowPublishDoi: true` on `https://sandbox.zenodo.org`.
 */
export function compileZenodoToIR(
  specInput: string | Record<string, unknown>,
  policy: CompilerPolicy,
  options?: { sandboxOptIn?: boolean; allowPublishDoi?: boolean }
): CompiledServiceIR {
  const publishOp = policy.operations.find(
    (o) => o.operationKey === "publishDeposition" || o.operationKey.includes("/actions/publish")
  );
  if (publishOp !== undefined) {
    const hasActionsScope =
      policy.auth.type !== "oauth2AuthorizationCode" ||
      policy.auth.allowedScopes.includes("deposit:actions");
    const gate = verifyZenodoPublishHelper({
      isSandboxOrigin: policy.baseOrigin === ZENODO_SANDBOX_ORIGIN,
      sandboxOptIn: options?.sandboxOptIn === true,
      allowPublishDoi: options?.allowPublishDoi === true,
      explicitWriteApproval:
        policy.allowWrite === true &&
        publishOp.effect === "write" &&
        publishOp.explicitWriteApproval === true,
      noAutoReplay: true,
      hasDepositActionsScope: hasActionsScope,
      downstreamWriteAuthorized: true
    });
    if (!gate.accept) {
      throw new CompilerError(
        gate.reason,
        `Zenodo publication rejected by proved helper gate (${gate.reason})`
      );
    }
  }
  return compileOpenApiToIR(specInput, policy);
}

/**
 * OpenAPI 3.1 spec adding Zenodo's official Files/Bucket PUT upload endpoint
 * (`PUT /api/files/{bucketId}/{filename}`, `application/octet-stream`) for Sandbox opt-in use.
 * Raw `multipart/form-data` uploads continue to fail closed.
 */
export function createZenodoSandboxBucketUploadSpec(
  authMode: ZenodoAuthMode = "oauth2"
): Record<string, unknown> {
  const base = createZenodoOpenApiSpec({ target: "sandbox", authMode });
  const paths = base.paths as Record<string, Record<string, unknown>>;
  const schemas = (base.components as Record<string, Record<string, unknown>>).schemas!;
  schemas.ZenodoBucketFile = {
    type: "object",
    additionalProperties: false,
    required: ["key", "size"],
    properties: {
      key: { type: "string", minLength: 1, maxLength: 128 },
      size: { type: "integer", minimum: 1 },
      checksum: { type: "string", maxLength: 128 }
    }
  };
  paths["/files/{bucketId}/{filename}"] = {
    put: {
      operationId: "uploadBucketFile",
      summary: "Upload a bounded file to a Zenodo Sandbox draft bucket via PUT (application/octet-stream)",
      security: authMode === "oauth2" ? [{ zenodoOAuth2: ["deposit:write"] }] : [{ zenodoBearer: [] }],
      parameters: [
        {
          name: "bucketId",
          in: "path",
          required: true,
          schema: { type: "string", minLength: 8, maxLength: 64, pattern: "^[0-9a-fA-F-]+$" }
        },
        {
          name: "filename",
          in: "path",
          required: true,
          schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$" }
        }
      ],
      requestBody: {
        required: true,
        content: {
          "application/octet-stream": {
            schema: { type: "string", maxLength: 65536 }
          }
        }
      },
      responses: {
        "200": {
          description: "Uploaded file metadata",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/ZenodoBucketFile" }
            }
          }
        }
      }
    }
  };
  return base;
}

/**
 * Explicit opt-in Zenodo Sandbox bucket upload policy (`https://sandbox.zenodo.org` ONLY).
 * Requires `sandboxOptIn: true` and `deposit:write`; strictly forbidden on production `https://zenodo.org`.
 */
export function createZenodoSandboxBucketUploadPolicy(options: {
  sandboxOptIn: true;
  authMode?: ZenodoAuthMode;
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  tokenSecretRef?: string;
}): CompilerPolicy {
  const base = createZenodoSandboxDraftPolicy(options);
  return {
    ...base,
    operations: [
      ...base.operations,
      {
        operationKey: "uploadBucketFile",
        effect: "write",
        explicitWriteApproval: true,
        trustedExtension: {
          kind: "zenodo_sandbox_bucket_upload",
          contentType: "application/octet-stream",
          maxBytes: 65536,
          sandboxOptIn: true,
          unknownOutcomeOnTimeout: true
        }
      }
    ]
  };
}

/**
 * Explicit opt-in Zenodo Sandbox bounded streaming large upload policy (`https://sandbox.zenodo.org` ONLY).
 * Supports multi-chunk streaming assembly (1..16 chunks, up to 512 KiB total), `deposit:write`, `noAutoReplay: true`.
 */
export function createZenodoSandboxStreamingUploadPolicy(options: {
  sandboxOptIn: true;
  authMode?: ZenodoAuthMode;
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  tokenSecretRef?: string;
}): CompilerPolicy {
  const base = createZenodoSandboxDraftPolicy(options);
  return {
    ...base,
    operations: [
      ...base.operations,
      {
        operationKey: "uploadBucketFile",
        effect: "write",
        explicitWriteApproval: true,
        toolName: "zenodo_sandbox_stream_upload_file",
        trustedExtension: {
          kind: "zenodo_sandbox_streaming_upload",
          contentType: "application/octet-stream",
          maxChunks: 16,
          maxChunkBytes: 65536,
          maxTotalBytes: 524288,
          sandboxOptIn: true,
          unknownOutcomeOnTimeout: true
        }
      }
    ]
  };
}

/**
 * Phase 11 explicit opt-in Zenodo Sandbox persistent multi-call staged streaming upload policy
 * (`https://sandbox.zenodo.org` ONLY). Stages up to 64 chunks (<= 128 KiB each, <= 4 MiB total)
 * across MCP calls in persistent SQLite, then streams once as Web ReadableStream<Uint8Array> on finalize.
 * Local staging is multi-call; remote PUT is atomic single-attempt (remoteResumable: false, no auto-replay).
 */
export function createZenodoSandboxStagedStreamPolicy(options: {
  sandboxOptIn: true;
  authMode?: ZenodoAuthMode;
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  tokenSecretRef?: string;
}): CompilerPolicy {
  const base = createZenodoSandboxDraftPolicy(options);
  return {
    ...base,
    operations: [
      ...base.operations,
      {
        operationKey: "uploadBucketFile",
        effect: "write",
        explicitWriteApproval: true,
        toolName: "zenodo_sandbox_staged_upload",
        trustedExtension: {
          kind: "zenodo_sandbox_staged_stream_upload",
          contentType: "application/octet-stream",
          maxChunks: 64,
          maxTotalBytes: 4194304,
          sandboxOptIn: true,
          unknownOutcomeOnTimeout: true
        }
      }
    ]
  };
}
