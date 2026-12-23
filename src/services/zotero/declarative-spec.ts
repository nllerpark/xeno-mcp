/**
 * XENO / XENOMORPH — Declarative OpenAPI 3.1 specification for Zotero Web API v3.
 *
 * Explicitly demonstrates the boundary between:
 *   - Read operations (`searchItems`, `listCollections`, `getItem`): compile cleanly through
 *     the generic XENOMORPH compiler with `Zotero-API-Version: 3`, `Zotero-API-Key` header,
 *     strict bounded response schemas, and `respectBackoffHeaders: true`.
 *   - Write operations (`createItem`, `updateItem`, `createNote`, `updateNote`): accurately
 *     declare Zotero's per-request `If-Unmodified-Since-Version` (optimistic concurrency) and
 *     `Zotero-Write-Token` (idempotency) headers plus array POST payloads, so the generic
 *     compiler EXPLICITLY REJECTS them fail-closed rather than silently weakening concurrency
 *     or write-token semantics. Dedicated `ZoteroServiceAdapter` remains required for Zotero writes.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { CompilerPolicy } from "../../compiler/ir.js";
import { XenoError } from "../../core/types.js";

const ZOTERO_USER_ID_RE = /^[0-9]{1,20}$/;

export function createZoteroDeclarativeOpenApiSpec(boundUserId: string): Record<string, unknown> {
  if (!ZOTERO_USER_ID_RE.test(boundUserId)) {
    throw new XenoError("invalid_zotero_user", "boundUserId must be a numeric Zotero userID", 400);
  }

  return {
    openapi: "3.1.0",
    info: {
      title: "Zotero Web API v3 (Declarative Bound-User Subset)",
      version: "3.0.0"
    },
    servers: [
      {
        url: `https://api.zotero.org/users/${boundUserId}`
      }
    ],
    components: {
      securitySchemes: {
        zoteroApiKey: {
          type: "apiKey",
          in: "header",
          name: "Zotero-API-Key"
        }
      },
      schemas: {
        ZoteroItemData: {
          type: "object",
          additionalProperties: false,
          required: ["key", "version", "itemType"],
          properties: {
            key: { type: "string", pattern: "^[A-Za-z0-9]{4,32}$" },
            version: { type: "integer", minimum: 0 },
            itemType: { type: "string", minLength: 1, maxLength: 64 },
            title: { type: "string", maxLength: 2000 },
            abstractNote: { type: "string", maxLength: 20000 },
            note: { type: "string", maxLength: 50000 },
            date: { type: "string", maxLength: 128 },
            url: { type: "string", maxLength: 2048 },
            extra: { type: "string", maxLength: 10000 }
          }
        },
        ZoteroItemEnvelope: {
          type: "object",
          additionalProperties: false,
          required: ["key", "version", "data"],
          properties: {
            key: { type: "string", pattern: "^[A-Za-z0-9]{4,32}$" },
            version: { type: "integer", minimum: 0 },
            data: { $ref: "#/components/schemas/ZoteroItemData" }
          }
        },
        ZoteroCollectionData: {
          type: "object",
          additionalProperties: false,
          required: ["name"],
          properties: {
            name: { type: "string", minLength: 1, maxLength: 500 },
            parentCollection: { type: "string", maxLength: 64 }
          }
        },
        ZoteroCollectionEnvelope: {
          type: "object",
          additionalProperties: false,
          required: ["key", "version", "data"],
          properties: {
            key: { type: "string", pattern: "^[A-Za-z0-9]{4,32}$" },
            version: { type: "integer", minimum: 0 },
            data: { $ref: "#/components/schemas/ZoteroCollectionData" }
          }
        },
        ZoteroCreateItemPayload: {
          type: "object",
          additionalProperties: false,
          required: ["itemType", "title"],
          properties: {
            itemType: { type: "string", minLength: 1, maxLength: 64 },
            title: { type: "string", minLength: 1, maxLength: 2000 }
          }
        }
      }
    },
    paths: {
      "/items": {
        get: {
          operationId: "searchItems",
          summary: "Search items in the bound Zotero user library",
          security: [{ zoteroApiKey: [] }],
          parameters: [
            { name: "q", in: "query", required: false, schema: { type: "string", maxLength: 500 } },
            {
              name: "qmode",
              in: "query",
              required: false,
              schema: { type: "string", enum: ["titleCreatorYear", "everything"] }
            },
            { name: "itemType", in: "query", required: false, schema: { type: "string", maxLength: 64 } },
            { name: "tag", in: "query", required: false, schema: { type: "string", maxLength: 256 } },
            { name: "limit", in: "query", required: false, schema: { type: "integer", minimum: 1, maximum: 100 } },
            { name: "start", in: "query", required: false, schema: { type: "integer", minimum: 0, maximum: 10000 } }
          ],
          responses: {
            "200": {
              description: "Zotero items array",
              content: {
                "application/json": {
                  schema: {
                    type: "array",
                    maxItems: 100,
                    items: { $ref: "#/components/schemas/ZoteroItemEnvelope" }
                  }
                }
              }
            }
          }
        },
        // Accurately models Zotero's batch-array POST + Zotero-Write-Token header:
        // generic compiler explicitly rejects this rather than dropping write-token semantics.
        post: {
          operationId: "createItem",
          summary: "Create Zotero item (requires Zotero-Write-Token and batch-array payload)",
          security: [{ zoteroApiKey: [] }],
          parameters: [
            {
              name: "Zotero-Write-Token",
              in: "header",
              required: true,
              schema: { type: "string", pattern: "^[0-9a-f]{32}$" }
            }
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "array",
                  minItems: 1,
                  maxItems: 1,
                  items: { $ref: "#/components/schemas/ZoteroCreateItemPayload" }
                }
              }
            }
          },
          responses: { "200": { description: "Zotero multi-write response" } }
        }
      },
      "/collections": {
        get: {
          operationId: "listCollections",
          summary: "List collections in the bound Zotero user library",
          security: [{ zoteroApiKey: [] }],
          parameters: [
            { name: "limit", in: "query", required: false, schema: { type: "integer", minimum: 1, maximum: 100 } },
            { name: "start", in: "query", required: false, schema: { type: "integer", minimum: 0, maximum: 10000 } }
          ],
          responses: {
            "200": {
              description: "Zotero collections array",
              content: {
                "application/json": {
                  schema: {
                    type: "array",
                    maxItems: 100,
                    items: { $ref: "#/components/schemas/ZoteroCollectionEnvelope" }
                  }
                }
              }
            }
          }
        }
      },
      "/items/{itemKey}": {
        get: {
          operationId: "getItem",
          summary: "Get a single Zotero item by key",
          security: [{ zoteroApiKey: [] }],
          parameters: [
            {
              name: "itemKey",
              in: "path",
              required: true,
              schema: { type: "string", pattern: "^[A-Za-z0-9]{4,32}$" }
            }
          ],
          responses: {
            "200": {
              description: "Single Zotero item envelope",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ZoteroItemEnvelope" }
                }
              }
            }
          }
        },
        // Accurately models Zotero's optimistic concurrency header (If-Unmodified-Since-Version):
        // generic compiler explicitly rejects this rather than silently weakening version checks.
        patch: {
          operationId: "updateItem",
          summary: "Update Zotero item (requires If-Unmodified-Since-Version optimistic concurrency)",
          security: [{ zoteroApiKey: [] }],
          parameters: [
            {
              name: "itemKey",
              in: "path",
              required: true,
              schema: { type: "string", pattern: "^[A-Za-z0-9]{4,32}$" }
            },
            {
              name: "If-Unmodified-Since-Version",
              in: "header",
              required: true,
              schema: { type: "integer", minimum: 0 }
            }
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: { title: { type: "string", minLength: 1, maxLength: 2000 } }
                }
              }
            }
          },
          responses: { "204": { description: "Updated" } }
        }
      }
    }
  };
}

/**
 * Operator policy for compiling Zotero's declaratively supported read-only subset.
 * Preserves Zotero-API-Version: 3, Zotero-API-Key header secret-ref, exact bound user path,
 * strict response schema validation, and Backoff/Retry-After cooldown enforcement.
 */
export function createZoteroDeclarativeReadPolicy(
  boundUserId: string,
  secretRef = "ZOTERO_API_KEY"
): CompilerPolicy {
  if (!ZOTERO_USER_ID_RE.test(boundUserId)) {
    throw new XenoError("invalid_zotero_user", "boundUserId must be a numeric Zotero userID", 400);
  }
  return {
    serviceId: "zotero",
    baseOrigin: "https://api.zotero.org",
    basePath: `/users/${boundUserId}`,
    auth: {
      type: "apiKeyHeader",
      schemeName: "zoteroApiKey",
      headerName: "Zotero-API-Key",
      secretRef
    },
    staticHeaders: {
      "Zotero-API-Version": "3"
    },
    respectBackoffHeaders: true,
    allowWrite: false,
    operations: [
      { operationKey: "searchItems", effect: "read", toolName: "zotero_search_items", requiredScope: "zotero:read" },
      { operationKey: "listCollections", effect: "read", toolName: "zotero_list_collections", requiredScope: "zotero:read" },
      { operationKey: "getItem", effect: "read", toolName: "zotero_get_item", requiredScope: "zotero:read" }
    ]
  };
}

/**
 * Operator policy for compiling ALL SEVEN Zotero tools declaratively using explicit
 * closed-enum typed trusted write extensions (NO arbitrary code execution).
 * Preserves Zotero-Write-Token idempotency, If-Unmodified-Since-Version optimistic concurrency,
 * required tags/collections/relations defaults, 409/412 distinction, Backoff cooldowns,
 * unknown-outcome reporting on write timeout, and zero automatic replay.
 */
export function createZoteroDeclarativeFullPolicy(
  boundUserId: string,
  secretRef = "ZOTERO_API_KEY"
): CompilerPolicy {
  const base = createZoteroDeclarativeReadPolicy(boundUserId, secretRef);
  return {
    ...base,
    allowWrite: true,
    operations: [
      ...base.operations,
      {
        operationKey: "createItem",
        effect: "write",
        explicitWriteApproval: true,
        toolName: "zotero_create_item",
        requiredScope: "zotero:write",
        trustedExtension: {
          kind: "zotero_batch_create_item",
          writeTokenHeader: "Zotero-Write-Token",
          unknownOutcomeOnTimeout: true
        }
      },
      {
        operationKey: "updateItem",
        effect: "write",
        explicitWriteApproval: true,
        toolName: "zotero_update_item",
        requiredScope: "zotero:write",
        trustedExtension: {
          kind: "zotero_versioned_update_item",
          preconditionHeader: "If-Unmodified-Since-Version",
          unknownOutcomeOnTimeout: true
        }
      },
      {
        operationKey: "createItem",
        effect: "write",
        explicitWriteApproval: true,
        toolName: "zotero_create_note",
        requiredScope: "zotero:write",
        trustedExtension: {
          kind: "zotero_batch_create_note",
          writeTokenHeader: "Zotero-Write-Token",
          unknownOutcomeOnTimeout: true
        }
      },
      {
        operationKey: "updateItem",
        effect: "write",
        explicitWriteApproval: true,
        toolName: "zotero_update_note",
        requiredScope: "zotero:write",
        trustedExtension: {
          kind: "zotero_versioned_update_note",
          preconditionHeader: "If-Unmodified-Since-Version",
          unknownOutcomeOnTimeout: true
        }
      }
    ]
  };
}
