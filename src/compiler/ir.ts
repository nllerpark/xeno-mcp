/**
 * XENO / XENOMORPH — Provider-neutral API-to-MCP Compiler Typed IR and Policy contracts.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { BatchEffect } from "./batch-effect.js";
import type { EgressRule } from "../core/runtime.js";
import { XenoError } from "../core/types.js";

export type SupportedHttpMethod = "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE";
export type OperationEffect = "read" | "write";

/**
 * Closed, statically audited union of typed provider write extensions.
 * Permits provider-specific preconditions, server-generated idempotency tokens, and
 * structured payload/response mappings WITHOUT arbitrary code/template execution.
 */
export type TrustedOperationExtension =
  | {
      readonly kind: "zotero_batch_create_item";
      readonly writeTokenHeader: "Zotero-Write-Token";
      readonly unknownOutcomeOnTimeout: true;
    }
  | {
      readonly kind: "zotero_batch_create_note";
      readonly writeTokenHeader: "Zotero-Write-Token";
      readonly unknownOutcomeOnTimeout: true;
    }
  | {
      readonly kind: "zotero_versioned_update_item";
      readonly preconditionHeader: "If-Unmodified-Since-Version";
      readonly unknownOutcomeOnTimeout: true;
    }
  | {
      readonly kind: "zotero_versioned_update_note";
      readonly preconditionHeader: "If-Unmodified-Since-Version";
      readonly unknownOutcomeOnTimeout: true;
    }
  | {
      readonly kind: "onenote_bounded_html_page";
      readonly contentType: "text/html; charset=utf-8";
      readonly maxTitleChars: number;
      readonly maxBodyChars: number;
      readonly unknownOutcomeOnTimeout: true;
    }
  | {
      readonly kind: "zenodo_sandbox_bucket_upload";
      readonly contentType: "application/octet-stream";
      readonly maxBytes: number;
      readonly sandboxOptIn: true;
      readonly unknownOutcomeOnTimeout: true;
    }
  | {
      readonly kind: "onenote_bounded_multipart_page";
      readonly maxAttachments: number;
      readonly maxAttachmentBytes: number;
      readonly maxTotalBytes: number;
      readonly unknownOutcomeOnTimeout: true;
    }
  | {
      readonly kind: "zenodo_sandbox_streaming_upload";
      readonly contentType: "application/octet-stream";
      readonly maxChunks: number;
      readonly maxChunkBytes: number;
      readonly maxTotalBytes: number;
      readonly sandboxOptIn: true;
      readonly unknownOutcomeOnTimeout: true;
    }
  | {
      readonly kind: "zenodo_sandbox_staged_stream_upload";
      readonly contentType: "application/octet-stream";
      readonly maxChunks: number;
      readonly maxTotalBytes: number;
      readonly sandboxOptIn: true;
      readonly unknownOutcomeOnTimeout: true;
    }
  | {
      readonly kind: "onenote_staged_multipart_page";
      readonly maxChunks: number;
      readonly maxAttachmentBytes: number;
      readonly maxTotalBytes: number;
      readonly unknownOutcomeOnTimeout: true;
    };

export type CompiledAuthStrategy =
  | { readonly type: "none" }
  | {
      readonly type: "bearer";
      readonly schemeName: string;
      /** Host secret store key name ONLY (never a plaintext token) */
      readonly secretRef: string;
    }
  | {
      readonly type: "apiKeyHeader";
      readonly schemeName: string;
      readonly headerName: string;
      /** Host secret store key name ONLY (never a plaintext API key) */
      readonly secretRef: string;
    }
  | {
      /** OpenAPI apiKey in header Authorization; the wire value is the opaque secret. */
      readonly type: "apiKeyAuthorization";
      readonly schemeName: string;
      readonly secretRef: string;
    }
  | {
      readonly type: "oauth2AuthorizationCode";
      readonly schemeName: string;
      /** Pinned canonical HTTPS issuer URL (RFC 9207 mix-up protection) */
      readonly issuer: string;
      /** Pinned HTTPS authorization endpoint matching OpenAPI flows.authorizationCode.authorizationUrl */
      readonly authorizationUrl: string;
      /** Pinned HTTPS token endpoint matching OpenAPI flows.authorizationCode.tokenUrl */
      readonly tokenUrl: string;
      /** Host secret store key name for upstream OAuth client_id */
      readonly clientIdSecretRef: string;
      /** Optional host secret store key name for confidential upstream OAuth client_secret */
      readonly clientSecretRef?: string;
      /** Operator-approved maximum upstream OAuth scopes (non-wildcard) */
      readonly allowedScopes: readonly string[];
      /** Require RFC 9207 `iss` query parameter in upstream OAuth callback */
      readonly requireIssParam?: boolean;
    };

export type CompiledSchema =
  | {
      readonly kind: "string";
      readonly nullable?: true;
      readonly minLength?: number;
      readonly maxLength?: number;
      readonly pattern?: string;
      readonly enum?: readonly string[];
      readonly description?: string;
    }
  | {
      readonly kind: "integer" | "number";
      readonly nullable?: true;
      readonly minimum?: number;
      readonly maximum?: number;
      readonly enum?: readonly number[];
      readonly description?: string;
    }
  | {
      readonly kind: "boolean";
      readonly nullable?: true;
      readonly description?: string;
    }
  | {
      readonly kind: "array";
      readonly items: CompiledSchema;
      readonly minItems?: number;
      readonly maxItems?: number;
      readonly description?: string;
    }
  | {
      readonly kind: "object";
      readonly nullable?: true;
      readonly properties: Readonly<Record<string, CompiledSchema>>;
      readonly required: readonly string[];
      /** Closed-object enforcement: additional properties are always forbidden in the supported subset */
      readonly additionalProperties: false;
      readonly description?: string;
    };

export type PathSegmentIR =
  | { readonly kind: "literal"; readonly value: string }
  | { readonly kind: "param"; readonly name: string };

export interface CompiledParamIR {
  readonly name: string;
  readonly location: "path" | "query";
  readonly required: boolean;
  readonly schema: CompiledSchema;
  readonly description?: string;
}

export interface CompiledBodyIR {
  readonly contentType:
    | "application/json"
    | "text/html"
    | "application/octet-stream"
    | "multipart/form-data";
  readonly required: boolean;
  readonly schema: CompiledSchema;
}

export interface CompiledOperationIR {
  /** Deterministic MCP tool name matching ^[a-z][a-z0-9_]{2,63}$ */
  readonly toolName: string;
  readonly operationId: string;
  readonly method: SupportedHttpMethod;
  /** Full normalized path template including basePath, e.g. "/v1/records/{recordId}" */
  readonly pathTemplate: string;
  readonly pathSegments: readonly PathSegmentIR[];
  readonly effect: OperationEffect;
  /** Owner-declared opt-in for the unified write protocol. Absence disables batching. */
  readonly batchEffect?: BatchEffect;
  readonly requiredScope: string;
  /** Upstream OAuth 2.0 scopes required by the OpenAPI operation (when auth.type === "oauth2AuthorizationCode") */
  readonly upstreamRequiredScopes: readonly string[];
  readonly description: string;
  readonly pathParams: readonly CompiledParamIR[];
  readonly queryParams: readonly CompiledParamIR[];
  readonly requestBody: CompiledBodyIR | null;
  /** Server-managed fixed JSON Content-Type for a bodyless DELETE declaring it. */
  readonly fixedDeleteJsonContentType?: true;
  /** Compiled strict JSON response schema (from OpenAPI 200/201 application/json), when declared */
  readonly responseSchema: CompiledSchema | null;
  /** Optional closed-enum typed trusted extension for provider write semantics */
  readonly trustedExtension: TrustedOperationExtension | null;
  readonly noAutoReplay: true;
}

export interface CompiledServiceIR {
  /** App registration bound by trusted Microsoft connection onboarding. */
  readonly graphClientId?: string;
  readonly graphGrant?: "device" | "manual";
  readonly irVersion: "xeno-ir-v1";
  readonly serviceId: string;
  readonly sourceSpecVersion: "openapi-3.0" | "openapi-3.1" | "swagger-2.0-converted";
  /** Operator-pinned fixed HTTPS origin */
  readonly baseOrigin: string;
  /** Fixed normalized base path ("" or "/prefix") */
  readonly basePath: string;
  readonly auth: CompiledAuthStrategy;
  /** Fixed operator-configured literal request headers (e.g. "Zotero-API-Version": "3") */
  readonly staticHeaders: Readonly<Record<string, string>>;
  /** When true, runtime adapter enforces upstream Backoff and Retry-After cooldowns */
  readonly respectBackoffHeaders: boolean;
  readonly supportedScopes: readonly string[];
  readonly readScopes: readonly string[];
  readonly writeScopes: readonly string[];
  /** Strict API egress rules (never includes OAuth token endpoints) */
  readonly egressRules: readonly EgressRule[];
  /** Separate strict egress rules for upstream OAuth 2.0 token endpoint (empty unless oauth2AuthorizationCode) */
  readonly oauthTokenEgressRules: readonly EgressRule[];
  /** Deterministically sorted by toolName */
  readonly operations: readonly CompiledOperationIR[];
}

export interface AllowedOperationPolicy {
  /** Match operation either by OpenAPI `operationId` or exact `"METHOD /path"` */
  readonly operationKey: string;
  /** Operator-declared effect; MUST agree with HTTP method (GET/HEAD => read; POST/PUT/PATCH/DELETE => write) */
  readonly effect: OperationEffect;
  /** Owner-declared opt-in for the unified write protocol. Absence disables batching. */
  readonly batchEffect?: BatchEffect;
  /** Explicit per-operation write approval required whenever effect === "write" */
  readonly explicitWriteApproval?: boolean;
  /** Explicit per-operation destructive approval required whenever HTTP method is DELETE */
  readonly explicitDestructiveApproval?: boolean;
  /** Optional explicit deterministic tool name override */
  readonly toolName?: string;
  /** Optional explicit scope override (defaults to `${serviceId}:read` or `${serviceId}:write`) */
  readonly requiredScope?: string;
  /** Optional operator-approved typed trusted extension (closed union; no arbitrary execution) */
  readonly trustedExtension?: TrustedOperationExtension;
}

export interface CompilerPolicy {
  /** Strict provider identifier matching ^[a-z][a-z0-9_-]{1,31}$ */
  readonly serviceId: string;
  /** Operator-pinned fixed HTTPS origin (e.g. "https://api.example.com") */
  readonly baseOrigin: string;
  /** Optional pinned base path prefix (must match spec server base path if provided) */
  readonly basePath?: string;
  /** Operator-approved authentication strategy using secret references only */
  readonly auth: CompiledAuthStrategy;
  /** Optional fixed compile-time literal request headers (e.g. { "Zotero-API-Version": "3" }) */
  readonly staticHeaders?: Readonly<Record<string, string>>;
  /** When true, runtime adapter tracks upstream Backoff / Retry-After cooldowns without auto-replaying writes */
  readonly respectBackoffHeaders?: boolean;
  /** Read-only by default (false). Must be true AND each write op must set explicitWriteApproval: true */
  readonly allowWrite?: boolean;
  /** Destructive DELETE operations disabled by default (false). Must be true AND each DELETE op must set explicitDestructiveApproval: true */
  readonly allowDestructive?: boolean;
  /** Explicit operator-approved operation allowlist (non-empty) */
  readonly operations: readonly AllowedOperationPolicy[];
}

export class CompilerError extends XenoError {
  constructor(code: string, message: string) {
    super(code, message, 400);
    this.name = "CompilerError";
  }
}
