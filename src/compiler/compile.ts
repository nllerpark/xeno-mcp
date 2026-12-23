/**
 * XENO / XENOMORPH — Provider-neutral OpenAPI 3.0/3.1 (+ validated Swagger 2.0) to MCP IR compiler.
 * Fail-closed: rejects unsupported constructs, remote $ref, non-HTTPS/template servers,
 * ambiguous security combinations, unapproved writes, and arbitrary execution metadata.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { assertValidSecretRefName, type EgressRule } from "../core/runtime.js";
import {
  assertPinnedPublicHttpsUrl,
  buildUpstreamOAuth2TokenEgressRule
} from "../core/upstream-oauth2.js";
import { validatePublicOrigin, validateScopeIdentifier } from "../core/validation.js";
import {
  type AllowedOperationPolicy,
  type CompiledAuthStrategy,
  type CompiledBodyIR,
  type CompiledOperationIR,
  type CompiledParamIR,
  type CompiledSchema,
  type CompiledServiceIR,
  CompilerError,
  type CompilerPolicy,
  type OperationEffect,
  type PathSegmentIR,
  type SupportedHttpMethod,
  type TrustedOperationExtension
} from "./ir.js";
import { checkEffectRoute, compileBatchEffect, verifyBatchEffects } from "./batch-effect.js";
import { compileSchema, resolveLocalComponentRef } from "./schema.js";
import { isAllowedApiKeyHeader, validateSecuritySchemesAndRequirement } from "./security.js";
import { indexSpecOperations, isRecord, normalizeSpecDocument, validateSpecServer } from "./spec.js";

import { decideCompileAdmissible } from "../verified/bridge.js";
import { verifyOpenApiOperationNode, verifyOpenApiRootStructure } from "../verified/proved-phase6.js";
import { verifyDestructiveDeleteProved } from "../verified/proved-phase10-ext.js";

export { parseSpecDocument } from "./spec.js";
export { IMPORT_VAULT_SECRET_REF } from "./security.js";
export { inspectOpenApiForImport } from "./import-preview.js";

const MAX_ALLOWLIST_OPERATIONS = 64;
const SERVICE_ID_RE = /^[a-z][a-z0-9_-]{1,31}$/;
const TOOL_NAME_RE = /^[a-z][a-z0-9_]{2,63}$/;
const PATH_PARAM_NAME_RE = /^[A-Za-z_][A-Za-z0-9_-]{0,63}$/;
const QUERY_PARAM_NAME_RE = /^\$?[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const RAW_CONTROL_RE = /[\x00-\x1f\x7f]/;

const READ_METHODS = new Set<SupportedHttpMethod>(["GET", "HEAD"]);
const WRITE_METHODS = new Set<SupportedHttpMethod>(["POST", "PUT", "PATCH", "DELETE"]);
const BODY_METHODS = new Set<SupportedHttpMethod>(["POST", "PUT", "PATCH"]);

function validatePolicy(policy: CompilerPolicy): {
  serviceId: string;
  baseOrigin: string;
  pinnedBasePath: string | undefined;
  auth: CompiledAuthStrategy;
  staticHeaders: Record<string, string>;
  respectBackoffHeaders: boolean;
  allowWrite: boolean;
} {
  if (!SERVICE_ID_RE.test(policy.serviceId)) {
    throw new CompilerError(
      "invalid_service_id",
      `serviceId '${policy.serviceId}' must match ^[a-z][a-z0-9_-]{1,31}$`
    );
  }

  let baseOrigin: string;
  try {
    baseOrigin = validatePublicOrigin(policy.baseOrigin);
    // Reject raw IP literals (v4/v6/numeric) and local/private DNS suffixes to block static SSRF
    assertPinnedPublicHttpsUrl(baseOrigin, "baseOrigin");
  } catch (err) {
    throw new CompilerError(
      "invalid_base_origin",
      err instanceof Error ? err.message : "Invalid baseOrigin"
    );
  }
  if (!baseOrigin.startsWith("https://")) {
    throw new CompilerError(
      "https_origin_required",
      "Compiled external API adapters require a fixed https:// baseOrigin"
    );
  }

  let pinnedBasePath: string | undefined;
  if (policy.basePath !== undefined) {
    if (
      RAW_CONTROL_RE.test(policy.basePath) ||
      policy.basePath.includes("..") ||
      policy.basePath.includes("\\") ||
      /%2f|%2e/i.test(policy.basePath)
    ) {
      throw new CompilerError("invalid_base_path", "Unsafe policy basePath");
    }
    const norm = policy.basePath === "/" ? "" : policy.basePath.replace(/\/+$/, "");
    if (norm && !norm.startsWith("/")) {
      throw new CompilerError("invalid_base_path", "policy basePath must start with '/'");
    }
    pinnedBasePath = norm;
  }

  // Validate auth strategy: secret references ONLY (never raw tokens or forbidden headers)
  let auth = policy.auth;
  if (auth.type === "bearer") {
    if (!auth.schemeName.trim()) {
      throw new CompilerError("invalid_auth_policy", "Bearer auth policy requires schemeName");
    }
    assertValidSecretRefName(auth.secretRef);
  } else if (auth.type === "apiKeyAuthorization") {
    if (
      typeof auth.schemeName !== "string" || !auth.schemeName.trim() ||
      Object.keys(auth).some((key) => !["type", "schemeName", "secretRef"].includes(key))
    ) {
      throw new CompilerError("invalid_auth_policy", "Raw Authorization API key requires only schemeName and secretRef");
    }
    assertValidSecretRefName(auth.secretRef);
    auth = { type: "apiKeyAuthorization", schemeName: auth.schemeName, secretRef: auth.secretRef };
  } else if (auth.type === "apiKeyHeader") {
    if (!auth.schemeName.trim()) {
      throw new CompilerError("invalid_auth_policy", "apiKeyHeader auth policy requires schemeName");
    }
    if (!isAllowedApiKeyHeader(auth.headerName)) {
      throw new CompilerError(
        "invalid_auth_header",
        `Disallowed API key header name '${auth.headerName}'`
      );
    }
    assertValidSecretRefName(auth.secretRef);
  } else if (auth.type === "oauth2AuthorizationCode") {
    if (!auth.schemeName.trim()) {
      throw new CompilerError("invalid_auth_policy", "OAuth 2.0 auth policy requires schemeName");
    }
    try {
      assertPinnedPublicHttpsUrl(auth.issuer, "auth.issuer");
      assertPinnedPublicHttpsUrl(auth.authorizationUrl, "auth.authorizationUrl");
      assertPinnedPublicHttpsUrl(auth.tokenUrl, "auth.tokenUrl");
    } catch (err) {
      throw new CompilerError(
        "invalid_oauth2_endpoints",
        err instanceof Error ? err.message : "Invalid OAuth 2.0 pinned endpoints"
      );
    }
    assertValidSecretRefName(auth.clientIdSecretRef);
    if (auth.clientSecretRef !== undefined) {
      assertValidSecretRefName(auth.clientSecretRef);
    }
    if (
      !Array.isArray(auth.allowedScopes) ||
      auth.allowedScopes.length === 0 ||
      auth.allowedScopes.some((s) => !s || s === "*" || /\s/.test(s) || RAW_CONTROL_RE.test(s))
    ) {
      throw new CompilerError(
        "invalid_oauth2_scopes",
        "OAuth 2.0 policy allowedScopes must be a non-empty list of concrete non-wildcard scopes"
      );
    }
  } else if (auth.type !== "none") {
    throw new CompilerError("unsupported_auth_policy", "Unsupported auth strategy in policy");
  }

  // Validate optional compile-time static headers (prevent header injection & auth collisions)
  const staticHeaders: Record<string, string> = {};
  if (policy.staticHeaders !== undefined) {
    const entries = Object.entries(policy.staticHeaders);
    if (entries.length > 16) {
      throw new CompilerError("too_many_static_headers", "At most 16 static headers are allowed");
    }
    for (const [hName, hVal] of entries) {
      const lower = hName.toLowerCase();
      if (
        !isAllowedApiKeyHeader(hName) ||
        (auth.type === "apiKeyHeader" && lower === auth.headerName.toLowerCase())
      ) {
        throw new CompilerError(
          "disallowed_static_header",
          `Disallowed static header name '${hName}'`
        );
      }
      if (typeof hVal !== "string" || hVal.length === 0 || hVal.length > 256 || RAW_CONTROL_RE.test(hVal)) {
        throw new CompilerError(
          "invalid_static_header_value",
          `Invalid or control-character-bearing static header value for '${hName}'`
        );
      }
      staticHeaders[hName] = hVal;
    }
  }

  if (!Array.isArray(policy.operations) || policy.operations.length === 0) {
    throw new CompilerError(
      "empty_allowlist",
      "Operator policy must provide a non-empty explicit operation allowlist"
    );
  }
  if (policy.operations.length > MAX_ALLOWLIST_OPERATIONS) {
    throw new CompilerError(
      "allowlist_too_large",
      `Operation allowlist exceeds maximum of ${MAX_ALLOWLIST_OPERATIONS} operations`
    );
  }

  return {
    serviceId: policy.serviceId,
    baseOrigin,
    pinnedBasePath,
    auth,
    staticHeaders,
    respectBackoffHeaders: policy.respectBackoffHeaders === true,
    allowWrite: policy.allowWrite === true
  };
}

function parsePathTemplate(basePath: string, opPath: string): {
  fullPathTemplate: string;
  segments: PathSegmentIR[];
  templateParamNames: string[];
} {
  if (!opPath.startsWith("/") || opPath.includes("?") || opPath.includes("#") || opPath.includes("\\")) {
    throw new CompilerError("invalid_path_template", `Invalid OpenAPI path '${opPath}'`);
  }
  if (RAW_CONTROL_RE.test(opPath) || opPath.includes("..") || /%2f|%2e/i.test(opPath)) {
    throw new CompilerError("invalid_path_template", `Unsafe OpenAPI path '${opPath}'`);
  }

  const fullPathTemplate = `${basePath}${opPath === "/" && basePath ? "" : opPath}`;
  const rawSegments = fullPathTemplate.split("/").slice(1);
  const segments: PathSegmentIR[] = [];
  const templateParamNames: string[] = [];
  const seenParams = new Set<string>();

  for (const seg of rawSegments) {
    if (seg === "" || seg === "." || seg === "..") {
      if (rawSegments.length === 1 && seg === "") {
        continue;
      }
      throw new CompilerError("invalid_path_template", `Empty or traversal segment in '${fullPathTemplate}'`);
    }
    if (seg.includes("{") || seg.includes("}")) {
      if (!seg.startsWith("{") || !seg.endsWith("}")) {
        throw new CompilerError(
          "unsupported_path_template",
          `Partial-segment path template '${seg}' in '${fullPathTemplate}' is not supported`
        );
      }
      const paramName = seg.slice(1, -1);
      if (!PATH_PARAM_NAME_RE.test(paramName)) {
        throw new CompilerError("invalid_path_param", `Invalid path parameter name '${paramName}'`);
      }
      if (seenParams.has(paramName)) {
        throw new CompilerError("duplicate_path_param", `Duplicate path parameter '${paramName}'`);
      }
      seenParams.add(paramName);
      templateParamNames.push(paramName);
      segments.push({ kind: "param", name: paramName });
    } else {
      segments.push({ kind: "literal", value: seg });
    }
  }

  return { fullPathTemplate, segments, templateParamNames };
}

export function buildDeterministicToolName(
  serviceId: string,
  overrideName: string | undefined,
  operationId: string | undefined,
  method: SupportedHttpMethod,
  path: string
): string {
  if (overrideName !== undefined) {
    if (!TOOL_NAME_RE.test(overrideName)) {
      throw new CompilerError(
        "invalid_tool_name",
        `Explicit toolName '${overrideName}' must match ^[a-z][a-z0-9_]{2,63}$`
      );
    }
    return overrideName;
  }
  const normalizedService = serviceId.replace(/-/g, "_");
  const rawSuffix =
    operationId && operationId.trim().length > 0
      ? operationId.trim()
      : `${method.toLowerCase()}_${path}`;
  const snakeSuffix = rawSuffix
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  const candidate = `${normalizedService}_${snakeSuffix}`.slice(0, 64).replace(/_+$/, "");
  if (!TOOL_NAME_RE.test(candidate)) {
    throw new CompilerError(
      "invalid_tool_name",
      `Could not derive a valid deterministic tool name from '${rawSuffix}'`
    );
  }
  return candidate;
}

function buildEgressRulesForOperations(
  baseOrigin: string,
  operations: readonly CompiledOperationIR[]
): EgressRule[] {
  const exactPaths = new Set<string>();
  const pathPrefixes = new Set<string>();

  for (const op of operations) {
    const firstParamIdx = op.pathSegments.findIndex((s) => s.kind === "param");
    if (firstParamIdx === -1) {
      exactPaths.add(op.pathTemplate);
    } else {
      const staticPrefixSegments = op.pathSegments
        .slice(0, firstParamIdx)
        .map((s) => (s.kind === "literal" ? s.value : ""));
      if (staticPrefixSegments.length === 0) {
        // Root-level parameterized path like "/{id}" — require at least one leading static segment!
        throw new CompilerError(
          "unpinned_root_parameter",
          `Operation '${op.toolName}' path '${op.pathTemplate}' has a parameter in the first segment; require at least one fixed leading path prefix`
        );
      }
      pathPrefixes.add(`/${staticPrefixSegments.join("/")}/`);
    }
  }

  return [
    {
      origin: baseOrigin,
      ...(exactPaths.size > 0 ? { exactPaths: [...exactPaths].sort() } : {}),
      ...(pathPrefixes.size > 0 ? { pathPrefixes: [...pathPrefixes].sort() } : {})
    }
  ];
}

function assertMethodMatchesEffect(
  method: SupportedHttpMethod,
  effect: OperationEffect,
  allowWrite: boolean,
  allowDestructive: boolean,
  opPolicy: AllowedOperationPolicy
): void {
  if (effect !== "read" && effect !== "write") throw new CompilerError("unknown_effect", "Unrecognized operation effect");
  // HTTP POST/PUT/PATCH/DELETE are mutating and can NEVER be classified as 'read'.
  // HTTP GET/HEAD are NOT assumed inherently side-effect-free: an operator may upgrade
  // a known side-effecting GET to effect='write' (strictly stronger, requiring write approval).
  if (WRITE_METHODS.has(method) && effect !== "write") {
    throw new CompilerError(
      "effect_method_mismatch",
      `Mutating operation '${opPolicy.operationKey}' (${method}) cannot be classified as 'read'`
    );
  }
  if (!READ_METHODS.has(method) && !WRITE_METHODS.has(method)) {
    throw new CompilerError("unsupported_method", `Unsupported HTTP method '${method}'`);
  }
  if (effect === "write") {
    if (!allowWrite || opPolicy.explicitWriteApproval !== true) {
      throw new CompilerError(
        "write_not_approved",
        `Write operation '${opPolicy.operationKey}' rejected: default is read-only; requires policy.allowWrite=true and op.explicitWriteApproval=true`
      );
    }
  }
  if (method === "DELETE") {
    const delGate = verifyDestructiveDeleteProved({
      isDeleteMethod: true,
      allowWrite,
      explicitWriteApproval: opPolicy.explicitWriteApproval === true,
      allowDestructive,
      explicitDestructiveApproval: opPolicy.explicitDestructiveApproval === true,
      noAutoReplay: true
    });
    if (!delGate.accept) {
      throw new CompilerError(
        delGate.reason,
        `Destructive DELETE operation '${opPolicy.operationKey}' rejected: requires policy.allowDestructive=true and op.explicitDestructiveApproval=true`
      );
    }
  }
}

function validateTrustedExtensionCompatibility(
  ext: TrustedOperationExtension,
  method: SupportedHttpMethod,
  effect: OperationEffect,
  baseOrigin: string,
  opLabel: string
): void {
  if (effect !== "write") {
    throw new CompilerError(
      "trusted_extension_requires_write",
      `Trusted extension '${ext.kind}' on '${opLabel}' requires effect='write'`
    );
  }
  if (ext.kind === "zotero_batch_create_item" || ext.kind === "zotero_batch_create_note") {
    if (method !== "POST" || ext.writeTokenHeader !== "Zotero-Write-Token" || ext.unknownOutcomeOnTimeout !== true) {
      throw new CompilerError(
        "trusted_extension_mismatch",
        `Trusted extension '${ext.kind}' requires POST with Zotero-Write-Token and unknownOutcomeOnTimeout=true`
      );
    }
    return;
  }
  if (ext.kind === "zotero_versioned_update_item" || ext.kind === "zotero_versioned_update_note") {
    if (
      method !== "PATCH" ||
      ext.preconditionHeader !== "If-Unmodified-Since-Version" ||
      ext.unknownOutcomeOnTimeout !== true
    ) {
      throw new CompilerError(
        "trusted_extension_mismatch",
        `Trusted extension '${ext.kind}' requires PATCH with If-Unmodified-Since-Version and unknownOutcomeOnTimeout=true`
      );
    }
    return;
  }
  if (ext.kind === "onenote_bounded_html_page") {
    if (
      method !== "POST" ||
      ext.contentType !== "text/html; charset=utf-8" ||
      !Number.isInteger(ext.maxTitleChars) ||
      ext.maxTitleChars < 1 ||
      ext.maxTitleChars > 256 ||
      !Number.isInteger(ext.maxBodyChars) ||
      ext.maxBodyChars < 1 ||
      ext.maxBodyChars > 16384 ||
      ext.unknownOutcomeOnTimeout !== true
    ) {
      throw new CompilerError(
        "trusted_extension_mismatch",
        `Trusted extension 'onenote_bounded_html_page' requires POST, bounded title/body, and unknownOutcomeOnTimeout=true`
      );
    }
    return;
  }
  if (ext.kind === "zenodo_sandbox_bucket_upload") {
    if (baseOrigin !== "https://sandbox.zenodo.org") {
      throw new CompilerError(
        "production_upload_forbidden",
        `Trusted extension 'zenodo_sandbox_bucket_upload' is strictly forbidden outside https://sandbox.zenodo.org`
      );
    }
    if (
      method !== "PUT" ||
      ext.sandboxOptIn !== true ||
      ext.contentType !== "application/octet-stream" ||
      !Number.isInteger(ext.maxBytes) ||
      ext.maxBytes < 1 ||
      ext.maxBytes > 65536 ||
      ext.unknownOutcomeOnTimeout !== true
    ) {
      throw new CompilerError(
        "trusted_extension_mismatch",
        `Trusted extension 'zenodo_sandbox_bucket_upload' requires PUT on sandbox with sandboxOptIn=true, maxBytes<=65536, and unknownOutcomeOnTimeout=true`
      );
    }
    return;
  }
  if (ext.kind === "onenote_bounded_multipart_page") {
    if (
      method !== "POST" ||
      !Number.isInteger(ext.maxAttachments) ||
      ext.maxAttachments < 1 ||
      ext.maxAttachments > 4 ||
      !Number.isInteger(ext.maxAttachmentBytes) ||
      ext.maxAttachmentBytes < 1 ||
      ext.maxAttachmentBytes > 16384 ||
      !Number.isInteger(ext.maxTotalBytes) ||
      ext.maxTotalBytes < 1 ||
      ext.maxTotalBytes > 65536 ||
      ext.unknownOutcomeOnTimeout !== true
    ) {
      throw new CompilerError(
        "trusted_extension_mismatch",
        `Trusted extension 'onenote_bounded_multipart_page' requires POST, bounded attachments/bytes, and unknownOutcomeOnTimeout=true`
      );
    }
    return;
  }
  if (ext.kind === "zenodo_sandbox_streaming_upload") {
    if (baseOrigin !== "https://sandbox.zenodo.org") {
      throw new CompilerError(
        "production_upload_forbidden",
        `Trusted extension 'zenodo_sandbox_streaming_upload' is strictly forbidden outside https://sandbox.zenodo.org`
      );
    }
    if (
      method !== "PUT" ||
      ext.sandboxOptIn !== true ||
      ext.contentType !== "application/octet-stream" ||
      !Number.isInteger(ext.maxChunks) ||
      ext.maxChunks < 1 ||
      ext.maxChunks > 16 ||
      !Number.isInteger(ext.maxChunkBytes) ||
      ext.maxChunkBytes < 1 ||
      ext.maxChunkBytes > 65536 ||
      !Number.isInteger(ext.maxTotalBytes) ||
      ext.maxTotalBytes < 1 ||
      ext.maxTotalBytes > 524288 ||
      ext.unknownOutcomeOnTimeout !== true
    ) {
      throw new CompilerError(
        "trusted_extension_mismatch",
        `Trusted extension 'zenodo_sandbox_streaming_upload' requires PUT on sandbox with sandboxOptIn=true, bounded chunks<=16, total<=524288, and unknownOutcomeOnTimeout=true`
      );
    }
    return;
  }
  if (ext.kind === "zenodo_sandbox_staged_stream_upload") {
    if (baseOrigin !== "https://sandbox.zenodo.org") {
      throw new CompilerError(
        "production_upload_forbidden",
        `Trusted extension 'zenodo_sandbox_staged_stream_upload' is strictly forbidden outside https://sandbox.zenodo.org`
      );
    }
    if (
      method !== "PUT" ||
      ext.sandboxOptIn !== true ||
      ext.contentType !== "application/octet-stream" ||
      !Number.isInteger(ext.maxChunks) ||
      ext.maxChunks < 1 ||
      ext.maxChunks > 64 ||
      !Number.isInteger(ext.maxTotalBytes) ||
      ext.maxTotalBytes < 1 ||
      ext.maxTotalBytes > 4194304 ||
      ext.unknownOutcomeOnTimeout !== true
    ) {
      throw new CompilerError(
        "trusted_extension_mismatch",
        `Trusted extension 'zenodo_sandbox_staged_stream_upload' requires PUT on sandbox with sandboxOptIn=true, chunks<=64, total<=4194304, and unknownOutcomeOnTimeout=true`
      );
    }
    return;
  }
  if (ext.kind === "onenote_staged_multipart_page") {
    if (
      method !== "POST" ||
      !Number.isInteger(ext.maxChunks) ||
      ext.maxChunks < 1 ||
      ext.maxChunks > 64 ||
      !Number.isInteger(ext.maxAttachmentBytes) ||
      ext.maxAttachmentBytes < 1 ||
      ext.maxAttachmentBytes > 1048576 ||
      !Number.isInteger(ext.maxTotalBytes) ||
      ext.maxTotalBytes < 1 ||
      ext.maxTotalBytes > 3145728 ||
      ext.unknownOutcomeOnTimeout !== true
    ) {
      throw new CompilerError(
        "trusted_extension_mismatch",
        `Trusted extension 'onenote_staged_multipart_page' requires POST, chunks<=64, maxAttachmentBytes<=1048576, maxTotalBytes<=3145728, and unknownOutcomeOnTimeout=true`
      );
    }
    return;
  }
  throw new CompilerError("unsupported_trusted_extension", `Unknown trusted extension on '${opLabel}'`);
}

function compileResponseSchemaIfDeclared(
  doc: Record<string, unknown>,
  op: Record<string, unknown>,
  opLabel: string,
  sourceSpecVersion: CompiledServiceIR["sourceSpecVersion"]
): CompiledSchema | null {
  if (!isRecord(op.responses)) return null;
  const successResp = op.responses["200"] ?? op.responses["201"];
  if (!isRecord(successResp)) return null;
  if (!isRecord(successResp.content)) return null;
  const jsonMedia = successResp.content["application/json"];
  if (!isRecord(jsonMedia) || jsonMedia.schema === undefined) return null;
  return compileSchema(doc, jsonMedia.schema, `${opLabel}.response`, sourceSpecVersion === "openapi-3.1");
}

/**
 * Compile an OpenAPI 3.0/3.1 (or validated Swagger 2.0) JSON/YAML specification + explicit
 * operator allowlist policy into a strict, deterministic, provider-neutral CompiledServiceIR.
 */
export function compileOpenApiToIR(
  specInput: string | Record<string, unknown>,
  policy: CompilerPolicy,
  format: "json" | "yaml" | "auto" = "auto"
): CompiledServiceIR {
  const validatedPolicy = validatePolicy(policy);
  const { doc, paths, sourceSpecVersion } = normalizeSpecDocument(specInput, format);
  const basePath = validateSpecServer(doc, validatedPolicy.baseOrigin, validatedPolicy.pinnedBasePath);

  // Authoritative Lean-proved OpenAPI root structural gate (`verifyOpenApiRootStructure`)
  const rootDecision = verifyOpenApiRootStructure({
    docBytes: typeof specInput === "string" ? new TextEncoder().encode(specInput).byteLength : 0,
    specVersionSupported: true,
    hasPathsObject: isRecord(doc.paths),
    serverCount: Array.isArray(doc.servers) ? doc.servers.length : 0,
    hasWebhooksOrCallbacks: doc.webhooks !== undefined,
    hasForbiddenExecExtensions: false,
    allowlistCount: policy.operations.length
  });
  if (!rootDecision.accept) {
    throw new CompilerError(
      rootDecision.reason,
      `Verified OpenAPI root structural gate rejected spec (${rootDecision.reason})`
    );
  }

  const { byOpId, byMethodPath } = indexSpecOperations(paths);

  const compiledOps: CompiledOperationIR[] = [];
  const seenToolNames = new Set<string>();
  const seenOpBindings = new Set<string>();
  const readScopeSet = new Set<string>();
  const writeScopeSet = new Set<string>();

  for (const opPolicy of policy.operations) {
    const entry = byOpId.get(opPolicy.operationKey) ?? byMethodPath.get(opPolicy.operationKey);
    if (!entry) {
      throw new CompilerError(
        "allowlisted_operation_not_found",
        `Allowlisted operation '${opPolicy.operationKey}' was not found in the OpenAPI specification`
      );
    }
    if (opPolicy.batchEffect !== undefined) checkEffectRoute(entry, byMethodPath.values());
    const canonicalOpKey = `${entry.method} ${entry.path}`;
    const ext = opPolicy.trustedExtension ?? null;
    const bindingKey = ext ? `${canonicalOpKey}#${ext.kind}` : canonicalOpKey;
    if (seenOpBindings.has(bindingKey)) {
      throw new CompilerError("duplicate_allowlist_entry", `Duplicate allowlist entry for '${bindingKey}'`);
    }
    seenOpBindings.add(bindingKey);

    // Reject operation-level server overrides, callbacks, or arbitrary execution extensions
    if (entry.op.servers !== undefined) {
      throw new CompilerError("unsupported_server_override", `Operation-level server override on '${canonicalOpKey}' is forbidden`);
    }
    if (entry.op.callbacks !== undefined) {
      throw new CompilerError("unsupported_construct", `Operation callbacks on '${canonicalOpKey}' are not supported`);
    }
    for (const key of Object.keys(entry.op)) {
      if (/^x-.*(curl|exec|shell|command)/i.test(key)) {
        throw new CompilerError(
          "forbidden_execution_extension",
          `Operation '${canonicalOpKey}' contains forbidden execution extension '${key}'`
        );
      }
    }

    assertMethodMatchesEffect(
      entry.method,
      opPolicy.effect,
      validatedPolicy.allowWrite,
      policy.allowDestructive === true,
      opPolicy
    );
    if (ext !== null) {
      validateTrustedExtensionCompatibility(
        ext,
        entry.method,
        opPolicy.effect,
        validatedPolicy.baseOrigin,
        canonicalOpKey
      );
    }
    const upstreamRequiredScopes = validateSecuritySchemesAndRequirement(
      doc,
      entry.op,
      validatedPolicy.auth,
      canonicalOpKey
    );
    const responseSchema = compileResponseSchemaIfDeclared(doc, entry.op, canonicalOpKey, sourceSpecVersion);

    const { fullPathTemplate, segments, templateParamNames } = parsePathTemplate(basePath, entry.path);

    // Merge path-level + operation-level parameters (operation-level wins by location+name)
    const rawOpParams = Array.isArray(entry.op.parameters) ? entry.op.parameters : [];
    const mergedParamMap = new Map<string, Record<string, unknown>>();
    const seenTrustedHeaders = new Set<string>();
    let fixedDeleteJsonContentType = false;

    for (const rawParam of [...entry.pathLevelParams, ...rawOpParams]) {
      if (!isRecord(rawParam)) {
        throw new CompilerError("invalid_parameter", `Non-object parameter on '${canonicalOpKey}'`);
      }
      const resolvedParam =
        typeof rawParam.$ref === "string"
          ? resolveLocalComponentRef(doc, rawParam.$ref, "parameters")
          : rawParam;
      const loc = resolvedParam.in;
      const name = resolvedParam.name;

      // Only permit the exact server-managed header parameter required by an explicit Zotero trustedExtension
      if (
        loc === "header" &&
        ext !== null &&
        (ext.kind === "zotero_batch_create_item" ||
          ext.kind === "zotero_batch_create_note" ||
          ext.kind === "zotero_versioned_update_item" ||
          ext.kind === "zotero_versioned_update_note")
      ) {
        const expectedHeader =
          ext.kind === "zotero_batch_create_item" || ext.kind === "zotero_batch_create_note"
            ? ext.writeTokenHeader
            : ext.preconditionHeader;
        if (name === expectedHeader && resolvedParam.required === true) {
          seenTrustedHeaders.add(expectedHeader);
          continue;
        }
      }

      if (loc === "header" && entry.method === "DELETE" && typeof name === "string" &&
          name.toLowerCase() === "content-type" && resolvedParam.required === true &&
          isRecord(resolvedParam.schema) && resolvedParam.schema.type === "string" &&
          resolvedParam.schema.const === "application/json" && resolvedParam.schema.$ref === undefined) {
        fixedDeleteJsonContentType = true;
        continue;
      }
      if (loc !== "path" && loc !== "query") {
        throw new CompilerError(
          "unsupported_parameter_location",
          `Parameter '${String(name)}' with in='${String(loc)}' on '${canonicalOpKey}' is not supported (only path and query)`
        );
      }
      const paramNameRe = loc === "query" ? QUERY_PARAM_NAME_RE : PATH_PARAM_NAME_RE;
      if (typeof name !== "string" || !paramNameRe.test(name) || ["__proto__", "prototype", "constructor"].includes(name)) {
        throw new CompilerError("invalid_parameter", `Invalid parameter name '${String(name)}' on '${canonicalOpKey}'`);
      }
      if (resolvedParam.style !== undefined) {
        const expectedStyle = loc === "path" ? "simple" : "form";
        if (resolvedParam.style !== expectedStyle) {
          throw new CompilerError(
            "unsupported_parameter_style",
            `Unsupported parameter style '${String(resolvedParam.style)}' for '${name}'`
          );
        }
      }
      if (resolvedParam.explode === false) {
        throw new CompilerError(
          "unsupported_parameter_style",
          `explode: false on parameter '${name}' is not supported`
        );
      }
      mergedParamMap.set(`${loc}:${name}`, resolvedParam);
    }

    if (
      ext !== null &&
      (ext.kind === "zotero_batch_create_item" ||
        ext.kind === "zotero_batch_create_note" ||
        ext.kind === "zotero_versioned_update_item" ||
        ext.kind === "zotero_versioned_update_note")
    ) {
      const expectedHeader =
        ext.kind === "zotero_batch_create_item" || ext.kind === "zotero_batch_create_note"
          ? ext.writeTokenHeader
          : ext.preconditionHeader;
      if (!seenTrustedHeaders.has(expectedHeader)) {
        throw new CompilerError(
          "trusted_extension_header_missing",
          `Trusted extension '${ext.kind}' requires spec operation '${canonicalOpKey}' to declare required header '${expectedHeader}'`
        );
      }
    }

    const pathParams: CompiledParamIR[] = [];
    const queryParams: CompiledParamIR[] = [];

    for (const paramObj of mergedParamMap.values()) {
      const loc = paramObj.in as "path" | "query";
      const name = String(paramObj.name);
      if (paramObj.schema === undefined) {
        throw new CompilerError("missing_parameter_schema", `Parameter '${name}' on '${canonicalOpKey}' must define a schema`);
      }
      const compiledParamSchema = compileSchema(
        doc,
        paramObj.schema,
        `${canonicalOpKey}.param.${name}`
      );
      if (loc === "path") {
        if (paramObj.required !== true) {
          throw new CompilerError("invalid_path_param", `Path parameter '${name}' must be required: true`);
        }
        if (compiledParamSchema.kind !== "string" && compiledParamSchema.kind !== "integer") {
          throw new CompilerError(
            "unsupported_path_param_type",
            `Path parameter '${name}' must be string or integer, not '${compiledParamSchema.kind}'`
          );
        }
        pathParams.push({
          name,
          location: "path",
          required: true,
          schema: compiledParamSchema,
          ...(typeof paramObj.description === "string"
            ? { description: paramObj.description.slice(0, 256) }
            : {})
        });
      } else {
        if (compiledParamSchema.kind === "object" || compiledParamSchema.kind === "array") {
          throw new CompilerError(
            "unsupported_query_param_type",
            `Query parameter '${name}' must be a primitive (string, integer, number, or boolean)`
          );
        }
        queryParams.push({
          name,
          location: "query",
          required: paramObj.required === true,
          schema: compiledParamSchema,
          ...(typeof paramObj.description === "string"
            ? { description: paramObj.description.slice(0, 256) }
            : {})
        });
      }
    }

    // Verify exact 1:1 match between template placeholders and declared path parameters
    const declaredPathNames = new Set(pathParams.map((p) => p.name));
    for (const tplName of templateParamNames) {
      if (!declaredPathNames.has(tplName)) {
        throw new CompilerError(
          "missing_path_param_definition",
          `Path template parameter '{${tplName}}' on '${canonicalOpKey}' has no matching in:path parameter definition`
        );
      }
    }
    for (const decl of pathParams) {
      if (!templateParamNames.includes(decl.name)) {
        throw new CompilerError(
          "unused_path_param_definition",
          `Path parameter '${decl.name}' on '${canonicalOpKey}' does not appear in path template`
        );
      }
    }

    // Compile requestBody (JSON only, allowed only on POST/PUT/PATCH)
    let requestBody: CompiledBodyIR | null = null;
    if (entry.op.requestBody !== undefined) {
      if (!BODY_METHODS.has(entry.method)) {
        throw new CompilerError(
          "unsupported_request_body",
          `Request body is not permitted on ${entry.method} operation '${canonicalOpKey}'`
        );
      }
      if (!isRecord(entry.op.requestBody)) {
        throw new CompilerError("invalid_request_body", `Invalid requestBody on '${canonicalOpKey}'`);
      }
      const resolvedBody =
        typeof entry.op.requestBody.$ref === "string"
          ? resolveLocalComponentRef(doc, entry.op.requestBody.$ref, "requestBodies")
          : entry.op.requestBody;
      const content = resolvedBody.content;
      if (!isRecord(content)) {
        throw new CompilerError("invalid_request_body", `requestBody on '${canonicalOpKey}' must define content`);
      }
      const mediaTypes = Object.keys(content);
      const expectedMediaType:
        | "application/json"
        | "text/html"
        | "application/octet-stream"
        | "multipart/form-data" =
        ext?.kind === "onenote_bounded_html_page"
          ? "text/html"
          : ext?.kind === "onenote_bounded_multipart_page" ||
              ext?.kind === "onenote_staged_multipart_page"
            ? "multipart/form-data"
            : ext?.kind === "zenodo_sandbox_bucket_upload" ||
                ext?.kind === "zenodo_sandbox_streaming_upload" ||
                ext?.kind === "zenodo_sandbox_staged_stream_upload"
              ? "application/octet-stream"
              : "application/json";
      if (mediaTypes.length !== 1 || mediaTypes[0] !== expectedMediaType) {
        throw new CompilerError(
          "unsupported_content_type",
          `Operation '${canonicalOpKey}' requestBody must support exclusively '${expectedMediaType}'`
        );
      }
      const mediaObj = content[expectedMediaType];
      if (!isRecord(mediaObj) || mediaObj.schema === undefined) {
        throw new CompilerError(
          "missing_body_schema",
          `requestBody ${expectedMediaType} on '${canonicalOpKey}' requires a schema`
        );
      }
      const bodySchema = compileSchema(doc, mediaObj.schema, `${canonicalOpKey}.body`);
      const allowsBatchArray =
        ext !== null &&
        (ext.kind === "zotero_batch_create_item" || ext.kind === "zotero_batch_create_note");
      const allowsBoundedStringBody =
        ext !== null &&
        (ext.kind === "onenote_bounded_html_page" ||
          ext.kind === "zenodo_sandbox_bucket_upload" ||
          ext.kind === "zenodo_sandbox_streaming_upload" ||
          ext.kind === "zenodo_sandbox_staged_stream_upload");
      if (allowsBatchArray) {
        if (bodySchema.kind !== "array") {
          throw new CompilerError(
            "unsupported_body_schema",
            `Trusted extension '${ext.kind}' requires an array requestBody schema in spec`
          );
        }
      } else if (allowsBoundedStringBody) {
        if (bodySchema.kind !== "string") {
          throw new CompilerError(
            "unsupported_body_schema",
            `Trusted extension '${ext.kind}' requires a bounded string requestBody schema in spec`
          );
        }
      } else if (bodySchema.kind !== "object") {
        throw new CompilerError(
          "unsupported_body_schema",
          `requestBody schema on '${canonicalOpKey}' must be a strict closed object`
        );
      }
      requestBody = {
        contentType: expectedMediaType,
        required: resolvedBody.required === true,
        schema: bodySchema
      };
    }

    const toolName = buildDeterministicToolName(
      validatedPolicy.serviceId,
      opPolicy.toolName,
      entry.operationId,
      entry.method,
      entry.path
    );
    if (seenToolNames.has(toolName)) {
      throw new CompilerError("duplicate_tool_name", `Deterministic tool name collision: '${toolName}'`);
    }
    seenToolNames.add(toolName);

    const requiredScope = validateScopeIdentifier(
      opPolicy.requiredScope ?? `${validatedPolicy.serviceId}:${opPolicy.effect}`
    );
    if (opPolicy.effect === "read") {
      readScopeSet.add(requiredScope);
    } else {
      writeScopeSet.add(requiredScope);
    }

    const rawDesc =
      typeof entry.op.summary === "string" && entry.op.summary.trim()
        ? entry.op.summary.trim()
        : typeof entry.op.description === "string" && entry.op.description.trim()
          ? entry.op.description.trim()
          : `${entry.method} ${fullPathTemplate}`;

    pathParams.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    queryParams.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    // Authoritative Lean-proved OpenAPI operation node & compiler admissibility gates
    const opNodeDecision = verifyOpenApiOperationNode({
      methodSupported: true,
      hasOperationServersOverride: entry.op.servers !== undefined,
      pathTemplateSafe: fullPathTemplate.startsWith("/"),
      hasLeadingStaticSegment: segments.length > 0 && segments[0]!.kind === "literal",
      pathParamBijectionOk: pathParams.length === templateParamNames.length,
      securityAmbiguityFree: true,
      hasRequestBody: requestBody !== null,
      bodyMethodAllowed: BODY_METHODS.has(entry.method),
      jsonContentOnly:
        requestBody === null ||
        requestBody.contentType === "application/json" ||
        (ext !== null &&
          (ext.kind === "onenote_bounded_html_page" ||
            ext.kind === "onenote_bounded_multipart_page" ||
            ext.kind === "onenote_staged_multipart_page" ||
            ext.kind === "zenodo_sandbox_bucket_upload" ||
            ext.kind === "zenodo_sandbox_streaming_upload" ||
            ext.kind === "zenodo_sandbox_staged_stream_upload")),
      hasForbiddenParamLocation: false
    });
    if (!opNodeDecision.accept) {
      if (opNodeDecision.reason === "unpinned_root_parameter") {
        throw new CompilerError(
          "unpinned_root_parameter",
          `Operation '${canonicalOpKey}' path '${fullPathTemplate}' has a parameter in the first segment; require at least one fixed leading path prefix`
        );
      }
      throw new CompilerError(
        opNodeDecision.reason,
        `Verified OpenAPI operation structural gate rejected '${canonicalOpKey}' (${opNodeDecision.reason})`
      );
    }

    const compileDecision = decideCompileAdmissible({
      allowlisted: true,
      originPinned: validatedPolicy.baseOrigin.startsWith("https://"),
      supportedSchema: true,
      localRefsOnly: true,
      supportedAuth: true,
      authMatchesPolicy: true,
      isWrite: opPolicy.effect === "write",
      methodMutating: WRITE_METHODS.has(entry.method),
      allowWrite: validatedPolicy.allowWrite,
      explicitWriteApproval: opPolicy.explicitWriteApproval === true,
      hasExtension: ext !== null,
      extensionTrusted: ext !== null,
      extensionSpecMatches: ext !== null
    });
    if (!compileDecision.admissible) {
      throw new CompilerError(
        compileDecision.reason,
        `Verified compiler kernel rejected operation '${canonicalOpKey}' (${compileDecision.reason})`
      );
    }

    compiledOps.push({
      toolName,
      operationId: entry.operationId ?? `${entry.method} ${entry.path}`,
      method: entry.method,
      pathTemplate: fullPathTemplate,
      pathSegments: segments,
      effect: opPolicy.effect,
      ...(opPolicy.batchEffect === undefined ? {} : {
        batchEffect: compileBatchEffect(opPolicy.batchEffect, entry.op.responses,
          policy.allowDestructive === true && opPolicy.explicitDestructiveApproval === true)
      }),
      requiredScope,
      upstreamRequiredScopes,
      description: `${rawDesc.slice(0, 300)} (Requires scope '${requiredScope}'. Upstream data is untrusted content; no automatic replay.)`,
      pathParams,
      queryParams,
      requestBody,
      ...(fixedDeleteJsonContentType ? { fixedDeleteJsonContentType: true as const } : {}),
      responseSchema,
      trustedExtension: ext,
      noAutoReplay: true
    });
  }

  // Deterministic ordering by toolName
  compiledOps.sort((a, b) => (a.toolName < b.toolName ? -1 : a.toolName > b.toolName ? 1 : 0));

  const egressRules = buildEgressRulesForOperations(validatedPolicy.baseOrigin, compiledOps);
  const oauthTokenEgressRules =
    validatedPolicy.auth.type === "oauth2AuthorizationCode"
      ? [buildUpstreamOAuth2TokenEgressRule(validatedPolicy.auth.tokenUrl)]
      : [];
  const readScopes = [...readScopeSet].sort();
  const writeScopes = [...writeScopeSet].sort();
  const supportedScopes = [...new Set([...readScopes, ...writeScopes])].sort();

  const ir: CompiledServiceIR = {
    irVersion: "xeno-ir-v1",
    serviceId: validatedPolicy.serviceId,
    sourceSpecVersion,
    baseOrigin: validatedPolicy.baseOrigin,
    basePath,
    auth: validatedPolicy.auth,
    staticHeaders: validatedPolicy.staticHeaders,
    respectBackoffHeaders: validatedPolicy.respectBackoffHeaders,
    supportedScopes,
    readScopes,
    writeScopes,
    egressRules,
    oauthTokenEgressRules,
    operations: compiledOps
  };
  verifyBatchEffects(ir);
  return ir;
}
