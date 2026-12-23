/**
 * XENO — Bounded OpenAPI parsing, server validation and operation indexing.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import YAML from "yaml";
import { CompilerError, type CompiledServiceIR, type SupportedHttpMethod } from "./ir.js";
import { convertSwagger2ToOpenApi3 } from "./swagger2.js";
import { validateOpenApiTreeProved } from "../verified/proved-impl.js";

const MAX_SPEC_BYTES = 512 * 1024;
const RAW_CONTROL_RE = /[\x00-\x1f\x7f]/;

export function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/**
 * Parse OpenAPI/Swagger JSON or YAML with strict anti-DoS settings
 * (max size 512 KiB, maxAliasCount: 0 forbidding YAML anchor/alias bombs, uniqueKeys: true).
 */
export function parseSpecDocument(
  raw: string,
  format: "json" | "yaml" | "auto" = "auto"
): Record<string, unknown> {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new CompilerError("empty_spec", "OpenAPI specification input is empty");
  }
  const byteLen = new TextEncoder().encode(raw).byteLength;
  if (byteLen > MAX_SPEC_BYTES) {
    throw new CompilerError(
      "spec_too_large",
      `OpenAPI specification exceeds maximum supported size (${MAX_SPEC_BYTES} bytes)`
    );
  }

  let parsed: unknown;
  const trimmed = raw.trimStart();
  const useJson = format === "json" || (format === "auto" && trimmed.startsWith("{"));
  try {
    if (useJson) {
      parsed = JSON.parse(raw);
      // JSON.parse accepts duplicate keys silently. Use the same strict parser's
      // syntax tree to reject ambiguous JSON keys while preserving JSON values.
      const jsonDoc = YAML.parseDocument(raw, { schema: "json", strict: true, uniqueKeys: true });
      if (jsonDoc.errors.length > 0) throw new Error("Ambiguous or invalid JSON document");
    } else {
      parsed = YAML.parse(raw, {
        maxAliasCount: 0,
        strict: true,
        uniqueKeys: true,
        customTags: []
      });
    }
  } catch (err) {
    throw new CompilerError(
      "spec_parse_error",
      `Failed to parse specification (${err instanceof Error ? err.message : "malformed syntax"})`
    );
  }

  if (!isRecord(parsed)) {
    throw new CompilerError("invalid_spec_root", "Specification root must be a JSON/YAML object");
  }
  return parsed;
}

export function validateSpecServer(
  doc: Record<string, unknown>,
  expectedOrigin: string,
  pinnedBasePath: string | undefined
): string {
  const servers = doc.servers;
  if (!Array.isArray(servers) || servers.length === 0) {
    throw new CompilerError("missing_servers", "OpenAPI spec must declare at least one explicit HTTPS server");
  }
  if (servers.length > 1) {
    throw new CompilerError(
      "ambiguous_servers",
      "OpenAPI spec declares multiple servers; compile against a single pinned HTTPS server URL"
    );
  }
  const server = servers[0];
  if (!isRecord(server) || typeof server.url !== "string" || !server.url.trim()) {
    throw new CompilerError("invalid_server", "Server entry must define a non-empty string URL");
  }
  if (server.variables !== undefined || server.url.includes("{") || server.url.includes("}")) {
    throw new CompilerError(
      "unsupported_server_variables",
      "Server URL template variables are forbidden; use a fixed HTTPS server URL"
    );
  }
  if (RAW_CONTROL_RE.test(server.url) || server.url.includes("\\") || /%2f|%2e/i.test(server.url)) {
    throw new CompilerError("invalid_server", "Unsafe characters in OpenAPI server URL");
  }

  let parsed: URL;
  try {
    parsed = new URL(server.url);
  } catch {
    throw new CompilerError(
      "relative_server_forbidden",
      "Relative or malformed OpenAPI server URL is forbidden; use a fixed absolute https:// URL"
    );
  }
  if (parsed.protocol !== "https:") {
    throw new CompilerError("https_server_required", "OpenAPI server URL must use https://");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new CompilerError(
      "invalid_server",
      "OpenAPI server URL must not contain userinfo, query, or fragment"
    );
  }
  if (parsed.origin !== expectedOrigin) {
    throw new CompilerError(
      "server_origin_mismatch",
      `OpenAPI server origin '${parsed.origin}' does not match operator-pinned baseOrigin '${expectedOrigin}'`
    );
  }
  if (parsed.pathname.includes("..")) {
    throw new CompilerError("invalid_server", "OpenAPI server basePath must not contain '..'");
  }
  const basePath = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
  if (pinnedBasePath !== undefined && basePath !== pinnedBasePath) {
    throw new CompilerError(
      "server_basepath_mismatch",
      `OpenAPI server basePath '${basePath}' does not match policy basePath '${pinnedBasePath}'`
    );
  }
  return basePath;
}

export function normalizeSpecDocument(
  specInput: string | Record<string, unknown>,
  format: "json" | "yaml" | "auto"
): {
  doc: Record<string, unknown>;
  paths: Record<string, unknown>;
  sourceSpecVersion: CompiledServiceIR["sourceSpecVersion"];
} {
  const rawDoc = typeof specInput === "string" ? parseSpecDocument(specInput, format) : specInput;
  if (!isRecord(rawDoc)) {
    throw new CompilerError("invalid_spec_root", "OpenAPI specification must be an object");
  }

  // Bounded tree traversal from VerifiedImplRefinement.lean.
  const treeCheck = validateOpenApiTreeProved(rawDoc, 32, 25000);
  if (!treeCheck.ok) {
    if (treeCheck.reason === "remote_or_invalid_ref") {
      throw new CompilerError(
        "remote_ref_forbidden",
        "Remote or non-local $ref is forbidden; only local '#/' pointers are permitted"
      );
    }
    throw new CompilerError(
      "spec_complexity_limit",
      `OpenAPI specification exceeded proved structural traversal bound (${treeCheck.reason})`
    );
  }

  let doc: Record<string, unknown>;
  let sourceSpecVersion: CompiledServiceIR["sourceSpecVersion"];

  if (rawDoc.swagger === "2.0") {
    doc = convertSwagger2ToOpenApi3(rawDoc);
    sourceSpecVersion = "swagger-2.0-converted";
  } else if (typeof rawDoc.openapi === "string") {
    if (/^3\.0\.\d+$/.test(rawDoc.openapi)) {
      doc = rawDoc;
      sourceSpecVersion = "openapi-3.0";
    } else if (/^3\.1\.\d+$/.test(rawDoc.openapi)) {
      doc = rawDoc;
      sourceSpecVersion = "openapi-3.1";
    } else {
      throw new CompilerError(
        "unsupported_spec_version",
        `Unsupported OpenAPI version '${rawDoc.openapi}'; supported: 3.0.x, 3.1.x, or validated Swagger 2.0`
      );
    }
  } else {
    throw new CompilerError(
      "unsupported_spec_version",
      "Document must declare openapi (3.0.x / 3.1.x) or swagger ('2.0')"
    );
  }

  if (doc.webhooks !== undefined) {
    throw new CompilerError("unsupported_construct", "OpenAPI webhooks are not supported");
  }

  if (!isRecord(doc.paths)) {
    throw new CompilerError("missing_paths", "OpenAPI specification must contain a `paths` object");
  }

  return { doc, paths: doc.paths, sourceSpecVersion };
}

export interface SpecOpEntry {
  method: SupportedHttpMethod;
  path: string;
  operationId: string | undefined;
  pathLevelParams: unknown[];
  op: Record<string, unknown>;
}

export function indexSpecOperations(paths: Record<string, unknown>): {
  byOpId: Map<string, SpecOpEntry>;
  byMethodPath: Map<string, SpecOpEntry>;
} {
  const byOpId = new Map<string, SpecOpEntry>();
  const byMethodPath = new Map<string, SpecOpEntry>();

  for (const [pathKey, rawPathItem] of Object.entries(paths)) {
    if (!isRecord(rawPathItem)) {
      throw new CompilerError("invalid_path_item", `Invalid path item at '${pathKey}'`);
    }
    if (rawPathItem.$ref !== undefined) {
      throw new CompilerError("unsupported_ref", `PathItem $ref at '${pathKey}' is not supported`);
    }
    if (rawPathItem.servers !== undefined) {
      throw new CompilerError("unsupported_server_override", `Path-level server override at '${pathKey}' is forbidden`);
    }
    const pathLevelParams = Array.isArray(rawPathItem.parameters) ? rawPathItem.parameters : [];

    for (const [rawMethod, rawOp] of Object.entries(rawPathItem)) {
      if (rawMethod === "parameters" || rawMethod === "summary" || rawMethod === "description") {
        continue;
      }
      const upper = rawMethod.toUpperCase();
      if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].includes(upper)) {
        continue;
      }
      if (!isRecord(rawOp)) continue;
      const method = upper as SupportedHttpMethod;
      const opId = typeof rawOp.operationId === "string" ? rawOp.operationId.trim() : undefined;
      const entry: SpecOpEntry = {
        method,
        path: pathKey,
        operationId: opId,
        pathLevelParams,
        op: rawOp
      };
      const methodPath = `${method} ${pathKey}`;
      if (byMethodPath.has(methodPath)) {
        throw new CompilerError("duplicate_operation", "Duplicate HTTP method and path in spec");
      }
      byMethodPath.set(methodPath, entry);
      if (opId) {
        if (byOpId.has(opId)) {
          throw new CompilerError("duplicate_operation_id", `Duplicate operationId '${opId}' in spec`);
        }
        byOpId.set(opId, entry);
      }
    }
  }

  // A method/path selector must never resolve to another operation's ID.
  for (const [key, entry] of byMethodPath) {
    if (byOpId.has(key) && byOpId.get(key) !== entry) {
      throw new CompilerError("ambiguous_operation_key", "Operation ID collides with another method/path selector");
    }
  }
  return { byOpId, byMethodPath };
}
