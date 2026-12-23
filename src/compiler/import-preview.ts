/**
 * XENO — Advisory OpenAPI import preview. Registration still compiles the original specification.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { assertPinnedPublicHttpsUrl } from "../core/upstream-oauth2.js";
import { CompilerError, type CompiledAuthStrategy, type CompiledServiceIR, type OperationEffect, type SupportedHttpMethod } from "./ir.js";
import { discoverOperationAuth } from "./security.js";
import { indexSpecOperations, isRecord, normalizeSpecDocument, validateSpecServer } from "./spec.js";

interface ImportOperation {
  operationKey: string;
  method: SupportedHttpMethod;
  path: string;
  operationId: string | null;
  effect: OperationEffect;
  destructive: boolean;
  auth: CompiledAuthStrategy | null;
  unsupportedReason: string | null;
}

export type OpenApiImportPreview = {
  sourceSpecVersion: CompiledServiceIR["sourceSpecVersion"];
  baseOrigin: string;
  basePath: string;
  operations: ImportOperation[];
};

/** Discovery is advisory. Registration re-parses the original text and compiles the selected allowlist. */
export function inspectOpenApiForImport(spec: string): OpenApiImportPreview {
  const { doc, paths, sourceSpecVersion } = normalizeSpecDocument(spec, "auto");
  const server = Array.isArray(doc.servers) ? doc.servers[0] : undefined;
  if (!isRecord(server) || typeof server.url !== "string") {
    throw new CompilerError("missing_servers", "An explicit HTTPS server is required");
  }
  const baseOrigin = assertPinnedPublicHttpsUrl(server.url, "API server").origin;
  const basePath = validateSpecServer(doc, baseOrigin, undefined);
  const { byMethodPath } = indexSpecOperations(paths);
  if (byMethodPath.size > 1024) throw new CompilerError("too_many_candidates", "Import supports up to 1024 candidate operations");
  const operations = [...byMethodPath].map(([operationKey, entry]): ImportOperation => {
    const candidate: Omit<ImportOperation, "auth" | "unsupportedReason"> = {
      operationKey,
      method: entry.method,
      path: entry.path,
      operationId: entry.operationId ?? null,
      effect: entry.method === "GET" || entry.method === "HEAD" ? "read" : "write",
      destructive: entry.method === "DELETE"
    };
    try {
      if (entry.op.servers !== undefined || entry.op.callbacks !== undefined) {
        throw new CompilerError("unsupported_construct", "Operation server overrides and callbacks are forbidden");
      }
      return { ...candidate, auth: discoverOperationAuth(doc, entry), unsupportedReason: null };
    } catch (err) {
      if (!(err instanceof CompilerError)) throw err;
      return { ...candidate, auth: null, unsupportedReason: err.code };
    }
  });
  return { sourceSpecVersion, baseOrigin, basePath, operations };
}
