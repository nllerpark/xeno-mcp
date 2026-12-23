/**
 * XENO — Outbound credential header validation and reflection checks.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { XenoError } from "./types.js";
import { genericApiKeyHeaderAllowedProved, rawAuthorizationHeaderProved } from "../verified/proved-phase9-codecs.js";

const RAW_CONTROL_RE = /[\x00-\x1f\x7f]/;
const HEADER_NAME_RE = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;

export type OutboundCredentialStrategy =
  | { type: "none" }
  | { type: "bearer"; token: string }
  | { type: "apiKeyHeader"; headerName: string; apiKey: string }
  | { type: "apiKeyAuthorization"; apiKey: string };

/** Validate and attach one outbound credential, with Authorization reserved for its explicit strategies. */
export function applyOutboundCredentialHeader(
  headers: Record<string, string>,
  strategy: OutboundCredentialStrategy
): void {
  const hasExistingAuthorization = Object.keys(headers).some((name) => !genericApiKeyHeaderAllowedProved(name));
  if (hasExistingAuthorization) {
    throw new XenoError("invalid_outbound_header", "Preexisting Authorization header is forbidden", 500);
  }
  if (strategy.type === "none") return;
  if (strategy.type === "apiKeyAuthorization") {
    const header = rawAuthorizationHeaderProved(strategy.apiKey, hasExistingAuthorization);
    if (!header) {
      throw new XenoError("invalid_outbound_credential", "Refused to attach malformed raw Authorization API key", 500);
    }
    headers[header[0]] = header[1];
    return;
  }
  if (strategy.type === "bearer") {
    if (!strategy.token || RAW_CONTROL_RE.test(strategy.token) || /\s/.test(strategy.token)) {
      throw new XenoError(
        "invalid_outbound_credential",
        "Refused to attach malformed or control-character-bearing bearer token",
        500
      );
    }
    headers.Authorization = `Bearer ${strategy.token}`;
    return;
  }
  if (strategy.type !== "apiKeyHeader" || typeof strategy.headerName !== "string" ||
      !HEADER_NAME_RE.test(strategy.headerName) || !genericApiKeyHeaderAllowedProved(strategy.headerName)) {
    throw new XenoError("invalid_outbound_header", "Invalid outbound credential header name", 500);
  }
  if (!strategy.apiKey || RAW_CONTROL_RE.test(strategy.apiKey)) {
    throw new XenoError(
      "invalid_outbound_credential",
      "Refused to attach malformed or control-character-bearing API key header",
      500
    );
  }
  headers[strategy.headerName] = strategy.apiKey;
}

/** Fail closed if an upstream result reflects the raw credential, including JSON-escaped values. */
export function assertNoRawAuthorizationEcho(data: unknown, apiKey: string | undefined): void {
  if (apiKey && JSON.stringify(data)?.includes(JSON.stringify(apiKey).slice(1, -1))) {
    throw new XenoError("upstream_credential_echo", "Upstream response contained a credential and was refused", 502);
  }
}

/** Strip transport-provided error details if they contain the resolved credential. */
export function sanitizeRawAuthorizationError(err: unknown, apiKey: string | undefined): unknown {
  if (typeof apiKey === "string" && apiKey && err instanceof Error &&
      [err.name, err.message, err instanceof XenoError ? err.code : ""].some((v) =>
        v.includes(apiKey) || v.includes(JSON.stringify(apiKey).slice(1, -1)))) {
    return new XenoError("upstream_credential_echo", "Upstream error contained a credential and was refused", 502);
  }
  return err;
}
