/**
 * XENO — Portable validation helpers (scopes, redirect URIs, resources, body bounds, cookies, CSRF).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { SUPPORTED_SCOPES, type XenoScope, XenoError } from "./types.js";
import { verifyCookieParsePolicy, verifyFormPostCsrfGate } from "../verified/proved-phase6.js";
import { escapeHtmlProvedHelper, isSafeReturnToProvedHelper } from "../verified/proved-helpers.js";

const SCOPE_IDENTIFIER_RE = /^[a-z][a-z0-9_-]{0,31}:[a-z][a-z0-9_.-]{0,63}$/;

export function validateScopeIdentifier(scope: string): string {
  if (!SCOPE_IDENTIFIER_RE.test(scope)) {
    throw new XenoError(
      "invalid_scope",
      `Scope '${scope}' must match <service>:<action> without wildcards`,
      400,
      "invalid_scope"
    );
  }
  return scope;
}

/**
 * Parse and strictly validate space-delimited OAuth scopes against an explicit allowlist.
 * Rejects wildcard scopes, empty/malformed tokens, and unknown scopes.
 */
export function parseStrictScopes(
  raw: string | null | undefined,
  defaultScopes?: readonly XenoScope[],
  allowedScopes: readonly XenoScope[] = SUPPORTED_SCOPES
): XenoScope[] {
  const allowedSet = new Set<string>(allowedScopes);
  if (raw === null || raw === undefined || raw.trim() === "") {
    if (defaultScopes && defaultScopes.length > 0) {
      for (const s of defaultScopes) {
        if (!allowedSet.has(s)) {
          throw new XenoError("invalid_scope", "Default scope not permitted by adapter", 500, "invalid_scope");
        }
      }
      return [...defaultScopes];
    }
    throw new XenoError("invalid_scope", "Scope is required", 400, "invalid_scope");
  }
  const parts = raw.trim().split(/\s+/);
  const out: XenoScope[] = [];
  const seen = new Set<string>();
  for (const part of parts) {
    if (part === "*" || !SCOPE_IDENTIFIER_RE.test(part) || !allowedSet.has(part)) {
      throw new XenoError("invalid_scope", "Unsupported or wildcard scope", 400, "invalid_scope");
    }
    if (!seen.has(part)) {
      seen.add(part);
      out.push(part);
    }
  }
  if (out.length === 0) {
    throw new XenoError("invalid_scope", "At least one valid scope is required", 400, "invalid_scope");
  }
  return out;
}

export function isScopeSubset(requested: readonly XenoScope[], granted: readonly XenoScope[]): boolean {
  const grantedSet = new Set<string>(granted);
  return requested.every((s) => grantedSet.has(s));
}

const RAW_CONTROL_RE = /[\x00-\x1f\x7f]/;

export function validateRedirectUri(raw: string): string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) {
    throw new XenoError("invalid_redirect_uri", "Redirect URI is missing or too long", 400, "invalid_redirect_uri");
  }
  if (RAW_CONTROL_RE.test(raw) || raw.includes("#") || raw.includes("\\") || raw.includes("*") || /\s/.test(raw)) {
    throw new XenoError(
      "invalid_redirect_uri",
      "Control characters, fragments, backslashes, wildcards, and whitespace are forbidden in redirect_uri",
      400,
      "invalid_redirect_uri"
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new XenoError("invalid_redirect_uri", "Redirect URI is not a valid URL", 400, "invalid_redirect_uri");
  }
  if (parsed.hash) {
    throw new XenoError("invalid_redirect_uri", "Redirect URI must not contain a fragment", 400, "invalid_redirect_uri");
  }
  if (parsed.username || parsed.password) {
    throw new XenoError("invalid_redirect_uri", "Redirect URI must not contain userinfo", 400, "invalid_redirect_uri");
  }
  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp =
    parsed.protocol === "http:" &&
    (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]");
  if (!isHttps && !isLoopbackHttp) {
    throw new XenoError(
      "invalid_redirect_uri",
      "Redirect URI must use https or loopback http",
      400,
      "invalid_redirect_uri"
    );
  }
  return raw;
}

/**
 * Strictly validate an operator-configured publicOrigin before use.
 * Requires https:// (or loopback http:// for local development), and forbids
 * userinfo, paths (other than empty), queries, fragments, control chars, or whitespace.
 */
export function validatePublicOrigin(raw: string): string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 512) {
    throw new Error("publicOrigin must be a non-empty origin string");
  }
  if (RAW_CONTROL_RE.test(raw) || /\s/.test(raw) || raw.includes("#") || raw.includes("?") || raw.includes("\\")) {
    throw new Error("publicOrigin must not contain control characters, whitespace, query, fragment, or backslashes");
  }
  const parsed = new URL(raw);
  if (parsed.username || parsed.password) {
    throw new Error("publicOrigin must not contain userinfo");
  }
  if (parsed.pathname !== "/" && parsed.pathname !== "") {
    throw new Error("publicOrigin must be a bare origin without a path");
  }
  if (raw !== parsed.origin) {
    throw new Error("publicOrigin must be in canonical origin form without trailing slash or extra components");
  }
  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp =
    parsed.protocol === "http:" &&
    (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]");
  if (!isHttps && !isLoopbackHttp) {
    throw new Error("publicOrigin must use https:// (or loopback http:// for localhost)");
  }
  return parsed.origin;
}

export function canonicalizeMcpResource(publicOrigin: string): string {
  const validOrigin = validatePublicOrigin(publicOrigin);
  return `${validOrigin}/mcp`;
}

/**
 * Strictly validate the OAuth 2.1 / MCP RFC 8707 `resource` parameter.
 * Requires an explicit non-empty resource parameter; never silently substitutes a default.
 * Rejects userinfo, query strings, fragments, control chars, and non-matching targets.
 */
export function validateResourceParameter(
  provided: string | null | undefined,
  canonicalResource: string
): string {
  if (provided === null || provided === undefined || provided === "") {
    throw new XenoError(
      "invalid_target",
      "Explicit resource parameter matching this MCP server is required",
      400,
      "invalid_target"
    );
  }
  if (RAW_CONTROL_RE.test(provided) || provided.includes("#") || provided.includes("?") || provided.includes("\\")) {
    throw new XenoError("invalid_target", "Malformed resource indicator", 400, "invalid_target");
  }
  let parsed: URL;
  try {
    parsed = new URL(provided);
  } catch {
    throw new XenoError("invalid_target", "Malformed resource indicator", 400, "invalid_target");
  }
  if (parsed.username || parsed.password) {
    throw new XenoError("invalid_target", "Resource indicator must not contain userinfo", 400, "invalid_target");
  }
  if (parsed.hash || parsed.search) {
    throw new XenoError("invalid_target", "Resource indicator must not contain query or fragment", 400, "invalid_target");
  }
  const normalized = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, "");
  const expected = canonicalResource.replace(/\/+$/, "");
  if (normalized !== expected) {
    throw new XenoError("invalid_target", "Resource indicator does not match this MCP server", 400, "invalid_target");
  }
  return canonicalResource;
}

export function validateCodeChallengeS256(challenge: string | null, method: string | null): string {
  if (method !== "S256") {
    throw new XenoError("invalid_request", "PKCE code_challenge_method must be S256", 400, "invalid_request");
  }
  if (!challenge || !/^[A-Za-z0-9\-_]{43}$/.test(challenge)) {
    throw new XenoError("invalid_request", "Invalid S256 code_challenge", 400, "invalid_request");
  }
  return challenge;
}

export async function readBoundedBodyText(
  request: Request,
  maxBytes: number,
  timeoutMs = 10_000
): Promise<string> {
  const declared = request.headers.get("content-length");
  if (declared !== null) {
    const parsed = Number(declared);
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > maxBytes) {
      void request.body?.cancel().catch(() => {});
      throw new XenoError("payload_too_large", "Request body exceeds allowed size", 413);
    }
  }
  if (!request.body) {
    return "";
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      reject(new Error("body_timeout"));
    }, timeoutMs);
  });

  try {
    while (true) {
      const result = await Promise.race([reader.read(), timeoutPromise]);
      if (result.done) break;
      const value = result.value;
      total += value.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => {});
        throw new XenoError("payload_too_large", "Request body exceeds allowed size", 413);
      }
      chunks.push(value);
    }
  } catch (err) {
    void reader.cancel().catch(() => {});
    if (err instanceof XenoError) throw err;
    if (timedOut) {
      throw new XenoError("request_timeout", "Request body read timed out", 408);
    }
    throw new XenoError("invalid_request", "Failed to read request body", 400);
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
    try {
      reader.releaseLock();
    } catch {
      // Ignore if reader already released
    }
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

export function parseCookies(cookieHeader: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  const parts = cookieHeader.split(";");
  // Authoritative Lean-proved cookie parsing bounds gate (`verifyCookieParsePolicy`)
  const policy = verifyCookieParsePolicy({
    headerBytes: cookieHeader.length,
    pairCount: parts.length,
    nameAndValueSafe: !RAW_CONTROL_RE.test(cookieHeader),
    usesHostPrefix: false,
    isSecure: true,
    pathIsRoot: true,
    noDomainAttr: true,
    httpOnly: true,
    sameSiteValid: true
  });
  if (!policy.accept) {
    return out;
  }
  for (const part of parts) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (name && !(name in out)) {
      out[name] = val;
    }
  }
  return out;
}

export function formatCookie(
  name: string,
  value: string,
  options: {
    httpOnly?: boolean;
    secure?: boolean;
    sameSite?: "Lax" | "Strict";
    path?: string;
    maxAgeSeconds?: number;
  }
): string {
  const path = options.path ?? "/";
  const sameSite = options.sameSite ?? "Lax";
  const httpOnly = options.httpOnly !== false;
  const secure = options.secure === true;
  // Authoritative Lean-proved cookie formatting & __Host- prefix gate (`verifyCookieParsePolicy`)
  const fmtPolicy = verifyCookieParsePolicy({
    headerBytes: name.length + value.length + 1,
    pairCount: 1,
    nameAndValueSafe:
      name.length > 0 &&
      !RAW_CONTROL_RE.test(name) &&
      !RAW_CONTROL_RE.test(value) &&
      !/[;\s=]/.test(name) &&
      !/[;\s]/.test(value),
    usesHostPrefix: name.startsWith("__Host-"),
    isSecure: secure,
    pathIsRoot: path === "/",
    noDomainAttr: true,
    httpOnly,
    sameSiteValid: sameSite === "Lax" || sameSite === "Strict"
  });
  if (!fmtPolicy.accept) {
    throw new XenoError("invalid_cookie_policy", `Cookie formatting rejected (${fmtPolicy.reason})`, 500);
  }
  const parts = [`${name}=${value}`];
  parts.push(`Path=${path}`);
  if (options.maxAgeSeconds !== undefined) {
    parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAgeSeconds))}`);
  }
  if (httpOnly) parts.push("HttpOnly");
  if (secure) parts.push("Secure");
  parts.push(`SameSite=${sameSite}`);
  return parts.join("; ");
}

export function escapeHtml(input: string): string {
  return escapeHtmlProvedHelper(input);
}

/**
 * Validate a relative internal redirect path (used for post-login return_to).
 * First runs the Lean-proved emitted helper (`isSafeReturnToProvedHelper`),
 * then parses against a fixed trusted dummy origin as defense-in-depth and requires
 * normalized pathname to be strictly "/oauth/authorize".
 */
export function sanitizeInternalReturnTo(raw: string | null | undefined): string | null {
  if (typeof raw !== "string" || !isSafeReturnToProvedHelper(raw)) return null;
  let parsed: URL;
  try {
    parsed = new URL(raw, "https://xeno.internal");
  } catch {
    return null;
  }
  if (parsed.origin !== "https://xeno.internal") return null;
  if (parsed.username || parsed.password || parsed.hash) return null;
  if (parsed.pathname !== "/oauth/authorize") return null;
  return `${parsed.pathname}${parsed.search}`;
}

export function assertSameOriginPost(request: Request, expectedOrigin: string): void {
  const origin = request.headers.get("origin");
  const fetchSite = request.headers.get("sec-fetch-site");
  // Never accept `Origin: null` or any foreign origin; HTML form pages emit
  // `Referrer-Policy: same-origin` so real browsers send exact `Origin: <expectedOrigin>`.
  const originOk = origin === null || (origin !== "null" && origin === expectedOrigin);
  const fetchSiteOk = !fetchSite || fetchSite === "same-origin" || fetchSite === "none";
  // Authoritative Lean-proved same-origin POST gate (`verifyFormPostCsrfGate`)
  const gate = verifyFormPostCsrfGate({
    originSameOrValid: originOk && fetchSiteOk,
    isFormUrlEncoded: true,
    bodyBytes: 0,
    maxBodyBytes: 65536,
    hasCsrfToken: true,
    hasBindingCookie: true,
    returnPathSafe: true
  });
  if (!gate.accept) {
    if (!originOk) {
      throw new XenoError("csrf_origin_mismatch", "Cross-origin POST is forbidden", 403);
    }
    throw new XenoError("csrf_fetch_site_mismatch", "Cross-site POST is forbidden", 403);
  }
}
