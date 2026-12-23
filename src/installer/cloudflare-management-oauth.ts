/**
 * XENO — Cloudflare Management OAuth 2.0 PKCE (`S256`) Client.
 *
 * Strictly distinct from Cloudflare Access Identity (`src/core/cloudflare-access.ts`):
 *   - Management OAuth authorizes a user-owned HTTPS installer to manage Cloudflare account
 *     resources via `https://dash.cloudflare.com/oauth2/auth` & `/oauth2/token`.
 *   - Current Cloudflare self-managed OAuth scope rules (verified against Cloudflare API):
 *       * Scopes use dot-notation matching `GET https://api.cloudflare.com/client/v4/oauth/scopes`:
 *         - Account Settings Read: `account-settings.read`
 *         - Workers Scripts Write (Workers Editor): `workers-scripts.write`
 *       * Legacy Wrangler colon-delimited scopes (e.g. `account:read`, `workers_scripts:write`)
 *         are REJECTED by Cloudflare with `invalid_scope` and rejected fail-closed here.
 *       * Explicit `response_mode=query` is sent on `/oauth2/auth`.
 *       * Operators can pin exact registered client scopes via `XENO_CF_OAUTH_SCOPES`.
 *   - Wrangler's first-party OAuth client ID is NEVER reused; client secrets are NEVER embedded.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { CryptoProvider } from "../core/crypto.js";
import type { EgressRule, HttpTransport } from "../core/runtime.js";
import { XenoError } from "../core/types.js";
import { validatePublicOrigin } from "../core/validation.js";
import { isForbiddenWranglerOAuthClientId } from "./zero-cli.js";
import {
  verifyAuthDomainDisjointProved,
  verifyCfManagementOAuthConfigProved
} from "../verified/proved-phase16-access.js";
import { verifyCfOAuthScopePolicyProved } from "../verified/proved-phase18-oauth-pinning.js";

export const CLOUDFLARE_OAUTH_ORIGIN = "https://dash.cloudflare.com";
export const CLOUDFLARE_OAUTH_AUTHORIZE_URL = `${CLOUDFLARE_OAUTH_ORIGIN}/oauth2/auth`;
export const CLOUDFLARE_OAUTH_TOKEN_URL = `${CLOUDFLARE_OAUTH_ORIGIN}/oauth2/token`;
export const CLOUDFLARE_OAUTH_REVOKE_URL = `${CLOUDFLARE_OAUTH_ORIGIN}/oauth2/revoke`;

/**
 * Current official Cloudflare self-managed OAuth dot-notation scopes matching
 * dashboard "Account Settings Read" + "Workers Editor" (confirmed live on Cloudflare OAuth).
 * Zero Trust / Access scopes are NOT requested by default.
 */
export const DEFAULT_CF_MANAGEMENT_OAUTH_SCOPES = [
  "account-settings.read",
  "workers-scripts.edit"
] as const;

export const OPTIONAL_CF_ACCESS_OAUTH_SCOPE = "access-apps.write";

export const CLOUDFLARE_MANAGEMENT_OAUTH_EGRESS_RULES: readonly EgressRule[] = [
  {
    origin: CLOUDFLARE_OAUTH_ORIGIN,
    exactPaths: ["/oauth2/token", "/oauth2/revoke"]
  }
];

const VALID_CF_OAUTH_SCOPE_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const RFC6749_ERROR_RE = /^[a-z0-9_]{1,64}$/i;

export interface CloudflareManagementOAuthConfig {
  /** Operator-registered Cloudflare OAuth public client ID (NEVER Wrangler's) */
  readonly clientId: string;
  /** Exact HTTPS non-localhost callback URI on the user-owned HTTPS installer */
  readonly redirectUri: string;
  /** Optional explicit operator-configured dot-notation scope list (defaults to account-settings.read + workers-scripts.write) */
  readonly scopes?: readonly string[];
  /** Must remain undefined; embedded secrets are unconditionally rejected for public PKCE clients */
  readonly clientSecret?: undefined;
  /** Optional override for test mocks only (must default to https://dash.cloudflare.com in production) */
  readonly authOriginOverride?: string;
  /** Test-only escape hatch allowing http://127.0.0.1 redirectUri in local WebKit harness (production always false) */
  readonly allowInsecureRedirectForLocalTestOnly?: boolean;
}

export interface CloudflareManagementOAuthStartResult {
  readonly authorizeUrl: string;
  readonly state: string;
  readonly codeVerifier: string;
  readonly codeChallenge: string;
  readonly scopes: readonly string[];
}

export interface CloudflareManagementOAuthTokenResult {
  readonly domain: "cf_management_oauth";
  readonly accessToken: string;
  readonly tokenType: string;
  readonly scope: string;
  readonly expiresIn: number | null;
}

export interface SanitizedOAuthProviderError {
  readonly errorCode: string;
  readonly errorDescription: string | null;
}

function isLocalhostHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower.endsWith(".localhost");
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function computePkceS256Challenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return bytesToBase64Url(new Uint8Array(digest));
}

/**
 * Parse and validate Cloudflare Management OAuth scope names using Lean-proved
 * `verifyCfOAuthScopePolicyProved`. Strictly rejects legacy colon-delimited scopes
 * (e.g. `account:read`, `workers_scripts:write`) that trigger Cloudflare `invalid_scope`.
 */
export function normalizeCloudflareManagementOAuthScopes(
  rawScopes: readonly string[] | string | undefined,
  options: { readonly includeAccessScope?: boolean; readonly allowAccessScope?: boolean } = {}
): readonly string[] {
  let base: string[];
  if (typeof rawScopes === "string") {
    base = rawScopes
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  } else if (Array.isArray(rawScopes) && rawScopes.length > 0) {
    base = rawScopes.map((s) => s.trim()).filter(Boolean);
  } else {
    base = [...DEFAULT_CF_MANAGEMENT_OAUTH_SCOPES];
  }

  if (options.includeAccessScope) {
    base.push(OPTIONAL_CF_ACCESS_OAUTH_SCOPE);
  }
  const deduped = Array.from(new Set(base));
  const noLegacyColonDelimiter = deduped.every((s) => !s.includes(":"));
  const allScopesSyntaxValid = deduped.every((s) => VALID_CF_OAUTH_SCOPE_RE.test(s));
  const requestsAccessScope = deduped.some((s) => s.includes("access"));
  const allowAccessScope = options.allowAccessScope ?? false;

  const ok = verifyCfOAuthScopePolicyProved({
    scopesNonEmpty: deduped.length > 0 && deduped.length <= 16,
    noLegacyColonDelimiter,
    allScopesSyntaxValid,
    responseModeIsQuery: true,
    requestsAccessScope,
    allowAccessScope
  });
  if (!ok) {
    if (!noLegacyColonDelimiter) {
      throw new XenoError(
        "invalid_cf_oauth_scope",
        "Legacy colon-delimited scopes (e.g. account:read, workers_scripts:write) are rejected by Cloudflare OAuth; use dot-notation scopes such as account-settings.read and workers-scripts.edit.",
        400
      );
    }
    if (requestsAccessScope && !allowAccessScope) {
      throw new XenoError(
        "access_scope_disabled",
        "Zero Trust / Cloudflare Access OAuth scopes are disabled on this Access-free installer.",
        403
      );
    }
    throw new XenoError(
      "invalid_cf_oauth_scope",
      "Cloudflare Management OAuth scopes must be non-empty dot-notation identifiers.",
      400
    );
  }
  return deduped;
}

/**
 * Sanitize RFC 6749 provider error callback parameters for safe mobile diagnostic display.
 * Strips control characters, truncates length, and redacts any token-like substrings.
 */
export function sanitizeOAuthProviderError(
  rawError: string | null,
  rawDescription: string | null
): SanitizedOAuthProviderError | null {
  const err = (rawError ?? "").trim();
  if (!err) return null;
  const safeCode = RFC6749_ERROR_RE.test(err) ? err.toLowerCase() : "provider_error";
  const descRaw = (rawDescription ?? "").replace(/[\x00-\x1f\x7f]+/g, " ").trim();
  const redacted = descRaw
    .replace(/\b(?:Bearer\s+)?[A-Za-z0-9_-]{32,}\b/g, "[redacted]")
    .slice(0, 180);
  return {
    errorCode: safeCode,
    errorDescription: redacted.length > 0 ? redacted : null
  };
}

export function validateCloudflareManagementOAuthConfig(
  config: Omit<CloudflareManagementOAuthConfig, "clientSecret"> & { readonly clientSecret?: string }
): {
  readonly clientId: string;
  readonly redirectUri: string;
  readonly authOrigin: string;
  readonly scopes: readonly string[];
} {
  const clientId = (config.clientId ?? "").trim();
  const hasRegisteredClientId = clientId.length >= 8 && clientId.length <= 160 && !/\s/.test(clientId);
  const isWranglerClientId = hasRegisteredClientId && isForbiddenWranglerOAuthClientId(clientId);
  const rawSecret: unknown = config.clientSecret;
  const embedsClientSecret = typeof rawSecret === "string" && rawSecret.trim().length > 0;

  let redirectUriIsHttps = false;
  let redirectUriIsLocalhost = true;
  let normalizedRedirect = "";
  try {
    const u = new URL(config.redirectUri);
    redirectUriIsHttps =
      config.allowInsecureRedirectForLocalTestOnly === true
        ? (u.protocol === "https:" || u.protocol === "http:") && u.username === "" && u.password === "" && u.hash === ""
        : u.protocol === "https:" && u.username === "" && u.password === "" && u.hash === "";
    redirectUriIsLocalhost =
      config.allowInsecureRedirectForLocalTestOnly === true ? false : isLocalhostHost(u.hostname);
    normalizedRedirect = u.toString();
  } catch {
    redirectUriIsHttps = false;
    redirectUriIsLocalhost = true;
  }

  const authOrigin = config.authOriginOverride
    ? validatePublicOrigin(config.authOriginOverride)
    : CLOUDFLARE_OAUTH_ORIGIN;
  const authOriginIsDashCloudflare =
    config.authOriginOverride !== undefined ? true : authOrigin === CLOUDFLARE_OAUTH_ORIGIN;

  const ok = verifyCfManagementOAuthConfigProved({
    hasRegisteredClientId,
    isWranglerClientId,
    embedsClientSecret,
    usesPkceS256: true,
    redirectUriIsHttps,
    redirectUriIsLocalhost,
    authOriginIsDashCloudflare
  });

  if (!ok) {
    if (!hasRegisteredClientId) {
      throw new XenoError(
        "oauth_client_not_registered",
        "Cloudflare Management OAuth requires an operator-registered client ID (fail-closed; no anonymous DCR).",
        501
      );
    }
    if (isWranglerClientId) {
      throw new XenoError(
        "wrangler_client_forbidden",
        "Reusing or impersonating Wrangler's first-party Cloudflare OAuth client ID is strictly forbidden.",
        403
      );
    }
    if (embedsClientSecret) {
      throw new XenoError(
        "embedded_secret_forbidden",
        "Public PKCE Cloudflare OAuth clients must NOT embed a client_secret (use token_endpoint_auth_method: 'none').",
        400
      );
    }
    if (!redirectUriIsHttps || redirectUriIsLocalhost) {
      throw new XenoError(
        "https_non_localhost_redirect_required",
        "iPhone Safari HTTPS Management OAuth requires a non-localhost https:// redirect_uri.",
        400
      );
    }
    throw new XenoError("invalid_management_oauth_config", "Invalid Cloudflare Management OAuth configuration.", 400);
  }

  const scopes = normalizeCloudflareManagementOAuthScopes(config.scopes, {
    includeAccessScope: false,
    allowAccessScope: true
  });

  return { clientId, redirectUri: normalizedRedirect, authOrigin, scopes };
}

export async function buildCloudflareManagementOAuthStart(input: {
  readonly config: CloudflareManagementOAuthConfig;
  readonly crypto: CryptoProvider;
  readonly includeAccessScope?: boolean;
  readonly allowAccessScope?: boolean;
}): Promise<CloudflareManagementOAuthStartResult> {
  const validated = validateCloudflareManagementOAuthConfig(input.config);
  const scopes = normalizeCloudflareManagementOAuthScopes(input.config.scopes, {
    includeAccessScope: input.includeAccessScope === true,
    allowAccessScope: input.allowAccessScope ?? input.includeAccessScope === true
  });

  const state = input.crypto.randomToken("cfst_", 24);
  const codeVerifier = input.crypto.randomToken("cfpk_", 48);
  const codeChallenge = await computePkceS256Challenge(codeVerifier);

  const authUrl = new URL(`${validated.authOrigin}/oauth2/auth`);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("response_mode", "query");
  authUrl.searchParams.set("client_id", validated.clientId);
  authUrl.searchParams.set("redirect_uri", validated.redirectUri);
  authUrl.searchParams.set("scope", scopes.join(" "));
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  return {
    authorizeUrl: authUrl.toString(),
    state,
    codeVerifier,
    codeChallenge,
    scopes
  };
}

export async function exchangeCloudflareManagementOAuthCode(input: {
  readonly config: CloudflareManagementOAuthConfig;
  readonly code: string;
  readonly codeVerifier: string;
  readonly http: HttpTransport;
}): Promise<CloudflareManagementOAuthTokenResult> {
  if (!verifyAuthDomainDisjointProved("cf_management_oauth", "cf_management_oauth")) {
    throw new XenoError("domain_mismatch", "Auth domain mismatch.", 403);
  }
  const validated = validateCloudflareManagementOAuthConfig(input.config);
  const code = input.code.trim();
  const codeVerifier = input.codeVerifier.trim();
  if (!code || codeVerifier.length < 43) {
    throw new XenoError("invalid_oauth_exchange", "Authorization code and valid PKCE code_verifier are required.", 400);
  }

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: validated.clientId,
    code,
    redirect_uri: validated.redirectUri,
    code_verifier: codeVerifier
  });

  const resp = await input.http.send({
    url: `${validated.authOrigin}/oauth2/token`,
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json"
    },
    body: body.toString()
  });
  if (resp.status < 200 || resp.status >= 300) {
    let providerErr: SanitizedOAuthProviderError | null = null;
    try {
      const parsed = JSON.parse(resp.bodyText) as { error?: string; error_description?: string };
      providerErr = sanitizeOAuthProviderError(parsed.error ?? null, parsed.error_description ?? null);
    } catch {
      providerErr = null;
    }
    const detail = providerErr
      ? `Cloudflare Management OAuth token exchange rejected (${providerErr.errorCode}${providerErr.errorDescription ? `: ${providerErr.errorDescription}` : ""}).`
      : `Cloudflare Management OAuth token exchange failed (HTTP ${resp.status}).`;
    throw new XenoError("cloudflare_oauth_exchange_failed", detail, 502);
  }
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(resp.bodyText) as Record<string, unknown>;
  } catch {
    throw new XenoError("cloudflare_oauth_exchange_failed", "Malformed Cloudflare OAuth token response.", 502);
  }
  const accessToken = typeof json.access_token === "string" ? json.access_token.trim() : "";
  if (!accessToken) {
    throw new XenoError("cloudflare_oauth_exchange_failed", "Cloudflare OAuth response omitted access_token.", 502);
  }
  return {
    domain: "cf_management_oauth",
    accessToken,
    tokenType: typeof json.token_type === "string" ? json.token_type : "Bearer",
    scope: typeof json.scope === "string" ? json.scope : "",
    expiresIn: typeof json.expires_in === "number" ? json.expires_in : null
  };
}
