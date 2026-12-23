/**
 * XENO — Cloudflare Access (Zero Trust) Owner Protection & Policy Verification.
 *
 * Strictly distinct from Cloudflare Management OAuth:
 *   - Cloudflare Access authenticates the human owner to `/admin` and `/admin/*` via a signed
 *     RS256 JWT (`Cf-Access-Jwt-Assertion` header or verified `CF_Authorization` cookie) validated
 *     against `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`.
 *   - Access JWTs NEVER authorize Cloudflare Management API mutations, and Management OAuth tokens
 *     NEVER satisfy Cloudflare Access owner authentication.
 *   - Admin-only policy builder guarantees `/admin` and `/admin/*` (including OAuth callbacks)
 *     are protected while `/mcp`, `/mcp/c/*`, `/oauth/token`, `/oauth/register`, `/oauth/revoke`,
 *     `/.well-known/*`, and `/health` remain unblocked for MCP clients.
 *
 * Portable pure Web Crypto (`RSASSA-PKCS1-v1_5` + `SHA-256`): runs identically in Node and
 * Cloudflare Workers (`workerd`) with zero external JWT dependencies.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { Clock, EgressRule, HttpTransport } from "./runtime.js";
import { XenoError } from "./types.js";
import { parseCookies, validatePublicOrigin } from "./validation.js";
import {
  verifyAuthDomainDisjointProved,
  verifyCfAccessJwtDecisionProved,
  verifyCfAccessPathPolicyProved,
  type CfAccessJwtVerdict
} from "../verified/proved-phase16-access.js";

const CF_TEAM_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const CF_AUD_RE = /^[A-Za-z0-9_-]{16,128}$/;
const SIMPLE_EMAIL_RE = /^[^\s@<>",;]+@[^\s@<>",;]+\.[^\s@<>",;]+$/;

export interface CloudflareAccessJwk {
  readonly kty: "RSA";
  readonly kid: string;
  readonly alg?: string;
  readonly use?: string;
  readonly n: string;
  readonly e: string;
}

export interface CloudflareAccessJwksResponse {
  readonly keys: readonly CloudflareAccessJwk[];
}

export interface CloudflareAccessConfig {
  /** Team slug (e.g. "my-team") or exact "https://<team>.cloudflareaccess.com" */
  readonly teamDomain: string;
  /** Cloudflare Access Application Audience (AUD) tag */
  readonly aud: string;
  /** Explicit non-empty allowlist of owner email addresses */
  readonly allowedEmails: readonly string[];
  /** Cache TTL for fetched JWKS keys (default: 5 minutes) */
  readonly jwksCacheTtlMs?: number;
  /** Allowed clock skew in seconds (default: 30 seconds) */
  readonly clockSkewSeconds?: number;
  /** Allow verified CF_Authorization cookie fallback when header is absent (default: true) */
  readonly allowCookieFallback?: boolean;
  /** Optional static JWKS (primarily for deterministic offline tests; live deployments fetch /cdn-cgi/access/certs) */
  readonly staticJwks?: CloudflareAccessJwksResponse;
}

export interface VerifiedCloudflareAccessIdentity {
  readonly domain: "cf_access_identity";
  readonly email: string;
  readonly sub: string;
  readonly iss: string;
  readonly aud: string;
  readonly exp: number;
  readonly iat?: number;
  readonly source: "header" | "cookie";
}

export interface CloudflareAccessVerifyResult {
  readonly ok: boolean;
  readonly verdict: CfAccessJwtVerdict;
  readonly identity?: VerifiedCloudflareAccessIdentity;
  readonly detail?: string;
}

export interface CloudflareAccessAdminAppPayload {
  readonly name: string;
  readonly domain: string;
  readonly destinations: readonly { readonly type: "public"; readonly uri: string }[];
  readonly type: "self_hosted";
  readonly session_duration: string;
  readonly auto_redirect_to_identity: boolean;
  readonly http_only_cookie_attribute: boolean;
  readonly same_site_cookie_attribute: "lax";
  readonly policies: readonly {
    readonly name: string;
    readonly decision: "allow";
    readonly include: readonly { readonly email: { readonly email: string } }[];
  }[];
}

export function normalizeCloudflareAccessTeamDomain(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    throw new XenoError("invalid_access_config", "Cloudflare Access team domain is required.", 400);
  }
  if (CF_TEAM_SLUG_RE.test(trimmed)) {
    return `https://${trimmed}.cloudflareaccess.com`;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new XenoError(
      "invalid_access_config",
      "Cloudflare Access team domain must be a team slug or https://<team>.cloudflareaccess.com.",
      400
    );
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.port !== "" ||
    (parsed.pathname !== "/" && parsed.pathname !== "") ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    throw new XenoError(
      "invalid_access_config",
      "Cloudflare Access team domain must be an exact https://<team>.cloudflareaccess.com origin.",
      400
    );
  }
  const suffix = ".cloudflareaccess.com";
  if (!parsed.hostname.endsWith(suffix)) {
    throw new XenoError(
      "invalid_access_config",
      "Cloudflare Access team domain must end with .cloudflareaccess.com.",
      400
    );
  }
  const slug = parsed.hostname.slice(0, -suffix.length);
  if (!CF_TEAM_SLUG_RE.test(slug)) {
    throw new XenoError("invalid_access_config", "Invalid Cloudflare Access team slug.", 400);
  }
  return `https://${slug}.cloudflareaccess.com`;
}

export function normalizeCloudflareAccessConfig(config: CloudflareAccessConfig): {
  readonly teamDomain: string;
  readonly certsUrl: string;
  readonly aud: string;
  readonly allowedEmails: readonly string[];
  readonly jwksCacheTtlMs: number;
  readonly clockSkewSeconds: number;
  readonly allowCookieFallback: boolean;
  readonly staticJwks?: CloudflareAccessJwksResponse;
} {
  const teamDomain = normalizeCloudflareAccessTeamDomain(config.teamDomain);
  const aud = config.aud.trim();
  if (!CF_AUD_RE.test(aud)) {
    throw new XenoError(
      "invalid_access_config",
      "Cloudflare Access AUD tag must be a 16-128 character alphanumeric/hyphen/underscore token.",
      400
    );
  }
  const emails = Array.from(
    new Set(
      config.allowedEmails
        .map((e) => e.trim().toLowerCase())
        .filter((e) => e.length > 0)
    )
  );
  if (emails.length === 0 || emails.some((e) => !SIMPLE_EMAIL_RE.test(e))) {
    throw new XenoError(
      "invalid_access_config",
      "Cloudflare Access requires at least one valid owner email address in allowedEmails.",
      400
    );
  }
  return {
    teamDomain,
    certsUrl: `${teamDomain}/cdn-cgi/access/certs`,
    aud,
    allowedEmails: emails,
    jwksCacheTtlMs: Math.max(10_000, config.jwksCacheTtlMs ?? 300_000),
    clockSkewSeconds: Math.min(300, Math.max(0, config.clockSkewSeconds ?? 30)),
    allowCookieFallback: config.allowCookieFallback ?? true,
    staticJwks: config.staticJwks
  };
}

export function createCloudflareAccessEgressRule(teamDomain: string): EgressRule {
  const normalized = normalizeCloudflareAccessTeamDomain(teamDomain);
  return {
    origin: normalized,
    exactPaths: ["/cdn-cgi/access/certs"]
  };
}

function base64UrlToBytes(input: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) return null;
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  const bytes = base64UrlToBytes(segment);
  if (!bytes) return null;
  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Detect ambiguous/encoded admin path tricks that could desync edge Access path matching
 * from origin Worker routing (e.g., `/%61dmin`, `/admin%2f...`, `//admin`, `/ADMIN`, `/admin;x`).
 */
export function isAmbiguousAdminPath(rawPathname: string): boolean {
  const lower = rawPathname.toLowerCase();
  if (lower.includes("%2f") || lower.includes("%5c") || lower.includes("\\") || lower.includes(";")) {
    return true;
  }
  if (rawPathname.includes("//") && lower.includes("admin")) {
    return true;
  }
  if ((lower === "/admin" || lower.startsWith("/admin/")) && !(rawPathname === "/admin" || rawPathname.startsWith("/admin/"))) {
    return true;
  }
  try {
    const decoded = decodeURIComponent(rawPathname).toLowerCase();
    if (decoded !== lower && (decoded === "/admin" || decoded.startsWith("/admin/"))) {
      return true;
    }
  } catch {
    return true;
  }
  return false;
}

/**
 * Determine whether a normalized pathname belongs to the Access-protected admin surface.
 * Includes `/admin`, `/admin/*`, `/admin/zotero/callback`, `/admin/connections/.../callback`.
 * Strictly excludes `/mcp`, `/mcp/c/*`, `/oauth/*`, `/.well-known/*`, and `/health`.
 */
export function isAccessProtectedAdminPath(pathname: string): boolean {
  return pathname === "/admin" || pathname.startsWith("/admin/");
}

function matchesAccessDestinationPattern(destination: string, host: string, path: string): boolean {
  const cleaned = destination.trim().replace(/^https?:\/\//i, "");
  const slashIdx = cleaned.indexOf("/");
  const destHost = (slashIdx === -1 ? cleaned : cleaned.slice(0, slashIdx)).toLowerCase();
  const destPath = slashIdx === -1 ? "" : cleaned.slice(slashIdx);
  if (destHost !== host.toLowerCase()) {
    return false;
  }
  if (destPath === "" || destPath === "/" || destPath === "/*") {
    return true;
  }
  if (destPath.endsWith("/*")) {
    const prefix = destPath.slice(0, -1); // includes trailing "/"
    return path.startsWith(prefix);
  }
  if (destPath.endsWith("*")) {
    const prefix = destPath.slice(0, -1);
    return path.startsWith(prefix);
  }
  return path === destPath;
}

/**
 * Fail-closed validator verifying that a set of Cloudflare Access protected destinations
 * covers `/admin` and `/admin/*` while NEVER blocking `/mcp`, `/mcp/c/*`, `/oauth/token`,
 * `/oauth/register`, `/oauth/revoke`, `/.well-known/*`, or `/health`.
 */
export function validateAccessPolicyMcpCompatibility(input: {
  readonly workerOrigin: string;
  readonly protectedDestinations: readonly string[];
  readonly hasOwnerEmailAllowRule: boolean;
}): { readonly valid: boolean; readonly reason: string } {
  const origin = validatePublicOrigin(input.workerOrigin);
  if (!origin.startsWith("https://")) {
    return { valid: false, reason: "https_origin_required" };
  }
  const host = new URL(origin).host;
  const covers = (p: string): boolean =>
    input.protectedDestinations.some((d) => matchesAccessDestinationPattern(d, host, p));

  const protectsAdminRoot = covers("/admin");
  const protectsAdminSubpaths =
    covers("/admin/zotero/callback") && covers("/admin/connections/conn_test/callback");
  const blocksMcpEndpoint = covers("/mcp");
  const blocksMcpConnectionEndpoint = covers("/mcp/c/conn_0123456789abcdef");
  const blocksOAuthToken = covers("/oauth/token");
  const blocksOAuthRegister = covers("/oauth/register");
  const blocksOAuthRevoke = covers("/oauth/revoke");
  const blocksWellKnown =
    covers("/.well-known/oauth-protected-resource") ||
    covers("/.well-known/oauth-authorization-server");
  const blocksHealth = covers("/health");

  const ok = verifyCfAccessPathPolicyProved({
    protectsAdminRoot,
    protectsAdminSubpaths,
    hasOwnerEmailAllowRule: input.hasOwnerEmailAllowRule,
    blocksMcpEndpoint,
    blocksMcpConnectionEndpoint,
    blocksOAuthToken,
    blocksOAuthRegister,
    blocksOAuthRevoke,
    blocksWellKnown,
    blocksHealth
  });

  if (!ok) {
    if (!protectsAdminRoot || !protectsAdminSubpaths) {
      return { valid: false, reason: "admin_paths_not_protected" };
    }
    if (!input.hasOwnerEmailAllowRule) {
      return { valid: false, reason: "owner_email_allow_rule_required" };
    }
    return { valid: false, reason: "mcp_or_oauth_blocked_by_access" };
  }
  return { valid: true, reason: "ok" };
}

/**
 * Build the official Cloudflare Zero Trust Self-Hosted Access Application API payload
 * (`POST /accounts/{account_id}/access/apps`) scoped strictly to `/admin` and `/admin/*`
 * so MCP clients (`/mcp`, `/oauth/token`, `/oauth/register`, `/.well-known/*`, `/health`)
 * remain unblocked and Zotero/provider OAuth callbacks under `/admin/.../callback` inherit
 * the owner's `CF_Authorization` cookie seamlessly on iPhone Safari.
 */
export function buildAdminOnlyAccessAppPayload(input: {
  readonly workerOrigin: string;
  readonly ownerEmails: readonly string[];
  readonly appName?: string;
  readonly sessionDuration?: string;
}): CloudflareAccessAdminAppPayload {
  const origin = validatePublicOrigin(input.workerOrigin);
  if (!origin.startsWith("https://")) {
    throw new XenoError("invalid_access_policy", "Cloudflare Access requires an https:// worker origin.", 400);
  }
  const host = new URL(origin).host;
  if (host === "localhost" || host.startsWith("127.0.0.1") || host.startsWith("[::1]")) {
    throw new XenoError("invalid_access_policy", "Cloudflare Access cannot target localhost origins.", 400);
  }
  const emails = Array.from(
    new Set(
      input.ownerEmails
        .map((e) => e.trim().toLowerCase())
        .filter((e) => e.length > 0)
    )
  );
  if (emails.length === 0 || emails.some((e) => !SIMPLE_EMAIL_RE.test(e))) {
    throw new XenoError("invalid_access_policy", "At least one valid owner email is required for Access.", 400);
  }
  const destinations = [
    { type: "public" as const, uri: `${host}/admin` },
    { type: "public" as const, uri: `${host}/admin/*` }
  ];
  const check = validateAccessPolicyMcpCompatibility({
    workerOrigin: origin,
    protectedDestinations: destinations.map((d) => d.uri),
    hasOwnerEmailAllowRule: true
  });
  if (!check.valid) {
    throw new XenoError("invalid_access_policy", `Access path policy rejected: ${check.reason}`, 400);
  }
  return {
    name: input.appName?.trim() || `XENO Admin (${host})`,
    domain: `${host}/admin`,
    destinations,
    type: "self_hosted",
    session_duration: input.sessionDuration?.trim() || "24h",
    auto_redirect_to_identity: false,
    http_only_cookie_attribute: true,
    same_site_cookie_attribute: "lax",
    policies: [
      {
        name: "XENO Owner Email Allow",
        decision: "allow",
        include: emails.map((email) => ({ email: { email } }))
      }
    ]
  };
}

export class CloudflareAccessVerifier {
  private readonly cfg: ReturnType<typeof normalizeCloudflareAccessConfig>;
  private readonly http: HttpTransport;
  private readonly clock: Clock;
  private cachedKeys: Map<string, CryptoKey> = new Map();
  private cacheExpiresAtMs = 0;

  constructor(config: CloudflareAccessConfig, http: HttpTransport, clock: Clock) {
    this.cfg = normalizeCloudflareAccessConfig(config);
    this.http = http;
    this.clock = clock;
  }

  get teamDomain(): string {
    return this.cfg.teamDomain;
  }

  get aud(): string {
    return this.cfg.aud;
  }

  get allowedEmails(): readonly string[] {
    return this.cfg.allowedEmails;
  }

  private async importRsaPublicKey(jwk: CloudflareAccessJwk): Promise<CryptoKey | null> {
    if (jwk.kty !== "RSA" || !jwk.n || !jwk.e) return null;
    try {
      return await crypto.subtle.importKey(
        "jwk",
        {
          kty: "RSA",
          n: jwk.n,
          e: jwk.e,
          alg: "RS256",
          ext: true
        },
        {
          name: "RSASSA-PKCS1-v1_5",
          hash: "SHA-256"
        },
        false,
        ["verify"]
      );
    } catch {
      return null;
    }
  }

  private async loadKeys(forceRefresh: boolean): Promise<Map<string, CryptoKey>> {
    const now = this.clock.nowMs();
    if (!forceRefresh && this.cachedKeys.size > 0 && now < this.cacheExpiresAtMs) {
      return this.cachedKeys;
    }
    let jwks: CloudflareAccessJwksResponse;
    if (this.cfg.staticJwks) {
      jwks = this.cfg.staticJwks;
    } else {
      const resp = await this.http.send({
        url: this.cfg.certsUrl,
        method: "GET",
        headers: { Accept: "application/json" }
      });
      if (resp.status < 200 || resp.status >= 300) {
        throw new XenoError("access_jwks_unavailable", `Failed to fetch Cloudflare Access JWKS (${resp.status}).`, 503);
      }
      let raw: unknown;
      try {
        raw = JSON.parse(resp.bodyText);
      } catch {
        throw new XenoError("access_jwks_invalid", "Malformed Cloudflare Access JWKS JSON.", 503);
      }
      if (!raw || typeof raw !== "object" || !Array.isArray((raw as { keys?: unknown }).keys)) {
        throw new XenoError("access_jwks_invalid", "Malformed Cloudflare Access JWKS response.", 503);
      }
      jwks = raw as CloudflareAccessJwksResponse;
    }
    const nextMap = new Map<string, CryptoKey>();
    for (const k of jwks.keys) {
      if (!k || typeof k.kid !== "string" || k.kid.length === 0) continue;
      const imported = await this.importRsaPublicKey(k);
      if (imported) {
        nextMap.set(k.kid, imported);
      }
    }
    this.cachedKeys = nextMap;
    this.cacheExpiresAtMs = now + this.cfg.jwksCacheTtlMs;
    return nextMap;
  }

  /**
   * Cryptographically verify an incoming request's Cloudflare Access JWT assertion.
   * Rejects missing/forged/non-RS256/wrong-iss/wrong-aud/expired/unauthorized-email requests fail-closed.
   */
  async verifyRequest(request: Request): Promise<CloudflareAccessVerifyResult> {
    // Domain-separation invariant: only cf_access_identity domain tokens may authorize Access checks.
    if (!verifyAuthDomainDisjointProved("cf_access_identity", "cf_access_identity")) {
      return { ok: false, verdict: "reject_missing_jwt", detail: "Domain check failed." };
    }

    let token = request.headers.get("cf-access-jwt-assertion")?.trim() ?? "";
    let source: "header" | "cookie" = "header";
    if (!token && this.cfg.allowCookieFallback) {
      const cookies = parseCookies(request.headers.get("cookie"));
      const cookieVal = cookies["CF_Authorization"]?.trim() ?? "";
      if (cookieVal) {
        token = cookieVal;
        source = "cookie";
      }
    }

    if (!token) {
      const verdict = verifyCfAccessJwtDecisionProved({
        accessEnabled: true,
        hasJwtAssertion: false,
        algIsRs256: false,
        signatureValid: false,
        issMatchesTeamDomain: false,
        audMatchesApp: false,
        notExpired: false,
        notBeforeValid: false,
        emailPresent: false,
        emailInAllowlist: false
      });
      return { ok: false, verdict, detail: "Missing Cf-Access-Jwt-Assertion token." };
    }

    const parts = token.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      return { ok: false, verdict: "reject_invalid_signature", detail: "Malformed JWT structure." };
    }

    const header = decodeBase64UrlJson(parts[0]);
    const payload = decodeBase64UrlJson(parts[1]);
    const sigBytes = base64UrlToBytes(parts[2]);
    if (!header || !payload || !sigBytes) {
      return { ok: false, verdict: "reject_invalid_signature", detail: "Malformed JWT encoding." };
    }

    const algIsRs256 = header.alg === "RS256";
    const kid = typeof header.kid === "string" ? header.kid : "";

    let signatureValid = false;
    if (algIsRs256 && kid) {
      try {
        let keys = await this.loadKeys(false);
        let pubKey = keys.get(kid);
        if (!pubKey && !this.cfg.staticJwks) {
          keys = await this.loadKeys(true);
          pubKey = keys.get(kid);
        }
        if (pubKey) {
          const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
          const sigCopy = new Uint8Array(sigBytes.byteLength);
          sigCopy.set(sigBytes);
          signatureValid = await crypto.subtle.verify(
            "RSASSA-PKCS1-v1_5",
            pubKey,
            sigCopy,
            signingInput
          );
        }
      } catch {
        signatureValid = false;
      }
    }

    const iss = typeof payload.iss === "string" ? payload.iss : "";
    const issMatchesTeamDomain = iss === this.cfg.teamDomain;

    const rawAud = payload.aud;
    const audList =
      typeof rawAud === "string"
        ? [rawAud]
        : Array.isArray(rawAud)
          ? rawAud.filter((x): x is string => typeof x === "string")
          : [];
    const audMatchesApp = audList.includes(this.cfg.aud);

    const nowSec = Math.floor(this.clock.nowMs() / 1000);
    const exp = typeof payload.exp === "number" && Number.isFinite(payload.exp) ? payload.exp : 0;
    const nbf = typeof payload.nbf === "number" && Number.isFinite(payload.nbf) ? payload.nbf : null;
    const notExpired = exp > 0 && nowSec <= exp + this.cfg.clockSkewSeconds;
    const notBeforeValid = nbf === null || nowSec + this.cfg.clockSkewSeconds >= nbf;

    const rawEmail = typeof payload.email === "string" ? payload.email.trim().toLowerCase() : "";
    const emailPresent = rawEmail.length > 0 && SIMPLE_EMAIL_RE.test(rawEmail);
    const emailInAllowlist = emailPresent && this.cfg.allowedEmails.includes(rawEmail);

    const verdict = verifyCfAccessJwtDecisionProved({
      accessEnabled: true,
      hasJwtAssertion: true,
      algIsRs256,
      signatureValid,
      issMatchesTeamDomain,
      audMatchesApp,
      notExpired,
      notBeforeValid,
      emailPresent,
      emailInAllowlist
    });

    if (verdict !== "accept_owner") {
      return { ok: false, verdict, detail: `Cloudflare Access verification failed: ${verdict}` };
    }

    return {
      ok: true,
      verdict,
      identity: {
        domain: "cf_access_identity",
        email: rawEmail,
        sub: typeof payload.sub === "string" && payload.sub.length > 0 ? payload.sub : rawEmail,
        iss,
        aud: this.cfg.aud,
        exp,
        iat: typeof payload.iat === "number" ? payload.iat : undefined,
        source
      }
    };
  }
}
