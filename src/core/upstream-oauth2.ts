/**
 * XENO — Provider-neutral upstream OAuth 2.0 Authorization Code + PKCE (S256) credential acquisition,
 * encrypted durable token vault lifecycle, single-flight + CAS refresh rotation, and separate
 * outbound credential-application helpers.
 *
 * Strictly separated from:
 *   1. Downstream MCP OAuth 2.1 server (MCP client <-> XENO)
 *   2. Outbound HTTP credential application (Bearer / API-key header attachment)
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { CryptoProvider } from "./crypto.js";
import {
  assertValidSecretRefName,
  type Clock,
  type EgressRule,
  type HttpTransport,
  type Logger,
  PinnedEgressTransport,
  type SecretStore
} from "./runtime.js";
import type { AtomicStateStore } from "./store.js";
import { XenoError } from "./types.js";
import { isScopeSubset, validateRedirectUri } from "./validation.js";
import {
  decideTokenFreshWithSkew,
  decideUpstreamCallback,
  decideUpstreamRefreshCas
} from "../verified/bridge.js";
export {
  applyOutboundCredentialHeader,
  assertNoRawAuthorizationEcho,
  sanitizeRawAuthorizationError,
  type OutboundCredentialStrategy
} from "./outbound-credentials.js";

const RAW_CONTROL_RE = /[\x00-\x1f\x7f]/;
const IPV4_LITERAL_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const NUMERIC_HOST_RE = /^(0x[0-9a-f]+|\d+)$/i;

/**
 * Validate a pinned HTTPS endpoint URL for upstream OAuth / API use.
 * Rejects plain HTTP, userinfo, queries, fragments, template braces, control chars,
 * raw IP literals (v4/v6/numeric), and local/private DNS suffixes (.localhost, .local, .internal).
 *
 * NOTE: Hostname pinning prevents static SSRF literals, but does NOT eliminate runtime DNS
 * rebinding or malicious authoritative DNS resolution (trusted host-runtime network boundary).
 */
export function assertPinnedPublicHttpsUrl(rawUrl: string, label: string): URL {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 2048) {
    throw new XenoError("invalid_pinned_url", `${label} must be a non-empty HTTPS URL`, 400);
  }
  if (RAW_CONTROL_RE.test(rawUrl) || /[\s\\{}#?]/.test(rawUrl) || /%2f|%2e/i.test(rawUrl)) {
    throw new XenoError("invalid_pinned_url", `${label} contains forbidden characters`, 400);
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new XenoError("invalid_pinned_url", `${label} is not a valid URL`, 400);
  }
  if (parsed.protocol !== "https:") {
    throw new XenoError("https_required", `${label} must use https://`, 400);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new XenoError(
      "invalid_pinned_url",
      `${label} must not contain userinfo, query, or fragment`,
      400
    );
  }
  const host = parsed.hostname.toLowerCase();
  if (
    !host.includes(".") ||
    host.endsWith(".") ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".localdomain") ||
    host.endsWith(".internal") ||
    host.endsWith(".intranet") ||
    host.endsWith(".corp") ||
    host.endsWith(".home.arpa") ||
    host.startsWith("[") ||
    host.includes(":") ||
    IPV4_LITERAL_RE.test(host) ||
    NUMERIC_HOST_RE.test(host)
  ) {
    throw new XenoError(
      "ssrf_host_blocked",
      `${label} hostname '${host}' is a raw IP literal, single-label host, or private/local hostname and is forbidden`,
      400
    );
  }
  return parsed;
}

export interface UpstreamOAuth2Config {
  readonly providerId: string;
  /** Pinned canonical HTTPS issuer URL (used for RFC 9207 `iss` mix-up validation) */
  readonly issuer: string;
  /** Pinned HTTPS authorization endpoint URL */
  readonly authorizationEndpoint: string;
  /** Pinned HTTPS token endpoint URL */
  readonly tokenEndpoint: string;
  /** Exact callback redirect_uri registered for this XENO deployment */
  readonly redirectUri: string;
  /** Host SecretStore ref for OAuth 2.0 client_id */
  readonly clientIdSecretRef: string;
  /** Optional Host SecretStore ref for confidential OAuth 2.0 client_secret */
  readonly clientSecretRef?: string;
  /** Operator-approved maximum upstream OAuth scopes (non-empty; never wildcard) */
  readonly allowedScopes: readonly string[];
  /** When true, callback MUST include `iss` query param matching pinned `issuer` (RFC 9207) */
  readonly requireIssParam?: boolean;
  /** When true, refresh responses MUST return a rotated refresh_token */
  readonly requireRefreshRotation?: boolean;
  readonly stateTtlSeconds?: number;
  readonly expirySkewSeconds?: number;
}

export interface UpstreamOAuth2StartResult {
  readonly authorizeUrl: string;
  readonly state: string;
  readonly cookieBinding: string;
}

export interface UpstreamTokenLease {
  readonly accessToken: string;
  readonly grantedScopes: readonly string[];
  readonly expiresAtMs: number;
  readonly version: number;
}

export function buildUpstreamOAuth2TokenEgressRule(tokenEndpoint: string): EgressRule {
  const parsed = assertPinnedPublicHttpsUrl(tokenEndpoint, "tokenEndpoint");
  return {
    origin: parsed.origin,
    exactPaths: [parsed.pathname]
  };
}

export function parseUpstreamScopeList(raw: unknown): string[] | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") {
    throw new XenoError("upstream_invalid_scope", "Upstream token response scope must be a string", 502);
  }
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const parts = trimmed.split(/\s+/);
  for (const p of parts) {
    if (p === "*" || RAW_CONTROL_RE.test(p)) {
      throw new XenoError("upstream_invalid_scope", "Upstream returned unsafe or wildcard scope", 502);
    }
  }
  return [...new Set(parts)];
}

export function buildPkceAuthorizeUrl(input: {
  endpoint: string; clientId: string; redirectUri: string; scopes: readonly string[];
  state: string; codeChallenge: string; nonce?: string;
}): URL {
  const url = new URL(input.endpoint);
  url.search = new URLSearchParams({
    response_type: "code", client_id: input.clientId, redirect_uri: input.redirectUri,
    scope: input.scopes.join(" "), state: input.state, code_challenge: input.codeChallenge,
    code_challenge_method: "S256"
  }).toString();
  if (input.nonce) url.searchParams.set("nonce", input.nonce);
  return url;
}

export class UpstreamOAuth2Manager {
  readonly config: UpstreamOAuth2Config;
  private readonly store: AtomicStateStore;
  private readonly secrets: SecretStore;
  private readonly crypto: CryptoProvider;
  private readonly clock: Clock;
  private readonly http: HttpTransport;
  private readonly logger: Logger;
  private readonly stateTtlMs: number;
  private readonly expirySkewMs: number;
  private inflightRefresh: Promise<UpstreamTokenLease> | null = null;

  constructor(params: {
    config: UpstreamOAuth2Config;
    store: AtomicStateStore;
    secrets: SecretStore;
    crypto: CryptoProvider;
    clock: Clock;
    http?: HttpTransport;
    fetchImpl?: typeof fetch;
    logger: Logger;
  }) {
    // Validate pinned HTTPS endpoints, exact redirectUri, and secret refs at construction time
    assertPinnedPublicHttpsUrl(params.config.issuer, "issuer");
    assertPinnedPublicHttpsUrl(params.config.authorizationEndpoint, "authorizationEndpoint");
    const tokenUrl = assertPinnedPublicHttpsUrl(params.config.tokenEndpoint, "tokenEndpoint");
    validateRedirectUri(params.config.redirectUri);
    assertValidSecretRefName(params.config.clientIdSecretRef);
    if (params.config.clientSecretRef) {
      assertValidSecretRefName(params.config.clientSecretRef);
    }
    if (
      !params.config.allowedScopes.length ||
      params.config.allowedScopes.some((s) => !s || s === "*" || /\s/.test(s) || RAW_CONTROL_RE.test(s))
    ) {
      throw new XenoError(
        "invalid_upstream_scopes",
        "Upstream OAuth 2.0 allowedScopes must be a non-empty list of concrete non-wildcard scopes",
        400
      );
    }

    this.config = params.config;
    this.store = params.store;
    this.secrets = params.secrets;
    this.crypto = params.crypto;
    this.clock = params.clock;
    this.logger = params.logger;
    this.stateTtlMs = (params.config.stateTtlSeconds ?? 300) * 1000;
    this.expirySkewMs = (params.config.expirySkewSeconds ?? 30) * 1000;
    // Always enforce exact tokenEndpoint egress pinning + redirect: "manual"
    this.http =
      params.http ??
      new PinnedEgressTransport({
        rules: [{ origin: tokenUrl.origin, exactPaths: [tokenUrl.pathname] }],
        fetchImpl: params.fetchImpl
      });
  }

  private async requireStorageKey(): Promise<string> {
    const key = await this.secrets.get("XENO_STORAGE_KEY");
    if (!key) {
      throw new XenoError("missing_storage_key", "XENO_STORAGE_KEY is required for encrypted token storage", 500);
    }
    return key;
  }

  private async requireClientCredentials(): Promise<{ clientId: string; clientSecret?: string }> {
    const clientId = await this.secrets.get(this.config.clientIdSecretRef);
    if (!clientId) {
      throw new XenoError(
        "missing_upstream_client_id",
        `Upstream OAuth client_id secret ref '${this.config.clientIdSecretRef}' is not configured`,
        500
      );
    }
    let clientSecret: string | undefined;
    if (this.config.clientSecretRef) {
      clientSecret = await this.secrets.get(this.config.clientSecretRef);
      if (!clientSecret) {
        throw new XenoError(
          "missing_upstream_client_secret",
          `Upstream OAuth client_secret secret ref '${this.config.clientSecretRef}' is not configured`,
          500
        );
      }
    }
    return { clientId, clientSecret };
  }

  async startAuthorization(requestedScopes?: readonly string[]): Promise<UpstreamOAuth2StartResult> {
    const scopes =
      requestedScopes && requestedScopes.length > 0
        ? [...new Set(requestedScopes)]
        : [...this.config.allowedScopes];
    if (!isScopeSubset(scopes, this.config.allowedScopes)) {
      throw new XenoError(
        "upstream_scope_escalation",
        "Requested upstream OAuth scopes exceed operator-approved allowedScopes",
        400
      );
    }

    const [{ clientId }, storageKey, owner] = await Promise.all([
      this.requireClientCredentials(),
      this.requireStorageKey(),
      this.store.getOwner()
    ]);

    const state = this.crypto.randomToken("ust_", 32);
    const cookieBinding = this.crypto.randomToken("ucb_", 24);
    const codeVerifier = this.crypto.randomToken("upv_", 40);
    const [stateHash, cookieBindingHash, codeChallenge, encryptedCodeVerifier] = await Promise.all([
      this.crypto.sha256Hex(state),
      this.crypto.sha256Hex(cookieBinding),
      this.crypto.sha256Base64Url(codeVerifier),
      this.crypto.encryptSecret(codeVerifier, storageKey)
    ]);

    const nowMs = this.clock.nowMs();
    await this.store.saveUpstreamOAuth2Pending({
      stateHash,
      providerId: this.config.providerId,
      issuer: this.config.issuer,
      tokenEndpoint: this.config.tokenEndpoint,
      redirectUri: this.config.redirectUri,
      encryptedCodeVerifier,
      cookieBindingHash,
      requestedScopes: scopes,
      allowedScopes: [...this.config.allowedScopes],
      revocationGeneration: owner?.revocationGeneration ?? 0,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + this.stateTtlMs,
      spent: false
    });

    const authUrl = buildPkceAuthorizeUrl({
      endpoint: this.config.authorizationEndpoint, clientId, redirectUri: this.config.redirectUri,
      scopes, state, codeChallenge
    });

    this.logger.info("upstream_oauth2_started", {
      providerId: this.config.providerId,
      scopeCount: scopes.length
    });

    return {
      authorizeUrl: authUrl.toString(),
      state,
      cookieBinding
    };
  }

  async completeAuthorization(params: {
    code: string;
    state: string;
    cookieBinding: string;
    iss?: string | null;
  }): Promise<UpstreamTokenLease> {
    if (
      !params.code ||
      params.code.length > 2048 ||
      RAW_CONTROL_RE.test(params.code) ||
      !params.state ||
      !params.cookieBinding
    ) {
      throw new XenoError(
        "upstream_oauth2_invalid_callback",
        "Missing or malformed code, state, or browser binding cookie in upstream OAuth 2.0 callback",
        403
      );
    }

    // RFC 9207 Issuer Identification mix-up defense gated by Lean-lowered `verifyUpstreamCallback`
    const issParamOk =
      params.iss !== undefined && params.iss !== null
        ? params.iss === this.config.issuer
        : !this.config.requireIssParam;
    const issDecision = decideUpstreamCallback({
      pendingExists: true,
      spent: false,
      nowMs: 0,
      expiresAtMs: 1,
      providerMatch: true,
      issuerMatch: true,
      cookieMatch: true,
      genMatch: true,
      issParamOk,
      scopeWithinRequested: true
    });
    if (!issDecision.accept) {
      if (params.iss !== undefined && params.iss !== null) {
        throw new XenoError(
          "upstream_oauth2_issuer_mixup",
          "Callback `iss` parameter does not match pinned upstream issuer",
          403
        );
      }
      throw new XenoError(
        "upstream_oauth2_missing_iss",
        "Callback missing required RFC 9207 `iss` parameter",
        403
      );
    }

    const [stateHash, cookieBindingHash] = await Promise.all([
      this.crypto.sha256Hex(params.state),
      this.crypto.sha256Hex(params.cookieBinding)
    ]);

    const nowMs = this.clock.nowMs();
    const consumed = await this.store.consumeUpstreamOAuth2Pending({
      stateHash,
      providerId: this.config.providerId,
      issuer: this.config.issuer,
      cookieBindingHash,
      nowMs
    });

    if (!consumed.ok || !consumed.record) {
      this.logger.warn("upstream_oauth2_callback_rejected", {
        providerId: this.config.providerId,
        reason: consumed.reason ?? "invalid"
      });
      throw new XenoError(
        "upstream_oauth2_state_invalid",
        `Upstream OAuth 2.0 callback state rejected (${consumed.reason ?? "invalid"})`,
        403
      );
    }

    const pending = consumed.record;
    if (
      pending.tokenEndpoint !== this.config.tokenEndpoint ||
      pending.redirectUri !== this.config.redirectUri
    ) {
      throw new XenoError(
        "upstream_oauth2_endpoint_mismatch",
        "Pending transaction endpoints do not match pinned provider config",
        403
      );
    }

    const [{ clientId, clientSecret }, storageKey] = await Promise.all([
      this.requireClientCredentials(),
      this.requireStorageKey()
    ]);
    const codeVerifier = await this.crypto.decryptSecret(pending.encryptedCodeVerifier, storageKey);

    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code: params.code,
      redirect_uri: pending.redirectUri,
      client_id: clientId,
      code_verifier: codeVerifier
    });
    if (clientSecret) {
      form.set("client_secret", clientSecret);
    }

    const res = await this.http.send({
      url: this.config.tokenEndpoint,
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json"
      },
      body: form.toString()
    });

    // Enforce that granted scopes never exceed the scopes requested for THIS flow
    // (which are already a subset of operator-approved allowedScopes).
    const parsed = this.parseAndValidateTokenResponse(
      res,
      pending.requestedScopes,
      pending.requestedScopes
    );
    const saveNowMs = this.clock.nowMs();
    const expiresAtMs = saveNowMs + parsed.expiresInSeconds * 1000;

    const [encryptedAccessToken, encryptedRefreshToken] = await Promise.all([
      this.crypto.encryptSecret(parsed.accessToken, storageKey),
      parsed.refreshToken
        ? this.crypto.encryptSecret(parsed.refreshToken, storageKey)
        : Promise.resolve(null)
    ]);

    const saved = await this.store.saveUpstreamCredential({
      providerId: this.config.providerId,
      authKind: "oauth2_authorization_code",
      issuer: this.config.issuer,
      tokenEndpoint: this.config.tokenEndpoint,
      encryptedAccessToken,
      encryptedRefreshToken,
      grantedScopes: parsed.grantedScopes,
      allowedScopes: [...this.config.allowedScopes],
      expiresAtMs,
      updatedAtMs: saveNowMs
    });

    this.logger.info("upstream_oauth2_token_acquired", {
      providerId: this.config.providerId,
      version: saved.version,
      scopeCount: saved.grantedScopes.length,
      hasRefreshToken: saved.encryptedRefreshToken !== null
    });

    return {
      accessToken: parsed.accessToken,
      grantedScopes: saved.grantedScopes,
      expiresAtMs: saved.expiresAtMs,
      version: saved.version
    };
  }

  /**
   * Retrieve a valid decrypted upstream access token, refreshing single-flight with
   * durable CAS rotation if expired/expiring. Fails closed if inactive, missing,
   * lacking required scopes, or if upstream refresh fails.
   */
  async getValidAccessToken(requiredScopes: readonly string[] = []): Promise<UpstreamTokenLease> {
    const cred = await this.store.getUpstreamCredential(this.config.providerId);
    if (!cred || !cred.active) {
      throw new XenoError(
        "upstream_credential_unavailable",
        `No active upstream credential stored for provider '${this.config.providerId}'`,
        401
      );
    }
    if (cred.issuer !== this.config.issuer || cred.tokenEndpoint !== this.config.tokenEndpoint) {
      throw new XenoError(
        "upstream_credential_endpoint_mismatch",
        "Stored upstream credential does not match pinned issuer/tokenEndpoint",
        500
      );
    }
    if (
      !isScopeSubset(requiredScopes, cred.allowedScopes) ||
      !isScopeSubset(requiredScopes, cred.grantedScopes)
    ) {
      throw new XenoError(
        "upstream_insufficient_scope",
        "Stored upstream credential does not grant the required provider scopes",
        403
      );
    }

    const nowMs = this.clock.nowMs();
    if (
      decideTokenFreshWithSkew({
        nowMs,
        skewMs: this.expirySkewMs,
        expiresAtMs: cred.expiresAtMs
      }).fresh
    ) {
      const storageKey = await this.requireStorageKey();
      const accessToken = await this.crypto.decryptSecret(cred.encryptedAccessToken, storageKey);
      if (RAW_CONTROL_RE.test(accessToken) || /\s/.test(accessToken)) {
        throw new XenoError("upstream_corrupt_token", "Stored upstream access token is malformed", 500);
      }
      return {
        accessToken,
        grantedScopes: cred.grantedScopes,
        expiresAtMs: cred.expiresAtMs,
        version: cred.version
      };
    }

    // Single-flight refresh coordination within isolate + durable CAS in store
    if (!this.inflightRefresh) {
      this.inflightRefresh = this.performSingleFlightRefresh().finally(() => {
        this.inflightRefresh = null;
      });
    }
    const refreshed = await this.inflightRefresh;
    if (!isScopeSubset(requiredScopes, refreshed.grantedScopes)) {
      throw new XenoError(
        "upstream_insufficient_scope",
        "Refreshed upstream credential does not cover required provider scopes",
        403
      );
    }
    return refreshed;
  }

  private async performSingleFlightRefresh(): Promise<UpstreamTokenLease> {
    const cred = await this.store.getUpstreamCredential(this.config.providerId);
    if (!cred || !cred.active) {
      throw new XenoError(
        "upstream_credential_unavailable",
        `Upstream credential for '${this.config.providerId}' is missing or inactive`,
        401
      );
    }
    const nowMs = this.clock.nowMs();
    const storageKey = await this.requireStorageKey();

    // Re-check freshness in case another isolate rotated before we acquired single-flight
    if (
      decideTokenFreshWithSkew({
        nowMs,
        skewMs: this.expirySkewMs,
        expiresAtMs: cred.expiresAtMs
      }).fresh
    ) {
      const accessToken = await this.crypto.decryptSecret(cred.encryptedAccessToken, storageKey);
      return {
        accessToken,
        grantedScopes: cred.grantedScopes,
        expiresAtMs: cred.expiresAtMs,
        version: cred.version
      };
    }

    if (!cred.encryptedRefreshToken) {
      await this.store.invalidateUpstreamCredential(this.config.providerId, cred.version, nowMs);
      throw new XenoError(
        "upstream_token_expired",
        "Upstream access token expired and no refresh token is available; re-authorization required",
        401
      );
    }

    const [{ clientId, clientSecret }, refreshTokenPlain] = await Promise.all([
      this.requireClientCredentials(),
      this.crypto.decryptSecret(cred.encryptedRefreshToken, storageKey)
    ]);

    const form = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshTokenPlain,
      client_id: clientId
    });
    if (clientSecret) {
      form.set("client_secret", clientSecret);
    }

    let res;
    try {
      res = await this.http.send({
        url: this.config.tokenEndpoint,
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json"
        },
        body: form.toString()
      });
    } catch (err) {
      // Network/redirect error: fail closed without returning stale expired token
      this.logger.warn("upstream_oauth2_refresh_transport_failed", {
        providerId: this.config.providerId
      });
      throw err;
    }

    if (res.status !== 200) {
      // Check latest state to determine whether another isolate rotated first,
      // then let Lean-lowered `verifyUpstreamRefreshCas` decide adopt_latest vs invalidate_and_fail.
      const invalidated = await this.store.invalidateUpstreamCredential(
        this.config.providerId,
        cred.version,
        this.clock.nowMs()
      );
      const latest = !invalidated
        ? await this.store.getUpstreamCredential(this.config.providerId)
        : null;
      const latestActiveAndFresh =
        latest !== null && latest.active && this.clock.nowMs() < latest.expiresAtMs;
      const failAction = decideUpstreamRefreshCas({
        credExists: true,
        active: cred.active,
        versionMatch: invalidated,
        scopeWithinGranted: true,
        upstreamOk: false,
        otherIsolateRotated: !invalidated,
        latestActiveAndFresh
      });
      if (failAction === "adopt_latest" && latest) {
        const latestAccess = await this.crypto.decryptSecret(
          latest.encryptedAccessToken,
          storageKey
        );
        return {
          accessToken: latestAccess,
          grantedScopes: latest.grantedScopes,
          expiresAtMs: latest.expiresAtMs,
          version: latest.version
        };
      }
      this.logger.warn("upstream_oauth2_refresh_failed_invalidated", {
        providerId: this.config.providerId,
        status: res.status
      });
      throw new XenoError(
        "upstream_refresh_failed",
        `Upstream refresh token exchange failed (HTTP ${res.status}); credential invalidated`,
        401
      );
    }

    let parsed;
    try {
      // Refresh MUST NOT escalate beyond the originally granted scopes of this credential
      parsed = this.parseAndValidateTokenResponse(res, cred.grantedScopes, cred.grantedScopes);
    } catch (err) {
      await this.store.invalidateUpstreamCredential(this.config.providerId, cred.version, this.clock.nowMs());
      throw err;
    }

    if (this.config.requireRefreshRotation && !parsed.refreshToken) {
      await this.store.invalidateUpstreamCredential(this.config.providerId, cred.version, this.clock.nowMs());
      throw new XenoError(
        "upstream_refresh_rotation_required",
        "Upstream provider did not rotate refresh_token as required by policy",
        502
      );
    }

    const nextRefreshPlain = parsed.refreshToken ?? refreshTokenPlain;
    const commitNowMs = this.clock.nowMs();
    const nextExpiresAtMs = commitNowMs + parsed.expiresInSeconds * 1000;

    const [encryptedAccessToken, encryptedRefreshToken] = await Promise.all([
      this.crypto.encryptSecret(parsed.accessToken, storageKey),
      this.crypto.encryptSecret(nextRefreshPlain, storageKey)
    ]);

    const casResult = await this.store.commitUpstreamRefreshCas({
      providerId: this.config.providerId,
      expectedVersion: cred.version,
      encryptedAccessToken,
      encryptedRefreshToken,
      grantedScopes: parsed.grantedScopes,
      expiresAtMs: nextExpiresAtMs,
      nowMs: commitNowMs
    });

    if (casResult.ok) {
      this.logger.info("upstream_oauth2_refreshed", {
        providerId: this.config.providerId,
        version: casResult.record.version
      });
      return {
        accessToken: parsed.accessToken,
        grantedScopes: casResult.record.grantedScopes,
        expiresAtMs: casResult.record.expiresAtMs,
        version: casResult.record.version
      };
    }

    if (casResult.reason === "stale_version") {
      // Another isolate committed a newer version first: consult Lean-lowered `verifyUpstreamRefreshCas`
      const latest = await this.store.getUpstreamCredential(this.config.providerId);
      const latestActiveAndFresh =
        latest !== null && latest.active && this.clock.nowMs() < latest.expiresAtMs;
      const staleAction = decideUpstreamRefreshCas({
        credExists: true,
        active: cred.active,
        versionMatch: false,
        scopeWithinGranted: true,
        upstreamOk: true,
        otherIsolateRotated: true,
        latestActiveAndFresh
      });
      if (staleAction === "adopt_latest" && latest) {
        const latestAccess = await this.crypto.decryptSecret(
          latest.encryptedAccessToken,
          storageKey
        );
        return {
          accessToken: latestAccess,
          grantedScopes: latest.grantedScopes,
          expiresAtMs: latest.expiresAtMs,
          version: latest.version
        };
      }
    }

    throw new XenoError(
      "upstream_refresh_commit_failed",
      `Upstream refresh CAS commit failed (${casResult.reason})`,
      401
    );
  }

  private parseAndValidateTokenResponse(
    res: { status: number; bodyText: string },
    allowedScopes: readonly string[],
    fallbackScopes: readonly string[]
  ): {
    accessToken: string;
    refreshToken: string | null;
    expiresInSeconds: number;
    grantedScopes: string[];
  } {
    if (res.status !== 200) {
      throw new XenoError(
        "upstream_token_exchange_failed",
        `Upstream OAuth 2.0 token endpoint returned HTTP ${res.status}`,
        502
      );
    }

    let json: Record<string, unknown>;
    try {
      const parsed = JSON.parse(res.bodyText);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("not object");
      }
      json = parsed as Record<string, unknown>;
    } catch {
      throw new XenoError(
        "upstream_token_invalid_json",
        "Upstream OAuth 2.0 token endpoint returned malformed JSON",
        502
      );
    }

    const tokenType = typeof json.token_type === "string" ? json.token_type.toLowerCase() : "";
    if (tokenType !== "bearer") {
      throw new XenoError(
        "upstream_unsupported_token_type",
        "Upstream OAuth 2.0 token response must return token_type 'Bearer'",
        502
      );
    }

    const accessToken = typeof json.access_token === "string" ? json.access_token : "";
    if (!accessToken || accessToken.length > 8192 || RAW_CONTROL_RE.test(accessToken) || /\s/.test(accessToken)) {
      throw new XenoError(
        "upstream_invalid_access_token",
        "Upstream OAuth 2.0 token response missing valid access_token",
        502
      );
    }

    let refreshToken: string | null = null;
    if (json.refresh_token !== undefined && json.refresh_token !== null) {
      if (
        typeof json.refresh_token !== "string" ||
        json.refresh_token.length === 0 ||
        json.refresh_token.length > 8192 ||
        RAW_CONTROL_RE.test(json.refresh_token) ||
        /\s/.test(json.refresh_token)
      ) {
        throw new XenoError(
          "upstream_invalid_refresh_token",
          "Upstream OAuth 2.0 token response contained malformed refresh_token",
          502
        );
      }
      refreshToken = json.refresh_token;
    }

    const expiresIn = json.expires_in;
    if (typeof expiresIn !== "number" || !Number.isFinite(expiresIn) || expiresIn <= 0 || expiresIn > 86_400 * 30) {
      throw new XenoError(
        "upstream_invalid_expires_in",
        "Upstream OAuth 2.0 token response must include positive bounded numeric expires_in",
        502
      );
    }

    const returnedScopes = parseUpstreamScopeList(json.scope);
    const grantedScopes = returnedScopes !== null ? returnedScopes : [...fallbackScopes];
    if (grantedScopes.length === 0) {
      throw new XenoError("upstream_empty_scope", "Upstream token response granted empty scope", 502);
    }
    if (!isScopeSubset(grantedScopes, allowedScopes)) {
      throw new XenoError(
        "upstream_scope_escalation",
        "Upstream OAuth 2.0 token response returned scopes outside operator-approved allowedScopes",
        502
      );
    }

    return {
      accessToken,
      refreshToken,
      expiresInSeconds: Math.floor(expiresIn),
      grantedScopes
    };
  }
}
