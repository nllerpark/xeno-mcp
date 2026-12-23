/**
 * XENO — Portable Web Request/Response application core.
 * Implements OAuth 2.1 + PKCE (S256), RFC 8414/9728 metadata, RFC 7591 DCR, RFC 7009 revocation,
 * refresh rotation with replay family revocation, secure owner enrollment via one-time bootstrap
 * + Zotero OAuth 1.0a, CSRF-bound consent, and authenticated MCP Streamable HTTP.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { domainRouter } from "./domain-router.js";
import { GRAPH_CALLBACK, graphCodeSignInConfigured, graphDeviceConfig } from "../services/microsoft/graph-oauth.js";
import { GRAPH_ACCESS_TOKEN_MAX_LENGTH } from "../services/microsoft/graph-access-token.js";
import { TodoMigration } from "../services/migration/todo-migration.js";
import { TODO_STATUSES } from "../services/migration/todo-mapping.js";
import { ConnectionContract } from "./connection-contract.js";
import { ConnectionLifecycle } from "./connection-lifecycle.js";
import { MAX_ICON_JSON_BYTES, parseIconChange, supportsConnectionIcons, type ConnectionIconStore, type IconAuthority } from "../core/connection-icons.js";
import { appearancePath, CONNECTION_ICON_ASSET, CONNECTION_ICON_SCRIPT, connectionProviderMark,
  renderIconSettings } from "./connection-icon-ui.js";
import { ConnectionOnboarding, CONNECTION_FLOW_SECONDS, ZOTERO_PERSONAL_CALLBACK } from "./connection-onboarding.js";
import { ACADEMIC_PATH, readAcademicForm, renderAcademicSettings } from "./academic-settings.js";
import { ACADEMIC_FIELDS, ACADEMIC_MODE, type AcademicSettings } from "../services/academic/contract.js";
import { migrationForm, migrationReview, providerForms } from "./integration-ui.js";
import { PROVIDER_SETTINGS_PATH, parseProviderRevision, providerSettingsGrantInput, validZoteroAppField,
  ZoteroProviderSettings } from "./provider-settings.js";
import { renderProviderSettings } from "./provider-settings-ui.js";
import { MAX_RELEASE_ENVELOPE_BYTES, RELEASE_SEQUENCE, RELEASE_VERSION, verifySignedRelease } from "../core/release-update.js";
import type { CompilerPolicy } from "../compiler/ir.js";
import {
  CloudflareAccessVerifier,
  isAccessProtectedAdminPath,
  isAmbiguousAdminPath,
  type VerifiedCloudflareAccessIdentity
} from "../core/cloudflare-access.js";
import {
  COSE_ALG_ES256,
  COSE_ALG_RS256,
  verifyPasskeyAssertionResponse,
  verifyPasskeyRegistrationResponse,
  type StoredPasskeyPublicJwk
} from "../core/webauthn.js";
import {
  MAX_OWNER_PASSKEYS,
  WEBAUTHN_CHALLENGE_TTL_MS
} from "../verified/proved-phase17-passkey.js";
import {
  assertValidConnectionId,
  isControlPlaneStore,
  parseConnectionScopeGrant,
  sanitizeConnectionForDisplay,
  type ControlPlaneStore,
  type StoredConnectionCredentialPayload
} from "../core/control-plane-store.js";
import type { AuthorizationContext } from "../core/store.js";
import type { HostEnvironment, ServiceAdapter, XenoApp } from "../core/host.js";
import { isValidPkceVerifier } from "../core/crypto.js";
import { type FormCsrfPurpose, type OAuthClientRecord, type XenoScope, XenoError } from "../core/types.js";
import {
  assertSameOriginPost,
  canonicalizeMcpResource,
  escapeHtml,
  formatCookie,
  isScopeSubset,
  parseCookies,
  parseStrictScopes,
  readBoundedBodyText,
  sanitizeInternalReturnTo,
  validateCodeChallengeS256,
  validatePublicOrigin,
  validateRedirectUri,
  validateResourceParameter
} from "../core/validation.js";
import { ZoteroServiceAdapter } from "../services/zotero/adapter.js";
import { ZoteroOAuth1Client } from "../services/zotero/oauth1.js";
import {
  htmlSecurityHeaders,
  renderAccessEnrollPage,
  renderAdminDashboard,
  renderIntegrationPage,
  renderAdminResetPage,
  renderClientRecovery,
  renderConsentPage,
  renderEnrollPage,
  renderInstallConfirmPage,
  renderOwnerLoginPage,
  renderRecoveryCodePage
} from "./html.js";
import { GRAPH_DEVICE_ASSET, GRAPH_DEVICE_UI_SCRIPT, graphDevicePanel } from "./graph-device-ui.js";
import { LIFECYCLE_SCRIPT } from "./connection-lifecycle-ui.js";
import { IMPORT_UI_SCRIPT } from "./openapi-import-ui.js";
import { ImportValidationError, inspectImport, MAX_IMPORT_BODY_BYTES, prepareImport } from "./openapi-import.js";
import { PASSKEY_UI_SCRIPT } from "./passkey-ui.js";
import { handleMcpRequest } from "./mcp-handler.js";
import { brandIconResponse, isBrandIconPath } from "./branding.js";
import { MultiServiceControlPlane, validateRawAuthorizationConnectionCredential } from "./control-plane.js";
import {
  buildCloudflareManagementOAuthStart,
  exchangeCloudflareManagementOAuthCode,
  validateCloudflareManagementOAuthConfig,
  type CloudflareManagementOAuthConfig
} from "../installer/cloudflare-management-oauth.js";
import { verifyOAuthAuthorizeParams, verifyOAuthTokenRequest } from "../verified/proved-phase6.js";
import { verifyOAuth1CallbackHelper } from "../verified/proved-helpers.js";
import { verifyFormEndpointRequestProved } from "../verified/proved-phase12-audit.js";
import {
  MAX_INSTALL_HANDOFF_TTL_MS,
  verifyInstallHandoffClaimProved
} from "../verified/proved-zero-cli-install.js";
import {
  INDEPENDENT_OWNER_SERVICE_ID,
  verifyIndependentEmptyGrantProved,
  verifyIndependentOwnerEnrollProved,
  verifyRecoveryCodeLoginProved
} from "../verified/proved-phase20-independent.js";
import {
  ADMIN_OAUTH_GRANT_TTL_MS,
  ADMIN_RESET_TOKEN_TTL_MS,
  ADMIN_STEP_UP_TTL_MS,
  verifyAdminAuthResetProved,
  verifyAdminTwoFactorLoginProved,
  verifyPasskeyManagementProved
} from "../verified/proved-phase21-admin-auth.js";

const EMPTY_INDEPENDENT_ADAPTER: ServiceAdapter = {
  id: INDEPENDENT_OWNER_SERVICE_ID,
  supportedScopes: [],
  defaultReadScopes: [],
  writeScopes: [],
  registerTools() {
    // Provider-independent owner with zero active connections intentionally exposes 0 MCP tools.
  }
};

const COOKIE_OWNER_SESSION = "xeno_owner_session";
const COOKIE_OAUTH1_BIND = "xeno_oauth1_bind";
const COOKIE_FORM_BIND = "xeno_form_bind";
const COOKIE_ADMIN_OAUTH_BIND = "xeno_admin_cf_bind";
const COOKIE_ADMIN_CF_VERIFIED = "xeno_admin_cf_verified";

const MAX_FORM_BODY_BYTES = 16 * 1024;
const MAX_JSON_BODY_BYTES = 16 * 1024;

function jsonResponse(
  status: number,
  body: Record<string, unknown>,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      ...extraHeaders
    }
  });
}

function htmlResponse(
  status: number,
  html: string,
  cookies: string[] = [],
  extraFormActionOrigins: readonly string[] = [],
  options?: { allowSelfScript?: boolean; noReferrer?: boolean }
): Response {
  const headers = new Headers(htmlSecurityHeaders(extraFormActionOrigins, options));
  if (options?.noReferrer) headers.set("Referrer-Policy", "no-referrer");
  for (const c of cookies) {
    headers.append("Set-Cookie", c);
  }
  return new Response(html, { status, headers });
}

function redirectResponse(location: string, cookies: string[] = []): Response {
  const headers = new Headers({
    Location: location,
    "Cache-Control": "no-store",
    Pragma: "no-cache",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer"
  });
  for (const c of cookies) {
    headers.append("Set-Cookie", c);
  }
  return new Response(null, { status: 303, headers });
}

export function createXenoApp(env: HostEnvironment): XenoApp {
  return domainRouter(env, createActiveApp);
}

function createActiveApp(env: HostEnvironment): XenoApp {
  const publicOrigin = validatePublicOrigin(env.adminOrigin ?? env.publicOrigin);
  const graphCodeConfig = graphCodeSignInConfigured(env.microsoftGraphOAuth, publicOrigin) ? env.microsoftGraphOAuth : undefined;
  const officialGraphDevice = graphDeviceConfig();
  const graphDevice = env.connectionHttp ? env.microsoftGraphDevice ?? officialGraphDevice : undefined;
  const graphDeviceAuthority = graphDevice?.tenant;
  const mcpOrigin = validatePublicOrigin(env.mcpOrigin ?? publicOrigin);
  const rpId = env.webAuthnRpId ?? new URL(publicOrigin).hostname;
  if (rpId !== new URL(publicOrigin).hostname) {
    throw new Error("WebAuthn RP ID must equal the canonical admin hostname");
  }
  const isSecureOrigin = publicOrigin.startsWith("https://");
  const canonicalResource = canonicalizeMcpResource(mcpOrigin);
  const serviceAdapter: ServiceAdapter = env.serviceAdapter ?? new ZoteroServiceAdapter();
  const adapterAuthMode = serviceAdapter.authMode ?? "zotero_oauth1";
  const adapterScopes = serviceAdapter.supportedScopes;
  const adapterWriteScopes =
    serviceAdapter.writeScopes ?? adapterScopes.filter((s) => s.endsWith(":write"));
  const adapterDefaultReadScopes =
    serviceAdapter.defaultReadScopes ??
    adapterScopes.filter((s) => !adapterWriteScopes.includes(s));
  const zoteroOAuth1 = new ZoteroOAuth1Client(env.http, env.crypto, env.clock);
  const controlPlane = isControlPlaneStore(env.store) ? new MultiServiceControlPlane(env) : null;
  const zoteroSettings = controlPlane && isControlPlaneStore(env.store)
    ? new ZoteroProviderSettings(env, env.store, controlPlane) : null;
  const cfAccessVerifier = env.cloudflareAccess
    ? new CloudflareAccessVerifier(env.cloudflareAccess, env.http, env.clock)
    : null;

  // Phase 21: Optional Cloudflare OAuth + WebAuthn two-factor admin auth (strictly minimal read-only scopes!)
  let adminCfOAuth: {
    readonly oauthConfig: CloudflareManagementOAuthConfig;
    readonly pinnedAccountId: string;
    readonly apiOrigin: string;
    readonly requireSubjectVerification: boolean;
  } | null = null;
  if (env.adminCloudflareOAuth) {
    const pinnedAcc = env.adminCloudflareOAuth.pinnedAccountId.trim().toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(pinnedAcc)) {
      throw new XenoError(
        "invalid_admin_oauth_account",
        "adminCloudflareOAuth.pinnedAccountId must be a 32-char hex Cloudflare Account ID",
        500
      );
    }
    const rawScopes =
      env.adminCloudflareOAuth.scopes && env.adminCloudflareOAuth.scopes.length > 0
        ? env.adminCloudflareOAuth.scopes.map((s) => s.trim()).filter(Boolean)
        : ["account-settings.read"];
    for (const sc of rawScopes) {
      const lower = sc.toLowerCase();
      if (
        lower.includes(".write") ||
        lower.includes(".edit") ||
        lower.includes(":write") ||
        lower.includes(":edit") ||
        lower.includes("access") ||
        lower.includes("workers-scripts")
      ) {
        throw new XenoError(
          "admin_oauth_scope_not_minimal",
          `Admin login OAuth scope '${sc}' violates minimal read-only scope policy (write/edit/access/workers-scripts scopes are forbidden for admin login).`,
          500
        );
      }
    }
    const oauthConfig: CloudflareManagementOAuthConfig = {
      clientId: env.adminCloudflareOAuth.clientId.trim(),
      redirectUri: `${publicOrigin}/admin/oauth/callback`,
      scopes: rawScopes,
      ...(env.adminCloudflareOAuth.authOriginOverride
        ? { authOriginOverride: env.adminCloudflareOAuth.authOriginOverride }
        : {}),
      ...(!isSecureOrigin ? { allowInsecureRedirectForLocalTestOnly: true } : {})
    };
    validateCloudflareManagementOAuthConfig(oauthConfig);
    adminCfOAuth = {
      oauthConfig,
      pinnedAccountId: pinnedAcc,
      apiOrigin: env.adminCloudflareOAuth.apiOriginOverride
        ? validatePublicOrigin(env.adminCloudflareOAuth.apiOriginOverride)
        : "https://api.cloudflare.com",
      requireSubjectVerification: env.adminCloudflareOAuth.requireSubjectVerification === true
    };
  }
  const trustedInstallerOriginSet = new Set<string>();
  for (const rawOrigin of env.trustedInstallerOrigins ?? []) {
    const validated = validatePublicOrigin(rawOrigin);
    const parsed = new URL(validated);
    if (
      parsed.protocol !== "https:" ||
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "[::1]"
    ) {
      throw new XenoError(
        "invalid_installer_origin",
        "trustedInstallerOrigins must contain only non-localhost https:// origins",
        500
      );
    }
    trustedInstallerOriginSet.add(validated);
  }
  const inboundBodyTimeoutMs = env.inboundBodyTimeoutMs ?? 10_000;

  const accessTokenTtlMs = (env.accessTokenTtlSeconds ?? 900) * 1000; // 15 min
  const refreshTokenTtlMs = (env.refreshTokenTtlSeconds ?? 7 * 24 * 3600) * 1000; // 7 days
  const authCodeTtlMs = (env.authCodeTtlSeconds ?? 120) * 1000; // 2 min
  const consentTxTtlMs = (env.consentTxTtlSeconds ?? 300) * 1000; // 5 min
  const ownerSessionTtlMs = (env.ownerSessionTtlSeconds ?? 1800) * 1000; // 30 min
  const bootstrapTokenTtlMs = (env.bootstrapTokenTtlSeconds ?? 24 * 3600) * 1000; // 24 h
  const installHandoffTtlMs = Math.min(
    MAX_INSTALL_HANDOFF_TTL_MS,
    Math.max(1000, (env.installHandoffTtlSeconds ?? 900) * 1000)
  ); // <= 15 min
  const oauth1TxTtlMs = 300 * 1000; // 5 min
  const formCsrfTtlMs = 600 * 1000; // 10 min

  async function seedBootstrapFromSecretsIfConfigured(): Promise<void> {
    const hash = await env.secrets.get("XENO_BOOTSTRAP_TOKEN_HASH");
    if (!hash) return;
    if (!/^[0-9a-f]{64}$/i.test(hash)) {
      throw new XenoError(
        "invalid_bootstrap_config",
        "XENO_BOOTSTRAP_TOKEN_HASH must be a 64-character lowercase SHA-256 hex digest",
        500
      );
    }
    const resetHash = await env.secrets.get("XENO_ADMIN_RESET_TOKEN_HASH");
    if (resetHash?.toLowerCase() === hash.toLowerCase()) {
      throw new XenoError("invalid_token_config", "Bootstrap and reset tokens must be distinct", 500);
    }
    const now = env.clock.nowMs();
    await env.store.ensureBootstrapToken({
      tokenHash: hash.toLowerCase(),
      createdAtMs: now,
      expiresAtMs: now + bootstrapTokenTtlMs
    });
  }

  async function requireStorageKeyConfig(): Promise<string> {
    const storageKey = await env.secrets.get("XENO_STORAGE_KEY");
    if (!storageKey) {
      throw new XenoError(
        "storage_key_unconfigured",
        "XENO_STORAGE_KEY must be provisioned in the host secret store",
        500
      );
    }
    return storageKey;
  }

  async function shouldUseIndependentOwnerEnrollment(requestedMode?: string | null): Promise<boolean> {
    if (adapterAuthMode === "host_secret_ref") return false;
    if (env.ownerAuthMode === "independent") return true;
    if (env.ownerAuthMode === "zotero_oauth1") return false;
    if (requestedMode === "independent") return true;
    const [zKey, zSecret] = await Promise.all([
      env.secrets.get("ZOTERO_CONSUMER_KEY"),
      env.secrets.get("ZOTERO_CONSUMER_SECRET")
    ]);
    return !zKey || !zSecret;
  }

  async function bindIndependentOwnerAndMintRecovery(params: {
    nowMs: number;
    displayName?: string;
    handoffVerified: boolean;
    sameOriginAndCsrfOk: boolean;
    bootstrapTokenHash?: string;
  }): Promise<{
    owner: NonNullable<Awaited<ReturnType<typeof env.store.getOwner>>>;
    recoveryCodePlain: string;
    sessionCookie: string;
  }> {
    const storageKey = await requireStorageKeyConfig();
    if (!env.store.bindIndependentOwnerWithRecoveryCode) {
      throw new XenoError(
        "independent_owner_unsupported",
        "Host store does not support provider-independent owner enrollment with recovery codes",
        501
      );
    }
    const recoveryCodePlain = env.crypto.randomToken("xeno_rec_", 32);
    const [recoveryCodeHash, ownerSessionPlain] = await Promise.all([
      env.crypto.sha256Hex(recoveryCodePlain),
      Promise.resolve(env.crypto.randomToken("os_", 32))
    ]);
    const sessionIdHash = await env.crypto.sha256Hex(ownerSessionPlain);
    const accountId = env.crypto.randomToken("own_", 12);

    const enrollAllowed = verifyIndependentOwnerEnrollProved({
      ownerNotYetEnrolled: (await env.store.getOwner()) === null,
      handoffVerified: params.handoffVerified,
      handoffNotExpired: true,
      sameOriginAndCsrfOk: params.sameOriginAndCsrfOk,
      storageKeyPresent: storageKey.length > 0,
      recoveryCodeGenerated: recoveryCodeHash.length === 64,
      hasZoteroSecrets: false,
      hasZeroTrustAccess: cfAccessVerifier !== null,
      secretInUrl: false
    });
    if (!enrollAllowed) {
      throw new XenoError(
        "independent_enroll_rejected",
        "Independent owner enrollment failed proved safety preconditions",
        409
      );
    }

    const bindResult = await env.store.bindIndependentOwnerWithRecoveryCode({
      accountId,
      displayName: params.displayName ?? "XENO Owner",
      recoveryCodeHash,
      bootstrapTokenHash: params.bootstrapTokenHash,
      nowMs: params.nowMs,
      sessionIdHash,
      sessionExpiresAtMs: params.nowMs + ownerSessionTtlMs
    });
    if (!bindResult.ok) {
      throw new XenoError(
        bindResult.reason,
        "Deployment owner is already bound; independent enrollment cannot rebind",
        409
      );
    }

    const sessionCookie = formatCookie(COOKIE_OWNER_SESSION, ownerSessionPlain, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/",
      maxAgeSeconds: Math.floor(ownerSessionTtlMs / 1000)
    });
    return {
      owner: bindResult.owner,
      recoveryCodePlain,
      sessionCookie
    };
  }

  async function requireZoteroOAuthConfig(): Promise<{
    consumerKey: string;
    consumerSecret: string;
    storageKey: string;
  }> {
    const [consumerKey, consumerSecret, storageKey] = await Promise.all([
      env.secrets.get("ZOTERO_CONSUMER_KEY"),
      env.secrets.get("ZOTERO_CONSUMER_SECRET"),
      env.secrets.get("XENO_STORAGE_KEY")
    ]);
    if (!consumerKey || !consumerSecret) {
      throw new XenoError(
        "zotero_oauth_unconfigured",
        "ZOTERO_CONSUMER_KEY and ZOTERO_CONSUMER_SECRET must be provisioned in the host secret store",
        500
      );
    }
    if (!storageKey) {
      throw new XenoError(
        "storage_key_unconfigured",
        "XENO_STORAGE_KEY must be provisioned in the host secret store",
        500
      );
    }
    return { consumerKey, consumerSecret, storageKey };
  }

  async function issueFormCsrf(
    purpose: FormCsrfPurpose,
    reuseCookieVal?: string
  ): Promise<{
    csrfToken: string;
    cookieVal: string;
    setCookieHeader: string;
  }> {
    const now = env.clock.nowMs();
    const cookieVal = reuseCookieVal ?? env.crypto.randomToken("fb_", 24);
    const csrfToken = env.crypto.randomToken("cs_", 24);
    const [cookieBindingHash, csrfTokenHash] = await Promise.all([
      env.crypto.sha256Hex(cookieVal),
      env.crypto.sha256Hex(csrfToken)
    ]);
    await env.store.saveFormCsrf({
      csrfTokenHash,
      cookieBindingHash,
      purpose,
      createdAtMs: now,
      expiresAtMs: now + formCsrfTtlMs,
      spent: false
    });
    const setCookieHeader = formatCookie(COOKIE_FORM_BIND, cookieVal, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin",
      maxAgeSeconds: Math.floor(formCsrfTtlMs / 1000)
    });
    return { csrfToken, cookieVal, setCookieHeader };
  }

  async function formCsrfBinding(request: Request, csrfToken: string | null) {
    const cookies = parseCookies(request.headers.get("cookie"));
    const cookieVal = cookies[COOKIE_FORM_BIND];
    if (!cookieVal || !csrfToken) {
      throw new XenoError("csrf_required", "Valid browser CSRF token and cookie are required", 403);
    }
    const [cookieHash, csrfHash] = await Promise.all([
      env.crypto.sha256Hex(cookieVal),
      env.crypto.sha256Hex(csrfToken)
    ]);
    return { csrfTokenHash: csrfHash, cookieBindingHash: cookieHash };
  }

  async function verifyAndConsumeFormCsrf(
    request: Request,
    csrfToken: string | null,
    purpose: FormCsrfPurpose
  ): Promise<void> {
    const { csrfTokenHash, cookieBindingHash } = await formCsrfBinding(request, csrfToken);
    const res = await env.store.consumeFormCsrf(csrfTokenHash, cookieBindingHash, purpose, env.clock.nowMs());
    if (!res.ok) {
      throw new XenoError("csrf_invalid", "CSRF validation failed or token was already used", 403);
    }
  }

  async function getAuthenticatedOwnerSession(request: Request) {
    const cookies = parseCookies(request.headers.get("cookie"));
    const rawSession = cookies[COOKIE_OWNER_SESSION];
    if (!rawSession) return null;
    const sessionHash = await env.crypto.sha256Hex(rawSession);
    return env.store.getActiveOwnerSession(sessionHash, env.clock.nowMs());
  }

  async function authenticateOAuthClient(
    clientId: string | null,
    clientSecret: string | null
  ): Promise<OAuthClientRecord> {
    if (!clientId) {
      throw new XenoError("invalid_client", "client_id is required", 401, "invalid_client");
    }
    const client = await env.store.getClient(clientId);
    if (!client) {
      throw new XenoError("invalid_client", "Unknown OAuth client. Re-register at the current MCP endpoint and reconnect.", 401, "invalid_client");
    }
    if (client.tokenEndpointAuthMethod === "client_secret_post") {
      if (!clientSecret || !client.clientSecretHash) {
        throw new XenoError("invalid_client", "Client authentication failed", 401, "invalid_client");
      }
      const presentedHash = await env.crypto.sha256Hex(clientSecret);
      if (!env.crypto.timingSafeEqual(presentedHash, client.clientSecretHash)) {
        throw new XenoError("invalid_client", "Client authentication failed", 401, "invalid_client");
      }
    }
    return client;
  }

  async function handleRegister(request: Request): Promise<Response> {
    const contentType = request.headers.get("content-type") ?? "";
    if (!contentType.toLowerCase().includes("application/json")) {
      return jsonResponse(400, {
        error: "invalid_client_metadata",
        error_description: "Content-Type must be application/json"
      });
    }
    const rawBody = await readBoundedBodyText(request, MAX_JSON_BODY_BYTES, inboundBodyTimeoutMs);
    let body: Record<string, unknown>;
    try {
      const parsed = JSON.parse(rawBody);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("not object");
      }
      body = parsed as Record<string, unknown>;
    } catch {
      return jsonResponse(400, {
        error: "invalid_client_metadata",
        error_description: "Malformed JSON registration body"
      });
    }

    const rawRedirects = body.redirect_uris;
    if (!Array.isArray(rawRedirects) || rawRedirects.length === 0 || rawRedirects.length > 10) {
      return jsonResponse(400, {
        error: "invalid_redirect_uri",
        error_description: "redirect_uris must be a non-empty array of up to 10 URIs"
      });
    }
    const redirectUris: string[] = [];
    for (const item of rawRedirects) {
      if (typeof item !== "string") {
        return jsonResponse(400, {
          error: "invalid_redirect_uri",
          error_description: "Each redirect_uri must be a string"
        });
      }
      redirectUris.push(validateRedirectUri(item));
    }

    const clientNameRaw = typeof body.client_name === "string" ? body.client_name.trim() : "MCP Client";
    const clientName = clientNameRaw.slice(0, 128) || "MCP Client";

    const authMethodRaw =
      typeof body.token_endpoint_auth_method === "string"
        ? body.token_endpoint_auth_method
        : "none";
    if (authMethodRaw !== "none" && authMethodRaw !== "client_secret_post") {
      return jsonResponse(400, {
        error: "invalid_client_metadata",
        error_description: "token_endpoint_auth_method must be 'none' or 'client_secret_post'"
      });
    }

    const grantTypesRaw = Array.isArray(body.grant_types)
      ? body.grant_types.filter((g): g is string => typeof g === "string")
      : ["authorization_code", "refresh_token"];
    const allowedGrants = new Set(["authorization_code", "refresh_token"]);
    if (
      !grantTypesRaw.includes("authorization_code") ||
      grantTypesRaw.some((g) => !allowedGrants.has(g))
    ) {
      return jsonResponse(400, {
        error: "invalid_client_metadata",
        error_description: "Unsupported grant_types"
      });
    }

    const responseTypesRaw = Array.isArray(body.response_types)
      ? body.response_types.filter((r): r is string => typeof r === "string")
      : ["code"];
    if (responseTypesRaw.length !== 1 || responseTypesRaw[0] !== "code") {
      return jsonResponse(400, {
        error: "invalid_client_metadata",
        error_description: "response_types must be ['code']"
      });
    }

    const clientId = env.crypto.randomToken("xeno_cli_", 18);
    let clientSecretPlain: string | undefined;
    let clientSecretHash: string | null = null;
    if (authMethodRaw === "client_secret_post") {
      clientSecretPlain = env.crypto.randomToken("xeno_cs_", 32);
      clientSecretHash = await env.crypto.sha256Hex(clientSecretPlain);
    }

    const nowMs = env.clock.nowMs();
    await env.store.createClient({
      clientId,
      clientName,
      redirectUris,
      grantTypes: grantTypesRaw,
      responseTypes: responseTypesRaw,
      tokenEndpointAuthMethod: authMethodRaw,
      clientSecretHash,
      createdAtMs: nowMs
    });

    env.logger.info("oauth_client_registered", {
      clientId,
      authMethod: authMethodRaw,
      redirectCount: redirectUris.length
    });

    return jsonResponse(201, {
      client_id: clientId,
      ...(clientSecretPlain ? { client_secret: clientSecretPlain } : {}),
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: grantTypesRaw,
      response_types: responseTypesRaw,
      token_endpoint_auth_method: authMethodRaw,
      client_id_issued_at: Math.floor(nowMs / 1000)
    });
  }

  async function seedInstallHandoffFromSecretsIfConfigured(): Promise<void> {
    if (!env.store.ensureInstallHandoffToken) return;
    const hash = await env.secrets.get("XENO_INSTALL_HANDOFF_HASH");
    if (!hash) return;
    if (!/^[0-9a-f]{64}$/i.test(hash)) {
      throw new XenoError(
        "invalid_handoff_config",
        "XENO_INSTALL_HANDOFF_HASH must be a 64-character lowercase SHA-256 hex digest",
        500
      );
    }
    const now = env.clock.nowMs();
    await env.store.ensureInstallHandoffToken({
      tokenHash: hash.toLowerCase(),
      createdAtMs: now,
      expiresAtMs: now + installHandoffTtlMs
    });
  }

  async function handleInstallClaimPost(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (Array.from(url.searchParams.keys()).length > 0) {
      const urlGate = verifyInstallHandoffClaimProved({
        secretInUrl: true,
        ownerAlreadyBound: false,
        handoffExists: false,
        handoffSpent: false,
        nowMs: 0,
        expiresAtMs: 1,
        tokenHashMatch: false,
        originAndCsrfOk: false
      });
      return jsonResponse(400, {
        error: urlGate.reason,
        error_description: "Install handoff tokens must never be passed in URL query parameters"
      });
    }

    assertSameOriginPost(request, publicOrigin);
    if (!env.store.consumeInstallHandoffToken) {
      return jsonResponse(501, {
        error: "install_handoff_unsupported",
        error_description: "Host store does not support one-use install handoff tokens"
      });
    }

    await seedInstallHandoffFromSecretsIfConfigured();

    const headerToken = request.headers.get("x-xeno-install-handoff");
    let handoffToken: string | null = null;
    if (headerToken !== null) {
      handoffToken = headerToken.trim();
    } else {
      const contentType = request.headers.get("content-type") ?? "";
      const formGate = verifyFormEndpointRequestProved({
        hasQueryParams: false,
        isFormUrlEncoded: contentType.toLowerCase().includes("application/x-www-form-urlencoded")
      });
      if (!formGate.accept) {
        return jsonResponse(400, {
          error: "invalid_request",
          error_description: "Submit install claim via X-Xeno-Install-Handoff header or form POST"
        });
      }
      const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
      const form = new URLSearchParams(rawBody);
      await verifyAndConsumeFormCsrf(request, form.get("csrf_token"), "enroll");
      handoffToken = (form.get("handoff_token") ?? "").trim();
    }

    if (!handoffToken || handoffToken.length < 16 || handoffToken.length > 256) {
      return jsonResponse(403, {
        error: "invalid_handoff_token",
        error_description: "Missing or malformed one-use install handoff token"
      });
    }

    // Fail closed with 409 before consuming if owner is already bound
    const existingOwner = await env.store.getOwner();
    if (existingOwner) {
      return jsonResponse(409, {
        error: "already_enrolled",
        error_description: "Deployment owner is already bound; install handoff cannot rebind"
      });
    }

    if (adapterAuthMode === "host_secret_ref") {
      // Pre-check provider secrets BEFORE consuming the one-use handoff token (safe retry)
      for (const secretRef of serviceAdapter.requiredSecretRefs ?? []) {
        const present = await env.secrets.get(secretRef);
        if (!present) {
          throw new XenoError(
            "provider_secret_unconfigured",
            `Required host secret reference '${secretRef}' is not configured`,
            500
          );
        }
      }

      const tokenHash = await env.crypto.sha256Hex(handoffToken);
      const nowMs = env.clock.nowMs();
      const consumed = await env.store.consumeInstallHandoffToken(tokenHash, nowMs);
      if (!consumed.ok) {
        const status = consumed.reason === "already_enrolled" ? 409 : 403;
        return jsonResponse(status, {
          error: consumed.reason ?? "handoff_rejected",
          error_description: "One-use install handoff claim was rejected"
        });
      }

      const ownerSessionPlain = env.crypto.randomToken("os_", 32);
      const sessionIdHash = await env.crypto.sha256Hex(ownerSessionPlain);
      const bindResult = await env.store.bindOperatorOwner({
        service: serviceAdapter.id,
        accountId: "primary",
        displayName: `operator:${serviceAdapter.id}`,
        resourceScopeId: `service/${serviceAdapter.id}`,
        nowMs,
        sessionIdHash,
        sessionExpiresAtMs: nowMs + ownerSessionTtlMs
      });
      if (!bindResult.ok) {
        return jsonResponse(409, {
          error: bindResult.reason,
          error_description: "Deployment owner is already bound"
        });
      }

      const sessionCookie = formatCookie(COOKIE_OWNER_SESSION, ownerSessionPlain, {
        httpOnly: true,
        secure: isSecureOrigin,
        sameSite: "Lax",
        path: "/",
        maxAgeSeconds: Math.floor(ownerSessionTtlMs / 1000)
      });
      env.logger.info("zero_cli_owner_claimed", {
        service: serviceAdapter.id,
        principal: bindResult.owner.principal
      });
      const accept = request.headers.get("accept") ?? "";
      if (headerToken !== null && (accept.includes("application/json") || accept === "" || accept === "*/*")) {
        return jsonResponse(
          200,
          {
            claimed: true,
            enrolled: true,
            principal: bindResult.owner.principal,
            service: serviceAdapter.id
          },
          { "Set-Cookie": sessionCookie }
        );
      }
      return redirectResponse("/admin", [sessionCookie]);
    }

    // Zotero OAuth 1.0a automatic handoff: pre-check Zotero config before consuming handoff token
    const { consumerKey, consumerSecret, storageKey } = await requireZoteroOAuthConfig();
    const tokenHash = await env.crypto.sha256Hex(handoffToken);
    const nowMs = env.clock.nowMs();
    const consumed = await env.store.consumeInstallHandoffToken(tokenHash, nowMs);
    if (!consumed.ok) {
      const status = consumed.reason === "already_enrolled" ? 409 : 403;
      return jsonResponse(status, {
        error: consumed.reason ?? "handoff_rejected",
        error_description: "One-use install handoff claim was rejected"
      });
    }

    const callbackUrl = `${publicOrigin}/admin/zotero/callback`;
    const reqCreds = await zoteroOAuth1.requestTemporaryCredentials({
      consumerKey,
      consumerSecret,
      callbackUrl,
      appName: "XENO"
    });
    const cookieBind = env.crypto.randomToken("ob_", 24);
    const [cookieBindingHash, encryptedTokenSecret] = await Promise.all([
      env.crypto.sha256Hex(cookieBind),
      env.crypto.encryptSecret(reqCreds.oauthTokenSecret, storageKey)
    ]);
    await env.store.saveOAuth1PendingTx({
      oauthToken: reqCreds.oauthToken,
      encryptedTokenSecret,
      cookieBindingHash,
      purpose: "enroll",
      revocationGeneration: 0,
      returnTo: null,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + oauth1TxTtlMs,
      spent: false
    });
    const bindCookie = formatCookie(COOKIE_OAUTH1_BIND, cookieBind, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin/zotero/callback",
      maxAgeSeconds: Math.floor(oauth1TxTtlMs / 1000)
    });
    env.logger.info("zero_cli_zotero_handoff_started", { purpose: "enroll" });
    const accept = request.headers.get("accept") ?? "";
    if (headerToken !== null && (accept.includes("application/json") || accept === "" || accept === "*/*")) {
      return jsonResponse(
        200,
        {
          claimed: true,
          enrolled: false,
          authorize_url: reqCreds.authorizeUrl
        },
        { "Set-Cookie": bindCookie }
      );
    }
    return redirectResponse(reqCreds.authorizeUrl, [bindCookie]);
  }

  function assertLocalInstallerOrSameOrigin(request: Request): void {
    const origin = request.headers.get("origin");
    if (!origin || origin === "null") {
      throw new XenoError(
        "csrf_origin_mismatch",
        "Setup request was rejected because the browser sent a missing or null Origin header.",
        403,
        undefined,
        "origin_missing_or_null"
      );
    }
    if (origin === publicOrigin) return;
    if (trustedInstallerOriginSet.has(origin)) return;
    let parsed: URL;
    try {
      parsed = new URL(origin);
    } catch {
      throw new XenoError(
        "csrf_origin_mismatch",
        "Malformed Origin header on setup handoff.",
        403,
        undefined,
        "origin_malformed"
      );
    }
    const isStrictLoopback =
      parsed.protocol === "http:" &&
      (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]") &&
      !parsed.username &&
      !parsed.password &&
      parsed.pathname === "/" &&
      !parsed.search &&
      !parsed.hash &&
      origin === parsed.origin;
    if (!isStrictLoopback) {
      if (trustedInstallerOriginSet.size === 0) {
        throw new XenoError(
          "csrf_origin_mismatch",
          "Trusted setup origin is not active on this instance yet; wait a few seconds and retry.",
          403,
          undefined,
          "installer_origin_unconfigured"
        );
      }
      throw new XenoError(
        "csrf_origin_mismatch",
        "Cross-origin setup request came from an untrusted origin.",
        403,
        undefined,
        "origin_not_trusted"
      );
    }
  }

  /**
   * Stage 1 of Phase 15 Browser-Bound Automatic Handoff (`POST /admin/install/browser-handoff`):
   * Accepts a one-use `handoff_token` in the POST body (NEVER in URLs) from the user's local
   * loopback installer or same origin, atomically consumes the handoff token, binds a short-lived
   * `HttpOnly` cookie (`xeno_form_bind`) directly in the user's real browser, and renders a
   * same-origin confirmation page on `publicOrigin` (`POST /admin/install/complete`).
   */
  async function handleInstallBrowserHandoffPost(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (Array.from(url.searchParams.keys()).length > 0) {
      return jsonResponse(400, {
        error: "url_secret_forbidden",
        error_description: "Install handoff tokens must never be passed in URL query parameters"
      });
    }
    assertLocalInstallerOrSameOrigin(request);

    const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
    const formGate = verifyFormEndpointRequestProved({
      hasQueryParams: false,
      isFormUrlEncoded: contentType.includes("application/x-www-form-urlencoded")
    });
    if (!formGate.accept) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Browser install handoff requires application/x-www-form-urlencoded POST body"
      });
    }

    if (!env.store.consumeInstallHandoffToken) {
      return jsonResponse(501, {
        error: "install_handoff_unsupported",
        error_description: "Host store does not support one-use install handoff tokens"
      });
    }

    await seedInstallHandoffFromSecretsIfConfigured();
    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    const handoffToken = (form.get("handoff_token") ?? "").trim();
    if (!handoffToken || handoffToken.length < 16 || handoffToken.length > 256) {
      return jsonResponse(403, {
        error: "invalid_handoff_token",
        error_description: "Missing or malformed one-use install handoff token"
      });
    }

    const existingOwner = await env.store.getOwner();
    if (existingOwner) {
      return jsonResponse(409, {
        error: "already_enrolled",
        error_description: "Deployment owner is already bound; install handoff cannot rebind"
      });
    }

    const useIndependent = await shouldUseIndependentOwnerEnrollment(form.get("owner_mode"));

    // Pre-check required configuration BEFORE consuming the one-use handoff token
    if (useIndependent) {
      await requireStorageKeyConfig();
    } else if (adapterAuthMode === "host_secret_ref") {
      for (const secretRef of serviceAdapter.requiredSecretRefs ?? []) {
        const present = await env.secrets.get(secretRef);
        if (!present) {
          throw new XenoError(
            "provider_secret_unconfigured",
            `Required host secret reference '${secretRef}' is not configured`,
            500
          );
        }
      }
    } else {
      await requireZoteroOAuthConfig();
    }

    const tokenHash = await env.crypto.sha256Hex(handoffToken);
    const nowMs = env.clock.nowMs();
    const consumed = await env.store.consumeInstallHandoffToken(tokenHash, nowMs);
    if (!consumed.ok) {
      const status = consumed.reason === "already_enrolled" ? 409 : 403;
      return jsonResponse(status, {
        error: consumed.reason ?? "handoff_rejected",
        error_description: "One-use install handoff was rejected"
      });
    }

    // Bind a fresh same-origin browser confirmation cookie + single-use CSRF token
    const csrfPurpose: FormCsrfPurpose = useIndependent
      ? "install_handoff_independent"
      : "install_handoff_confirm";
    const { csrfToken, setCookieHeader } = await issueFormCsrf(csrfPurpose);
    env.logger.info("zero_cli_browser_handoff_staged", {
      service: useIndependent ? INDEPENDENT_OWNER_SERVICE_ID : serviceAdapter.id,
      independentOwner: useIndependent
    });
    return htmlResponse(
      200,
      renderInstallConfirmPage({
        csrfToken,
        publicOrigin,
        serviceId: useIndependent ? INDEPENDENT_OWNER_SERVICE_ID : serviceAdapter.id,
        isZoteroOAuth1: !useIndependent && adapterAuthMode === "zotero_oauth1",
        isIndependentOwner: useIndependent
      }),
      [setCookieHeader],
      !useIndependent && adapterAuthMode === "zotero_oauth1" ? ["https://www.zotero.org"] : []
    );
  }

  /**
   * Stage 2 of Phase 15/20 Browser-Bound Automatic Handoff (`POST /admin/install/complete`):
   * Strictly same-origin (`assertSameOriginPost`), verifies & consumes the browser-bound
   * confirmation cookie + CSRF token, then:
   *   - For provider-independent ownership (no Zotero/Zero Trust required): binds `service: "xeno"`,
   *     generates a one-time offline recovery code, sets `xeno_owner_session`, and displays the
   *     recovery code once on a `no-store` page linking to `/admin`, OR
   *   - Starts Zotero OAuth 1.0a with `Set-Cookie: xeno_oauth1_bind` directly in the user's browser
   *     and redirects 303 to Zotero's authorize screen (preserving full cookie continuity!), OR
   *   - Binds operator owner for `host_secret_ref` adapters and redirects 303 to `/admin`.
   */
  async function handleInstallCompletePost(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (Array.from(url.searchParams.keys()).length > 0) {
      return jsonResponse(400, {
        error: "url_secret_forbidden",
        error_description: "Install completion must not include URL query parameters"
      });
    }
    assertSameOriginPost(request, publicOrigin);

    const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
    const formGate = verifyFormEndpointRequestProved({
      hasQueryParams: false,
      isFormUrlEncoded: contentType.includes("application/x-www-form-urlencoded")
    });
    if (!formGate.accept) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Content-Type must be application/x-www-form-urlencoded"
      });
    }

    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    const requestedIndependent = form.get("owner_mode") === "independent";
    await verifyAndConsumeFormCsrf(
      request,
      form.get("csrf_token"),
      requestedIndependent ? "install_handoff_independent" : "install_handoff_confirm"
    );

    const existingOwner = await env.store.getOwner();
    if (existingOwner) {
      return jsonResponse(409, {
        error: "already_enrolled",
        error_description: "Deployment owner is already bound"
      });
    }

    const clearFormCookie = formatCookie(COOKIE_FORM_BIND, "", {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin",
      maxAgeSeconds: 0
    });
    const nowMs = env.clock.nowMs();

    if (requestedIndependent) {
      const bound = await bindIndependentOwnerAndMintRecovery({
        nowMs,
        handoffVerified: true,
        sameOriginAndCsrfOk: true
      });
      env.logger.info("independent_owner_enrolled", {
        principal: bound.owner.principal,
        service: bound.owner.service
      });
      return htmlResponse(
        200,
        renderRecoveryCodePage({
          ownerPrincipal: bound.owner.principal,
          recoveryCode: bound.recoveryCodePlain,
          title: "Administrator Account Created",
          subtitle:
            "Save this one-time recovery code in a secure location before continuing to the dashboard."
        }),
        [clearFormCookie, bound.sessionCookie]
      );
    }

    if (adapterAuthMode === "host_secret_ref") {
      const ownerSessionPlain = env.crypto.randomToken("os_", 32);
      const sessionIdHash = await env.crypto.sha256Hex(ownerSessionPlain);
      const bindResult = await env.store.bindOperatorOwner({
        service: serviceAdapter.id,
        accountId: "primary",
        displayName: `operator:${serviceAdapter.id}`,
        resourceScopeId: `service/${serviceAdapter.id}`,
        nowMs,
        sessionIdHash,
        sessionExpiresAtMs: nowMs + ownerSessionTtlMs
      });
      if (!bindResult.ok) {
        return jsonResponse(409, {
          error: bindResult.reason,
          error_description: "Deployment owner is already bound"
        });
      }
      const sessionCookie = formatCookie(COOKIE_OWNER_SESSION, ownerSessionPlain, {
        httpOnly: true,
        secure: isSecureOrigin,
        sameSite: "Lax",
        path: "/",
        maxAgeSeconds: Math.floor(ownerSessionTtlMs / 1000)
      });
      env.logger.info("zero_cli_browser_owner_bound", {
        service: serviceAdapter.id,
        principal: bindResult.owner.principal
      });
      return redirectResponse("/admin", [clearFormCookie, sessionCookie]);
    }

    const { consumerKey, consumerSecret, storageKey } = await requireZoteroOAuthConfig();
    const callbackUrl = `${publicOrigin}/admin/zotero/callback`;
    const reqCreds = await zoteroOAuth1.requestTemporaryCredentials({
      consumerKey,
      consumerSecret,
      callbackUrl,
      appName: "XENO"
    });
    const cookieBind = env.crypto.randomToken("ob_", 24);
    const [cookieBindingHash, encryptedTokenSecret] = await Promise.all([
      env.crypto.sha256Hex(cookieBind),
      env.crypto.encryptSecret(reqCreds.oauthTokenSecret, storageKey)
    ]);
    await env.store.saveOAuth1PendingTx({
      oauthToken: reqCreds.oauthToken,
      encryptedTokenSecret,
      cookieBindingHash,
      purpose: "enroll",
      revocationGeneration: 0,
      returnTo: null,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + oauth1TxTtlMs,
      spent: false
    });
    const bindCookie = formatCookie(COOKIE_OAUTH1_BIND, cookieBind, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin/zotero/callback",
      maxAgeSeconds: Math.floor(oauth1TxTtlMs / 1000)
    });
    env.logger.info("zero_cli_browser_zotero_redirect", { purpose: "enroll" });
    return redirectResponse(reqCreds.authorizeUrl, [clearFormCookie, bindCookie]);
  }

  async function handleEnrollGet(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (
      url.searchParams.has("bootstrap_token") ||
      url.searchParams.has("token") ||
      url.searchParams.has("secret")
    ) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Bootstrap tokens must never be sent in URL query parameters"
      });
    }
    const existingOwner = await env.store.getOwner();
    if (existingOwner) {
      return jsonResponse(409, {
        error: "already_enrolled",
        error_description: "This deployment already has a bound owner; silent rebinding is forbidden"
      });
    }
    const { csrfToken, setCookieHeader } = await issueFormCsrf("enroll");
    const independent = env.ownerAuthMode === "independent" && adapterAuthMode !== "host_secret_ref";
    return htmlResponse(
      200,
      renderEnrollPage(csrfToken, serviceAdapter.id, adapterAuthMode === "zotero_oauth1", independent),
      [setCookieHeader],
      !independent && adapterAuthMode === "zotero_oauth1" ? ["https://www.zotero.org"] : []
    );
  }

  async function handleEnrollPost(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (
      url.searchParams.has("bootstrap_token") ||
      url.searchParams.has("token") ||
      url.searchParams.has("secret")
    ) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Bootstrap tokens must never be sent in URL query parameters"
      });
    }

    assertSameOriginPost(request, publicOrigin);
    await seedBootstrapFromSecretsIfConfigured();

    const headerToken = request.headers.get("x-xeno-bootstrap-token");
    let bootstrapToken: string | null = null;

    if (headerToken !== null) {
      // Non-browser / protected header submission (custom header cannot be sent cross-origin without CORS)
      bootstrapToken = headerToken.trim();
    } else {
      const contentType = request.headers.get("content-type") ?? "";
      if (!contentType.toLowerCase().includes("application/x-www-form-urlencoded")) {
        return jsonResponse(400, {
          error: "invalid_request",
          error_description: "Submit enrollment via protected HTML form or X-Xeno-Bootstrap-Token header"
        });
      }
      const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
      const form = new URLSearchParams(rawBody);
      await verifyAndConsumeFormCsrf(request, form.get("csrf_token"), "enroll");
      bootstrapToken = (form.get("bootstrap_token") ?? "").trim();
    }

    if (!bootstrapToken || bootstrapToken.length < 16 || bootstrapToken.length > 256) {
      return jsonResponse(403, {
        error: "invalid_bootstrap_token",
        error_description: "Missing or invalid one-time bootstrap token"
      });
    }

    const configuredHash = await env.secrets.get("XENO_BOOTSTRAP_TOKEN_HASH");
    const tokenHash = await env.crypto.sha256Hex(bootstrapToken);
    if (!configuredHash || !env.crypto.timingSafeEqual(configuredHash.toLowerCase(), tokenHash)) {
      return jsonResponse(403, { error: "invalid_bootstrap_token" });
    }
    if (env.ownerAuthMode === "independent" && adapterAuthMode !== "host_secret_ref") {
      // A direct installation trusts only the current operator-provisioned bootstrap hash.
      // The ledger still enforces expiry, single consumption and no owner rebinding.

      const storageKey = await requireStorageKeyConfig();
      try {
        await env.crypto.encryptSecret("", storageKey);
      } catch {
        throw new XenoError("invalid_storage_key", "Provision a valid 32-byte XENO_STORAGE_KEY", 500);
      }
      const nowMs = env.clock.nowMs();
      const bound = await bindIndependentOwnerAndMintRecovery({
        nowMs, handoffVerified: true, sameOriginAndCsrfOk: true, bootstrapTokenHash: tokenHash
      });
      return htmlResponse(200, renderRecoveryCodePage({
        ownerPrincipal: bound.owner.principal,
        recoveryCode: bound.recoveryCodePlain,
        title: "Administrator Account Created",
        subtitle: "Save this one-time recovery code securely before continuing to the dashboard."
      }), [bound.sessionCookie]);
    }

    if (adapterAuthMode === "host_secret_ref") {
      // Pre-check required provider secret references BEFORE consuming the bootstrap token
      for (const secretRef of serviceAdapter.requiredSecretRefs ?? []) {
        const present = await env.secrets.get(secretRef);
        if (!present) {
          throw new XenoError(
            "provider_secret_unconfigured",
            `Required host secret reference '${secretRef}' is not configured`,
            500
          );
        }
      }

      const nowMs = env.clock.nowMs();
      const ownerSessionPlain = env.crypto.randomToken("os_", 32);
      const sessionIdHash = await env.crypto.sha256Hex(ownerSessionPlain);
      const bindResult = await env.store.bindOperatorOwner({
        service: serviceAdapter.id,
        accountId: "primary",
        displayName: `operator:${serviceAdapter.id}`,
        resourceScopeId: `service/${serviceAdapter.id}`,
        bootstrapTokenHash: tokenHash,
        nowMs,
        sessionIdHash,
        sessionExpiresAtMs: nowMs + ownerSessionTtlMs
      });
      if (!bindResult.ok) {
        return jsonResponse(409, {
          error: bindResult.reason,
          error_description: "Deployment owner is already bound"
        });
      }

      const sessionCookie = formatCookie(COOKIE_OWNER_SESSION, ownerSessionPlain, {
        httpOnly: true,
        secure: isSecureOrigin,
        sameSite: "Lax",
        path: "/",
        maxAgeSeconds: Math.floor(ownerSessionTtlMs / 1000)
      });
      env.logger.info("operator_owner_enrolled", {
        service: serviceAdapter.id,
        principal: bindResult.owner.principal
      });
      const accept = request.headers.get("accept") ?? "";
      if (headerToken !== null && accept.includes("application/json")) {
        return jsonResponse(
          200,
          { enrolled: true, principal: bindResult.owner.principal, service: serviceAdapter.id },
          { "Set-Cookie": sessionCookie }
        );
      }
      return redirectResponse("/admin", [sessionCookie]);
    }

    // Zotero OAuth 1.0a enrollment path: verify Zotero OAuth and storage config BEFORE spending bootstrap
    const { consumerKey, consumerSecret, storageKey } = await requireZoteroOAuthConfig();

    const nowMs = env.clock.nowMs();

    const callbackUrl = `${publicOrigin}/admin/zotero/callback`;
    const reqCreds = await zoteroOAuth1.requestTemporaryCredentials({
      consumerKey,
      consumerSecret,
      callbackUrl,
      appName: "XENO"
    });

    const cookieBind = env.crypto.randomToken("ob_", 24);
    const [cookieBindingHash, encryptedTokenSecret] = await Promise.all([
      env.crypto.sha256Hex(cookieBind),
      env.crypto.encryptSecret(reqCreds.oauthTokenSecret, storageKey)
    ]);

    await env.store.saveOAuth1PendingTx({
      oauthToken: reqCreds.oauthToken,
      encryptedTokenSecret,
      cookieBindingHash,
      purpose: "enroll",
      revocationGeneration: 0,
      returnTo: null,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + oauth1TxTtlMs,
      spent: false
    }, tokenHash);

    const bindCookie = formatCookie(COOKIE_OAUTH1_BIND, cookieBind, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin/zotero/callback",
      maxAgeSeconds: Math.floor(oauth1TxTtlMs / 1000)
    });

    env.logger.info("owner_enrollment_oauth1_started", { purpose: "enroll" });

    const accept = request.headers.get("accept") ?? "";
    if (headerToken !== null && accept.includes("application/json")) {
      return jsonResponse(
        200,
        { authorize_url: reqCreds.authorizeUrl },
        { "Set-Cookie": bindCookie }
      );
    }
    return redirectResponse(reqCreds.authorizeUrl, [bindCookie]);
  }

  async function getOwnerAuthStateSafe(ownerPrincipal: string) {
    const existing = env.store.getOwnerAuthState
      ? await env.store.getOwnerAuthState(ownerPrincipal)
      : null;
    return (
      existing ?? {
        ownerPrincipal,
        cfAccountId: adminCfOAuth?.pinnedAccountId ?? null,
        cfSubjectId: null,
        requirePasskeyEnrollment: false,
        lastStepUpAtMs: 0,
        resetCount: 0,
        updatedAtMs: 0
      }
    );
  }

  function isStepUpFresh(lastStepUpAtMs: number, nowMs: number): boolean {
    return lastStepUpAtMs > 0 && nowMs >= lastStepUpAtMs && nowMs - lastStepUpAtMs <= ADMIN_STEP_UP_TTL_MS;
  }

  async function assertNotResetLocked(ownerPrincipal: string): Promise<void> {
    const st = await getOwnerAuthStateSafe(ownerPrincipal);
    if (st.requirePasskeyEnrollment) {
      throw new XenoError(
        "passkey_enrollment_required",
        "Administrator authentication was reset. Register a replacement passkey before accessing administration controls.",
        423
      );
    }
  }

  async function seedAdminResetTokenIfConfigured(): Promise<string | null> {
    const rawHash = (await env.secrets.get("XENO_ADMIN_RESET_TOKEN_HASH"))?.trim().toLowerCase() ?? "";
    if (!rawHash) return null;
    if (!/^[0-9a-f]{64}$/.test(rawHash)) {
      throw new XenoError(
        "invalid_reset_config",
        "XENO_ADMIN_RESET_TOKEN_HASH must be a 64-character lowercase SHA-256 hex digest",
        500
      );
    }
    const bootstrapHash = await env.secrets.get("XENO_BOOTSTRAP_TOKEN_HASH");
    if (bootstrapHash?.toLowerCase() === rawHash) {
      throw new XenoError("invalid_token_config", "Bootstrap and reset tokens must be distinct", 500);
    }
    if (env.store.ensureAdminResetToken) {
      const nowMs = env.clock.nowMs();
      await env.store.ensureAdminResetToken({
        tokenHash: rawHash,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + ADMIN_RESET_TOKEN_TTL_MS
      });
    }
    return rawHash;
  }

  async function handleOwnerLoginGet(request: Request): Promise<Response> {
    const owner = await env.store.getOwner();
    if (!owner) {
      return jsonResponse(409, {
        error: "not_enrolled",
        error_description: "No deployment owner is enrolled yet. Complete /admin/enroll first."
      });
    }
    const url = new URL(request.url);
    const returnTo = sanitizeInternalReturnTo(url.searchParams.get("return_to"));
    const isIndependent = owner.service === INDEPENDENT_OWNER_SERVICE_ID;
    const { csrfToken, cookieVal, setCookieHeader } = await issueFormCsrf(
      isIndependent ? "recovery_login" : "login"
    );
    const oauthCsrf =
      isIndependent && adminCfOAuth
        ? await issueFormCsrf("admin_oauth_start", cookieVal)
        : null;
    const cookies = parseCookies(request.headers.get("cookie"));
    const cfVerifiedCookiePresent = Boolean(cookies[COOKIE_ADMIN_CF_VERIFIED]);
    const passkeys = env.store.listOwnerPasskeys
      ? await env.store.listOwnerPasskeys(owner.principal)
      : [];
    const formActions: string[] = [];
    if (!isIndependent) formActions.push("https://www.zotero.org");
    if (isIndependent && adminCfOAuth) {
      formActions.push(adminCfOAuth.oauthConfig.authOriginOverride ?? "https://dash.cloudflare.com");
    }
    return htmlResponse(
      200,
      renderOwnerLoginPage(csrfToken, returnTo, passkeys.length, {
        isIndependentOwner: isIndependent,
        recoveryCsrfToken: csrfToken,
        cfOAuthRequired: isIndependent && adminCfOAuth !== null,
        cfOAuthVerified: cfVerifiedCookiePresent,
        ...(oauthCsrf ? { cfOAuthCsrfToken: oauthCsrf.csrfToken } : {})
      }),
      [setCookieHeader],
      formActions,
      { allowSelfScript: passkeys.length > 0 }
    );
  }

  async function handleOwnerLoginPost(request: Request): Promise<Response> {
    assertSameOriginPost(request, publicOrigin);
    const loginFormGate = verifyFormEndpointRequestProved({
      hasQueryParams: false,
      isFormUrlEncoded: (request.headers.get("content-type") ?? "")
        .toLowerCase()
        .includes("application/x-www-form-urlencoded")
    });
    if (!loginFormGate.accept) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Content-Type must be application/x-www-form-urlencoded"
      });
    }
    const owner = await env.store.getOwner();
    if (!owner) {
      return jsonResponse(409, {
        error: "not_enrolled",
        error_description: "No deployment owner is enrolled yet"
      });
    }
    if (owner.service === INDEPENDENT_OWNER_SERVICE_ID) {
      return jsonResponse(404, {
        error: "zotero_login_disabled",
        error_description:
          "This deployment uses provider-independent ownership; sign in with a passkey or offline recovery code at /admin/login"
      });
    }
    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    await verifyAndConsumeFormCsrf(request, form.get("csrf_token"), "login");

    const returnTo = sanitizeInternalReturnTo(form.get("return_to"));
    const { consumerKey, consumerSecret, storageKey } = await requireZoteroOAuthConfig();
    const callbackUrl = `${publicOrigin}/admin/zotero/callback`;
    const reqCreds = await zoteroOAuth1.requestTemporaryCredentials({
      consumerKey,
      consumerSecret,
      callbackUrl,
      appName: "XENO"
    });

    const nowMs = env.clock.nowMs();
    const cookieBind = env.crypto.randomToken("ob_", 24);
    const [cookieBindingHash, encryptedTokenSecret] = await Promise.all([
      env.crypto.sha256Hex(cookieBind),
      env.crypto.encryptSecret(reqCreds.oauthTokenSecret, storageKey)
    ]);

    await env.store.saveOAuth1PendingTx({
      oauthToken: reqCreds.oauthToken,
      encryptedTokenSecret,
      cookieBindingHash,
      purpose: "reauth",
      revocationGeneration: owner.revocationGeneration,
      returnTo,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + oauth1TxTtlMs,
      spent: false
    });

    const bindCookie = formatCookie(COOKIE_OAUTH1_BIND, cookieBind, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin/zotero/callback",
      maxAgeSeconds: Math.floor(oauth1TxTtlMs / 1000)
    });

    return redirectResponse(reqCreds.authorizeUrl, [bindCookie]);
  }

  async function handleZoteroCallback(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const oauthToken = url.searchParams.get("oauth_token");
    const oauthVerifier = url.searchParams.get("oauth_verifier");
    const cookies = parseCookies(request.headers.get("cookie"));
    const bindCookieVal = cookies[COOKIE_OAUTH1_BIND];

    const clearBindCookie = formatCookie(COOKIE_OAUTH1_BIND, "", {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin/zotero/callback",
      maxAgeSeconds: 0
    });

    if (!oauthToken || !oauthVerifier || !bindCookieVal) {
      return jsonResponse(
        403,
        {
          error: "invalid_callback",
          error_description: "Missing required OAuth 1.0a callback parameters or browser binding cookie"
        },
        { "Set-Cookie": clearBindCookie }
      );
    }

    const cookieHash = await env.crypto.sha256Hex(bindCookieVal);
    const nowMs = env.clock.nowMs();
    const pendingRes = await env.store.consumeOAuth1PendingTx(oauthToken, cookieHash, nowMs);
    if (!pendingRes.ok || !pendingRes.record) {
      env.logger.warn("zotero_callback_rejected", { reason: pendingRes.reason ?? "invalid" });
      return jsonResponse(
        403,
        {
          error: "callback_binding_failed",
          error_description: "OAuth 1.0a callback failed exact request-token or cookie binding check"
        },
        { "Set-Cookie": clearBindCookie }
      );
    }

    const pending = pendingRes.record;
    const { consumerKey, consumerSecret, storageKey } = await requireZoteroOAuthConfig();
    const oauthTokenSecret = await env.crypto.decryptSecret(
      pending.encryptedTokenSecret,
      storageKey
    );

    const accessRes = await zoteroOAuth1.exchangeAccessToken({
      consumerKey,
      consumerSecret,
      oauthToken,
      oauthTokenSecret,
      oauthVerifier
    });

    // Authoritative Lean-proved emitted helper gate (`verifyOAuth1CallbackHelper`)
    const oauth1Gate = verifyOAuth1CallbackHelper({
      pendingExists: true,
      notSpent: true,
      notExpired: true,
      cookieMatch: true,
      verifierPresent: oauthVerifier.length > 0,
      tokenSecretPresent: typeof accessRes.apiKey === "string" && accessRes.apiKey.length > 0,
      tokenSecretDistinctFromToken: accessRes.apiKey !== oauthToken,
      ownerBindingPermitted: accessRes.userId.length > 0
    });
    if (!oauth1Gate.accept) {
      env.logger.warn("zotero_callback_helper_rejected", { reason: oauth1Gate.reason });
      return jsonResponse(
        403,
        {
          error: oauth1Gate.reason,
          error_description: "OAuth 1.0a credential exchange failed proved callback invariants"
        },
        { "Set-Cookie": clearBindCookie }
      );
    }

    const encryptedApiKey = await env.crypto.encryptSecret(accessRes.apiKey, storageKey);
    const ownerSessionPlain = env.crypto.randomToken("os_", 32);
    const sessionIdHash = await env.crypto.sha256Hex(ownerSessionPlain);
    const bindNowMs = env.clock.nowMs();

    const bindResult = await env.store.bindOwnerFromOAuth1({
      purpose: pending.purpose,
      expectedRevocationGeneration: pending.revocationGeneration,
      zoteroUserId: accessRes.userId,
      zoteroUsername: accessRes.username,
      encryptedApiKey,
      nowMs: bindNowMs,
      sessionIdHash,
      sessionExpiresAtMs: bindNowMs + ownerSessionTtlMs
    });

    if (!bindResult.ok) {
      env.logger.warn("owner_bind_rejected", { reason: bindResult.reason, purpose: pending.purpose });
      return jsonResponse(
        403,
        {
          error: bindResult.reason,
          error_description: "Authenticated Zotero identity is not permitted to control this deployment"
        },
        { "Set-Cookie": clearBindCookie }
      );
    }

    const sessionCookie = formatCookie(COOKIE_OWNER_SESSION, ownerSessionPlain, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/",
      maxAgeSeconds: Math.floor(ownerSessionTtlMs / 1000)
    });

    env.logger.info("owner_authenticated", {
      purpose: pending.purpose,
      principal: bindResult.owner.principal
    });

    const safeReturnTo = sanitizeInternalReturnTo(pending.returnTo);
    return redirectResponse(safeReturnTo ?? "/admin", [clearBindCookie, sessionCookie]);
  }

  async function handleAccessEnrollPost(
    request: Request,
    accessIdentity: VerifiedCloudflareAccessIdentity | null
  ): Promise<Response> {
    if (!cfAccessVerifier || !accessIdentity) {
      return jsonResponse(403, {
        error: "cloudflare_access_required",
        error_description: "Direct Access enrollment requires verified Cloudflare Access owner protection"
      });
    }
    assertSameOriginPost(request, publicOrigin);
    const formGate = verifyFormEndpointRequestProved({
      hasQueryParams: Array.from(new URL(request.url).searchParams.keys()).length > 0,
      isFormUrlEncoded: (request.headers.get("content-type") ?? "")
        .toLowerCase()
        .includes("application/x-www-form-urlencoded")
    });
    if (!formGate.accept) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Access enrollment requires application/x-www-form-urlencoded POST body without query parameters"
      });
    }
    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    await verifyAndConsumeFormCsrf(request, form.get("csrf_token"), "access_enroll");

    const clearFormCookie = formatCookie(COOKIE_FORM_BIND, "", {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin",
      maxAgeSeconds: 0
    });

    const existingOwner = await env.store.getOwner();
    if (existingOwner) {
      return jsonResponse(
        409,
        {
          error: "already_enrolled",
          error_description: "Deployment owner is already bound; Access enrollment cannot rebind"
        },
        { "Set-Cookie": clearFormCookie }
      );
    }

    const nowMs = env.clock.nowMs();
    if (adapterAuthMode === "host_secret_ref") {
      for (const secretRef of serviceAdapter.requiredSecretRefs ?? []) {
        const present = await env.secrets.get(secretRef);
        if (!present) {
          throw new XenoError(
            "provider_secret_unconfigured",
            `Required host secret reference '${secretRef}' is not configured`,
            500
          );
        }
      }
      const ownerSessionPlain = env.crypto.randomToken("os_", 32);
      const sessionIdHash = await env.crypto.sha256Hex(ownerSessionPlain);
      const bindResult = await env.store.bindOperatorOwner({
        service: serviceAdapter.id,
        accountId: accessIdentity.sub,
        displayName: accessIdentity.email,
        resourceScopeId: `${serviceAdapter.id}:default`,
        nowMs,
        sessionIdHash,
        sessionExpiresAtMs: nowMs + ownerSessionTtlMs
      });
      if (!bindResult.ok) {
        return jsonResponse(
          409,
          { error: bindResult.reason, error_description: "Deployment owner is already bound" },
          { "Set-Cookie": clearFormCookie }
        );
      }
      const sessionCookie = formatCookie(COOKIE_OWNER_SESSION, ownerSessionPlain, {
        httpOnly: true,
        secure: isSecureOrigin,
        sameSite: "Lax",
        path: "/",
        maxAgeSeconds: Math.floor(ownerSessionTtlMs / 1000)
      });
      env.logger.info("access_operator_owner_enrolled", {
        service: serviceAdapter.id,
        principal: bindResult.owner.principal
      });
      return redirectResponse("/admin", [clearFormCookie, sessionCookie]);
    }

    const { consumerKey, consumerSecret, storageKey } = await requireZoteroOAuthConfig();
    const callbackUrl = `${publicOrigin}/admin/zotero/callback`;
    const reqCreds = await zoteroOAuth1.requestTemporaryCredentials({
      consumerKey,
      consumerSecret,
      callbackUrl,
      appName: "XENO"
    });
    const cookieBind = env.crypto.randomToken("ob_", 24);
    const [cookieBindingHash, encryptedTokenSecret] = await Promise.all([
      env.crypto.sha256Hex(cookieBind),
      env.crypto.encryptSecret(reqCreds.oauthTokenSecret, storageKey)
    ]);
    await env.store.saveOAuth1PendingTx({
      oauthToken: reqCreds.oauthToken,
      encryptedTokenSecret,
      cookieBindingHash,
      purpose: "enroll",
      revocationGeneration: 0,
      returnTo: "/admin",
      createdAtMs: nowMs,
      expiresAtMs: nowMs + oauth1TxTtlMs,
      spent: false
    });
    const bindCookie = formatCookie(COOKIE_OAUTH1_BIND, cookieBind, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin/zotero/callback",
      maxAgeSeconds: Math.floor(oauth1TxTtlMs / 1000)
    });
    env.logger.info("access_zotero_enrollment_started", { purpose: "enroll" });
    return redirectResponse(reqCreds.authorizeUrl, [clearFormCookie, bindCookie]);
  }

  async function handleAdminDashboard(
    request: Request,
    accessIdentity: VerifiedCloudflareAccessIdentity | null
  ): Promise<Response> {
    const owner = await env.store.getOwner();
    if (!owner) {
      if (accessIdentity) {
        const { csrfToken, setCookieHeader } = await issueFormCsrf("access_enroll");
        return htmlResponse(
          200,
          renderAccessEnrollPage({
            csrfToken,
            publicOrigin,
            serviceId: serviceAdapter.id,
            accessEmail: accessIdentity.email,
            isZoteroOAuth1: adapterAuthMode === "zotero_oauth1"
          }),
          [setCookieHeader],
          adapterAuthMode === "zotero_oauth1" ? ["https://www.zotero.org"] : []
        );
      }
      const session = await getAuthenticatedOwnerSession(request);
      if (!session) {
        return redirectResponse("/admin/login");
      }
      return redirectResponse("/admin/enroll");
    }
    const session = await getAuthenticatedOwnerSession(request);
    if (!session && !accessIdentity) {
      return redirectResponse("/admin/login");
    }
    const { csrfToken, cookieVal, setCookieHeader } = await issueFormCsrf("revoke_all");
    const cpCsrf = await issueFormCsrf("control_plane", cookieVal);
    const records = controlPlane && isControlPlaneStore(env.store) ? await env.store.listConnections(owner.principal) : [];
    const connections = controlPlane ? records.map(conn => controlPlane.describeConnection(conn)) : [];
    const passkeys = env.store.listOwnerPasskeys
      ? (await env.store.listOwnerPasskeys(owner.principal)).map((pk) => ({
          credentialId: pk.credentialId,
          label: pk.label,
          coseAlg: pk.coseAlg,
          signCount: pk.signCount,
          createdAtMs: pk.createdAtMs
        }))
      : [];
    const isIndependent = owner.service === INDEPENDENT_OWNER_SERVICE_ID;
    const hasActiveRecoveryCode =
      isIndependent && env.store.hasActiveOwnerRecoveryCode
        ? await env.store.hasActiveOwnerRecoveryCode(owner.principal)
        : false;
    const authState = isIndependent ? await getOwnerAuthStateSafe(owner.principal) : null;
    const iconMetadata = session?.ownerPrincipal === owner.principal && !authState?.requirePasskeyEnrollment &&
      isControlPlaneStore(env.store) && supportsConnectionIcons(env.store)
      ? await env.store.listConnectionIcons(owner.principal) : undefined;
    const connectionAppearance = new Map(records.map(conn => [conn.connectionId, {
      mark: connectionProviderMark(conn),
      icon: iconMetadata && (iconMetadata.get(conn.connectionId) ?? { revision: 0, hasIcon: false })
    }] as const));
    const nowMs = env.clock.nowMs();
    return htmlResponse(
      200,
      renderAdminDashboard({
        ownerPrincipal: owner.principal,
        libraryId: owner.libraryId,
        revocationGeneration: owner.revocationGeneration,
        canonicalResource,
        releaseUpdate: { enabled: Boolean(env.releaseUpdate && Object.keys(env.releaseUpdate.policy.roots).length), mirror: Boolean(env.releaseUpdate?.checkMirror), mode: env.releaseUpdate?.mode ?? "manual", currentVersion: RELEASE_VERSION },
        csrfToken,
        controlPlaneCsrfToken: cpCsrf.csrfToken,
        connections,
        connectionAppearance,
        canImportConnections: controlPlane !== null,
        graphOAuth: Boolean(graphCodeConfig),
        graphDevice: Boolean(graphDeviceAuthority),
        zoteroOAuth: Boolean(isSecureOrigin && await zoteroSettings?.configured()),
        passkeys,
        isIndependentOwner: isIndependent,
        hasActiveRecoveryCode,
        requirePasskeyEnrollment: authState?.requirePasskeyEnrollment ?? false,
        stepUpFresh: authState ? isStepUpFresh(authState.lastStepUpAtMs, nowMs) : true,
        ...(accessIdentity ? { accessOwnerEmail: accessIdentity.email } : {})
      }),
      [setCookieHeader],
      [],
      { allowSelfScript: true }
    );
  }

  async function handleAdminOAuthStartPost(request: Request): Promise<Response> {
    if (!adminCfOAuth) {
      return jsonResponse(501, {
        error: "admin_oauth_unconfigured",
        error_description: "Cloudflare OAuth administrator verification is not configured on this instance"
      });
    }
    assertSameOriginPost(request, publicOrigin);
    const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
    if (!contentType.includes("application/x-www-form-urlencoded")) {
      return jsonResponse(400, { error: "invalid_request", error_description: "Form POST required" });
    }
    const owner = await env.store.getOwner();
    if (!owner) {
      return jsonResponse(409, { error: "not_enrolled", error_description: "No administrator enrolled yet" });
    }
    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    await verifyAndConsumeFormCsrf(request, form.get("csrf_token"), "admin_oauth_start");

    const purpose = form.get("purpose") === "reset" ? "reset" : "login";
    const returnTo = purpose === "login"
      ? sanitizeInternalReturnTo(form.get("return_to"))
      : null;
    if (!env.store.saveAdminOAuthPending) {
      return jsonResponse(501, { error: "admin_oauth_unsupported", error_description: "Store does not support admin OAuth" });
    }
    const storageKey = await requireStorageKeyConfig();
    const start = await buildCloudflareManagementOAuthStart({
      config: adminCfOAuth.oauthConfig,
      crypto: env.crypto,
      includeAccessScope: false,
      allowAccessScope: false
    });
    // Prefix state with purpose marker so callback routes deterministically and validates exact SQL purpose
    const taggedState = `${purpose === "reset" ? "rs_" : "lg_"}${start.state}`;
    const authUrl = new URL(start.authorizeUrl);
    authUrl.searchParams.set("state", taggedState);

    const cookieBind = env.crypto.randomToken("aoc_", 24);
    const nowMs = env.clock.nowMs();
    // Seal the continuation with the verifier in the same state/cookie-bound row.
    // Retain the existing raw-verifier format when there is no continuation.
    const verifierState = returnTo
      ? JSON.stringify({ version: 1, codeVerifier: start.codeVerifier, returnTo })
      : start.codeVerifier;
    const [stateHash, cookieBindingHash, encryptedCodeVerifier] = await Promise.all([
      env.crypto.sha256Hex(taggedState),
      env.crypto.sha256Hex(cookieBind),
      env.crypto.encryptSecret(verifierState, storageKey)
    ]);
    await env.store.saveAdminOAuthPending({
      stateHash,
      purpose,
      cookieBindingHash,
      encryptedCodeVerifier,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + 600_000
    });
    const bindCookie = formatCookie(COOKIE_ADMIN_OAUTH_BIND, cookieBind, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin/oauth/callback",
      maxAgeSeconds: 600
    });
    return redirectResponse(authUrl.toString(), [bindCookie]);
  }

  async function handleAdminOAuthCallbackGet(request: Request): Promise<Response> {
    const clearBindCookie = formatCookie(COOKIE_ADMIN_OAUTH_BIND, "", {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin/oauth/callback",
      maxAgeSeconds: 0
    });
    if (!adminCfOAuth || !env.store.consumeAdminOAuthPending || !env.store.saveAdminOAuthVerifiedGrant) {
      return jsonResponse(501, { error: "admin_oauth_unconfigured" }, { "Set-Cookie": clearBindCookie });
    }
    const owner = await env.store.getOwner();
    if (!owner) {
      return jsonResponse(409, { error: "not_enrolled" }, { "Set-Cookie": clearBindCookie });
    }
    const url = new URL(request.url);
    const providerErr = url.searchParams.get("error");
    if (providerErr) {
      return jsonResponse(
        400,
        { error: "cloudflare_oauth_provider_error", provider_error: providerErr.slice(0, 64) },
        { "Set-Cookie": clearBindCookie }
      );
    }
    const code = (url.searchParams.get("code") ?? "").trim();
    const state = (url.searchParams.get("state") ?? "").trim();
    const cookies = parseCookies(request.headers.get("cookie"));
    const bindCookie = cookies[COOKIE_ADMIN_OAUTH_BIND] ?? "";
    if (!code || !state || !bindCookie) {
      return jsonResponse(
        403,
        { error: "invalid_oauth_callback", error_description: "Missing code, state, or browser binding cookie" },
        { "Set-Cookie": clearBindCookie }
      );
    }
    const purpose: "login" | "reset" = state.startsWith("rs_") ? "reset" : "login";
    const nowMs = env.clock.nowMs();
    const [stateHash, cookieBindingHash] = await Promise.all([
      env.crypto.sha256Hex(state),
      env.crypto.sha256Hex(bindCookie)
    ]);
    const consumed = await env.store.consumeAdminOAuthPending({
      stateHash,
      purpose,
      cookieBindingHash,
      nowMs
    });
    if (!consumed.ok) {
      return jsonResponse(
        403,
        { error: consumed.reason, error_description: "OAuth callback state was invalid, expired, or replayed" },
        { "Set-Cookie": clearBindCookie }
      );
    }
    const storageKey = await requireStorageKeyConfig();
    const verifierState = await env.crypto.decryptSecret(consumed.encryptedCodeVerifier, storageKey);
    let codeVerifier = verifierState;
    let returnTo: string | null = null;
    if (verifierState.startsWith("{")) {
      try {
        const decoded: unknown = JSON.parse(verifierState);
        if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) throw new Error();
        const payload = decoded as Record<string, unknown>;
        if (Object.keys(payload).sort().join() !== "codeVerifier,returnTo,version" ||
            payload.version !== 1 || !isValidPkceVerifier(payload.codeVerifier) ||
            typeof payload.returnTo !== "string") throw new Error();
        const safeReturnTo = sanitizeInternalReturnTo(payload.returnTo);
        if (!safeReturnTo) throw new Error();
        codeVerifier = payload.codeVerifier;
        returnTo = purpose === "login" ? safeReturnTo : null;
      } catch {
        return jsonResponse(
          403,
          { error: "invalid_oauth_callback", error_description: "Administrator sign-in continuation is invalid" },
          { "Set-Cookie": clearBindCookie }
        );
      }
    }
    const tokenRes = await exchangeCloudflareManagementOAuthCode({
      config: adminCfOAuth.oauthConfig,
      code,
      codeVerifier,
      http: env.http
    });

    // 1. Verify pinned Cloudflare account access (read-only)
    const accRes = await env.http.send({
      url: `${adminCfOAuth.apiOrigin}/client/v4/accounts/${adminCfOAuth.pinnedAccountId}`,
      method: "GET",
      headers: {
        Authorization: `Bearer ${tokenRes.accessToken}`,
        Accept: "application/json"
      }
    });
    let accountVerified = false;
    if (accRes.status >= 200 && accRes.status < 300) {
      try {
        const parsedAcc = JSON.parse(accRes.bodyText) as { success?: boolean; result?: { id?: string } };
        accountVerified =
          parsedAcc.success !== false &&
          typeof parsedAcc.result?.id === "string" &&
          parsedAcc.result.id.trim().toLowerCase() === adminCfOAuth.pinnedAccountId;
      } catch {
        accountVerified = false;
      }
    }
    if (!accountVerified) {
      return jsonResponse(
        403,
        {
          error: "foreign_account_rejected",
          error_description: "Authenticated Cloudflare account does not match this instance's pinned account"
        },
        { "Set-Cookie": clearBindCookie }
      );
    }

    // 2. Verify stable Cloudflare user subject where provider exposes it (fail closed on mismatch!)
    let observedSubjectId: string | null = null;
    try {
      const userRes = await env.http.send({
        url: `${adminCfOAuth.apiOrigin}/client/v4/user`,
        method: "GET",
        headers: {
          Authorization: `Bearer ${tokenRes.accessToken}`,
          Accept: "application/json"
        }
      });
      if (userRes.status >= 200 && userRes.status < 300) {
        const parsedUser = JSON.parse(userRes.bodyText) as { success?: boolean; result?: { id?: string } };
        const candId = parsedUser.result?.id?.trim() ?? "";
        if (parsedUser.success !== false && candId.length >= 8 && candId.length <= 128) {
          observedSubjectId = candId;
        }
      }
    } catch {
      observedSubjectId = null;
    }

    const authState = await getOwnerAuthStateSafe(owner.principal);
    if (authState.cfSubjectId !== null) {
      if (!observedSubjectId || observedSubjectId !== authState.cfSubjectId) {
        return jsonResponse(
          403,
          {
            error: "cf_subject_mismatch",
            error_description: "Authenticated Cloudflare user subject does not match the bound administrator subject"
          },
          { "Set-Cookie": clearBindCookie }
        );
      }
    } else if (observedSubjectId !== null && env.store.upsertOwnerAuthState) {
      await env.store.upsertOwnerAuthState({
        ...authState,
        cfAccountId: adminCfOAuth.pinnedAccountId,
        cfSubjectId: observedSubjectId,
        updatedAtMs: nowMs
      });
    } else if (adminCfOAuth.requireSubjectVerification) {
      return jsonResponse(
        403,
        {
          error: "cf_subject_unavailable",
          error_description:
            "Cloudflare user subject verification is required but unavailable for the granted OAuth scopes"
        },
        { "Set-Cookie": clearBindCookie }
      );
    }

    // ZERO OAuth token retention: accessToken is never stored, logged, or placed in any cookie!
    const grantPlain = env.crypto.randomToken("acg_", 32);
    const grantHash = await env.crypto.sha256Hex(grantPlain);
    await env.store.saveAdminOAuthVerifiedGrant({
      grantHash,
      purpose,
      ownerPrincipal: owner.principal,
      cfAccountId: adminCfOAuth.pinnedAccountId,
      cfSubjectId: observedSubjectId ?? authState.cfSubjectId,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + ADMIN_OAUTH_GRANT_TTL_MS
    });
    const verifiedCookie = formatCookie(COOKIE_ADMIN_CF_VERIFIED, grantPlain, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin",
      maxAgeSeconds: Math.floor(ADMIN_OAUTH_GRANT_TTL_MS / 1000)
    });
    env.logger.info("admin_cf_oauth_verified", {
      purpose,
      subjectVerified: observedSubjectId !== null
    });
    const nextPage = purpose === "reset"
      ? "/admin/reset?cf=verified"
      : "/admin/login?cf=verified" + (returnTo ? "&return_to=" + encodeURIComponent(returnTo) : "");
    return redirectResponse(nextPage, [clearBindCookie, verifiedCookie]);
  }

  async function handleAdminResetGet(request: Request): Promise<Response> {
    const owner = await env.store.getOwner();
    if (!owner) {
      return jsonResponse(409, { error: "not_enrolled", error_description: "No administrator is enrolled yet" });
    }
    const { csrfToken, cookieVal, setCookieHeader } = await issueFormCsrf("admin_reset");
    const oauthCsrf = adminCfOAuth ? await issueFormCsrf("admin_oauth_start", cookieVal) : null;
    const cookies = parseCookies(request.headers.get("cookie"));
    const cfVerified = Boolean(cookies[COOKIE_ADMIN_CF_VERIFIED]);
    const formActions = adminCfOAuth
      ? [adminCfOAuth.oauthConfig.authOriginOverride ?? "https://dash.cloudflare.com"]
      : [];
    return htmlResponse(
      200,
      renderAdminResetPage({
        csrfToken,
        ...(oauthCsrf ? { oauthCsrfToken: oauthCsrf.csrfToken } : {}),
        cfOAuthRequired: adminCfOAuth !== null,
        cfOAuthVerified: cfVerified,
        publicOrigin
      }),
      [setCookieHeader],
      formActions
    );
  }

  async function handleAdminResetPost(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (Array.from(url.searchParams.keys()).length > 0) {
      return jsonResponse(400, {
        error: "url_secret_forbidden",
        error_description: "Reset tokens must never be sent in URL query parameters"
      });
    }
    assertSameOriginPost(request, publicOrigin);
    const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
    if (!contentType.includes("application/x-www-form-urlencoded")) {
      return jsonResponse(400, { error: "invalid_request", error_description: "Form POST required" });
    }
    const owner = await env.store.getOwner();
    if (!owner) {
      return jsonResponse(409, { error: "not_enrolled", error_description: "No administrator is enrolled yet" });
    }
    if (!env.store.resetAdminAuthCredentialsAtomic) {
      return jsonResponse(501, { error: "reset_unsupported", error_description: "Store does not support atomic reset" });
    }

    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    await verifyAndConsumeFormCsrf(request, form.get("csrf_token"), "admin_reset");

    const confirmChecked = form.get("confirm_reset") === "1";
    if (!confirmChecked) {
      return jsonResponse(400, {
        error: "confirmation_required",
        error_description: "Explicit confirmation is required before resetting administrator passkeys"
      });
    }

    // Explicit owner-controlled infrastructure reset token is MANDATORY — ordinary account membership alone
    // can NEVER reset administrator credentials!
    const configuredResetHash = (await env.secrets.get("XENO_ADMIN_RESET_TOKEN_HASH"))?.trim().toLowerCase();
    if (!configuredResetHash) {
      return jsonResponse(403, {
        error: "infra_reset_token_required",
        error_description:
          "Administrator authentication reset requires a one-time deployment reset token provisioned directly via host infrastructure."
      });
    }

    const presentedResetToken = (form.get("reset_token") ?? "").trim();
    if (presentedResetToken.length < 16 || presentedResetToken.length > 256) {
      return jsonResponse(403, {
        error: "invalid_reset_token",
        error_description: "Missing or malformed deployment reset token"
      });
    }
    const presentedResetHash = await env.crypto.sha256Hex(presentedResetToken);
    if (!env.crypto.timingSafeEqual(presentedResetHash, configuredResetHash)) {
      return jsonResponse(403, {
        error: "invalid_reset_token",
        error_description: "Deployment reset token did not match"
      });
    }

    await seedAdminResetTokenIfConfigured();
    const nowMs = env.clock.nowMs();
    const authState = await getOwnerAuthStateSafe(owner.principal);
    let cfOAuthVerified = false;
    let cfAccountMatches = false;
    let cfSubjectMatches = false;
    if (adminCfOAuth) {
      if (!env.store.consumeAdminOAuthVerifiedGrant) {
        return jsonResponse(501, { error: "admin_oauth_unsupported" });
      }
      const cookies = parseCookies(request.headers.get("cookie"));
      const rawGrant = cookies[COOKIE_ADMIN_CF_VERIFIED] ?? "";
      if (!rawGrant) {
        return jsonResponse(403, {
          error: "cloudflare_oauth_required",
          error_description: "Fresh verified Cloudflare OAuth is required before resetting administrator credentials"
        });
      }
      const grantHash = await env.crypto.sha256Hex(rawGrant);
      const consumedGrant = await env.store.consumeAdminOAuthVerifiedGrant({
        grantHash,
        purpose: "reset",
        ownerPrincipal: owner.principal,
        expectedAccountId: adminCfOAuth.pinnedAccountId,
        expectedSubjectId: authState.cfSubjectId,
        nowMs
      });
      if (!consumedGrant.ok) {
        return jsonResponse(403, {
          error: consumedGrant.reason,
          error_description: "Verified Cloudflare OAuth grant was missing, expired, replayed, or mismatched"
        });
      }
      cfOAuthVerified = true;
      cfAccountMatches = consumedGrant.cfAccountId.toLowerCase() === adminCfOAuth.pinnedAccountId;
      cfSubjectMatches = authState.cfSubjectId === null || consumedGrant.cfSubjectId === authState.cfSubjectId;
    }

    const resetGateOk = verifyAdminAuthResetProved({
      ownerExists: true,
      sameOriginAndCsrfOk: true,
      explicitConfirmationChecked: confirmChecked,
      secretInUrl: false,
      infraResetTokenVerified: true,
      infraResetTokenSingleUse: true,
      cfOAuthRequired: adminCfOAuth !== null,
      cfOAuthFreshVerified: cfOAuthVerified,
      cfPinnedAccountMatches: cfAccountMatches,
      cfSubjectBound: authState.cfSubjectId !== null,
      cfSubjectMatches,
      clearsOnlyAdminAuthState: true,
      preservesServiceConnections: true,
      preservesUpstreamCredentials: true,
      preservesMcpConfigAndTokens: true,
      preservesDoData: true,
      requiresNewPasskeyBeforeAdminAccess: true
    });
    if (!resetGateOk) {
      return jsonResponse(403, {
        error: "admin_reset_policy_rejected",
        error_description: "Administrator reset failed proved safety invariants"
      });
    }

    const enrollSessionPlain = env.crypto.randomToken("os_", 32);
    const enrollSessionHash = await env.crypto.sha256Hex(enrollSessionPlain);
    const resetRes = await env.store.resetAdminAuthCredentialsAtomic({
      ownerPrincipal: owner.principal,
      resetTokenHash: presentedResetHash,
      nowMs,
      newSessionIdHash: enrollSessionHash,
      newSessionExpiresAtMs: nowMs + ownerSessionTtlMs
    });
    if (!resetRes.ok) {
      return jsonResponse(403, {
        error: resetRes.reason,
        error_description: "Deployment reset token was already used, expired, or invalid"
      });
    }

    const clearFormCookie = formatCookie(COOKIE_FORM_BIND, "", {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin",
      maxAgeSeconds: 0
    });
    const clearCfVerified = formatCookie(COOKIE_ADMIN_CF_VERIFIED, "", {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin",
      maxAgeSeconds: 0
    });
    const enrollSessionCookie = formatCookie(COOKIE_OWNER_SESSION, enrollSessionPlain, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/",
      maxAgeSeconds: Math.floor(ownerSessionTtlMs / 1000)
    });
    env.logger.info("admin_auth_reset_completed", {
      principal: owner.principal,
      resetCount: resetRes.resetCount
    });
    if ((request.headers.get("accept") ?? "").toLowerCase().includes("application/json")) {
      return jsonResponse(
        200,
        {
          reset: true,
          requirePasskeyEnrollment: true,
          resetCount: resetRes.resetCount
        },
        { "Set-Cookie": enrollSessionCookie }
      );
    }
    return redirectResponse("/admin", [clearFormCookie, clearCfVerified, enrollSessionCookie]);
  }

  async function handleRecoveryLoginPost(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (Array.from(url.searchParams.keys()).length > 0) {
      verifyRecoveryCodeLoginProved({
        ownerExists: false,
        sameOriginAndCsrfOk: false,
        submittedViaPostBody: false,
        secretInUrl: true,
        codeHashMatches: false,
        codeNotSpent: false,
        codeNotRevoked: false
      });
      return jsonResponse(400, {
        error: "url_secret_forbidden",
        error_description: "Offline recovery codes must never be placed in URL query parameters"
      });
    }
    assertSameOriginPost(request, publicOrigin);
    const formGate = verifyFormEndpointRequestProved({
      hasQueryParams: false,
      isFormUrlEncoded: (request.headers.get("content-type") ?? "")
        .toLowerCase()
        .includes("application/x-www-form-urlencoded")
    });
    if (!formGate.accept) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Content-Type must be application/x-www-form-urlencoded"
      });
    }
    if (!env.store.consumeOwnerRecoveryCodeAndCreateSession) {
      return jsonResponse(501, {
        error: "recovery_codes_unsupported",
        error_description: "Host store does not support offline recovery codes"
      });
    }
    const owner = await env.store.getOwner();
    if (!owner) {
      return jsonResponse(409, {
        error: "not_enrolled",
        error_description: "No deployment owner is enrolled yet"
      });
    }
    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    await verifyAndConsumeFormCsrf(request, form.get("csrf_token"), "recovery_login");

    const rawCode = (form.get("recovery_code") ?? "").trim();
    if (rawCode.length < 16 || rawCode.length > 256) {
      return jsonResponse(403, {
        error: "invalid_recovery_code",
        error_description: "Missing or malformed offline recovery code"
      });
    }
    const returnTo = sanitizeInternalReturnTo(form.get("return_to"));
    const nowMs = env.clock.nowMs();
    const recoveryCodeHash = await env.crypto.sha256Hex(rawCode);
    const sessionPlain = env.crypto.randomToken("os_", 32);
    const sessionIdHash = await env.crypto.sha256Hex(sessionPlain);

    const consumed = await env.store.consumeOwnerRecoveryCodeAndCreateSession({
      recoveryCodeHash,
      nowMs,
      sessionIdHash,
      sessionExpiresAtMs: nowMs + ownerSessionTtlMs
    });
    const gateOk = verifyRecoveryCodeLoginProved({
      ownerExists: true,
      sameOriginAndCsrfOk: true,
      submittedViaPostBody: true,
      secretInUrl: false,
      codeHashMatches: consumed.ok,
      codeNotSpent: consumed.ok,
      codeNotRevoked: consumed.ok
    });
    if (!consumed.ok || !gateOk) {
      env.logger.warn("owner_recovery_login_rejected", {
        reason: consumed.ok ? "proved_gate_rejected" : consumed.reason
      });
      return jsonResponse(403, {
        error: "invalid_or_spent_recovery_code",
        error_description: "Offline recovery code is invalid, revoked, or has already been used"
      });
    }

    const clearFormCookie = formatCookie(COOKIE_FORM_BIND, "", {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/admin",
      maxAgeSeconds: 0
    });
    const sessionCookie = formatCookie(COOKIE_OWNER_SESSION, sessionPlain, {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/",
      maxAgeSeconds: Math.floor(ownerSessionTtlMs / 1000)
    });
    env.logger.info("owner_recovery_authenticated", { principal: consumed.owner.principal });
    return redirectResponse(returnTo ?? "/admin", [clearFormCookie, sessionCookie]);
  }

  async function handleRecoveryRotatePost(
    request: Request,
    accessIdentity: VerifiedCloudflareAccessIdentity | null
  ): Promise<Response> {
    if (!env.store.rotateOwnerRecoveryCode) {
      return jsonResponse(501, {
        error: "recovery_codes_unsupported",
        error_description: "Host store does not support offline recovery codes"
      });
    }
    const auth = await authorizeControlPlanePost(request, accessIdentity);
    await assertNotResetLocked(auth.owner.principal);
    const nowMs = env.clock.nowMs();
    const recoveryCodePlain = env.crypto.randomToken("xeno_rec_", 32);
    const newRecoveryCodeHash = await env.crypto.sha256Hex(recoveryCodePlain);
    const ok = await env.store.rotateOwnerRecoveryCode({
      ownerPrincipal: auth.owner.principal,
      newRecoveryCodeHash,
      nowMs
    });
    if (!ok) {
      return jsonResponse(409, {
        error: "owner_mismatch",
        error_description: "Failed to rotate offline recovery code"
      });
    }
    env.logger.info("owner_recovery_code_rotated", { principal: auth.owner.principal });
    if (auth.isFormPost) {
      return htmlResponse(
        200,
        renderRecoveryCodePage({
          ownerPrincipal: auth.owner.principal,
          recoveryCode: recoveryCodePlain,
          title: "New Recovery Code Created",
          subtitle:
            "Previous unused recovery codes have been invalidated. Save this one-time code in a secure location."
        })
      );
    }
    return jsonResponse(200, {
      rotated: true,
      recovery_code: recoveryCodePlain
    });
  }

  /**
   * Resolve either the unified `/mcp` canonical resource OR a per-connection `/mcp/c/:connectionId`
   * resource indicator, verifying that the target connection exists and is active.
   */
  async function resolveResourceIndicator(rawResource: string | null | undefined): Promise<{
    canonicalTarget: string;
    connectionId: string | null;
  }> {
    const perConnPrefix = `${mcpOrigin}/mcp/c/`;
    if (
      controlPlane !== null &&
      typeof rawResource === "string" &&
      rawResource.startsWith(perConnPrefix)
    ) {
      const candidateId = rawResource.slice(perConnPrefix.length).replace(/\/+$/, "");
      if (/^conn_[0-9a-f]{16}$/.test(candidateId) && isControlPlaneStore(env.store)) {
        const expected = `${perConnPrefix}${candidateId}`;
        const validated = validateResourceParameter(rawResource, expected);
        const conn = await env.store.getConnection(candidateId);
        if (!conn || conn.status !== "active") {
          throw new XenoError(
            "invalid_target",
            "Target connection is missing, disabled, or deleted",
            400,
            "invalid_target"
          );
        }
        return { canonicalTarget: validated, connectionId: candidateId };
      }
    }
    return {
      canonicalTarget: validateResourceParameter(rawResource, canonicalResource),
      connectionId: null
    };
  }

  /**
   * Authenticated owner control-plane POST authorization helper:
   * enforces active owner session, same-origin POST, and EITHER form CSRF token
   * OR `application/json` with custom same-origin header `X-Xeno-Control-Plane: 1`.
   */
  async function authorizeControlPlanePost(
    request: Request,
    accessIdentity: VerifiedCloudflareAccessIdentity | null,
    maxJsonBytes = 256 * 1024,
    maxFormBytes = MAX_FORM_BODY_BYTES
  ): Promise<{
    owner: NonNullable<Awaited<ReturnType<typeof env.store.getOwner>>>;
    sessionHash?: string;
    isFormPost: boolean;
    jsonBody: Record<string, unknown> | null;
    formBody: URLSearchParams | null;
  }> {
    assertSameOriginPost(request, publicOrigin);
    const session = await getAuthenticatedOwnerSession(request);
    if (!session && !accessIdentity) {
      throw new XenoError(
        "owner_authentication_required",
        "Active owner session is required",
        401
      );
    }
    const owner = await env.store.getOwner();
    if (!owner || (session && owner.principal !== session.ownerPrincipal)) {
      throw new XenoError("owner_not_enrolled", "Deployment owner not found", 409);
    }
    const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
    if (contentType.includes("application/json")) {
      if (request.headers.get("x-xeno-control-plane") !== "1") {
        throw new XenoError(
          "csrf_header_required",
          "JSON control-plane mutations require X-Xeno-Control-Plane: 1 header",
          403
        );
      }
      const raw = await readBoundedBodyText(request, maxJsonBytes, inboundBodyTimeoutMs);
      let parsed: unknown;
      try {
        parsed = raw.trim().length > 0 ? JSON.parse(raw) : {};
      } catch {
        throw new XenoError("invalid_json", "Malformed JSON body", 400);
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new XenoError("invalid_json", "JSON body must be an object", 400);
      }
      return {
        owner, sessionHash: session?.sessionIdHash,
        isFormPost: false,
        jsonBody: parsed as Record<string, unknown>,
        formBody: null
      };
    }
    if (!contentType.includes("application/x-www-form-urlencoded")) {
      throw new XenoError(
        "invalid_request",
        "Content-Type must be application/x-www-form-urlencoded or application/json",
        400
      );
    }
    const raw = await readBoundedBodyText(request, maxFormBytes, inboundBodyTimeoutMs);
    const form = new URLSearchParams(raw);
    await verifyAndConsumeFormCsrf(request, form.get("csrf_token"), "control_plane");
    return { owner, isFormPost: true, jsonBody: null, formBody: form };
  }

  async function handleProviderIntegration(
    request: Request, path: string, method: string, cp: MultiServiceControlPlane, store: ControlPlaneStore
  ): Promise<Response> {
    const providersPath = "/admin/connections/providers";
    const migrationPath = "/admin/connections/migration";
    const onboarding = new ConnectionOnboarding(env, store, cp);
    const graph = path.startsWith("/admin/connections/microsoft/");
    const callback = graph ? GRAPH_CALLBACK : ZOTERO_PERSONAL_CALLBACK;
    const cookieName = graph ? "xeno_graph_bind" : "xeno_zotero_personal_bind";
    const bindCookie = (value: string, maxAgeSeconds: number) => formatCookie(cookieName, value, {
      path: callback, maxAgeSeconds, httpOnly: true, secure: true, sameSite: "Lax"
    });
    const session = await getAuthenticatedOwnerSession(request);
    const liveOwner = async () => {
      const current = await getAuthenticatedOwnerSession(request);
      const owner = await env.store.getOwner();
      if (!session || !current || current.sessionIdHash !== session.sessionIdHash || owner?.principal !== session.ownerPrincipal ||
          owner.revocationGeneration !== session.revocationGeneration) {
        throw new XenoError("owner_authentication_required", "Sign in to your XENO owner session and start again", 401);
      }
      await assertNotResetLocked(owner.principal);
      return owner;
    };
    const url = new URL(request.url);
    if (path === callback) {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      const cookies = [bindCookie("", 0)];
      try {
        await liveOwner();
        const binding = parseCookies(request.headers.get("cookie"))[cookieName] ?? "";
        const result = graph ? await onboarding.finishGraph(url, binding, session!, liveOwner)
          : await onboarding.finishZotero(url, binding, session!, liveOwner);
        return redirectResponse(result.newConnection && supportsConnectionIcons(store)
          ? appearancePath(result.connection.connectionId, true) : "/admin", cookies);
      } catch (error) {
        const detail = error instanceof XenoError && !error.code.startsWith("upstream_")
          ? error.message : "Provider authorization could not be completed. Start again from your XENO dashboard.";
        return htmlResponse(error instanceof XenoError ? error.httpStatus : 502,
          renderIntegrationPage("Connection failed", `<h1>Connection failed</h1><p>${escapeHtml(detail)}</p><p><a href="${providersPath}">Return to provider setup</a></p>`), cookies, [], { noReferrer: true });
      }
    }

    if (!session && method === "GET") return redirectResponse("/admin/login");
    const owner = await liveOwner();
    const migration = path.startsWith(migrationPath) ? new TodoMigration(env, store, cp, session!.sessionIdHash) : null;
    if (method === "GET" && (path === providersPath || path === migrationPath)) {
      const csrf = await issueFormCsrf("control_plane");
      const connections = migration ? await migration.candidates(owner) : await cp.listPublicConnections(owner.principal);
      const id = url.searchParams.get("preview");
      const content = migration ? id ? migrationReview(csrf.csrfToken, await migration.view(owner, id))
        : migrationForm(csrf.csrfToken, connections, migration.ledger.list(owner.principal, env.clock.nowMs()))
        : providerForms(csrf.csrfToken, connections, graphCodeConfig?.tenant,
          Boolean(isSecureOrigin && await zoteroSettings?.configured()), graphDeviceAuthority);
      const page = migration ? renderIntegrationPage("To Do migration", content)
        : renderIntegrationPage("Provider accounts", content, "providers");
      return htmlResponse(200, page, [csrf.setCookieHeader], migration ? [] : ["https://login.microsoftonline.com", "https://www.zotero.org"]);
    }
    if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
    const graphAccess = path === "/admin/connections/microsoft/access-token";
    if (graphAccess && url.search) return jsonResponse(400, { error: "expected_body_only" });
    const auth = graphAccess
      ? await authorizeControlPlanePost(request, null, GRAPH_ACCESS_TOKEN_MAX_LENGTH + 2048, 64 * 1024)
      : await authorizeControlPlanePost(request, null);
    const field = (name: string) => String(auth.jsonBody?.[name] ?? auth.formBody?.get(name) ?? "");
    if (graphAccess) {
      const names = new Set(["profile", "alias", "accessToken", ...(auth.isFormPost ? ["csrf_token"] : [])]);
      const fields = auth.formBody ? Array.from(auth.formBody.entries()) : Object.entries(auth.jsonBody ?? {});
      if (fields.length !== names.size || fields.some(([name, value]) => !names.delete(name) || typeof value !== "string")) {
        return jsonResponse(400, { error: "invalid_graph_access_request" });
      }
      try {
        const connection = await cp.connectGraphAccessToken(owner, session!.sessionIdHash, field("alias"), field("profile"), field("accessToken"));
        const setup = supportsConnectionIcons(store) ? appearancePath(connection.connectionId, true) : undefined;
        return auth.isFormPost ? redirectResponse(setup ?? "/admin#" + connection.connectionId)
          : jsonResponse(201, { connection, ...(setup ? { appearanceUrl: setup } : {}) });
      } catch (error) {
        if (!auth.isFormPost || !(error instanceof XenoError)) throw error;
        return htmlResponse(error.httpStatus, renderIntegrationPage("Connection failed",
          `<h1>Connection failed</h1><p>${escapeHtml(error.message)}</p><p><a href="${providersPath}">Return to provider setup</a></p>`),
        [], [], { noReferrer: true });
      }
    }
    if (path.startsWith("/admin/connections/microsoft/device/")) {
      const action = path.slice("/admin/connections/microsoft/device/".length);
      if (url.search) return jsonResponse(400, { error: "expected_body_only" });
      if (action === "start") {
        const flow = await onboarding.startGraphDevice(owner, session!, field("alias"), field("profile") || "ms-todo",
          field("connectionId") || undefined);
        if (!auth.isFormPost) return jsonResponse(201, flow);
        return htmlResponse(200, renderIntegrationPage("Microsoft device sign-in", `<h1>Connect Microsoft</h1>${graphDevicePanel(flow)}`),
          [], [], { allowSelfScript: true, noReferrer: true });
      }
      if (action === "poll" || action === "cancel") {
        if (auth.isFormPost || typeof auth.jsonBody?.handle !== "string" || Object.keys(auth.jsonBody).length !== 1) {
          return jsonResponse(400, { error: "invalid_graph_device_request" });
        }
        if (action === "cancel") return jsonResponse(200, await onboarding.cancelGraphDevice(field("handle"), session!));
        const result = await onboarding.pollGraphDevice(field("handle"), session!, liveOwner);
        if (!("newConnection" in result) || !result.connection) return jsonResponse(200, result);
        const { status, connection, newConnection } = result;
        return jsonResponse(200, { status, connection, ...(newConnection && supportsConnectionIcons(store)
          ? { appearanceUrl: appearancePath(connection.connectionId, true) } : {}) });
      }
    }
    if (path === "/admin/connections/microsoft/start" || path === "/admin/connections/zotero/start") {
      const started = graph ? await onboarding.startGraph(owner, session!, field("alias"), field("profile") || "ms-todo", field("connectionId") || undefined)
        : await onboarding.startZotero(owner, session!, field("alias"), publicOrigin);
      return redirectResponse(started.location, [bindCookie(started.binding, CONNECTION_FLOW_SECONDS)]);
    }
    if (path === "/admin/connections/zotero/key") {
      const connection = await cp.connectZotero(owner, session!.sessionIdHash, field("alias"), field("key"));
      const setup = supportsConnectionIcons(store) ? appearancePath(connection.connectionId, true) : undefined;
      return auth.isFormPost ? redirectResponse(setup ?? "/admin")
        : jsonResponse(201, { connection, ...(setup ? { appearanceUrl: setup } : {}) });
    }
    if (migration && path === migrationPath + "/preview") {
      const input = auth.jsonBody ?? {
        sourceConnection: field("sourceConnection"), targetConnection: field("targetConnection"),
        sourceList: field("sourceList"), targetList: field("targetList"),
        decisions: {
          statuses: Object.fromEntries(TODO_STATUSES.map((status) => [status, field(status)])),
          assignee: field("assignee") ? Number(field("assignee")) : null,
          body: field("fieldDecisions") === "on" ? "plain-text" : null,
          due: field("fieldDecisions") === "on" ? "utc-instant" : null,
          acknowledgeUnmapped: field("acknowledgeUnmapped") === "on"
        }
      };
      const preview = await migration.preview(owner, input);
      return auth.isFormPost ? redirectResponse(`${migrationPath}?preview=${encodeURIComponent(preview.id)}`) : jsonResponse(201, preview);
    }
    if (migration && path === migrationPath + "/execute") {
      const id = field("preview");
      const receipt = await migration.execute(owner, id, field("digest"), field("task"));
      return auth.isFormPost ? redirectResponse(`${migrationPath}?preview=${encodeURIComponent(id)}`) : jsonResponse(200, { receipt });
    }
    if (migration && path === migrationPath + "/discard") {
      await liveOwner();
      migration.ledger.discard(owner.principal, field("preview"));
      return auth.isFormPost ? redirectResponse(migrationPath) : jsonResponse(200, { discarded: true });
    }
    return jsonResponse(404, { error: "not_found" });
  }

  async function handleProviderSettings(request: Request, method: string, settings: ZoteroProviderSettings): Promise<Response> {
    const url = new URL(request.url);
    if (method !== "GET" && method !== "POST") {
      return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET, POST" });
    }
    const session = await getAuthenticatedOwnerSession(request);
    if (!session) return method === "GET" ? redirectResponse("/admin/login")
      : jsonResponse(401, { error: "owner_authentication_required" });
    await assertNotResetLocked(session.ownerPrincipal);
    if (method === "GET") {
      // Native form submissions need the same-origin referrer policy to preserve Origin.
      // Keep arbitrary query values out of subsequent same-origin requests.
      if (url.search && !["?updated=save", "?updated=remove"].includes(url.search)) {
        return redirectResponse(PROVIDER_SETTINGS_PATH);
      }
      const zotero = await settings.status();
      const canVerify = Boolean((await env.store.listOwnerPasskeys?.(session.ownerPrincipal))?.length);
      const csrf = isSecureOrigin && zotero.storageSupported && zotero.environment === "absent" && canVerify
        ? await issueFormCsrf("provider_settings") : undefined;
      const updated = url.searchParams.get("updated");
      const page = renderProviderSettings({
        zotero, callbackUrl: publicOrigin + ZOTERO_PERSONAL_CALLBACK, canVerify, secure: isSecureOrigin,
        csrfToken: csrf?.csrfToken,
        microsoft: {
          device: !graphDevice ? "unavailable" : graphDevice.clientId === officialGraphDevice.clientId ? "official" : "host",
          authority: graphDeviceAuthority, browserOAuth: Boolean(graphCodeConfig)
        },
        notice: updated === "save" && zotero.stored ? "Zotero app credentials saved." :
          updated === "remove" && !zotero.stored && zotero.revision > 0 ? "Stored Zotero app credentials removed." : undefined
      });
      return htmlResponse(200, renderIntegrationPage("Provider settings", page, "providers"),
        csrf ? [csrf.setCookieHeader] : [], [], { allowSelfScript: true });
    }
    if (!isSecureOrigin || request.headers.get("origin") !== publicOrigin) {
      return jsonResponse(403, { error: "csrf_origin_mismatch" });
    }
    if (url.search || request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/x-www-form-urlencoded") {
      return jsonResponse(400, { error: "expected_provider_settings_form_body" });
    }
    const form = new URLSearchParams(await readBoundedBodyText(request, 8192, inboundBodyTimeoutMs));
    const action = form.get("action"), grant = form.get("grant"), revision = parseProviderRevision(form.get("revision"));
    const clientKey = form.get("clientKey"), clientSecret = form.get("clientSecret"), confirm = form.get("confirm");
    const names = new Set(["action", "csrf_token", "revision", "grant",
      ...(action === "save" ? ["clientKey", "clientSecret"] : []), ...(confirm !== null ? ["confirm"] : [])]);
    if (revision === undefined || confirm !== null && confirm !== "yes" ||
        [...form.keys()].some(name => !names.delete(name)) || names.size !== 0 ||
        !(action === "save" && validZoteroAppField(clientKey) && validZoteroAppField(clientSecret) ||
          action === "remove" && confirm === "yes")) {
      return jsonResponse(400, { error: "invalid_provider_settings_form" });
    }
    const csrf = await formCsrfBinding(request, form.get("csrf_token"));
    if (!grant || !/^[A-Za-z0-9_-]{43}$/.test(grant)) {
      return jsonResponse(403, { error: "provider_step_up_required" });
    }
    try {
      await settings.write({
        ...csrf, ownerPrincipal: session.ownerPrincipal, expectedOwnerGeneration: session.revocationGeneration,
        expectedOwnerSessionHash: session.sessionIdHash, revision, grant, confirmed: confirm === "yes",
        pair: action === "save" ? { consumerKey: clientKey!, consumerSecret: clientSecret! } : null
      });
      return redirectResponse(PROVIDER_SETTINGS_PATH + "?updated=" + action);
    } catch (error) {
      const status = error instanceof XenoError ? error.httpStatus : 500;
      const message = status === 409 ? "The active settings changed. Reload Provider settings and review the new state."
        : status === 403 ? "Sign in and verify again with your passkey."
        : status === 400 ? "Review and confirm the credential change before submitting."
        : "The change could not be saved.";
      return htmlResponse(status, renderIntegrationPage("Provider settings",
        `<h1>Provider settings</h1><p>${message}</p><p><a href="${PROVIDER_SETTINGS_PATH}">Return to Provider settings</a></p>`),
      [], [], { noReferrer: true });
    }
  }

  async function handleConnectionIconRequest(
    request: Request, method: string, connectionId: string, appearance: boolean, store: ConnectionIconStore
  ): Promise<Response> {
    const allowed = appearance ? ["GET"] : ["GET", "HEAD", "POST"];
    if (!allowed.includes(method)) return jsonResponse(405, { error: "method_not_allowed" }, { Allow: allowed.join(", ") });
    const url = new URL(request.url);
    if (!appearance && url.search) return jsonResponse(400, { error: "unexpected_query" });
    if (!appearance && method !== "POST") {
      const origin = request.headers.get("origin");
      const site = request.headers.get("sec-fetch-site");
      if ((origin !== null && origin !== publicOrigin) || (site && site !== "same-origin" && site !== "none")) {
        return jsonResponse(403, { error: "cross_origin_icon_request" });
      }
    }
    const session = await getAuthenticatedOwnerSession(request);
    const setup = appearance && url.searchParams.get("setup") === "1";
    if (!session) {
      if (setup) {
        return htmlResponse(401, renderIntegrationPage("Connection icon", `<h1>Sign in to choose an icon</h1>
<p>Open the owner sign-in in a new tab, then return here to continue.</p>
<p><a href="/admin/login" target="_blank" rel="noopener noreferrer">Sign in to XENO</a></p>
<p><a href="${appearancePath(connectionId, true)}">Continue to appearance</a></p>
<p><a href="/admin#connections">Skip for now</a></p>`));
      }
      return appearance ? redirectResponse("/admin/login") : jsonResponse(401, { error: "owner_authentication_required" });
    }
    await assertNotResetLocked(session.ownerPrincipal);
    const connection = await store.getConnection(connectionId);
    if (!connection || connection.ownerPrincipal !== session.ownerPrincipal || connection.status === "deleted") {
      return jsonResponse(404, { error: "connection_not_found" });
    }
    const authority = (): IconAuthority => ({
      ownerPrincipal: session.ownerPrincipal, expectedOwnerGeneration: session.revocationGeneration,
      expectedOwnerSessionHash: session.sessionIdHash, connectionId,
      connectionGeneration: connection.connectionGeneration, status: connection.status, now: () => env.clock.nowMs()
    });
    if (method === "POST") {
      if (request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
        return jsonResponse(415, { error: "expected_json_body_only" });
      }
      const auth = await authorizeControlPlanePost(request, null, MAX_ICON_JSON_BYTES);
      if (auth.owner.principal !== session.ownerPrincipal) return jsonResponse(401, { error: "owner_authentication_required" });
      const change = parseIconChange(auth.jsonBody!);
      return jsonResponse(200, { icon: store.writeConnectionIcon(authority(), change.revision, change.rgba) });
    }
    const icon = store.readConnectionIcon(authority());
    if (appearance) {
      const status = icon.png && url.searchParams.get("saved") === "1" ? "Icon saved."
        : !icon.png && url.searchParams.get("restored") === "1" ? "Default icon restored." : "";
      return htmlResponse(200, renderIntegrationPage("Connection icon", renderIconSettings(connection,
        { revision: icon.revision, hasIcon: icon.png !== null }, setup, status)), [], [], { allowSelfScript: true });
    }
    const headers = { "Cache-Control": "private, no-store", "Cross-Origin-Resource-Policy": "same-origin",
      "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'" };
    if (!icon.png) return new Response(null, { status: 404, headers });
    return new Response(method === "HEAD" ? null : Uint8Array.from(atob(icon.png), byte => byte.charCodeAt(0)),
      { headers: { ...headers, "Content-Type": "image/png" } });
  }

  async function handleAcademicSettings(request: Request, method: string, cp: MultiServiceControlPlane,
    store: ControlPlaneStore, connectionId?: string): Promise<Response> {
    if (method !== "GET" && method !== "POST") {
      return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET, POST" });
    }
    if (!store.academicRate || !env.connectionHttp) return jsonResponse(501, { error: "academic_host_unsupported" });
    const url = new URL(request.url);
    if (url.search && !(method === "GET" && url.search === "?saved=1")) {
      return jsonResponse(400, { error: "expected_body_only" });
    }
    const session = await getAuthenticatedOwnerSession(request);
    const owner = await env.store.getOwner();
    if (!session || !owner || session.ownerPrincipal !== owner.principal ||
        session.revocationGeneration !== owner.revocationGeneration) {
      return method === "GET" ? redirectResponse("/admin/login") : jsonResponse(401, { error: "owner_authentication_required" });
    }
    await assertNotResetLocked(owner.principal);
    const connection = connectionId ? await store.getConnection(connectionId) : undefined;
    if (connectionId && (!connection || connection.ownerPrincipal !== owner.principal ||
        connection.authMode !== ACADEMIC_MODE || connection.status === "deleted")) {
      return jsonResponse(404, { error: "connection_not_found" });
    }
    const canEdit = !connection || connection.status === "active";
    const hasPasskey = canEdit && Boolean((await env.store.listOwnerPasskeys?.(owner.principal))?.length);
    const verify = hasPasskey && !isStepUpFresh((await getOwnerAuthStateSafe(owner.principal)).lastStepUpAtMs, env.clock.nowMs());
    if (method === "GET") {
      const previous = connection ? await cp.readAcademicSettings(connection) : {};
      const configured = Object.fromEntries(ACADEMIC_FIELDS.map(field => [field, Boolean(previous[field])])) as
        Record<keyof AcademicSettings, boolean>;
      const csrf = canEdit && !verify ? await issueFormCsrf("control_plane") : undefined;
      const page = renderAcademicSettings({ csrf: csrf?.csrfToken, connection: connection ?? undefined,
        configured, verify, saved: url.search === "?saved=1" });
      return htmlResponse(200, renderIntegrationPage("Academic Search", page, "form", verify),
        csrf ? [csrf.setCookieHeader] : [], [], { allowSelfScript: verify });
    }

    const auth = await authorizeControlPlanePost(request, null);
    if (!auth.formBody || auth.owner.principal !== owner.principal ||
        auth.owner.revocationGeneration !== owner.revocationGeneration) {
      return jsonResponse(400, { error: "academic_form_required" });
    }
    if (!canEdit) return jsonResponse(409, { error: "connection_inactive" });
    if (hasPasskey && !isStepUpFresh((await getOwnerAuthStateSafe(owner.principal)).lastStepUpAtMs, env.clock.nowMs())) {
      return jsonResponse(403, { error: "passkey_step_up_required" });
    }
    try {
      const previous = connection ? await cp.readAcademicSettings(connection) : {};
      const { alias, settings, changed } = readAcademicForm(auth.formBody, previous, connection ?? undefined);
      if (!isSecureOrigin && Object.keys(settings).length) {
        throw new XenoError("academic_https_required", "Use the HTTPS admin origin to save provider credentials.", 403);
      }
      if (connection && !changed) return redirectResponse(url.pathname);
      const saved = await cp.connectAcademic(owner, session.sessionIdHash, alias, settings, connection ?? undefined);
      return redirectResponse(ACADEMIC_PATH + "/" + saved.connectionId + "?saved=1");
    } catch (error) {
      const status = error instanceof XenoError ? error.httpStatus : 500;
      const message = status === 409 ? "The connection or alias changed. Reload and review your settings."
        : status === 400 ? "Review the alias, credentials and removal checkboxes."
        : status === 403 ? "Open the HTTPS admin page and verify your session."
        : "Academic Search settings could not be saved.";
      return htmlResponse(status, renderIntegrationPage("Academic Search",
        `<h1>Academic Search</h1><p>${message}</p><p><a href="${url.pathname}">Return to Academic Search</a></p>`));
    }
  }

  async function handleControlPlaneRequest(
    request: Request,
    path: string,
    method: string,
    accessIdentity: VerifiedCloudflareAccessIdentity | null
  ): Promise<Response> {
    if (!controlPlane || !isControlPlaneStore(env.store)) {
      return jsonResponse(501, {
        error: "control_plane_unsupported",
        error_description: "Host store does not support multi-service control plane"
      });
    }

    const academicRoute = /^\/admin\/connections\/academic(?:\/(conn_[0-9a-f]{16}))?$/.exec(path);
    if (academicRoute) return handleAcademicSettings(request, method, controlPlane, env.store, academicRoute[1]);

    const iconRoute = /^\/admin\/connections\/(conn_[0-9a-f]{16})\/(appearance|icon)$/.exec(path);
    if (iconRoute) {
      return supportsConnectionIcons(env.store)
        ? handleConnectionIconRequest(request, method, iconRoute[1]!, iconRoute[2] === "appearance", env.store)
        : jsonResponse(404, { error: "not_found" });
    }

    const lifecycle = /^\/admin\/connections\/(?:(conn_[0-9a-f]{16})\/(export|duplicate|reauthenticate|contract|contract-review|contract-apply)|config\/(review|register))$/.exec(path);
    if (lifecycle) {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      if (new URL(request.url).search || request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
        return jsonResponse(400, { error: "expected_json_body_only" });
      }
      const action = (lifecycle[2] ?? lifecycle[3])!;
      const limit = lifecycle[3] || action === "contract-review" || action === "contract-apply" ? MAX_IMPORT_BODY_BYTES
        : action === "reauthenticate" ? GRAPH_ACCESS_TOKEN_MAX_LENGTH + 2048 : MAX_FORM_BODY_BYTES;
      const auth = await authorizeControlPlanePost(request, null, limit);
      const session = await getAuthenticatedOwnerSession(request);
      if (!session || session.ownerPrincipal !== auth.owner.principal || session.revocationGeneration !== auth.owner.revocationGeneration) {
        return jsonResponse(401, { error: "owner_authentication_required" });
      }
      await assertNotResetLocked(auth.owner.principal);
      if (action === "contract" || action === "contract-review" || action === "contract-apply") {
        const handler = new ConnectionContract(env, controlPlane, env.store, auth.owner, session);
        const result = await handler.handle(action, auth.jsonBody!, lifecycle[1]!);
        return jsonResponse(result.status, result.body);
      }
      const handler = new ConnectionLifecycle(env, controlPlane, env.store, auth.owner, session, publicOrigin);
      const result = await handler.handle(action, auth.jsonBody!, lifecycle[1]);
      if (action === "register" && result.status === 201 && supportsConnectionIcons(env.store) &&
          "connection" in result.body) {
        const connection = result.body.connection as { connectionId: string };
        return jsonResponse(201, { ...result.body, appearanceUrl: appearancePath(connection.connectionId, true) });
      }
      return jsonResponse(result.status, result.body, result.cookie ? { "Set-Cookie": result.cookie } : {});
    }

    if (path === PROVIDER_SETTINGS_PATH && zoteroSettings) {
      return handleProviderSettings(request, method, zoteroSettings);
    }
    if (path === "/admin/connections/providers" || path.startsWith("/admin/connections/microsoft/") ||
        path.startsWith("/admin/connections/zotero/") || path === "/admin/connections/migration" ||
        path.startsWith("/admin/connections/migration/")) {
      return handleProviderIntegration(request, path, method, controlPlane, env.store);
    }

    if (path === "/admin/connections/import/inspect" || path === "/admin/connections/import") {
      // Server-generated correlation only. Never accept a caller-supplied ID or log
      // the request, spec, identifiers, credential, exception text or query string.
      const requestId = env.crypto.randomToken("imp_", 12);
      const operation = path.endsWith("/inspect") ? "inspect" : "register";
      let stage: "auth" | "inspect" | "validate" | "store" | "complete" = "auth";
      const trace = (outcome: "started" | "completed" | "rejected", details: {
        httpStatus?: number;
        operationCount?: number;
        issues?: { path: string; code: string }[];
      } = {}) => {
        const fields = { requestId, operation, stage, outcome, ...details };
        if (outcome === "rejected") env.logger.warn("import_request", fields);
        else env.logger.info("import_request", fields);
      };
      const reply = (status: number, body: Record<string, unknown>, headers: Record<string, string> = {}) =>
        jsonResponse(status, { ...body, requestId, stage }, { ...headers, "X-Xeno-Request-Id": requestId });
      try {
        trace("started");
        if (method !== "POST") {
          trace("rejected", { httpStatus: 405 });
          return reply(405, { error: "method_not_allowed" }, { Allow: "POST" });
        }
        if (new URL(request.url).search) throw new XenoError("invalid_import", "Import accepts body fields only", 400);
        const auth = await authorizeControlPlanePost(request, accessIdentity, MAX_IMPORT_BODY_BYTES);
        await assertNotResetLocked(auth.owner.principal);
        if (!auth.jsonBody) throw new XenoError("invalid_import", "Import requires a JSON object", 400);
        if (operation === "inspect") {
          stage = "inspect";
          trace("started");
          const preview = inspectImport(auth.jsonBody);
          stage = "complete";
          trace("completed", { httpStatus: 200, operationCount: preview.operations.length });
          return reply(200, { ...preview });
        }
        stage = "validate";
        trace("started");
        const input = prepareImport(auth.jsonBody);
        stage = "store";
        trace("started", { operationCount: input.policy.operations.length });
        const connection = await controlPlane.addConnection({ ownerPrincipal: auth.owner.principal,
          expectedOwnerGeneration: auth.owner.revocationGeneration, expectedOwnerSessionHash: auth.sessionHash, ...input });
        stage = "complete";
        trace("completed", { httpStatus: 201, operationCount: connection.toolCount });
        return reply(201, { connection, ...(supportsConnectionIcons(env.store)
          ? { appearanceUrl: appearancePath(connection.connectionId, true) } : {}) });
      } catch (err) {
        const known = err instanceof XenoError;
        const httpStatus = known ? err.httpStatus : 500;
        const issues = err instanceof ImportValidationError ? err.issues : undefined;
        trace("rejected", {
          httpStatus,
          ...(issues ? { issues: issues.map(({ path, code }) => ({ path, code })) } : {})
        });
        // Handle the error once, here, so the generic handler cannot duplicate it.
        return reply(httpStatus, {
          error: known ? err.oauthError ?? err.code : "server_error",
          error_description: known ? err.message : "Internal server error",
          ...(known && err.stage ? { reason: err.stage } : {}),
          ...(issues ? { issues } : {})
        });
      }
    }

    if (path === "/admin/connections") {
      if (method === "GET") {
        const session = await getAuthenticatedOwnerSession(request);
        const owner = await env.store.getOwner();
        if (!session && (!accessIdentity || !owner)) {
          return jsonResponse(401, { error: "owner_authentication_required" });
        }
        const principal = session ? session.ownerPrincipal : owner!.principal;
        await assertNotResetLocked(principal);
        const connections = await controlPlane.listPublicConnections(principal);
        return jsonResponse(200, { connections });
      }
      if (method === "POST") {
        const auth = await authorizeControlPlanePost(request, accessIdentity);
        await assertNotResetLocked(auth.owner.principal);
        const body = auth.jsonBody;
        if (!body) {
          return jsonResponse(400, {
            error: "invalid_request",
            error_description: "Adding a connection requires JSON payload with alias, providerSubject, spec, and policy"
          });
        }
        const summary = await controlPlane.addConnection({
          ownerPrincipal: auth.owner.principal,
          expectedOwnerGeneration: auth.owner.revocationGeneration, expectedOwnerSessionHash: auth.sessionHash,
          alias: String(body.alias ?? ""),
          ...(typeof body.displayName === "string" ? { displayName: body.displayName } : {}),
          providerSubject: String(body.providerSubject ?? ""),
          specInput: body.spec as string | Record<string, unknown>,
          policy: body.policy as CompilerPolicy,
          ...(body.specFormat === "json" || body.specFormat === "yaml" || body.specFormat === "auto"
            ? { specFormat: body.specFormat }
            : {}),
          ...(body.initialCredential !== undefined
            ? { initialCredential: body.initialCredential as StoredConnectionCredentialPayload | null }
            : {}),
          ...(typeof body.credentialExpiresAtMs === "number"
            ? { credentialExpiresAtMs: body.credentialExpiresAtMs }
            : {})
        });
        return jsonResponse(201, { connection: summary });
      }
      return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET, POST" });
    }

    if (path === "/admin/connections/scholarly") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      const auth = await authorizeControlPlanePost(request, null);
      const session = await getAuthenticatedOwnerSession(request);
      if (!session || session.ownerPrincipal !== auth.owner.principal) {
        return jsonResponse(401, { error: "owner_authentication_required" });
      }
      await assertNotResetLocked(auth.owner.principal);
      const catalog = auth.formBody?.get("catalog") ?? auth.jsonBody?.catalog;
      if (catalog !== "zenodo") return jsonResponse(400, { error: "invalid_catalog" });
      const connection = await controlPlane.connectZenodo(auth.owner, session.sessionIdHash);
      return auth.isFormPost ? redirectResponse("/admin#connections") : jsonResponse(201, { connection });
    }

    if (path === "/admin/connections/migrate-legacy") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      const auth = await authorizeControlPlanePost(request, accessIdentity);
      if (auth.owner.service === INDEPENDENT_OWNER_SERVICE_ID) {
        return jsonResponse(409, {
          error: "no_legacy_binding",
          error_description:
            "Provider-independent XENO owner has no legacy Zotero single-owner binding to migrate"
        });
      }
      const allowWrite = auth.jsonBody?.allowWrite === true;
      const migrated = await controlPlane.migrateLegacySingleOwner({ allowWrite });
      if (auth.isFormPost) return redirectResponse("/admin");
      return jsonResponse(200, { migrated: true, connection: migrated });
    }

    const actionMatch = /^\/admin\/connections\/(conn_[0-9a-f]{16})\/(disable|enable|delete|refresh|reconnect|callback)$/.exec(
      path
    );
    if (!actionMatch) {
      return jsonResponse(404, { error: "not_found", error_description: "Unknown control-plane route" });
    }
    const connId = assertValidConnectionId(actionMatch[1]!);
    const action = actionMatch[2]!;

    if (action === "callback") {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      const session = await getAuthenticatedOwnerSession(request);
      const owner = await env.store.getOwner();
      if (!session && (!accessIdentity || !owner)) {
        return jsonResponse(401, { error: "owner_authentication_required" });
      }
      const ownerPrincipal = session ? session.ownerPrincipal : owner!.principal;
      const url = new URL(request.url);
      const state = url.searchParams.get("state") ?? "";
      const issuer = url.searchParams.get("iss") ?? "";
      const cookieName = `xeno_conn_oauth_${connId}`;
      const cookies = parseCookies(request.headers.get("cookie"));
      const bindCookie = cookies[cookieName] ?? "";
      const clearCookie = formatCookie(cookieName, "", {
        httpOnly: true,
        secure: isSecureOrigin,
        sameSite: "Lax",
        path: `/admin/connections/${connId}/callback`,
        maxAgeSeconds: 0
      });
      if (!state || !bindCookie || !issuer) {
        return jsonResponse(
          403,
          { error: "invalid_connection_callback", error_description: "Missing state, iss, or isolated binding cookie" },
          { "Set-Cookie": clearCookie }
        );
      }
      const [stateHash, cookieBindingHash] = await Promise.all([
        env.crypto.sha256Hex(state),
        env.crypto.sha256Hex(bindCookie)
      ]);
      const consumed = await env.store.consumeConnectionOAuthPending({
        stateHash,
        connectionId: connId,
        ownerPrincipal,
        issuer,
        cookieBindingHash,
        nowMs: env.clock.nowMs()
      });
      if (!consumed.ok) {
        return jsonResponse(
          403,
          { error: consumed.reason, error_description: "Isolated connection callback rejected" },
          { "Set-Cookie": clearCookie }
        );
      }
      return jsonResponse(
        200,
        {
          verified: true,
          connectionId: connId,
          purpose: consumed.record.purpose,
          expectedSubject: consumed.record.expectedSubject,
          connectionGeneration: consumed.record.connectionGeneration
        },
        { "Set-Cookie": clearCookie }
      );
    }

    if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
    const auth = await authorizeControlPlanePost(request, accessIdentity);
    await assertNotResetLocked(auth.owner.principal);
    const nowMs = env.clock.nowMs();

    if (action === "disable") {
      const updated = await env.store.disableConnection(connId, auth.owner.principal, nowMs);
      if (!updated) return jsonResponse(404, { error: "connection_not_found" });
      if (auth.isFormPost) return redirectResponse("/admin");
      return jsonResponse(200, { connection: sanitizeConnectionForDisplay(updated) });
    }
    if (action === "enable") {
      const updated = await env.store.enableConnection(connId, auth.owner.principal, nowMs);
      if (!updated) return jsonResponse(404, { error: "connection_not_found_or_not_disabled" });
      if (auth.isFormPost) return redirectResponse("/admin");
      return jsonResponse(200, { connection: sanitizeConnectionForDisplay(updated) });
    }
    if (action === "delete") {
      const deleted = await env.store.deleteConnectionAtomic(connId, auth.owner.principal, nowMs);
      if (!deleted) return jsonResponse(404, { error: "connection_not_found" });
      if (auth.isFormPost) return redirectResponse("/admin");
      return jsonResponse(200, { deleted: true, connectionId: connId });
    }
    if (action === "refresh") {
      const refreshed = await controlPlane.refreshConnectionOAuth2(connId, auth.owner.principal, auth.owner.revocationGeneration);
      if (auth.isFormPost) return redirectResponse("/admin");
      return jsonResponse(200, { connection: refreshed });
    }

    // action === "reconnect"
    const conn = await env.store.getConnection(connId);
    if (!conn || conn.ownerPrincipal !== auth.owner.principal || conn.status === "deleted") {
      return jsonResponse(404, { error: "connection_not_found" });
    }
    const body = auth.jsonBody ?? {};
    if (conn.authMode === "oauth2_graph_managed" || conn.authMode === "zotero_personal_read" || conn.authMode === ACADEMIC_MODE) {
      return jsonResponse(400, { error: "verified_onboarding_required" });
    }
    if (body.startOAuth === true) {
      if (conn.compiledIr.auth.type === "apiKeyAuthorization") {
        return jsonResponse(400, { error: "unsupported_auth_policy", error_description: "Raw Authorization API keys do not use OAuth reconnect" });
      }
      const issuer =
        typeof body.issuer === "string" && body.issuer.length > 0
          ? body.issuer
          : conn.compiledIr.auth.type === "oauth2AuthorizationCode"
            ? conn.compiledIr.auth.issuer
            : conn.compiledIr.baseOrigin;
      const statePlain = env.crypto.randomToken("cst_", 24);
      const cookieBind = env.crypto.randomToken("ccb_", 24);
      const verifierPlain = env.crypto.randomToken("cpv_", 40);
      const [stateHash, cookieBindingHash, encryptedVerifier] = await Promise.all([
        env.crypto.sha256Hex(statePlain),
        env.crypto.sha256Hex(cookieBind),
        controlPlane.encryptPayloadForConnection(
          {
            ownerPrincipal: conn.ownerPrincipal,
            connectionId: conn.connectionId,
            providerId: conn.providerId,
            providerSubject: conn.providerSubject
          },
          { accessToken: verifierPlain, grantedScopes: conn.approvedScopes }
        )
      ]);
      await env.store.saveConnectionOAuthPending({
        stateHash,
        connectionId: conn.connectionId,
        ownerPrincipal: conn.ownerPrincipal,
        providerId: conn.providerId,
        expectedSubject: conn.providerSubject,
        issuer,
        cookieBindingHash,
        encryptedVerifier,
        requestedScopes: conn.approvedScopes,
        purpose: "reconnect",
        connectionGeneration: conn.connectionGeneration,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + 300_000
      });
      const setCookie = formatCookie(`xeno_conn_oauth_${conn.connectionId}`, cookieBind, {
        httpOnly: true,
        secure: isSecureOrigin,
        sameSite: "Lax",
        path: `/admin/connections/${conn.connectionId}/callback`,
        maxAgeSeconds: 300
      });
      return jsonResponse(
        200,
        {
          connectionId: conn.connectionId,
          state: statePlain,
          callbackUrl: `${publicOrigin}/admin/connections/${conn.connectionId}/callback`,
          expectedSubject: conn.providerSubject
        },
        { "Set-Cookie": setCookie }
      );
    }

    const presentedSubject = String(body.presentedSubject ?? "");
    const presentedScopes = Array.isArray(body.presentedScopes)
      ? (body.presentedScopes as string[])
      : [];
    const credential = body.credential as StoredConnectionCredentialPayload | undefined;
    if (!presentedSubject || !credential) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Reconnect requires presentedSubject, presentedScopes, and credential"
      });
    }
    if (!Array.isArray(credential.grantedScopes) || credential.grantedScopes.some((scope) => typeof scope !== "string") ||
        presentedScopes.some((scope) => typeof scope !== "string") ||
        !isScopeSubset(credential.grantedScopes, presentedScopes) || !isScopeSubset(presentedScopes, credential.grantedScopes)) {
      return jsonResponse(400, { error: "invalid_credential_scopes", error_description: "Presented scopes must match credential scopes" });
    }
    if (conn.compiledIr.auth.type === "apiKeyAuthorization") {
      validateRawAuthorizationConnectionCredential(credential, conn.approvedScopes);
    }
    // Legacy callers can still request narrower key scopes. A matching owner-supplied
    // label is only a precondition. It can never stand in for a provider identity check.
    if (presentedSubject !== conn.providerSubject) return jsonResponse(403, { error: "provider_subject_mismatch" });
    if (!isScopeSubset(presentedScopes, conn.approvedScopes)) return jsonResponse(403, { error: "scope_escalation_forbidden" });
    if ((body.expectedGeneration !== undefined && body.expectedGeneration !== conn.connectionGeneration) ||
        (body.expectedVersion !== undefined && body.expectedVersion !== conn.credentialVersion)) {
      return jsonResponse(409, { error: "stale_connection" });
    }
    const session = await getAuthenticatedOwnerSession(request);
    if (!session) return jsonResponse(401, { error: "owner_authentication_required" });
    const key = conn.compiledIr.auth.type === "bearer" ? credential.accessToken : credential.apiKey;
    if (typeof key !== "string" || credential.refreshToken != null) return jsonResponse(400, { error: "verified_onboarding_required" });
    const connection = await controlPlane.rotateKey(auth.owner, session.sessionIdHash, conn, key, presentedScopes,
      typeof body.credentialExpiresAtMs === "number" ? body.credentialExpiresAtMs : undefined);
    return jsonResponse(200, { connection });
  }

  async function handleRevokeAll(
    request: Request,
    accessIdentity: VerifiedCloudflareAccessIdentity | null
  ): Promise<Response> {
    assertSameOriginPost(request, publicOrigin);
    const revokeFormGate = verifyFormEndpointRequestProved({
      hasQueryParams: false,
      isFormUrlEncoded: (request.headers.get("content-type") ?? "")
        .toLowerCase()
        .includes("application/x-www-form-urlencoded")
    });
    if (!revokeFormGate.accept) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Content-Type must be application/x-www-form-urlencoded"
      });
    }
    const session = await getAuthenticatedOwnerSession(request);
    const owner = await env.store.getOwner();
    if (!session && (!accessIdentity || !owner)) {
      return jsonResponse(401, {
        error: "owner_authentication_required",
        error_description: "Active owner session is required"
      });
    }
    if (owner) {
      await assertNotResetLocked(owner.principal);
    }
    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    await verifyAndConsumeFormCsrf(request, form.get("csrf_token"), "revoke_all");

    const nextGen = await env.store.revokeAllForOwner(env.clock.nowMs());
    const clearSessionCookie = formatCookie(COOKIE_OWNER_SESSION, "", {
      httpOnly: true,
      secure: isSecureOrigin,
      sameSite: "Lax",
      path: "/",
      maxAgeSeconds: 0
    });

    env.logger.info("owner_revoked_all", { revocationGeneration: nextGen });
    return jsonResponse(
      200,
      {
        revoked: true,
        revocation_generation: nextGen
      },
      { "Set-Cookie": clearSessionCookie }
    );
  }

  function browserConsent(request: Request): boolean {
    return request.headers.get("sec-fetch-dest") === "document" ||
      (request.headers.get("accept") ?? "").split(",").some(t => t.split(";")[0]?.trim().toLowerCase() === "text/html");
  }

  // Only validated OAuth fields may travel through login. Never copy the
  // request query, a decision, a supplied return_to, or credentials.
  function authorizationPath(context: AuthorizationContext): string | null {
    const params = new URLSearchParams({
      response_type: "code", client_id: context.clientId, redirect_uri: context.redirectUri,
      code_challenge_method: context.codeChallengeMethod, code_challenge: context.codeChallenge,
      scope: context.scopes.join(" "), resource: context.resource
    });
    if (context.state !== null) params.set("state", context.state);
    return sanitizeInternalReturnTo("/oauth/authorize?" + params);
  }

  async function restartPath(context: AuthorizationContext): Promise<string | null> {
    const client = await env.store.getClient(context.clientId);
    if (!client?.redirectUris.includes(context.redirectUri)) return null;
    try {
      validateCodeChallengeS256(context.codeChallenge, context.codeChallengeMethod);
      const { canonicalTarget } = await resolveResourceIndicator(context.resource);
      if (context.resource !== canonicalTarget) return null;
    } catch (err) {
      if (err instanceof XenoError && err.httpStatus === 400) return null;
      throw err;
    }
    // GET rechecks active grants, login and registration before a fresh form.
    return authorizationPath(context);
  }

  async function handleAuthorizeGet(request: Request): Promise<Response> {
    const url = new URL(request.url);
    for (const key of ["client_id", "redirect_uri", "response_type", "code_challenge",
      "code_challenge_method", "scope", "resource", "state"]) {
      if (url.searchParams.getAll(key).length > 1) return jsonResponse(400, { error: "invalid_request" });
    }
    const responseType = url.searchParams.get("response_type");
    const clientId = url.searchParams.get("client_id");
    const redirectUri = url.searchParams.get("redirect_uri");
    const codeChallenge = url.searchParams.get("code_challenge");
    const codeChallengeMethod = url.searchParams.get("code_challenge_method");
    const scopeParam = url.searchParams.get("scope");
    const resourceParam = url.searchParams.get("resource");
    const state = url.searchParams.get("state");

    // Validate client_id and EXACT registered redirect_uri before any redirect
    if (!clientId || !redirectUri) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "client_id and redirect_uri are required"
      });
    }
    const client = await env.store.getClient(clientId);
    if (!client || !client.redirectUris.includes(redirectUri)) {
      if (browserConsent(request)) return htmlResponse(400, renderClientRecovery("registration"), [], [], { noReferrer: true });
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Unknown client_id or unregistered redirect_uri. Re-register at the current MCP endpoint and reconnect."
      });
    }

    if (responseType !== "code") {
      return jsonResponse(400, {
        error: "unsupported_response_type",
        error_description: "Only response_type=code is supported"
      });
    }

    // Explicitly require S256, strict scopes (legacy adapter OR active connection grants), and explicit resource
    const validChallenge = validateCodeChallengeS256(codeChallenge, codeChallengeMethod);
    const { canonicalTarget: validResource, connectionId: targetConnId } =
      await resolveResourceIndicator(resourceParam);

    const owner = await env.store.getOwner();
    const isIndependentOwner = owner?.service === INDEPENDENT_OWNER_SERVICE_ID;
    let effectiveAllowedScopes: string[] = isIndependentOwner ? [] : [...adapterScopes];
    let effectiveDefaultReadScopes: string[] = isIndependentOwner ? [] : [...adapterDefaultReadScopes];
    let effectiveWriteScopes: string[] = isIndependentOwner ? [] : [...adapterWriteScopes];
    let scopeDescriptions: Record<string, string> | undefined;

    if (owner && controlPlane) {
      const cpGrants = await controlPlane.listGrantableConnectionScopes(
        owner.principal,
        targetConnId ?? undefined
      );
      if (targetConnId !== null || isIndependentOwner) {
        effectiveAllowedScopes = cpGrants.allowedScopes;
        effectiveDefaultReadScopes = cpGrants.defaultReadScopes;
        effectiveWriteScopes = cpGrants.writeScopes;
        scopeDescriptions = cpGrants.descriptions;
      } else if (cpGrants.allowedScopes.length > 0) {
        effectiveAllowedScopes = [...new Set([...adapterScopes, ...cpGrants.allowedScopes])];
        effectiveWriteScopes = [...new Set([...adapterWriteScopes, ...cpGrants.writeScopes])];
        scopeDescriptions = cpGrants.descriptions;
      }
    }

    if (isIndependentOwner && effectiveAllowedScopes.length === 0) {
      verifyIndependentEmptyGrantProved({
        isIndependentOwner: true,
        hasActiveConnections: false,
        grantsAnyScope: true,
        exposesAnyTool: false,
        exposesLegacyZotero: false
      });
      return jsonResponse(400, {
        error: "invalid_scope",
        error_description:
          "No active services are connected on this XENO instance yet. Connect a service in /admin before authorizing MCP clients."
      });
    }

    const scopes = parseStrictScopes(
      scopeParam,
      effectiveDefaultReadScopes,
      effectiveAllowedScopes
    );

    // Authoritative Lean-proved OAuth 2.1 /oauth/authorize structural gate (`verifyOAuthAuthorizeParams`)
    const authzGate = verifyOAuthAuthorizeParams({
      noRawControls: !/[\x00-\x1f\x7f]/.test(request.url),
      clientExists: true,
      redirectExactMatch: client.redirectUris.includes(redirectUri),
      responseTypeIsCode: responseType === "code",
      pkceS256Valid: validChallenge.length === 43 && codeChallengeMethod === "S256",
      resourceCanonicalMatch: validResource.length > 0,
      scopesNonEmptyAndAllowed:
        scopes.length > 0 && scopes.every((s) => effectiveAllowedScopes.includes(s))
    });
    if (!authzGate.accept) {
      return jsonResponse(400, {
        error: authzGate.reason,
        error_description: `Authorization request rejected by verified gate (${authzGate.reason})`
      });
    }

    if (!owner) {
      return jsonResponse(409, {
        error: "owner_not_enrolled",
        error_description: "Deployment owner must complete /admin/enroll before authorizing MCP clients"
      });
    }

    const session = await getAuthenticatedOwnerSession(request);
    if (!session) {
      const safeReturn = authorizationPath({ clientId, redirectUri, codeChallenge: validChallenge,
        codeChallengeMethod: "S256", scopes, resource: validResource, state });
      const loginUrl = safeReturn
        ? `/admin/login?return_to=${encodeURIComponent(safeReturn)}`
        : "/admin/login";
      return redirectResponse(loginUrl);
    }

    const nowMs = env.clock.nowMs();
    const txId = env.crypto.randomToken("ctx_", 18);
    const csrfToken = env.crypto.randomToken("cs_", 24);
    const csrfTokenHash = await env.crypto.sha256Hex(csrfToken);

    await env.store.saveConsentTx({
      txId,
      csrfTokenHash,
      ownerSessionIdHash: session.sessionIdHash,
      ownerPrincipal: owner.principal,
      revocationGeneration: owner.revocationGeneration,
      clientId: client.clientId,
      redirectUri,
      codeChallenge: validChallenge,
      codeChallengeMethod: "S256",
      scopes,
      resource: validResource,
      state,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + consentTxTtlMs,
      spent: false
    });

    let consentRedirectOrigin: string[] = [];
    try {
      const parsedRedirect = new URL(redirectUri);
      if (parsedRedirect.protocol === "https:" || parsedRedirect.protocol === "http:") {
        consentRedirectOrigin = [parsedRedirect.origin];
      }
    } catch {
      consentRedirectOrigin = [];
    }

    return htmlResponse(
      200,
      renderConsentPage({
        txId,
        csrfToken,
        clientName: client.clientName,
        clientId: client.clientId,
        redirectUri,
        resource: validResource,
        scopes,
        writeScopes: effectiveWriteScopes,
        ...(scopeDescriptions ? { scopeDescriptions } : {}),
        serviceId: serviceAdapter.id,
        ownerPrincipal: owner.principal
      }),
      [],
      consentRedirectOrigin
    );
  }

  async function handleAuthorizeDecisionPost(request: Request): Promise<Response> {
    assertSameOriginPost(request, publicOrigin);
    const decFormGate = verifyFormEndpointRequestProved({
      hasQueryParams: Boolean(new URL(request.url).search),
      isFormUrlEncoded: request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() === "application/x-www-form-urlencoded"
    });
    if (!decFormGate.accept) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Content-Type must be application/x-www-form-urlencoded"
      });
    }
    const cookies = parseCookies(request.headers.get("cookie"));
    const rawSession = cookies[COOKIE_OWNER_SESSION];
    if (!rawSession) {
      if (browserConsent(request)) return htmlResponse(401, renderClientRecovery("login"), [], [], { noReferrer: true });
      return jsonResponse(401, {
        error: "owner_authentication_required",
        error_description: "Owner session cookie is required to approve or deny consent"
      });
    }

    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    const txId = form.get("tx_id") ?? "";
    const csrfToken = form.get("csrf_token") ?? "";
    const decision = form.get("decision");
    if (["tx_id", "csrf_token", "decision"].some(k => form.getAll(k).length !== 1) ||
        !txId || !csrfToken || (decision !== "approve" && decision !== "deny")) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Missing tx_id, csrf_token, or valid decision"
      });
    }

    const [sessionHash, csrfHash] = await Promise.all([
      env.crypto.sha256Hex(rawSession),
      env.crypto.sha256Hex(csrfToken)
    ]);

    const nowMs = env.clock.nowMs();
    let codePlain: string | undefined;
    let codeHash: string | undefined;
    if (decision === "approve") {
      codePlain = env.crypto.randomToken("xeno_ac_", 32);
      codeHash = await env.crypto.sha256Hex(codePlain);
    }

    const result = await env.store.consumeConsentAndMintCode({
      offerRestartOnExpiry: browserConsent(request),
      txId,
      csrfTokenHash: csrfHash,
      ownerSessionIdHash: sessionHash,
      decision,
      nowMs,
      codeHash,
      codeExpiresAtMs: decision === "approve" ? nowMs + authCodeTtlMs : undefined
    });

    if (!result.ok) {
      env.logger.warn("consent_decision_rejected", { reason: result.reason });
      if (browserConsent(request)) {
        const restart = result.restart ? await restartPath(result.restart) : null;
        return htmlResponse(403, renderClientRecovery("consent", restart), [], [], { noReferrer: true });
      }
      return jsonResponse(403, {
        error: result.reason,
        error_description: "Consent transaction is invalid, expired, revoked, or already used"
      });
    }

    const target = new URL(result.redirectUri);
    if (result.decision === "approve" && codePlain) {
      target.searchParams.set("code", codePlain);
    } else {
      target.searchParams.set("error", "access_denied");
    }
    if (result.state !== null) {
      target.searchParams.set("state", result.state);
    }
    return redirectResponse(target.toString());
  }

  async function handleTokenPost(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (Array.from(url.searchParams.keys()).length > 0) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Token endpoint parameters must be sent in the POST body, never in URL query"
      });
    }

    const contentType = request.headers.get("content-type") ?? "";
    if (!contentType.toLowerCase().includes("application/x-www-form-urlencoded")) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "Content-Type must be application/x-www-form-urlencoded"
      });
    }

    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    const grantType = form.get("grant_type");
    const client = await authenticateOAuthClient(form.get("client_id"), form.get("client_secret"));
    const { canonicalTarget: resource, connectionId: tokenConnId } =
      await resolveResourceIndicator(form.get("resource"));
    const nowMs = env.clock.nowMs();

    // Authoritative Lean-proved OAuth 2.1 /oauth/token structural gate (`verifyOAuthTokenRequest`)
    const tokGate = verifyOAuthTokenRequest({
      hasClientId: client.clientId.length > 0,
      resourceCanonicalMatch: resource.length > 0,
      isAuthCodeGrant: grantType === "authorization_code",
      isRefreshGrant: grantType === "refresh_token",
      hasCodeAndVerifier: Boolean(form.get("code") && form.get("code_verifier")),
      hasRedirectUri: Boolean(form.get("redirect_uri")),
      hasRefreshToken: Boolean(form.get("refresh_token"))
    });
    if (!tokGate.accept) {
      return jsonResponse(400, {
        error: tokGate.reason,
        error_description: `Token request rejected by verified gate (${tokGate.reason})`
      });
    }

    if (grantType === "authorization_code") {
      const code = form.get("code");
      const redirectUri = form.get("redirect_uri");
      const codeVerifier = form.get("code_verifier");
      if (!code || !redirectUri || !codeVerifier) {
        return jsonResponse(400, {
          error: "invalid_request",
          error_description: "code, redirect_uri, and code_verifier are required"
        });
      }
      if (!isValidPkceVerifier(codeVerifier)) {
        return jsonResponse(400, {
          error: "invalid_grant",
          error_description: "Invalid PKCE code_verifier format"
        });
      }

      const [codeHash, presentedChallenge] = await Promise.all([
        env.crypto.sha256Hex(code),
        env.crypto.sha256Base64Url(codeVerifier)
      ]);

      const familyId = env.crypto.randomToken("fam_", 16);
      const accessPlain = env.crypto.randomToken("xeno_at_", 32);
      const refreshPlain = env.crypto.randomToken("xeno_rt_", 32);
      const [accessHash, refreshHash] = await Promise.all([
        env.crypto.sha256Hex(accessPlain),
        env.crypto.sha256Hex(refreshPlain)
      ]);

      const consumed = await env.store.consumeCodeAndMintTokens({
        codeHash,
        clientId: client.clientId,
        redirectUri,
        resource,
        presentedChallenge,
        nowMs,
        familyId,
        newAccessToken: {
          tokenHash: accessHash,
          createdAtMs: nowMs,
          expiresAtMs: nowMs + accessTokenTtlMs
        },
        newRefreshToken: {
          tokenHash: refreshHash,
          createdAtMs: nowMs,
          expiresAtMs: nowMs + refreshTokenTtlMs
        }
      });

      if (!consumed.ok) {
        env.logger.warn("oauth_code_exchange_rejected", {
          clientId: client.clientId,
          reason: consumed.reason
        });
        return jsonResponse(400, {
          error: "invalid_grant",
          error_description: "Authorization code validation failed"
        });
      }

      env.logger.info("oauth_tokens_minted", {
        clientId: client.clientId,
        scopes: consumed.scopes
      });

      return jsonResponse(200, {
        access_token: accessPlain,
        token_type: "Bearer",
        expires_in: Math.max(0, Math.floor((consumed.expiresAtMs - nowMs) / 1000)),
        scope: consumed.scopes.join(" "),
        refresh_token: refreshPlain
      });
    }

    if (grantType === "refresh_token") {
      if (!client.grantTypes.includes("refresh_token")) {
        return jsonResponse(400, {
          error: "unauthorized_client",
          error_description: "Client is not permitted to use refresh_token grant"
        });
      }
      const refreshToken = form.get("refresh_token");
      if (!refreshToken) {
        return jsonResponse(400, {
          error: "invalid_request",
          error_description: "refresh_token is required"
        });
      }
      const scopeParam = form.get("scope");
      const ownerForRefresh = await env.store.getOwner();
      const isIndependentForRefresh = ownerForRefresh?.service === INDEPENDENT_OWNER_SERVICE_ID;
      let refreshAllowedScopes: string[] = isIndependentForRefresh ? [] : [...adapterScopes];
      if (controlPlane && ownerForRefresh) {
        const cpGrants = await controlPlane.listGrantableConnectionScopes(
          ownerForRefresh.principal,
          tokenConnId ?? undefined
        );
        refreshAllowedScopes =
          tokenConnId !== null || isIndependentForRefresh
            ? cpGrants.allowedScopes
            : [...new Set([...adapterScopes, ...cpGrants.allowedScopes])];
      }
      const requestedScopes: XenoScope[] | null =
        scopeParam !== null && scopeParam.trim() !== ""
          ? parseStrictScopes(scopeParam, undefined, refreshAllowedScopes)
          : null;

      const refreshHash = await env.crypto.sha256Hex(refreshToken);
      const newAccessPlain = env.crypto.randomToken("xeno_at_", 32);
      const newRefreshPlain = env.crypto.randomToken("xeno_rt_", 32);
      const [newAccessHash, newRefreshHash] = await Promise.all([
        env.crypto.sha256Hex(newAccessPlain),
        env.crypto.sha256Hex(newRefreshPlain)
      ]);

      const rotated = await env.store.rotateRefreshToken({
        refreshTokenHash: refreshHash,
        clientId: client.clientId,
        resource,
        requestedScopes,
        nowMs,
        newAccessToken: {
          tokenHash: newAccessHash,
          createdAtMs: nowMs,
          expiresAtMs: nowMs + accessTokenTtlMs
        },
        newRefreshToken: {
          tokenHash: newRefreshHash,
          createdAtMs: nowMs,
          expiresAtMs: nowMs + refreshTokenTtlMs
        }
      });

      if (!rotated.ok) {
        env.logger.warn("oauth_refresh_rejected", {
          clientId: client.clientId,
          reason: rotated.reason
        });
        const errCode = rotated.reason === "scope_escalation" ? "invalid_scope" : "invalid_grant";
        return jsonResponse(400, {
          error: errCode,
          error_description: "Refresh token rotation failed"
        });
      }

      return jsonResponse(200, {
        access_token: newAccessPlain,
        token_type: "Bearer",
        expires_in: Math.max(0, Math.floor((rotated.expiresAtMs - nowMs) / 1000)),
        scope: rotated.scopes.join(" "),
        refresh_token: newRefreshPlain
      });
    }

    return jsonResponse(400, {
      error: "unsupported_grant_type",
      error_description: "Supported grant types are authorization_code and refresh_token"
    });
  }

  async function handleRevokePost(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const contentType = request.headers.get("content-type") ?? "";
    const revokeGate = verifyFormEndpointRequestProved({
      hasQueryParams: Array.from(url.searchParams.keys()).length > 0,
      isFormUrlEncoded: contentType.toLowerCase().includes("application/x-www-form-urlencoded")
    });
    if (!revokeGate.accept) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description:
          revokeGate.reason === "query_params_forbidden"
            ? "Revocation parameters must be sent in the POST body, never in URL query"
            : "Content-Type must be application/x-www-form-urlencoded"
      });
    }
    const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, inboundBodyTimeoutMs);
    const form = new URLSearchParams(rawBody);
    const client = await authenticateOAuthClient(form.get("client_id"), form.get("client_secret"));
    const token = form.get("token");
    if (!token) {
      return jsonResponse(400, {
        error: "invalid_request",
        error_description: "token is required"
      });
    }
    const tokenHash = await env.crypto.sha256Hex(token);
    await env.store.revokeToken(tokenHash, client.clientId);
    return jsonResponse(200, { revoked: true });
  }

  async function handlePasskeyRequest(
    request: Request,
    path: string,
    method: string,
    accessIdentity: VerifiedCloudflareAccessIdentity | null
  ): Promise<Response> {
    if (
      !env.store.saveWebAuthnChallenge ||
      !env.store.consumeWebAuthnChallenge ||
      !env.store.saveOwnerPasskey ||
      !env.store.getOwnerPasskey ||
      !env.store.listOwnerPasskeys ||
      !env.store.commitPasskeyLoginAndSession ||
      !env.store.deleteOwnerPasskey
    ) {
      return jsonResponse(501, {
        error: "passkeys_unsupported",
        error_description: "Host store does not support optional WebAuthn passkeys"
      });
    }
    if (path === "/admin/passkeys") {
      if (method !== "GET") {
        return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      }
      const session = await getAuthenticatedOwnerSession(request);
      const owner = await env.store.getOwner();
      if (!owner || (!session && !accessIdentity)) {
        return jsonResponse(401, { error: "owner_authentication_required" });
      }
      const list = await env.store.listOwnerPasskeys(owner.principal);
      const authState = await getOwnerAuthStateSafe(owner.principal);
      const isIndependent = owner.service === INDEPENDENT_OWNER_SERVICE_ID;
      return jsonResponse(200, {
        passkeys: list.map((pk) => ({
          credentialId: pk.credentialId,
          label: pk.label,
          coseAlg: pk.coseAlg,
          signCount: pk.signCount,
          createdAtMs: pk.createdAtMs,
          lastUsedAtMs: pk.lastUsedAtMs
        })),
        stepUpFresh: isStepUpFresh(authState.lastStepUpAtMs, env.clock.nowMs()),
        lastKeyProtected: isIndependent && list.length <= 1,
        requirePasskeyEnrollment: authState.requirePasskeyEnrollment
      });
    }

    if (method !== "POST") {
      return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
    }
    assertSameOriginPost(request, publicOrigin);
    const nowMs = env.clock.nowMs();

    async function providerStepUpRevision(body: Record<string, unknown> | null, sessionLive: boolean) {
      if (body?.providerSettingsRevision === undefined) return;
      const revision = parseProviderRevision(body.providerSettingsRevision);
      if (revision === undefined || body.updateReviewId !== undefined || !zoteroSettings || !isSecureOrigin ||
          !sessionLive || request.headers.get("origin") !== publicOrigin) {
        throw new XenoError("provider_step_up_required", "Open Provider settings in the owner session", 403);
      }
      const status = await zoteroSettings.status();
      if (status.revision !== revision || status.environment !== "absent" || !status.storageSupported) {
        throw new XenoError("stale_provider_settings", "Reload Provider settings and try again", 409);
      }
      return revision;
    }

    // 0. Step-Up Verification Options & Verify (fresh passkey assertion for sensitive passkey changes)
    if (path === "/admin/passkeys/step-up/options") {
      const auth = await authorizeControlPlanePost(request, accessIdentity);
      await assertNotResetLocked(auth.owner.principal);
      const session = await getAuthenticatedOwnerSession(request);
      const passkeys = await env.store.listOwnerPasskeys(auth.owner.principal);
      if (passkeys.length === 0) {
        return jsonResponse(404, { error: "no_passkeys_enrolled", error_description: "No passkeys registered" });
      }
      const updateReviewId = auth.jsonBody?.updateReviewId;
      const providerRevision = await providerStepUpRevision(auth.jsonBody, Boolean(session));
      if (updateReviewId !== undefined && (typeof updateReviewId !== "string" || !/^[0-9a-f]{64}$/.test(updateReviewId) || !session || request.headers.get("origin") !== publicOrigin)) {
        return jsonResponse(403, { error: "update_review_required" });
      }
      const challenge = env.crypto.randomToken("", 32);
      const challengeHash = await env.crypto.sha256Hex(providerRevision !== undefined
        ? `xeno-provider-settings:${providerRevision}:${challenge}` : updateReviewId ? `xeno-update:${updateReviewId}:${challenge}` : challenge);
      await env.store.saveWebAuthnChallenge({
        challengeHash,
        purpose: "login",
        ownerPrincipal: auth.owner.principal,
        sessionIdHash: session ? session.sessionIdHash : null,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + WEBAUTHN_CHALLENGE_TTL_MS
      });
      return jsonResponse(200, {
        challenge,
        rpId,
        userVerification: "required",
        timeout: 120_000,
        allowCredentials: passkeys.map((pk) => ({ type: "public-key", id: pk.credentialId }))
      });
    }

    if (path === "/admin/passkeys/step-up/verify") {
      const auth = await authorizeControlPlanePost(request, accessIdentity);
      await assertNotResetLocked(auth.owner.principal);
      const session = await getAuthenticatedOwnerSession(request);
      const body = auth.jsonBody;
      if (!body) {
        return jsonResponse(400, { error: "invalid_request", error_description: "JSON payload required" });
      }
      const challenge = typeof body.challenge === "string" ? body.challenge.trim() : "";
      const credentialId = typeof body.credentialId === "string" ? body.credentialId.trim() : "";
      const clientDataJSON = typeof body.clientDataJSON === "string" ? body.clientDataJSON.trim() : "";
      const authenticatorData =
        typeof body.authenticatorData === "string" ? body.authenticatorData.trim() : "";
      const signature = typeof body.signature === "string" ? body.signature.trim() : "";
      if (!challenge || !credentialId || !clientDataJSON || !authenticatorData || !signature) {
        return jsonResponse(400, { error: "invalid_request", error_description: "Missing WebAuthn assertion fields" });
      }
      const updateReviewId = body.updateReviewId;
      const providerRevision = await providerStepUpRevision(body, Boolean(session));
      if (updateReviewId !== undefined && (typeof updateReviewId !== "string" || !/^[0-9a-f]{64}$/.test(updateReviewId) || !session || request.headers.get("origin") !== publicOrigin)) {
        return jsonResponse(403, { error: "update_review_required" });
      }
      const challengeHash = await env.crypto.sha256Hex(providerRevision !== undefined
        ? `xeno-provider-settings:${providerRevision}:${challenge}` : updateReviewId ? `xeno-update:${updateReviewId}:${challenge}` : challenge);
      const consumed = await env.store.consumeWebAuthnChallenge({
        challengeHash,
        purpose: "login",
        expectedOwnerPrincipal: auth.owner.principal,
        expectedSessionIdHash: session ? session.sessionIdHash : null,
        nowMs
      });
      if (!consumed.ok) {
        return jsonResponse(403, { error: consumed.reason ?? "invalid_challenge" });
      }
      const stored = await env.store.getOwnerPasskey(credentialId);
      if (!stored || stored.ownerPrincipal !== auth.owner.principal) {
        return jsonResponse(403, { error: "unknown_passkey" });
      }
      const storedJwk = JSON.parse(stored.publicKeyJwkJson) as StoredPasskeyPublicJwk;
      const verified = await verifyPasskeyAssertionResponse({
        expectedChallenge: challenge,
        expectedOrigin: publicOrigin,
        expectedRpId: rpId,
        clientDataJSONB64u: clientDataJSON,
        authenticatorDataB64u: authenticatorData,
        signatureB64u: signature,
        storedCoseAlg: stored.coseAlg,
        storedPublicKeyJwk: storedJwk,
        storedSignCount: stored.signCount,
        ownerExists: true,
        passkeyMatchesOwner: true,
        sameOriginOk: true,
        challengeValid: true
      });
      // Advance signCount atomically + record fresh step-up window
      const dummySessionHash = await env.crypto.sha256Hex(env.crypto.randomToken("sup_", 24));
      const committed = await env.store.commitPasskeyLoginAndSession({
        credentialId: stored.credentialId,
        ownerPrincipal: auth.owner.principal,
        expectedSignCount: stored.signCount,
        newSignCount: verified.newSignCount,
        nowMs,
        sessionIdHash: dummySessionHash,
        sessionExpiresAtMs: nowMs + 1_000
      });
      if (!committed.ok) {
        return jsonResponse(403, { error: committed.reason ?? "sign_count_conflict" });
      }
      if (providerRevision === undefined && env.store.recordAdminStepUp) {
        await env.store.recordAdminStepUp(auth.owner.principal, nowMs);
      }
      let updateGrant: string | undefined;
      if (typeof updateReviewId === "string" && session) {
        updateGrant = env.crypto.randomToken("", 32);
        await env.store.saveFormCsrf({
          csrfTokenHash: await env.crypto.sha256Hex(`xeno-update-grant:${updateReviewId}:${updateGrant}`),
          cookieBindingHash: session.sessionIdHash,
          purpose: "control_plane",
          createdAtMs: nowMs,
          expiresAtMs: nowMs + ADMIN_STEP_UP_TTL_MS,
          spent: false
        });
      }
      let providerSettingsGrant: string | undefined;
      if (providerRevision !== undefined && session) {
        providerSettingsGrant = env.crypto.randomToken("", 32);
        await env.store.saveFormCsrf({
          csrfTokenHash: await env.crypto.sha256Hex(providerSettingsGrantInput(providerRevision, providerSettingsGrant)),
          cookieBindingHash: session.sessionIdHash,
          purpose: "provider_step_up", createdAtMs: nowMs, expiresAtMs: nowMs + ADMIN_STEP_UP_TTL_MS, spent: false
        });
      }
      return jsonResponse(200, {
        ...(updateGrant ? { updateGrant } : {}),
        ...(providerSettingsGrant ? { providerSettingsGrant } : {}),
        stepUpVerified: true,
        signCount: verified.newSignCount,
        validUntilMs: nowMs + ADMIN_STEP_UP_TTL_MS
      });
    }

    // 1. Register Options (requires already-authenticated owner; step-up required when adding 2nd+ passkey!)
    if (path === "/admin/passkeys/register/options") {
      const auth = await authorizeControlPlanePost(request, accessIdentity);
      const session = await getAuthenticatedOwnerSession(request);
      const existing = await env.store.listOwnerPasskeys(auth.owner.principal);
      if (existing.length >= MAX_OWNER_PASSKEYS) {
        return jsonResponse(409, {
          error: "passkey_limit_reached",
          error_description: `At most ${MAX_OWNER_PASSKEYS} passkeys may be enrolled`
        });
      }
      const isIndependent = auth.owner.service === INDEPENDENT_OWNER_SERVICE_ID;
      const authState = isIndependent ? await getOwnerAuthStateSafe(auth.owner.principal) : null;
      if (isIndependent && existing.length > 0 && !authState?.requirePasskeyEnrollment) {
        const stepUpOk = verifyPasskeyManagementProved({
          adminSessionActive: true,
          sameOriginAndCsrfOk: true,
          resetLockActive: false,
          isRegisterAction: true,
          isDeleteAction: false,
          stepUpFresh: isStepUpFresh(authState?.lastStepUpAtMs ?? 0, nowMs),
          hasMultiplePasskeys: existing.length > 1
        });
        if (!stepUpOk) {
          return jsonResponse(403, {
            error: "step_up_required",
            error_description: "Verify an existing passkey before registering an additional passkey"
          });
        }
      }
      const hasActiveRecovery = Boolean(
        env.store.hasActiveOwnerRecoveryCode &&
          (await env.store.hasActiveOwnerRecoveryCode(auth.owner.principal))
      );
      const hasRecoveryPath =
        isIndependent ||
        adapterAuthMode === "zotero_oauth1" ||
        hasActiveRecovery ||
        Boolean(await env.secrets.get("XENO_ADMIN_TOKEN_HASH"));
      if (!hasRecoveryPath) {
        return jsonResponse(409, {
          error: "recovery_path_required",
          error_description:
            "Passkey registration requires an active recovery or infrastructure reset path"
        });
      }
      const challenge = env.crypto.randomToken("", 32);
      const challengeHash = await env.crypto.sha256Hex(challenge);
      await env.store.saveWebAuthnChallenge({
        challengeHash,
        purpose: "register",
        ownerPrincipal: auth.owner.principal,
        sessionIdHash: session ? session.sessionIdHash : null,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + WEBAUTHN_CHALLENGE_TTL_MS
      });
      return jsonResponse(200, {
        challenge,
        rp: { id: rpId, name: "XENO" },
        user: {
          id: auth.owner.principal,
          name: auth.owner.zoteroUsername || auth.owner.principal,
          displayName: auth.owner.zoteroUsername || auth.owner.principal
        },
        pubKeyCredParams: [
          { type: "public-key", alg: COSE_ALG_ES256 },
          { type: "public-key", alg: COSE_ALG_RS256 }
        ],
        authenticatorSelection: {
          residentKey: "preferred",
          userVerification: "required"
        },
        excludeCredentials: existing.map((pk) => ({ type: "public-key", id: pk.credentialId })),
        timeout: 120_000,
        recoveryNote: isIndependent
          ? "If all passkeys are lost, administrator authentication can be reset via the deployment reset flow."
          : adapterAuthMode === "zotero_oauth1"
            ? "Zotero OAuth 1.0a (/admin/login) remains your independent recovery login if this device is lost."
            : "Administrator token recovery remains available."
      });
    }

    // 2. Register Verify (requires already-authenticated owner + valid single-use challenge + step-up if 2nd+)
    if (path === "/admin/passkeys/register/verify") {
      const auth = await authorizeControlPlanePost(request, accessIdentity);
      const session = await getAuthenticatedOwnerSession(request);
      const body = auth.jsonBody;
      if (!body) {
        return jsonResponse(400, { error: "invalid_request", error_description: "JSON payload required" });
      }
      const challenge = typeof body.challenge === "string" ? body.challenge.trim() : "";
      const clientDataJSON = typeof body.clientDataJSON === "string" ? body.clientDataJSON.trim() : "";
      const attestationObject =
        typeof body.attestationObject === "string" ? body.attestationObject.trim() : undefined;
      const authenticatorData =
        typeof body.authenticatorData === "string" ? body.authenticatorData.trim() : undefined;
      const label =
        typeof body.label === "string" && body.label.trim().length > 0
          ? body.label.trim().slice(0, 64)
          : "Passkey";

      if (!challenge || !clientDataJSON || (!attestationObject && !authenticatorData)) {
        return jsonResponse(400, {
          error: "invalid_request",
          error_description: "Missing challenge, clientDataJSON, or attestationObject/authenticatorData"
        });
      }

      const existing = await env.store.listOwnerPasskeys(auth.owner.principal);
      const isIndependent = auth.owner.service === INDEPENDENT_OWNER_SERVICE_ID;
      const authState = isIndependent ? await getOwnerAuthStateSafe(auth.owner.principal) : null;
      if (isIndependent && existing.length > 0 && !authState?.requirePasskeyEnrollment) {
        const stepUpOk = verifyPasskeyManagementProved({
          adminSessionActive: true,
          sameOriginAndCsrfOk: true,
          resetLockActive: false,
          isRegisterAction: true,
          isDeleteAction: false,
          stepUpFresh: isStepUpFresh(authState?.lastStepUpAtMs ?? 0, nowMs),
          hasMultiplePasskeys: existing.length > 1
        });
        if (!stepUpOk) {
          return jsonResponse(403, {
            error: "step_up_required",
            error_description: "Verify an existing passkey before registering an additional passkey"
          });
        }
      }

      const challengeHash = await env.crypto.sha256Hex(challenge);
      const consumed = await env.store.consumeWebAuthnChallenge({
        challengeHash,
        purpose: "register",
        expectedOwnerPrincipal: auth.owner.principal,
        expectedSessionIdHash: session ? session.sessionIdHash : null,
        nowMs
      });
      if (!consumed.ok) {
        return jsonResponse(403, {
          error: consumed.reason ?? "invalid_challenge",
          error_description: "WebAuthn registration challenge rejected or already spent"
        });
      }

      const hasActiveRecovery = Boolean(
        env.store.hasActiveOwnerRecoveryCode &&
          (await env.store.hasActiveOwnerRecoveryCode(auth.owner.principal))
      );
      const hasRecoveryPath =
        isIndependent ||
        adapterAuthMode === "zotero_oauth1" ||
        hasActiveRecovery ||
        Boolean(await env.secrets.get("XENO_ADMIN_TOKEN_HASH"));

      const verified = await verifyPasskeyRegistrationResponse({
        expectedChallenge: challenge,
        expectedOrigin: publicOrigin,
        expectedRpId: rpId,
        clientDataJSONB64u: clientDataJSON,
        attestationObjectB64u: attestationObject,
        authenticatorDataB64u: authenticatorData,
        ownerSessionActive: true,
        sameOriginAndCsrfOk: true,
        challengeValid: true,
        credentialIdUnique: !existing.some((p) => p.credentialId === String(body.credentialId ?? "")),
        underPasskeyLimit: existing.length < MAX_OWNER_PASSKEYS,
        recoveryPathPresent: hasRecoveryPath
      });

      const passkeyRecord = {
        credentialId: verified.credentialId,
        ownerPrincipal: auth.owner.principal,
        label,
        coseAlg: verified.coseAlg,
        publicKeyJwkJson: JSON.stringify(verified.publicKeyJwk),
        signCount: verified.signCount,
        createdAtMs: nowMs,
        lastUsedAtMs: null
      };
      const saved = env.store.saveOwnerPasskeyAndUnlockReset
        ? await env.store.saveOwnerPasskeyAndUnlockReset({ record: passkeyRecord, nowMs })
        : await env.store.saveOwnerPasskey(passkeyRecord);
      if (!saved.ok) {
        return jsonResponse(409, {
          error: saved.reason ?? "passkey_save_failed",
          error_description: "Passkey credential already registered or limit exceeded"
        });
      }
      env.logger.info("owner_passkey_enrolled", {
        ownerPrincipal: auth.owner.principal,
        coseAlg: verified.coseAlg
      });
      return jsonResponse(201, {
        enrolled: true,
        unlockedFromReset: Boolean(authState?.requirePasskeyEnrollment),
        passkey: {
          credentialId: verified.credentialId,
          label,
          coseAlg: verified.coseAlg,
          signCount: verified.signCount
        }
      });
    }

    // 3a. Rename Passkey (authenticated owner + not reset-locked + fresh step-up)
    const renameMatch = /^\/admin\/passkeys\/([A-Za-z0-9_-]{16,1024})\/rename$/.exec(path);
    if (renameMatch) {
      const auth = await authorizeControlPlanePost(request, accessIdentity);
      await assertNotResetLocked(auth.owner.principal);
      const credId = renameMatch[1]!;
      const isIndependent = auth.owner.service === INDEPENDENT_OWNER_SERVICE_ID;
      if (isIndependent) {
        const authState = await getOwnerAuthStateSafe(auth.owner.principal);
        const existing = await env.store.listOwnerPasskeys(auth.owner.principal);
        const canRename = verifyPasskeyManagementProved({
          adminSessionActive: true,
          sameOriginAndCsrfOk: true,
          resetLockActive: authState.requirePasskeyEnrollment,
          isRegisterAction: false,
          isDeleteAction: false,
          stepUpFresh: isStepUpFresh(authState.lastStepUpAtMs, nowMs),
          hasMultiplePasskeys: existing.length > 1
        });
        if (!canRename) {
          return jsonResponse(403, {
            error: "step_up_required",
            error_description: "Verify an existing passkey before renaming passkeys"
          });
        }
      }
      const rawLabel = auth.isFormPost
        ? (auth.formBody?.get("label") ?? "")
        : typeof auth.jsonBody?.label === "string"
          ? auth.jsonBody.label
          : "";
      const newLabel = rawLabel.trim().slice(0, 64);
      if (newLabel.length === 0) {
        return jsonResponse(400, { error: "invalid_label", error_description: "Passkey label must not be empty" });
      }
      if (!env.store.renameOwnerPasskey) {
        return jsonResponse(501, { error: "passkey_rename_unsupported" });
      }
      const renamed = await env.store.renameOwnerPasskey(credId, auth.owner.principal, newLabel);
      if (!renamed) return jsonResponse(404, { error: "passkey_not_found" });
      if (auth.isFormPost) return redirectResponse("/admin");
      return jsonResponse(200, { renamed: true, credentialId: credId, label: newLabel });
    }

    // 3b. Delete Passkey (authenticated owner + step-up + Last-Key Protection for independent owners!)
    const delMatch = /^\/admin\/passkeys\/([A-Za-z0-9_-]{16,1024})\/delete$/.exec(path);
    if (delMatch) {
      const auth = await authorizeControlPlanePost(request, accessIdentity);
      await assertNotResetLocked(auth.owner.principal);
      const credId = delMatch[1]!;
      const isIndependent = auth.owner.service === INDEPENDENT_OWNER_SERVICE_ID;
      if (isIndependent) {
        const authState = await getOwnerAuthStateSafe(auth.owner.principal);
        const existing = await env.store.listOwnerPasskeys(auth.owner.principal);
        if (!isStepUpFresh(authState.lastStepUpAtMs, nowMs)) {
          return jsonResponse(403, {
            error: "step_up_required",
            error_description: "Verify an existing passkey before removing a passkey"
          });
        }
        const canDelete = verifyPasskeyManagementProved({
          adminSessionActive: true,
          sameOriginAndCsrfOk: true,
          resetLockActive: authState.requirePasskeyEnrollment,
          isRegisterAction: false,
          isDeleteAction: true,
          stepUpFresh: true,
          hasMultiplePasskeys: existing.length > 1
        });
        if (!canDelete) {
          return jsonResponse(409, {
            error: "last_passkey_protected",
            error_description:
              "Cannot remove the last remaining passkey. Register another passkey first or use the administrator authentication reset flow."
          });
        }
      }
      if (env.store.deleteOwnerPasskeyWithLastKeyGuard) {
        const delRes = await env.store.deleteOwnerPasskeyWithLastKeyGuard({
          credentialId: credId,
          ownerPrincipal: auth.owner.principal,
          protectLastKey: isIndependent
        });
        if (!delRes.ok) {
          return jsonResponse(
            delRes.reason === "last_passkey_protected" ? 409 : 404,
            { error: delRes.reason }
          );
        }
      } else {
        const deleted = await env.store.deleteOwnerPasskey(credId, auth.owner.principal);
        if (!deleted) return jsonResponse(404, { error: "passkey_not_found" });
      }
      if (auth.isFormPost) return redirectResponse("/admin");
      return jsonResponse(200, { deleted: true, credentialId: credId });
    }

    // 4. Passkey Login Options (owner must already exist, not reset-locked, and have >=1 passkey)
    if (path === "/admin/passkeys/login/options") {
      const owner = await env.store.getOwner();
      if (!owner) {
        return jsonResponse(409, {
          error: "not_enrolled",
          error_description: "No deployment owner is enrolled yet"
        });
      }
      const authState = await getOwnerAuthStateSafe(owner.principal);
      if (authState.requirePasskeyEnrollment) {
        return jsonResponse(423, {
          error: "passkey_enrollment_required",
          error_description: "Administrator authentication was reset; complete replacement passkey registration"
        });
      }
      const passkeys = await env.store.listOwnerPasskeys(owner.principal);
      if (passkeys.length === 0) {
        return jsonResponse(404, {
          error: "no_passkeys_enrolled",
          error_description: "No passkeys registered"
        });
      }
      const challenge = env.crypto.randomToken("", 32);
      const challengeHash = await env.crypto.sha256Hex(challenge);
      await env.store.saveWebAuthnChallenge({
        challengeHash,
        purpose: "login",
        ownerPrincipal: owner.principal,
        sessionIdHash: null,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + WEBAUTHN_CHALLENGE_TTL_MS
      });
      return jsonResponse(200, {
        challenge,
        rpId,
        userVerification: "required",
        timeout: 120_000,
        allowCredentials: passkeys.map((pk) => ({ type: "public-key", id: pk.credentialId }))
      });
    }

    // 5. Passkey Login Verify (two-factor with Cloudflare OAuth when configured + ES256/RS256 assertion + monotonic signCount)
    if (path === "/admin/passkeys/login/verify") {
      const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
      if (!contentType.includes("application/json")) {
        return jsonResponse(400, { error: "invalid_request", error_description: "JSON payload required" });
      }
      const raw = await readBoundedBodyText(request, MAX_JSON_BODY_BYTES, inboundBodyTimeoutMs);
      let body: Record<string, unknown>;
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("bad");
        body = parsed as Record<string, unknown>;
      } catch {
        return jsonResponse(400, { error: "invalid_json", error_description: "Malformed JSON payload" });
      }
      const challenge = typeof body.challenge === "string" ? body.challenge.trim() : "";
      const credentialId = typeof body.credentialId === "string" ? body.credentialId.trim() : "";
      const clientDataJSON = typeof body.clientDataJSON === "string" ? body.clientDataJSON.trim() : "";
      const authenticatorData =
        typeof body.authenticatorData === "string" ? body.authenticatorData.trim() : "";
      const signature = typeof body.signature === "string" ? body.signature.trim() : "";
      if (!challenge || !credentialId || !clientDataJSON || !authenticatorData || !signature) {
        return jsonResponse(400, {
          error: "invalid_request",
          error_description: "Missing required WebAuthn assertion fields"
        });
      }

      const owner = await env.store.getOwner();
      if (!owner) {
        return jsonResponse(409, { error: "not_enrolled", error_description: "No owner enrolled" });
      }
      const authState = await getOwnerAuthStateSafe(owner.principal);
      if (authState.requirePasskeyEnrollment) {
        return jsonResponse(423, {
          error: "passkey_enrollment_required",
          error_description: "Administrator authentication was reset; complete replacement passkey registration"
        });
      }

      // Two-Factor Enforcement: when adminCloudflareOAuth is configured, require & consume fresh
      // verified Cloudflare OAuth grant (exact pinned account + bound subject; ZERO token retention)!
      const cfRequired = owner.service === INDEPENDENT_OWNER_SERVICE_ID && adminCfOAuth !== null;
      let cfVerified = false;
      let cfAccountMatch = false;
      let cfSubjectMatch = false;
      if (cfRequired && adminCfOAuth) {
        if (!env.store.consumeAdminOAuthVerifiedGrant) {
          return jsonResponse(501, { error: "admin_oauth_unsupported" });
        }
        const cookies = parseCookies(request.headers.get("cookie"));
        const rawGrant = cookies[COOKIE_ADMIN_CF_VERIFIED] ?? "";
        if (!rawGrant) {
          return jsonResponse(403, {
            error: "cloudflare_oauth_required",
            error_description: "Complete Cloudflare verification before signing in with your passkey"
          });
        }
        const grantHash = await env.crypto.sha256Hex(rawGrant);
        const consumedGrant = await env.store.consumeAdminOAuthVerifiedGrant({
          grantHash,
          purpose: "login",
          ownerPrincipal: owner.principal,
          expectedAccountId: adminCfOAuth.pinnedAccountId,
          expectedSubjectId: authState.cfSubjectId,
          nowMs
        });
        if (!consumedGrant.ok) {
          return jsonResponse(403, {
            error: consumedGrant.reason,
            error_description: "Cloudflare verification expired, was already used, or did not match the pinned account"
          });
        }
        cfVerified = true;
        cfAccountMatch = consumedGrant.cfAccountId.toLowerCase() === adminCfOAuth.pinnedAccountId;
        cfSubjectMatch = authState.cfSubjectId === null || consumedGrant.cfSubjectId === authState.cfSubjectId;
      }

      const challengeHash = await env.crypto.sha256Hex(challenge);
      const consumed = await env.store.consumeWebAuthnChallenge({
        challengeHash,
        purpose: "login",
        expectedOwnerPrincipal: owner.principal,
        nowMs
      });
      if (!consumed.ok) {
        return jsonResponse(403, {
          error: consumed.reason ?? "invalid_challenge",
          error_description: "WebAuthn login challenge rejected or already spent"
        });
      }
      const stored = await env.store.getOwnerPasskey(credentialId);
      if (!stored || stored.ownerPrincipal !== owner.principal) {
        return jsonResponse(403, {
          error: "unknown_passkey",
          error_description: "Passkey is not registered to the deployment owner"
        });
      }

      const storedJwk = JSON.parse(stored.publicKeyJwkJson) as StoredPasskeyPublicJwk;
      const verified = await verifyPasskeyAssertionResponse({
        expectedChallenge: challenge,
        expectedOrigin: publicOrigin,
        expectedRpId: rpId,
        clientDataJSONB64u: clientDataJSON,
        authenticatorDataB64u: authenticatorData,
        signatureB64u: signature,
        storedCoseAlg: stored.coseAlg,
        storedPublicKeyJwk: storedJwk,
        storedSignCount: stored.signCount,
        ownerExists: true,
        passkeyMatchesOwner: stored.ownerPrincipal === owner.principal,
        sameOriginOk: true,
        challengeValid: true
      });

      const twoFactorAllowed = verifyAdminTwoFactorLoginProved({
        ownerExists: true,
        cfOAuthRequired: cfRequired,
        cfOAuthFreshVerified: cfVerified,
        cfPinnedAccountMatches: cfAccountMatch,
        cfSubjectBound: authState.cfSubjectId !== null,
        cfSubjectMatches: cfSubjectMatch,
        cfOAuthScopesMinimalReadOnly: true,
        cfAccessTokenRetained: false,
        passkeyAssertionValid: true,
        signCountMonotonic: true,
        resetLockActive: authState.requirePasskeyEnrollment
      });
      if (!twoFactorAllowed) {
        return jsonResponse(403, {
          error: "admin_two_factor_rejected",
          error_description: "Two-factor administrator authentication failed proved policy checks"
        });
      }

      const sessionPlain = env.crypto.randomToken("os_", 32);
      const sessionHash = await env.crypto.sha256Hex(sessionPlain);
      const committed = await env.store.commitPasskeyLoginAndSession({
        credentialId: stored.credentialId,
        ownerPrincipal: owner.principal,
        expectedSignCount: stored.signCount,
        newSignCount: verified.newSignCount,
        nowMs,
        sessionIdHash: sessionHash,
        sessionExpiresAtMs: nowMs + ownerSessionTtlMs
      });
      if (!committed.ok) {
        return jsonResponse(403, {
          error: committed.reason ?? "sign_count_conflict",
          error_description: "Concurrent or rolled-back passkey assertion rejected"
        });
      }
      if (env.store.recordAdminStepUp) {
        await env.store.recordAdminStepUp(owner.principal, nowMs);
      }

      const sessionCookie = formatCookie(COOKIE_OWNER_SESSION, sessionPlain, {
        httpOnly: true,
        secure: isSecureOrigin,
        sameSite: "Lax",
        path: "/",
        maxAgeSeconds: Math.floor(ownerSessionTtlMs / 1000)
      });
      const clearCfCookie = formatCookie(COOKIE_ADMIN_CF_VERIFIED, "", {
        httpOnly: true,
        secure: isSecureOrigin,
        sameSite: "Lax",
        path: "/admin",
        maxAgeSeconds: 0
      });
      const headers = new Headers({
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        Pragma: "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer"
      });
      headers.append("Set-Cookie", sessionCookie);
      if (cfRequired) headers.append("Set-Cookie", clearCfCookie);
      env.logger.info("owner_passkey_authenticated", {
        ownerPrincipal: owner.principal,
        twoFactorCloudflareVerified: cfRequired
      });
      return new Response(
        JSON.stringify({
          authenticated: true,
          principal: owner.principal,
          signCount: verified.newSignCount,
          twoFactorVerified: cfRequired
        }),
        { status: 200, headers }
      );
    }

    return jsonResponse(404, { error: "not_found", error_description: "Unknown passkey route" });
  }

  async function handleReleaseUpdate(request: Request, path: string, accessIdentity: VerifiedCloudflareAccessIdentity | null): Promise<Response> {
    if (request.method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
    const adapter = env.releaseUpdate;
    if (!adapter || Object.keys(adapter.policy.roots).length === 0) return jsonResponse(503, { error: "release_trust_unconfigured" });
    if (request.headers.get("origin") !== publicOrigin) return jsonResponse(403, { error: "csrf_origin_mismatch" });
    const auth = await authorizeControlPlanePost(request, accessIdentity, MAX_RELEASE_ENVELOPE_BYTES);
    await assertNotResetLocked(auth.owner.principal);
    const session = await getAuthenticatedOwnerSession(request);
    if (!session || !auth.jsonBody) return jsonResponse(403, { error: "owner_session_required" });
    const body = auth.jsonBody;
    if (path === "/admin/updates/check") {
      let input = body.release;
      if (body.mirror === true) {
        if (!adapter.checkMirror || input !== undefined) return jsonResponse(400, { error: "mirror_unconfigured" });
        input = await adapter.checkMirror();
      }
      const release = await verifySignedRelease(input, adapter.policy);
      return jsonResponse(200, { reviewId: release.reviewId, manifest: release.manifest, mode: adapter.mode, release: release.envelope });
    }
    if (path !== "/admin/updates/install") return jsonResponse(404, { error: "not_found" });
    const release = await verifySignedRelease(body.release, adapter.policy);
    if (body.confirm !== true || body.reviewId !== release.reviewId || typeof body.grant !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(body.grant)) return jsonResponse(403, { error: "update_review_and_step_up_required" });
    const grant = await env.store.consumeFormCsrf(await env.crypto.sha256Hex(`xeno-update-grant:${release.reviewId}:${body.grant}`), session.sessionIdHash, "control_plane", env.clock.nowMs());
    if (!grant.ok) return jsonResponse(403, { error: "update_step_up_invalid_or_spent" });
    if (adapter.stage) {
      await adapter.stage(release);
      return jsonResponse(200, { status: "staged", reviewId: release.reviewId, version: release.manifest.version, restartRequired: true });
    }
    // A manual host receives only a verified signed package, and holds no deployment authority.
    return jsonResponse(200, { status: "manual_install_required", reviewId: release.reviewId, release: release.envelope });
  }

  async function route(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();
    const resourceRoute = path === "/mcp" || path.startsWith("/mcp/") ||
      path === "/.well-known/oauth-protected-resource" || path.startsWith("/.well-known/oauth-protected-resource/");
    const expectedOrigin = resourceRoute ? mcpOrigin : publicOrigin;
    const host = request.headers.get("host");
    if (env.explicitDomainConfig && url.origin === env.publicOrigin && url.origin !== publicOrigin && url.origin !== mcpOrigin &&
        path === "/health" && method === "GET" && (host === null || host.toLowerCase() === url.host)) {
      return jsonResponse(200, { status: "ok", publicOrigin: env.publicOrigin, adminOrigin: publicOrigin, mcpOrigin });
    }
    const sharedOriginRoute = path === "/health" || isBrandIconPath(path);
    if ((sharedOriginRoute ? url.origin !== publicOrigin && url.origin !== mcpOrigin : url.origin !== expectedOrigin) ||
        (host !== null && host.toLowerCase() !== url.host.toLowerCase())) {
      return jsonResponse(421, { error: "invalid_host", error_description: "Request must use the configured canonical origin for this route" });
    }

    if (isAmbiguousAdminPath(path)) {
      return jsonResponse(400, {
        error: "invalid_path",
        error_description: "Ambiguous or encoded admin path rejected fail-closed"
      });
    }

    let accessIdentity: VerifiedCloudflareAccessIdentity | null = null;
    if (cfAccessVerifier && isAccessProtectedAdminPath(path)) {
      const accessRes = await cfAccessVerifier.verifyRequest(request);
      if (!accessRes.ok || !accessRes.identity) {
        env.logger.warn("cloudflare_access_rejected", {
          path,
          verdict: accessRes.verdict
        });
        return jsonResponse(403, {
          error: "cloudflare_access_required",
          reason: accessRes.verdict,
          error_description: accessRes.detail ?? "Valid Cloudflare Access owner JWT is required for /admin"
        });
      }
      accessIdentity = accessRes.identity;
    }

    // A recovery session is solely for enrollment while the replacement lock
    // is active. In particular it must never authorize a new OAuth grant.
    if (path === "/oauth/authorize" || path === "/oauth/authorize/decision") {
      const owner = await env.store.getOwner();
      if (owner?.service === INDEPENDENT_OWNER_SERVICE_ID) await assertNotResetLocked(owner.principal);
    }

    const icon = brandIconResponse(path, method);
    if (icon) return icon;

    if (path === "/health") {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      const owner = await env.store.getOwner();
      const isIndependentContext =
        owner?.service === INDEPENDENT_OWNER_SERVICE_ID ||
        (!owner && env.ownerAuthMode === "independent");
      let handoffReadyFields: Record<string, unknown> = {};
      if (!owner) {
        const rawHandoffHash = (await env.secrets.get("XENO_INSTALL_HANDOFF_HASH"))?.trim().toLowerCase() ?? "";
        const handoffReadyRevision =
          /^[0-9a-f]{64}$/.test(rawHandoffHash)
            ? (await env.crypto.sha256Hex(`xeno-handoff-ready-v1:${rawHandoffHash}`)).slice(0, 16)
            : null;
        handoffReadyFields = {
          installerOriginConfigured: trustedInstallerOriginSet.size > 0,
          handoffReadyRevision
        };
      }
      return jsonResponse(200, {
        status: "ok",
        version: RELEASE_VERSION,
        releaseSequence: RELEASE_SEQUENCE,
        publicOrigin: env.publicOrigin,
        adminOrigin: publicOrigin,
        mcpOrigin,
        host: env.hostName,
        store: env.store.backendName,
        service: isIndependentContext ? INDEPENDENT_OWNER_SERVICE_ID : serviceAdapter.id,
        ownerMode: owner
          ? owner.service === INDEPENDENT_OWNER_SERVICE_ID
            ? "independent"
            : owner.service
          : (env.ownerAuthMode ?? "auto"),
        enrolled: owner !== null,
        cloudflareAccessEnabled: cfAccessVerifier !== null,
        ...handoffReadyFields
      });
    }

    if (
      path === "/.well-known/oauth-protected-resource" ||
      path === "/.well-known/oauth-protected-resource/mcp"
    ) {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      const owner = await env.store.getOwner();
      let advertisedScopes: string[] = [...adapterScopes];
      if (owner?.service === INDEPENDENT_OWNER_SERVICE_ID || (!owner && env.ownerAuthMode === "independent")) {
        advertisedScopes =
          owner && controlPlane
            ? (await controlPlane.listGrantableConnectionScopes(owner.principal)).allowedScopes
            : [];
      }
      return jsonResponse(200, {
        resource: canonicalResource,
        authorization_servers: [publicOrigin],
        scopes_supported: advertisedScopes,
        bearer_methods_supported: ["header"]
      });
    }

    const perConnMetaMatch = /^\/\.well-known\/oauth-protected-resource\/mcp\/c\/(conn_[0-9a-f]{16})$/.exec(
      path
    );
    if (perConnMetaMatch && controlPlane && isControlPlaneStore(env.store)) {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      const connId = perConnMetaMatch[1]!;
      const conn = await env.store.getConnection(connId);
      if (!conn || conn.status !== "active") {
        return jsonResponse(404, { error: "not_found" });
      }
      const cpGrants = await controlPlane.listGrantableConnectionScopes(conn.ownerPrincipal, connId);
      return jsonResponse(200, {
        resource: `${mcpOrigin}/mcp/c/${connId}`,
        authorization_servers: [publicOrigin],
        scopes_supported: cpGrants.allowedScopes,
        bearer_methods_supported: ["header"]
      });
    }

    if (path === "/.well-known/oauth-authorization-server") {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      const owner = await env.store.getOwner();
      let advertisedScopes: string[] = [...adapterScopes];
      if (owner?.service === INDEPENDENT_OWNER_SERVICE_ID || (!owner && env.ownerAuthMode === "independent")) {
        advertisedScopes =
          owner && controlPlane
            ? (await controlPlane.listGrantableConnectionScopes(owner.principal)).allowedScopes
            : [];
      }
      return jsonResponse(200, {
        issuer: publicOrigin,
        authorization_endpoint: `${publicOrigin}/oauth/authorize`,
        token_endpoint: `${publicOrigin}/oauth/token`,
        registration_endpoint: `${publicOrigin}/oauth/register`,
        revocation_endpoint: `${publicOrigin}/oauth/revoke`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
        scopes_supported: advertisedScopes
      });
    }

    if (path === "/oauth/register") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      return handleRegister(request);
    }

    if (path === "/oauth/authorize") {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      return handleAuthorizeGet(request);
    }

    if (path === "/oauth/authorize/decision") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      return handleAuthorizeDecisionPost(request);
    }

    if (path === "/oauth/token") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      return handleTokenPost(request);
    }

    if (path === "/oauth/revoke") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      return handleRevokePost(request);
    }

    if (path === "/admin/enroll") {
      if (method === "GET") return handleEnrollGet(request);
      if (method === "POST") return handleEnrollPost(request);
      return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET, POST" });
    }

    if (path === "/admin/install/claim") {
      if (Array.from(url.searchParams.keys()).length > 0) {
        return jsonResponse(400, {
          error: "url_secret_forbidden",
          error_description: "Install handoff tokens must never be passed in URL query parameters"
        });
      }
      if (method === "POST") return handleInstallClaimPost(request);
      return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
    }

    if (path === "/admin/install/browser-handoff") {
      if (Array.from(url.searchParams.keys()).length > 0) {
        return jsonResponse(400, {
          error: "url_secret_forbidden",
          error_description: "Install handoff tokens must never be passed in URL query parameters"
        });
      }
      if (method === "POST") return handleInstallBrowserHandoffPost(request);
      return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
    }

    if (path === "/admin/install/complete") {
      if (Array.from(url.searchParams.keys()).length > 0) {
        return jsonResponse(400, {
          error: "url_secret_forbidden",
          error_description: "Install completion must not include URL query parameters"
        });
      }
      if (method === "POST") return handleInstallCompletePost(request);
      return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
    }

    if (path === "/admin/login") {
      if (adapterAuthMode === "host_secret_ref") {
        // Optional operator session recovery ONLY when XENO_ADMIN_TOKEN_HASH is configured;
        // never rebinds owner and returns 404 when unconfigured.
        const adminHash = await env.secrets.get("XENO_ADMIN_TOKEN_HASH");
        if (!adminHash) {
          return jsonResponse(404, {
            error: "not_found",
            error_description: "Interactive login is disabled for host_secret_ref providers without XENO_ADMIN_TOKEN_HASH"
          });
        }
        if (method !== "POST") {
          return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
        }
        assertSameOriginPost(request, publicOrigin);
        if (!/^[0-9a-f]{64}$/i.test(adminHash)) {
          return jsonResponse(500, {
            error: "invalid_admin_config",
            error_description: "XENO_ADMIN_TOKEN_HASH must be a 64-character SHA-256 hex digest"
          });
        }
        const headerToken = request.headers.get("x-xeno-admin-token")?.trim() ?? "";
        if (!headerToken || headerToken.length < 16 || headerToken.length > 256) {
          return jsonResponse(403, {
            error: "invalid_admin_token",
            error_description: "Valid X-Xeno-Admin-Token header is required"
          });
        }
        const presentedHash = await env.crypto.sha256Hex(headerToken);
        if (!env.crypto.timingSafeEqual(presentedHash, adminHash.toLowerCase())) {
          return jsonResponse(403, {
            error: "invalid_admin_token",
            error_description: "Admin recovery token rejected"
          });
        }
        const nowMs = env.clock.nowMs();
        const sessionPlain = env.crypto.randomToken("os_", 32);
        const sessionHash = await env.crypto.sha256Hex(sessionPlain);
        const recovered = await env.store.createOwnerSessionForExistingOwner({
          expectedService: serviceAdapter.id,
          sessionIdHash: sessionHash,
          nowMs,
          sessionExpiresAtMs: nowMs + ownerSessionTtlMs
        });
        if (!recovered.ok) {
          return jsonResponse(409, {
            error: recovered.reason,
            error_description: "Cannot recover session before owner enrollment"
          });
        }
        const sessionCookie = formatCookie(COOKIE_OWNER_SESSION, sessionPlain, {
          httpOnly: true,
          secure: isSecureOrigin,
          sameSite: "Lax",
          path: "/",
          maxAgeSeconds: Math.floor(ownerSessionTtlMs / 1000)
        });
        return jsonResponse(
          200,
          {
            recovered: true,
            principal: recovered.owner.principal,
            revocation_generation: recovered.owner.revocationGeneration
          },
          { "Set-Cookie": sessionCookie }
        );
      }
      if (method === "GET") return handleOwnerLoginGet(request);
      if (method === "POST") return handleOwnerLoginPost(request);
      return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET, POST" });
    }

    if (path === CONNECTION_ICON_ASSET || path === "/admin/assets/passkey-ui.js" || path === "/admin/assets/openapi-import.js" ||
        path === "/admin/assets/connection-lifecycle.js" || path === GRAPH_DEVICE_ASSET) {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      const script = path === CONNECTION_ICON_ASSET ? CONNECTION_ICON_SCRIPT : path.endsWith("openapi-import.js") ? IMPORT_UI_SCRIPT
        : path.endsWith("connection-lifecycle.js") ? LIFECYCLE_SCRIPT
        : path === GRAPH_DEVICE_ASSET ? GRAPH_DEVICE_UI_SCRIPT : PASSKEY_UI_SCRIPT;
      return new Response(script, {
        status: 200,
        headers: {
          "Content-Type": "application/javascript; charset=utf-8",
          "Cache-Control": "no-store",
          Pragma: "no-cache",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "no-referrer"
        }
      });
    }

    if (path === "/admin/recovery/login") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      return handleRecoveryLoginPost(request);
    }

    if (path === "/admin/recovery/rotate") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      return handleRecoveryRotatePost(request, accessIdentity);
    }

    if (path === "/admin/zotero/callback") {
      const currentOwner = await env.store.getOwner();
      if (adapterAuthMode !== "zotero_oauth1" || currentOwner?.service === INDEPENDENT_OWNER_SERVICE_ID) {
        return jsonResponse(404, {
          error: "not_found",
          error_description: "Zotero OAuth 1.0a callback is disabled for non-Zotero or independent owners"
        });
      }
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      return handleZoteroCallback(request);
    }

    if (path === "/admin/access-enroll") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      return handleAccessEnrollPost(request, accessIdentity);
    }

    if (path === "/admin") {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      return handleAdminDashboard(request, accessIdentity);
    }

    if (path === "/admin/revoke-all") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      return handleRevokeAll(request, accessIdentity);
    }

    if (path === "/admin/connections" || path.startsWith("/admin/connections/")) {
      return handleControlPlaneRequest(request, path, method, accessIdentity);
    }

    if (path === "/admin/oauth/start") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "POST" });
      return handleAdminOAuthStartPost(request);
    }

    if (path === "/admin/oauth/callback") {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET" });
      return handleAdminOAuthCallbackGet(request);
    }

    if (path === "/admin/reset") {
      if (method === "GET") return handleAdminResetGet(request);
      if (method === "POST") return handleAdminResetPost(request);
      return jsonResponse(405, { error: "method_not_allowed" }, { Allow: "GET, POST" });
    }

    if (path.startsWith("/admin/updates/")) return handleReleaseUpdate(request, path, accessIdentity);

    if (path === "/admin/passkeys" || path.startsWith("/admin/passkeys/")) {
      return handlePasskeyRequest(request, path, method, accessIdentity);
    }

    if (path === "/mcp") {
      return handleMcpRequest(
        request,
        env,
        canonicalResource,
        serviceAdapter,
        async (owner, token) => {
          if (owner.service === INDEPENDENT_OWNER_SERVICE_ID) {
            if (!controlPlane) return EMPTY_INDEPENDENT_ADAPTER;
            return controlPlane.createMcpAdapterForToken(owner, token, null);
          }
          if (controlPlane) {
            const usesControlPlane = token.scopes.some(
              (s) => parseConnectionScopeGrant(s) !== null
            );
            return usesControlPlane
              ? controlPlane.createMcpAdapterForToken(owner, token, null)
              : serviceAdapter;
          }
          return serviceAdapter;
        }
      );
    }

    const perConnMcpMatch = /^\/mcp\/c\/(conn_[0-9a-f]{16})$/.exec(path);
    if (perConnMcpMatch && controlPlane) {
      const connId = perConnMcpMatch[1]!;
      return handleMcpRequest(
        request,
        env,
        `${mcpOrigin}/mcp/c/${connId}`,
        serviceAdapter,
        (owner, token) => controlPlane.createMcpAdapterForToken(owner, token, connId)
      );
    }

    return jsonResponse(404, { error: "not_found", error_description: "Unknown route" });
  }

  return {
    canonicalResource,
    async fetch(request: Request): Promise<Response> {
      try {
        return await route(request);
      } catch (err) {
        if (err instanceof XenoError) {
          env.logger.warn("request_rejected", {
            code: err.code,
            httpStatus: err.httpStatus,
            ...(err.stage ? { reason: err.stage } : {})
          });
          return jsonResponse(err.httpStatus, {
            error: err.oauthError ?? err.code,
            ...(err.stage ? { reason: err.stage } : {}),
            ...(err instanceof ImportValidationError ? { issues: err.issues } : {}),
            error_description: err.message
          });
        }
        env.logger.error("unhandled_server_error", {
          name: err instanceof Error ? err.name : "unknown"
        });
        return jsonResponse(500, {
          error: "server_error",
          error_description: "Internal server error"
        });
      }
    }
  };
}
