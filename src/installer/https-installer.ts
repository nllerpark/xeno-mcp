/**
 * XENO — iPhone Safari-First User-Owned HTTPS Installer & Safe Enrollment App.
 *
 * Security & Live OAuth Architecture (Phase 18 Hardened):
 *   - ZERO localhost dependency & ZERO Zero Trust / Cloudflare Access required.
 *   - ZERO central credential retention: completely stateless (zero KV, zero database, zero logs of
 *     OAuth codes, states, access tokens, API tokens, handoff tokens, or cookies).
 *   - Current official Cloudflare Management OAuth 2.0 PKCE (`S256`) with dot-notation scopes
 *     (`account-settings.read`, `workers-scripts.write`, or operator-configured `cfOAuthScopes`)
 *     and explicit `response_mode=query` — strictly rejects legacy Wrangler colon scopes (`:`),
 *     Wrangler's client ID, and embedded client secrets.
 *   - Sanitized diagnostic UI on `/oauth/callback` powered by Lean-proved
 *     `verifyCfOAuthCallbackDecisionProved`: surfaces sanitized provider errors (e.g. `invalid_scope`,
 *     `access_denied`) and boolean checks (code/state/cookie/decryption/expiry/state-match) without
 *     weakening state/PKCE/cookie checks or exposing any raw secret values.
 *   - Ephemeral OAuth `access_token` is sealed strictly in an `HttpOnly; Secure; SameSite=Lax;
 *     Path=/migrate` AES-256-GCM cookie (`xeno_https_cf_auth`, bound to CSRF token + pinned account,
 *     cleared immediately on use) — NEVER rendered in HTML DOM `<input>` fields!
 *   - Server-side fixed deployment target (`pinnedTarget`): when set (mandatory on live personal
 *     `installer-worker.ts`), attacker-controlled form overrides for `account_id`, `script_name`, or
 *     `public_origin` are rejected `403 target_mismatch`, live Cloudflare account/Worker/subdomain
 *     ownership is verified BEFORE any handoff, and scoped API token fallback is disabled by default
 *     when OAuth PKCE is configured unless explicitly opted in.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { domainSetup } from "./domain-setup.js";
import type { CryptoProvider } from "../core/crypto.js";
import { BRAND_ICON_LINKS, brandIconResponse, isBrandIconPath } from "../server/branding.js";
import { XENO_BASE_STYLES } from "../server/connection-styles.js";
import type { Clock, HttpTransport, Logger } from "../core/runtime.js";
import { XenoError } from "../core/types.js";
import {
  assertSameOriginPost,
  escapeHtml,
  formatCookie,
  parseCookies,
  readBoundedBodyText,
  validatePublicOrigin
} from "../core/validation.js";
import {
  buildCloudflareManagementOAuthStart,
  DEFAULT_CF_MANAGEMENT_OAUTH_SCOPES,
  exchangeCloudflareManagementOAuthCode,
  normalizeCloudflareManagementOAuthScopes,
  sanitizeOAuthProviderError,
  validateCloudflareManagementOAuthConfig,
  type CloudflareManagementOAuthConfig,
  type SanitizedOAuthProviderError
} from "./cloudflare-management-oauth.js";
import {
  ZeroCliCloudflareDeployer,
  type CloudflareDeployerAuth,
  type DiscoveredCloudflareAccount,
  type PinnedDeploymentTarget
} from "./zero-cli.js";
import {
  verifyCfOAuthCallbackDecisionProved,
  type CfOAuthCallbackVerdict
} from "../verified/proved-phase18-oauth-pinning.js";
import { verifyPortableDiscoveryPinningProved } from "../verified/proved-phase20-independent.js";

const COOKIE_INSTALLER_CSRF = "xeno_https_inst_csrf";
const COOKIE_CF_OAUTH_TX = "xeno_https_cf_oauth";
const COOKIE_CF_OAUTH_AUTH = "xeno_https_cf_auth";
const MAX_FORM_BODY_BYTES = 16 * 1024;
const CF_ACCOUNT_ID_RE = /^[0-9a-f]{32}$/i;
const CF_SCRIPT_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;

export interface HttpsMobileInstallerOptions {
  /** Exact https:// non-localhost origin of this user-owned installer */
  readonly installerOrigin: string;
  /**
   * Server-side pinned deployment target (MANDATORY for personal live HTTPS installer):
   * prevents confused-deputy / foreign-account / attacker-controlled target substitution.
   */
  readonly pinnedTarget?: PinnedDeploymentTarget;
  /**
   * Portable Discovery Mode (Phase 20): when true (and `pinnedTarget` is not set), after
   * Cloudflare Management OAuth PKCE the installer automatically discovers ONLY the user's
   * authorized accounts & `workers.dev` subdomains, seals that allowlist inside the `HttpOnly`
   * encrypted cookie, and enforces strict per-instance pinning before any secret write or handoff.
   */
  readonly discoveryMode?: boolean;
  /**
   * Optional default owner authentication mode presented in the installer confirmation UI
   * ("independent" for provider-independent XENO owner with no Zotero required, or "zotero").
   */
  readonly defaultOwnerMode?: "independent" | "zotero";
  /** Optional pre-filled target Worker origin (ignored when pinnedTarget is set) */
  readonly defaultTargetWorkerOrigin?: string;
  /** Optional pre-filled target Worker script name (ignored when pinnedTarget is set) */
  readonly defaultScriptName?: string;
  /** Optional operator-registered Cloudflare Management OAuth public PKCE client ID (NEVER Wrangler's) */
  readonly cfOAuthClientId?: string;
  /** Optional explicit dot-notation OAuth scope list (defaults to account-settings.read + workers-scripts.write) */
  readonly cfOAuthScopes?: readonly string[] | string;
  /**
   * Whether raw scoped API token fallback is permitted when `cfOAuthClientId` is configured.
   * Defaults to `false` when `pinnedTarget` AND `cfOAuthClientId` are both set (hardened live mode),
   * and `true` when OAuth is not configured (or explicitly opted in).
   */
  readonly allowApiTokenFallback?: boolean;
  /** Whether optional Cloudflare Access UI/provisioning is exposed (default `false` when pinnedTarget set; No Zero Trust) */
  readonly allowOptionalAccess?: boolean;
  /** Optional test-only override for Cloudflare OAuth origin (defaults to https://dash.cloudflare.com) */
  readonly cfOAuthOriginOverride?: string;
  /** 64-hex AES-256-GCM key for encrypting stateless HttpOnly CSRF & PKCE cookies */
  readonly cookieEncryptionKeyHex?: string;
  /** Test-only escape hatch allowing http://127.0.0.1 for local WebKit/Safari harness while still rejecting non-HTTPS in production */
  readonly allowInsecureOriginForLocalTestOnly?: boolean;
  /** Test-only override for the final browser handoff POST target URL (defaults to `${workerOrigin}/admin/install/browser-handoff`) */
  readonly handoffActionUrlOverrideForLocalTestOnly?: string;
  /** Optional test-only override for propagation poll timeout/interval (ms) */
  readonly propagationTimeoutMs?: number;
  readonly propagationPollIntervalMs?: number;
  readonly crypto: CryptoProvider;
  readonly clock: Clock;
  readonly cfHttp: HttpTransport;
  readonly workerHttp: HttpTransport;
  readonly logger: Logger;
}

function isLocalhostHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower.endsWith(".localhost");
}

function mobileHtmlHeaders(
  referrerPolicy: "same-origin" | "strict-origin-when-cross-origin" = "same-origin",
  formAction = "'self'"
): Record<string, string> {
  return {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    Pragma: "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": referrerPolicy,
    "Content-Security-Policy": `default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`
  };
}

function mobileLayout(title: string, bodyHtml: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<meta name="apple-mobile-web-app-capable" content="yes" />
<meta name="apple-mobile-web-app-status-bar-style" content="default" />
<title>${escapeHtml(title)} — XENO</title>
${BRAND_ICON_LINKS}
<style>${XENO_BASE_STYLES}
  .installer .actions>*,.installer .actions>form>button { width:100% }
  .installer h2 { margin-top:.5rem }
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to content</a>
<header class="brand-bar"><div class="brand-inner">
<span class="wordmark"><img src="/favicon.svg" width="32" height="32" alt="" />XENO</span>
<a class="brand-context" href="/domains">Domain setup</a>
</div></header>
<main class="shell shell--form installer" id="main-content" tabindex="-1">
${bodyHtml}
</main>
</body>
</html>`;
}

function diagnosticRemediation(verdict: CfOAuthCallbackVerdict, providerError: SanitizedOAuthProviderError | null): string {
  if (verdict === "reject_provider_error") {
    if (providerError?.errorCode === "invalid_scope") {
      return "Cloudflare rejected the requested OAuth scopes. Ensure your Cloudflare OAuth client has dot-notation scopes (e.g. account-settings.read and workers-scripts.edit, not colon-delimited scopes) matching your configured scopes.";
    }
    if (providerError?.errorCode === "access_denied") {
      return "Authorization was cancelled or denied on Cloudflare. Return to setup and approve the requested account and Workers scopes to continue.";
    }
    return "Cloudflare returned an OAuth error. Verify that the OAuth client redirect URL matches this setup callback URL and that your account can access the client.";
  }
  if (verdict === "reject_missing_cookie") {
    return "The browser session cookie was not sent by Safari. Keep the sign-in flow inside the same Safari tab and ensure cookies are enabled for this site.";
  }
  if (verdict === "reject_invalid_cookie") {
    return "The encrypted setup session cookie could not be verified. Check that the setup cookie encryption key is configured consistently on this Worker.";
  }
  if (verdict === "reject_expired") {
    return "The authorization window expired. Return to setup and start a fresh Cloudflare sign-in.";
  }
  if (verdict === "reject_state_mismatch" || verdict === "reject_missing_state") {
    return "The OAuth state check did not match your browser session. Return to setup and start a fresh sign-in.";
  }
  return "Cloudflare redirected back without an authorization code. Confirm the OAuth client response type includes 'code' and the redirect URL matches exactly.";
}

export function createHttpsInstallerApp(options: HttpsMobileInstallerOptions): {
  readonly installerOrigin: string;
  fetch(request: Request): Promise<Response>;
} {
  const installerOrigin = validatePublicOrigin(options.installerOrigin);
  const parsedInstaller = new URL(installerOrigin);
  const isSecure = parsedInstaller.protocol === "https:";
  if (!options.allowInsecureOriginForLocalTestOnly) {
    if (!isSecure || isLocalhostHost(parsedInstaller.hostname)) {
      throw new XenoError(
        "https_non_localhost_installer_required",
        "iPhone Safari HTTPS installer requires a non-localhost https:// origin.",
        400
      );
    }
  }

  let pinnedTarget: PinnedDeploymentTarget | null = null;
  if (options.pinnedTarget) {
    const accountId = options.pinnedTarget.accountId.trim().toLowerCase();
    const scriptName = options.pinnedTarget.scriptName.trim();
    const targetWorkerOrigin = validatePublicOrigin(options.pinnedTarget.targetWorkerOrigin);
    if (!CF_ACCOUNT_ID_RE.test(accountId)) {
      throw new XenoError("invalid_pinned_target", "pinnedTarget.accountId must be a 32-char hex ID.", 400);
    }
    if (!CF_SCRIPT_NAME_RE.test(scriptName)) {
      throw new XenoError("invalid_pinned_target", "pinnedTarget.scriptName is invalid.", 400);
    }
    if (!targetWorkerOrigin.startsWith("https://")) {
      throw new XenoError("invalid_pinned_target", "pinnedTarget.targetWorkerOrigin must use https://.", 400);
    }
    pinnedTarget = { accountId, scriptName, targetWorkerOrigin };
  }

  const isDiscoveryMode = options.discoveryMode === true && pinnedTarget === null;
  const allowOptionalAccess = options.allowOptionalAccess ?? (pinnedTarget === null && !isDiscoveryMode);
  const resolvedScopes = normalizeCloudflareManagementOAuthScopes(options.cfOAuthScopes, {
    includeAccessScope: false,
    allowAccessScope: allowOptionalAccess
  });

  let validatedOAuthConfig: CloudflareManagementOAuthConfig | null = null;
  if (options.cfOAuthClientId && options.cfOAuthClientId.trim().length > 0) {
    const candidate: CloudflareManagementOAuthConfig = {
      clientId: options.cfOAuthClientId.trim(),
      redirectUri: `${installerOrigin}/oauth/callback`,
      scopes: resolvedScopes,
      ...(options.cfOAuthOriginOverride ? { authOriginOverride: options.cfOAuthOriginOverride } : {}),
      ...(options.allowInsecureOriginForLocalTestOnly ? { allowInsecureRedirectForLocalTestOnly: true } : {})
    };
    validateCloudflareManagementOAuthConfig(candidate);
    validatedOAuthConfig = candidate;
  }

  // When OAuth is configured on a pinned personal OR portable discovery installer, API token fallback is OFF by default!
  const allowApiTokenFallback =
    options.allowApiTokenFallback ??
    (validatedOAuthConfig === null || (pinnedTarget === null && !isDiscoveryMode));

  const ephemeralKeyHex =
    options.cookieEncryptionKeyHex && /^[0-9a-f]{64}$/i.test(options.cookieEncryptionKeyHex)
      ? options.cookieEncryptionKeyHex
      : Array.from(options.crypto.randomBytes(32))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");

  async function issueStatelessCsrf(): Promise<{ token: string; setCookie: string }> {
    const token = options.crypto.randomToken("ic_", 24);
    const encrypted = await options.crypto.encryptSecret(
      JSON.stringify({ t: token, exp: options.clock.nowMs() + 15 * 60_000 }),
      ephemeralKeyHex
    );
    const setCookie = formatCookie(COOKIE_INSTALLER_CSRF, encrypted, {
      httpOnly: true,
      secure: isSecure,
      sameSite: "Lax",
      path: "/",
      maxAgeSeconds: 900
    });
    return { token, setCookie };
  }

  async function verifyStatelessCsrf(request: Request, formToken: string | null): Promise<void> {
    const cookies = parseCookies(request.headers.get("cookie"));
    const enc = cookies[COOKIE_INSTALLER_CSRF];
    if (!enc || !formToken) {
      throw new XenoError("csrf_required", "Missing installer CSRF token or cookie.", 403);
    }
    let parsed: { t?: string; exp?: number };
    try {
      const dec = await options.crypto.decryptSecret(enc, ephemeralKeyHex);
      parsed = JSON.parse(dec) as { t?: string; exp?: number };
    } catch {
      throw new XenoError("csrf_invalid", "Invalid installer CSRF cookie.", 403);
    }
    if (
      typeof parsed.t !== "string" ||
      typeof parsed.exp !== "number" ||
      options.clock.nowMs() > parsed.exp ||
      !options.crypto.timingSafeEqual(parsed.t, formToken)
    ) {
      throw new XenoError("csrf_invalid", "Installer CSRF verification failed or expired.", 403);
    }
  }

  function renderCallbackDiagnostic(params: {
    status: number;
    verdict: CfOAuthCallbackVerdict;
    providerError: SanitizedOAuthProviderError | null;
    hasCode: boolean;
    hasState: boolean;
    hasBindingCookie: boolean;
    cookieDecrypted: boolean;
    notExpired: boolean;
    stateMatches: boolean;
    acceptHeader: string;
    clearTxCookie: string;
  }): Response {
    const remediation = diagnosticRemediation(params.verdict, params.providerError);
    const diagPayload = {
      error: params.verdict === "reject_provider_error" ? "cloudflare_oauth_provider_error" : "invalid_oauth_callback",
      verdict: params.verdict,
      providerError: params.providerError?.errorCode ?? null,
      providerErrorDescription: params.providerError?.errorDescription ?? null,
      checks: {
        hasCode: params.hasCode,
        hasState: params.hasState,
        hasBindingCookie: params.hasBindingCookie,
        cookieDecrypted: params.cookieDecrypted,
        notExpired: params.notExpired,
        stateMatches: params.stateMatches
      },
      configuredScopes: [...resolvedScopes],
      expectedRedirectUri: `${installerOrigin}/oauth/callback`,
      remediation
    };

    if (params.acceptHeader.toLowerCase().includes("text/html")) {
      const headers = new Headers(mobileHtmlHeaders("same-origin", "'self'"));
      headers.append("Set-Cookie", params.clearTxCookie);
      const html = mobileLayout(
        "Cloudflare OAuth Callback Diagnostic",
        `<div class="card">
  <h1>Cloudflare OAuth Callback Failed</h1>
  <div class="err"><strong>Verdict:</strong> <code>${escapeHtml(params.verdict)}</code>${
    params.providerError
      ? `<br /><strong>Provider Error:</strong> <code>${escapeHtml(params.providerError.errorCode)}</code>${
          params.providerError.errorDescription
            ? ` &mdash; ${escapeHtml(params.providerError.errorDescription)}`
            : ""
        }`
      : ""
  }</div>
  <p>${escapeHtml(remediation)}</p>
  <h2>Sanitized Callback Checks (Zero Secrets Displayed)</h2>
  <ul class="diag">
    <li>Authorization code present: <code>${String(params.hasCode)}</code></li>
    <li>State parameter present: <code>${String(params.hasState)}</code></li>
    <li>Encrypted PKCE cookie present: <code>${String(params.hasBindingCookie)}</code></li>
    <li>PKCE cookie decrypted: <code>${String(params.cookieDecrypted)}</code></li>
    <li>PKCE window unexpired: <code>${String(params.notExpired)}</code></li>
    <li>State matched binding cookie: <code>${String(params.stateMatches)}</code></li>
    <li>Requested scopes: <code>${escapeHtml(resolvedScopes.join(" "))}</code></li>
    <li>Expected redirect URI: <code>${escapeHtml(`${installerOrigin}/oauth/callback`)}</code></li>
  </ul>
  <div class="actions">
    <a class="btn primary" href="/">Return to Installer &amp; Retry</a>
  </div>
</div>`
      );
      return new Response(html, { status: params.status, headers });
    }

    const headers = new Headers({
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    });
    headers.append("Set-Cookie", params.clearTxCookie);
    return new Response(JSON.stringify(diagPayload), { status: params.status, headers });
  }

  function renderMainPage(params: {
    csrfToken: string;
    oauthAuthorizedCookieBound?: boolean;
    oauthNotice?: string;
    discoveredAccounts?: readonly DiscoveredCloudflareAccount[];
  }): string {
    const defaultOrigin =
      pinnedTarget?.targetWorkerOrigin ??
      options.defaultTargetWorkerOrigin ??
      "";
    const defaultScript = pinnedTarget?.scriptName ?? options.defaultScriptName ?? "xeno-mcp";
    const hasOAuthClient = validatedOAuthConfig !== null;
    const isPinned = pinnedTarget !== null;
    const discovered = params.discoveredAccounts ?? [];
    const isGenericCleanUi = isDiscoveryMode || options.defaultOwnerMode === "independent";

    if (isGenericCleanUi) {
      const oauthCard = hasOAuthClient
        ? `<div class="card">
  <h2>Step 1: Connect Cloudflare</h2>
  <p>Sign in with Cloudflare to verify your account and prepare setup.</p>
  <form method="POST" action="/oauth/start" autocomplete="off">
    <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
    <div class="actions">
      <button type="submit" class="primary">Continue with Cloudflare</button>
    </div>
  </form>
</div>`
        : `<div class="card">
  <h2>Cloudflare Connection</h2>
  <div class="warn">Cloudflare OAuth is not configured on this setup instance yet.</div>
</div>`;

      const authNotice = params.oauthAuthorizedCookieBound
        ? `<div class="ok">Cloudflare connected. Confirm your deployment below to continue.</div>
  <input type="hidden" name="auth_mode" value="self_managed_oauth_pkce" />`
        : `<div class="notice">Complete Step 1 above to connect your Cloudflare account first.</div>`;

      let targetFields: string;
      if (isPinned) {
        targetFields = `<label for="account_id">Cloudflare Account</label>
    <input id="account_id" name="account_id" type="text" readonly value="${escapeHtml(pinnedTarget!.accountId)}" />
    <label for="script_name">Worker Name</label>
    <input id="script_name" name="script_name" type="text" readonly value="${escapeHtml(defaultScript)}" />
    <label for="public_origin">Deployment URL</label>
    <input id="public_origin" name="public_origin" type="url" readonly value="${escapeHtml(defaultOrigin)}" />`;
      } else if (discovered.length > 0) {
        const optionsHtml = discovered
          .map((d) => {
            const subText = d.subdomain ? `${d.subdomain}.workers.dev` : "no workers.dev subdomain";
            return `<option value="${escapeHtml(d.accountId)}">${escapeHtml(d.accountName)} (${escapeHtml(d.accountId.slice(0, 8))}… — ${escapeHtml(subText)})</option>`;
          })
          .join("\n      ");
        const firstSub = discovered[0]?.subdomain ?? null;
        const derivedPreview = firstSub ? `https://${defaultScript}.${firstSub}.workers.dev` : "";
        targetFields = `<label for="account_id">Cloudflare Account</label>
    <select id="account_id" name="account_id" required>
      ${optionsHtml}
    </select>
    <label for="script_name">Worker Name</label>
    <input id="script_name" name="script_name" type="text" required value="${escapeHtml(defaultScript)}" />
    <label for="public_origin">Deployment URL</label>
    <input id="public_origin" name="public_origin" type="url" readonly value="${escapeHtml(derivedPreview)}" />`;
      } else {
        targetFields = `<div class="notice">Connect your Cloudflare account in Step 1 to load your deployment details.</div>`;
      }

      const canSubmit = Boolean(params.oauthAuthorizedCookieBound && (!isDiscoveryMode || discovered.length > 0));
      return mobileLayout(
        "Set up XENO",
        `<div class="card">
  <h1>Set up XENO</h1>
  <p>Verify your Cloudflare deployment and create your administrator account.</p>
  ${params.oauthNotice ? `<div class="ok">${escapeHtml(params.oauthNotice)}</div>` : ""}
</div>
${oauthCard}
<div class="card">
  <h2>Step 2: Confirm Deployment</h2>
  <form method="POST" action="/migrate" autocomplete="off">
    <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
    <input type="hidden" name="owner_mode" value="independent" />
    ${authNotice}
    ${targetFields}

    <label class="check-row"><input type="checkbox" name="confirm_account" value="1" required /><span>I confirm this Cloudflare account belongs to me.</span></label>
    <label class="check-row"><input type="checkbox" name="confirm_target" value="1" required /><span>I confirm this deployment target and that existing data will be preserved.</span></label>
    <label class="check-row"><input type="checkbox" name="confirm_permissions" value="1" required /><span>I confirm read-only default permissions for connected services.</span></label>

    <div class="actions">
      <button type="submit" class="primary"${canSubmit ? "" : " disabled"}>Continue</button>
    </div>
  </form>
</div>`
      );
    }

    const oauthSection = hasOAuthClient
      ? `<div class="card">
  <h2>Step 1: Authorize Cloudflare via Management OAuth 2.0 (PKCE S256)</h2>
  <p>Operator-registered public PKCE client (<code>token_endpoint_auth_method: "none"</code>, <code>response_mode=query</code>, zero embedded client secret). Scopes: <code>${escapeHtml(resolvedScopes.join(" "))}</code>. No Zero Trust or billing required.</p>
  <form method="POST" action="/oauth/start" autocomplete="off">
    <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
    ${
      allowOptionalAccess
        ? `<label class="check-row"><input type="checkbox" name="include_access_scope" value="1" /><span>Optional only: also request <code>access-apps.write</code> (leave unchecked for default Access-free setup)</span></label>`
        : ""
    }
    <div class="actions">
      <button type="submit" class="primary">Authorize Cloudflare via OAuth PKCE</button>
    </div>
  </form>
</div>`
      : `<div class="card">
  <h2>Cloudflare Management OAuth Status (Free Tier Supported)</h2>
  <div class="warn"><strong>Management OAuth client not configured yet:</strong> Create a private public-PKCE client in <strong>Manage Account &rarr; OAuth clients</strong> (<code>token_endpoint_auth_method: "none"</code>, scopes <code>${escapeHtml(DEFAULT_CF_MANAGEMENT_OAUTH_SCOPES.join(" "))}</code>, redirect URI <code>${escapeHtml(`${installerOrigin}/oauth/callback`)}</code>) and set <code>XENO_CF_OAUTH_CLIENT_ID</code>. Wrangler's client ID is forbidden.</div>
</div>`;

    let authTokenBlock: string;
    if (params.oauthAuthorizedCookieBound) {
      // ZERO token value in HTML DOM! Token is sealed strictly in HttpOnly xeno_https_cf_auth cookie!
      authTokenBlock = `<div class="ok"><strong>Management OAuth PKCE Authorized:</strong> Short-lived OAuth token${
        discovered.length > 0 ? " and discovered account allowlist are" : " is"
      } sealed in an <code>HttpOnly</code> encrypted cookie (zero HTML DOM exposure, zero server storage). Confirm your target below to verify ownership and continue.</div>
  <input type="hidden" name="auth_mode" value="self_managed_oauth_pkce" />`;
    } else if (allowApiTokenFallback) {
      authTokenBlock = `<input type="hidden" name="auth_mode" value="scoped_api_token" />
  <label for="cf_token">Scoped Cloudflare API Token (memory-only fallback, never stored)</label>
  <input id="cf_token" name="cf_token" type="password" required minlength="16" placeholder="Workers Scripts:Edit + Account Settings:Read (no Zero Trust needed)" />`;
    } else {
      authTokenBlock = `<div class="notice"><strong>OAuth PKCE Required:</strong> Scoped API token fallback is disabled on this installer. Complete Step 1 above first.</div>`;
    }

    let accountField: string;
    let originField: string;
    if (isPinned) {
      accountField = `<label for="account_id">Server-Pinned Cloudflare Account ID (immutable)</label>
    <input id="account_id" name="account_id" type="text" readonly value="${escapeHtml(pinnedTarget!.accountId)}" />`;
      originField = `<label for="public_origin">Server-Pinned Target Worker Origin (immutable)</label>
    <input id="public_origin" name="public_origin" type="url" readonly value="${escapeHtml(defaultOrigin)}" />`;
    } else if (isDiscoveryMode && discovered.length > 0) {
      const optionsHtml = discovered
        .map((d) => {
          const subText = d.subdomain ? `${d.subdomain}.workers.dev` : "no workers.dev subdomain";
          return `<option value="${escapeHtml(d.accountId)}">${escapeHtml(d.accountName)} (${escapeHtml(d.accountId.slice(0, 8))}… — ${escapeHtml(subText)})</option>`;
        })
        .join("\n      ");
      const firstSub = discovered[0]?.subdomain ?? null;
      const derivedPreview = firstSub
        ? `https://${defaultScript}.${firstSub}.workers.dev`
        : "";
      accountField = `<label for="account_id">Auto-Discovered Authorized Cloudflare Account (sealed allowlist)</label>
    <select id="account_id" name="account_id" required>
      ${optionsHtml}
    </select>`;
      originField = `<label for="public_origin">Derived Target Worker Origin (per-instance pinned to verified <code>workers.dev</code> subdomain)</label>
    <input id="public_origin" name="public_origin" type="url" readonly value="${escapeHtml(derivedPreview)}" placeholder="Derived from script_name + verified workers.dev subdomain" />`;
    } else if (isDiscoveryMode) {
      accountField = `<div class="notice">Complete Step 1 (Cloudflare OAuth PKCE) above to auto-discover your authorized Cloudflare account and <code>workers.dev</code> subdomain.</div>`;
      originField = "";
    } else {
      accountField = `<label for="account_id">Cloudflare Account ID (32-char hex)</label>
    <input id="account_id" name="account_id" type="text" required pattern="[0-9a-fA-F]{32}" placeholder="0123456789abcdef0123456789abcdef" />`;
      originField = `<label for="public_origin">Target Worker HTTPS Origin</label>
    <input id="public_origin" name="public_origin" type="url" required value="${escapeHtml(defaultOrigin)}" placeholder="https://xeno-mcp.<your-subdomain>.workers.dev" />`;
    }

    const scriptField = isPinned
      ? `<label for="script_name">Server-Pinned Worker Script Name (immutable)</label>
    <input id="script_name" name="script_name" type="text" readonly value="${escapeHtml(defaultScript)}" />`
      : `<label for="script_name">Existing Worker Script Name</label>
    <input id="script_name" name="script_name" type="text" required value="${escapeHtml(defaultScript)}" />`;

    const showOwnerModeSelector = isDiscoveryMode || options.defaultOwnerMode !== undefined;
    const defaultOwnerSelection = options.defaultOwnerMode ?? "independent";
    const ownerModeField = showOwnerModeSelector
      ? `<label for="owner_mode">Owner Authentication Mode</label>
    <select id="owner_mode" name="owner_mode">
      <option value="independent"${defaultOwnerSelection === "independent" ? " selected" : ""}>Independent XENO Owner (Recommended — No Zotero or Zero Trust required)</option>
      <option value="zotero"${defaultOwnerSelection === "zotero" ? " selected" : ""}>Legacy Zotero OAuth 1.0a Owner (requires Zotero consumer keys)</option>
    </select>`
      : "";

    const optionalAccessBlock = allowOptionalAccess
      ? `<details>
      <summary style="font-weight:600;cursor:pointer;">Optional Advanced: Cloudflare Access (Zero Trust — NOT required)</summary>
      <p class="muted">Leave unchecked to skip Zero Trust/billing completely and use XENO's own owner authentication (Independent Owner + Passkey or Zotero OAuth 1.0a).</p>
      <label class="check-row"><input type="checkbox" name="enable_access" value="1" /><span>Opt-in: configure Cloudflare Access for <code>/admin</code> and <code>/admin/*</code> ONLY</span></label>
      <label for="access_team">Cloudflare Access Team Domain (optional)</label>
      <input id="access_team" name="access_team" type="text" placeholder="my-team" />
      <label for="access_email">Owner Email Allowed by Cloudflare Access (optional)</label>
      <input id="access_email" name="access_email" type="email" placeholder="owner@example.com" />
    </details>`
      : "";

    const canSubmitMigrate = Boolean(
      (params.oauthAuthorizedCookieBound && (!isDiscoveryMode || discovered.length > 0)) ||
        allowApiTokenFallback
    );

    return mobileLayout(
      "iPhone Safari HTTPS Installer (Access-Free Default)",
      `<div class="card">
  <h1>XENO iPhone Safari HTTPS Installer</h1>
  <p>User-owned HTTPS installer (<code>${escapeHtml(installerOrigin)}</code>). Works directly in iPhone Safari with <strong>no Zero Trust / Access</strong>, <strong>no billing enrollment</strong>, <strong>no localhost</strong>, and <strong>zero central credential retention</strong>.</p>
  <div class="notice"><strong>Hardened Security Guarantees:</strong> ${
    isPinned
      ? "Target Cloudflare Account, Worker script, and HTTPS origin are <strong>server-side pinned</strong> and verified live against Cloudflare before any handoff (foreign accounts rejected). "
      : isDiscoveryMode
        ? "<strong>Portable Auto-Discovery Mode:</strong> discovers ONLY your OAuth-authorized Cloudflare account &amp; <code>workers.dev</code> subdomain, seals them in an <code>HttpOnly</code> cookie, and enforces strict per-instance target pinning (zero hardcoded domains). "
        : ""
  }Preserves <code>XENO_STORAGE_KEY</code>, provider secrets, and <code>XenoLedgerDO</code> SQLite state untouched.</div>
  ${params.oauthNotice ? `<div class="ok">${escapeHtml(params.oauthNotice)}</div>` : ""}
</div>
${oauthSection}
<div class="card">
  <h2>Step 2: Verify Target &amp; Enroll Existing Worker from iPhone Safari</h2>
  <form method="POST" action="/migrate" autocomplete="off">
    <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
    ${authTokenBlock}
    ${accountField}
    ${scriptField}
    ${originField}
    ${ownerModeField}
    ${optionalAccessBlock}

    <label class="check-row"><input type="checkbox" name="confirm_account" value="1" required /><span>I confirm this Cloudflare Account ID is my own account.</span></label>
    <label class="check-row"><input type="checkbox" name="confirm_target" value="1" required /><span>I confirm this target Worker origin and that existing storage &amp; provider secrets must be preserved.</span></label>
    <label class="check-row"><input type="checkbox" name="confirm_permissions" value="1" required /><span>I confirm read-only default MCP scopes and least-privilege permissions (zero central credential retention).</span></label>

    <div class="actions">
      <button type="submit" class="primary"${canSubmitMigrate ? "" : " disabled"}>Verify Account &amp; Prepare Safe Enrollment</button>
    </div>
  </form>
</div>`
    );
  }

  return {
    installerOrigin,
    async fetch(request: Request): Promise<Response> {
      try {
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method.toUpperCase();

        if (isBrandIconPath(path)) {
          if (url.origin !== installerOrigin) {
            return new Response(null, { status: 421, headers: { "Cache-Control": "no-store" } });
          }
          return brandIconResponse(path, method)!;
        }

        if (path === "/domains" && !url.search && url.origin === installerOrigin) {
          return domainSetup(method, request.headers.get("origin"), installerOrigin,
            request.headers.get("content-type") ?? "", method === "POST" ? await readBoundedBodyText(request, MAX_FORM_BODY_BYTES) : "");
        }

        if (path === "/health") {
          if (method !== "GET") {
            return new Response(JSON.stringify({ error: "method_not_allowed" }), {
              status: 405,
              headers: { "Content-Type": "application/json", Allow: "GET" }
            });
          }
          return new Response(
            JSON.stringify({
              status: "ok",
              mode: isDiscoveryMode
                ? "portable_discovery_https_mobile_installer"
                : "user_owned_https_mobile_installer",
              installerOrigin,
              serverTargetPinned: pinnedTarget !== null,
              portableDiscoveryMode: isDiscoveryMode,
              managementOAuthConfigured: validatedOAuthConfig !== null,
              apiTokenFallbackEnabled: allowApiTokenFallback,
              zeroTrustAccessEnabled: allowOptionalAccess,
              centralCredentialRetention: false,
              localhostRequired: false
            }),
            {
              status: 200,
              headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
            }
          );
        }

        if (path === "/") {
          if (method !== "GET") {
            return new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET" } });
          }
          const { token, setCookie } = await issueStatelessCsrf();
          const oauthFormAction = validatedOAuthConfig
            ? `'self' ${validatedOAuthConfig.authOriginOverride ?? "https://dash.cloudflare.com"}`
            : "'self'";
          const headers = new Headers(mobileHtmlHeaders("same-origin", oauthFormAction));
          headers.append("Set-Cookie", setCookie);
          return new Response(renderMainPage({ csrfToken: token }), { status: 200, headers });
        }

        if (path === "/oauth/start") {
          if (method !== "POST") {
            return new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST" } });
          }
          if (!validatedOAuthConfig) {
            return new Response(
              JSON.stringify({
                error: "oauth_client_not_registered",
                error_description:
                  "Cloudflare Management OAuth is disabled fail-closed because no operator-registered OAuth client ID is configured (Wrangler's client ID is forbidden)."
              }),
              {
                status: 501,
                headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
              }
            );
          }
          assertSameOriginPost(request, installerOrigin);
          const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, 10_000);
          const form = new URLSearchParams(rawBody);
          await verifyStatelessCsrf(request, form.get("csrf_token"));

          const includeAccessScope = form.get("include_access_scope") === "1";
          if (includeAccessScope && !allowOptionalAccess) {
            throw new XenoError(
              "access_scope_disabled",
              "Zero Trust / Cloudflare Access OAuth scope is disabled on this Access-free installer.",
              403
            );
          }
          const start = await buildCloudflareManagementOAuthStart({
            config: validatedOAuthConfig,
            crypto: options.crypto,
            includeAccessScope,
            allowAccessScope: allowOptionalAccess
          });

          const sealedTx = await options.crypto.encryptSecret(
            JSON.stringify({
              state: start.state,
              verifier: start.codeVerifier,
              exp: options.clock.nowMs() + 10 * 60_000
            }),
            ephemeralKeyHex
          );
          const txCookie = formatCookie(COOKIE_CF_OAUTH_TX, sealedTx, {
            httpOnly: true,
            secure: isSecure,
            sameSite: "Lax",
            path: "/oauth/callback",
            maxAgeSeconds: 600
          });
          const headers = new Headers({
            Location: start.authorizeUrl,
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer"
          });
          headers.append("Set-Cookie", txCookie);
          return new Response(null, { status: 303, headers });
        }

        if (path === "/oauth/callback") {
          if (method !== "GET") {
            return new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET" } });
          }
          const clearTx = formatCookie(COOKIE_CF_OAUTH_TX, "", {
            httpOnly: true,
            secure: isSecure,
            sameSite: "Lax",
            path: "/oauth/callback",
            maxAgeSeconds: 0
          });
          if (!validatedOAuthConfig) {
            return new Response(JSON.stringify({ error: "oauth_client_not_registered" }), {
              status: 501,
              headers: { "Content-Type": "application/json", "Set-Cookie": clearTx }
            });
          }

          const acceptHeader = request.headers.get("accept") ?? "";
          const providerError = sanitizeOAuthProviderError(
            url.searchParams.get("error"),
            url.searchParams.get("error_description")
          );
          const code = (url.searchParams.get("code") ?? "").trim();
          const state = (url.searchParams.get("state") ?? "").trim();
          const cookies = parseCookies(request.headers.get("cookie"));
          const sealedTx = cookies[COOKIE_CF_OAUTH_TX] ?? "";

          const hasCode = code.length > 0;
          const hasState = state.length > 0;
          const hasBindingCookie = sealedTx.length > 0;
          let cookieDecrypted = false;
          let notExpired = false;
          let stateMatches = false;
          let txVerifier = "";

          if (hasBindingCookie) {
            try {
              const tx = JSON.parse(await options.crypto.decryptSecret(sealedTx, ephemeralKeyHex)) as {
                state?: string;
                verifier?: string;
                exp?: number;
              };
              if (typeof tx.state === "string" && typeof tx.verifier === "string" && typeof tx.exp === "number") {
                cookieDecrypted = true;
                notExpired = options.clock.nowMs() <= tx.exp;
                stateMatches = hasState && options.crypto.timingSafeEqual(tx.state, state);
                txVerifier = tx.verifier;
              }
            } catch {
              cookieDecrypted = false;
            }
          }

          const verdict = verifyCfOAuthCallbackDecisionProved({
            providerErrorPresent: providerError !== null,
            hasCode,
            hasState,
            hasBindingCookie,
            cookieDecrypted,
            notExpired,
            stateMatches
          });

          if (verdict !== "accept_exchange") {
            // Log ONLY sanitized boolean diagnostics — NEVER raw code, state, token, or cookie!
            options.logger.warn("cloudflare_oauth_callback_rejected", {
              verdict,
              providerError: providerError?.errorCode ?? null,
              hasCode,
              hasState,
              hasBindingCookie,
              cookieDecrypted,
              notExpired,
              stateMatches
            });
            return renderCallbackDiagnostic({
              status: verdict === "reject_provider_error" ? 400 : 403,
              verdict,
              providerError,
              hasCode,
              hasState,
              hasBindingCookie,
              cookieDecrypted,
              notExpired,
              stateMatches,
              acceptHeader,
              clearTxCookie: clearTx
            });
          }

          const tokenRes = await exchangeCloudflareManagementOAuthCode({
            config: validatedOAuthConfig,
            code,
            codeVerifier: txVerifier,
            http: options.cfHttp
          });

          // In Portable Discovery Mode, auto-discover ONLY the accounts & workers.dev subdomains
          // authorized by this user's OAuth token and seal them inside the HttpOnly cookie!
          let discoveredAccounts: DiscoveredCloudflareAccount[] = [];
          if (isDiscoveryMode) {
            const discoveryDeployer = new ZeroCliCloudflareDeployer({
              auth: {
                mode: "self_managed_oauth_pkce",
                clientId: validatedOAuthConfig.clientId,
                accessToken: tokenRes.accessToken
              },
              crypto: options.crypto,
              clock: options.clock,
              cfHttp: options.cfHttp,
              workerHttp: options.workerHttp,
              logger: options.logger
            });
            discoveredAccounts = await discoveryDeployer.discoverAuthorizedAccountsAndSubdomains();
            if (discoveredAccounts.length === 0) {
              throw new XenoError(
                "no_authorized_accounts",
                "No authorized Cloudflare accounts were discovered for this OAuth token.",
                403,
                undefined,
                "discover_accounts"
              );
            }
          }

          // Seal ephemeral OAuth token (+ discovered allowlist in portable mode) in HttpOnly encrypted cookie!
          // ZERO OAuth access_token exposure in HTML DOM!
          const { token: csrfToken, setCookie: csrfCookie } = await issueStatelessCsrf();
          const sealedAuth = await options.crypto.encryptSecret(
            JSON.stringify({
              accessToken: tokenRes.accessToken,
              csrfToken,
              accountId: pinnedTarget?.accountId ?? null,
              ...(isDiscoveryMode ? { discoveredAccounts } : {}),
              exp: options.clock.nowMs() + 5 * 60_000
            }),
            ephemeralKeyHex
          );
          const authCookie = formatCookie(COOKIE_CF_OAUTH_AUTH, sealedAuth, {
            httpOnly: true,
            secure: isSecure,
            sameSite: "Lax",
            path: "/migrate",
            maxAgeSeconds: 300
          });

          const headers = new Headers(mobileHtmlHeaders("same-origin", "'self'"));
          headers.append("Set-Cookie", clearTx);
          headers.append("Set-Cookie", csrfCookie);
          headers.append("Set-Cookie", authCookie);
          return new Response(
            renderMainPage({
              csrfToken,
              oauthAuthorizedCookieBound: true,
              discoveredAccounts,
              oauthNotice: isDiscoveryMode
                ? `Connected to Cloudflare (${discoveredAccounts.length} authorized account(s) found).`
                : options.defaultOwnerMode === "independent"
                  ? "Connected to Cloudflare."
                  : "Cloudflare Management OAuth PKCE S256 succeeded. Token sealed in HttpOnly cookie (zero HTML DOM or server storage)."
            }),
            { status: 200, headers }
          );
        }

        if (path === "/migrate") {
          if (method !== "POST") {
            return new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST" } });
          }
          assertSameOriginPost(request, installerOrigin);
          const rawBody = await readBoundedBodyText(request, MAX_FORM_BODY_BYTES, 10_000);
          const form = new URLSearchParams(rawBody);
          const formCsrf = form.get("csrf_token");
          await verifyStatelessCsrf(request, formCsrf);

          const clearAuthCookie = formatCookie(COOKIE_CF_OAUTH_AUTH, "", {
            httpOnly: true,
            secure: isSecure,
            sameSite: "Lax",
            path: "/migrate",
            maxAgeSeconds: 0
          });

          const authMode =
            form.get("auth_mode") === "self_managed_oauth_pkce"
              ? "self_managed_oauth_pkce"
              : "scoped_api_token";
          const submittedAccountId = (form.get("account_id") ?? "").trim();
          const submittedScriptName = (form.get("script_name") ?? "").trim();
          const submittedOrigin = (form.get("public_origin") ?? "").trim();
          const submittedOwnerMode = (form.get("owner_mode") ?? "").trim();
          const selectedOwnerMode =
            submittedOwnerMode === "independent" || submittedOwnerMode === "zotero"
              ? submittedOwnerMode
              : null;
          const enableAccess = form.get("enable_access") === "1";
          const accessTeam = (form.get("access_team") ?? "").trim();
          const accessEmail = (form.get("access_email") ?? "").trim();

          if (enableAccess && !allowOptionalAccess) {
            throw new XenoError(
              "zero_trust_disabled",
              "Cloudflare Access / Zero Trust provisioning is disabled on this Access-free installer.",
              403
            );
          }

          // Server-side fixed deployment target enforcement (reject ANY attacker-controlled mismatch!)
          let accountId = pinnedTarget ? pinnedTarget.accountId : submittedAccountId;
          const scriptName = pinnedTarget ? pinnedTarget.scriptName : submittedScriptName;
          let targetOrigin = pinnedTarget ? pinnedTarget.targetWorkerOrigin : submittedOrigin;
          let effectivePinnedTarget: PinnedDeploymentTarget | undefined = pinnedTarget ?? undefined;
          if (pinnedTarget) {
            if (
              (submittedAccountId && submittedAccountId.toLowerCase() !== pinnedTarget.accountId) ||
              (submittedScriptName && submittedScriptName !== pinnedTarget.scriptName) ||
              (submittedOrigin && validatePublicOrigin(submittedOrigin) !== pinnedTarget.targetWorkerOrigin)
            ) {
              throw new XenoError(
                "target_mismatch",
                "Submitted account_id, script_name, or public_origin does not match this installer's server-pinned deployment target.",
                403
              );
            }
          }

          let auth: CloudflareDeployerAuth;
          if (authMode === "self_managed_oauth_pkce") {
            if (!validatedOAuthConfig) {
              throw new XenoError("oauth_client_not_registered", "Management OAuth is not configured.", 501);
            }
            const cookies = parseCookies(request.headers.get("cookie"));
            const sealedAuth = cookies[COOKIE_CF_OAUTH_AUTH] ?? "";
            if (!sealedAuth) {
              throw new XenoError(
                "oauth_session_missing",
                "Missing HttpOnly Cloudflare OAuth session cookie. Complete OAuth PKCE Step 1 again.",
                403
              );
            }
            let authPayload: {
              accessToken?: string;
              csrfToken?: string;
              accountId?: string | null;
              discoveredAccounts?: DiscoveredCloudflareAccount[];
              exp?: number;
            };
            try {
              authPayload = JSON.parse(
                await options.crypto.decryptSecret(sealedAuth, ephemeralKeyHex)
              ) as typeof authPayload;
            } catch {
              throw new XenoError("oauth_session_invalid", "Invalid HttpOnly OAuth session cookie.", 403);
            }
            if (
              typeof authPayload.accessToken !== "string" ||
              !authPayload.accessToken ||
              typeof authPayload.csrfToken !== "string" ||
              typeof authPayload.exp !== "number" ||
              options.clock.nowMs() > authPayload.exp ||
              !formCsrf ||
              !options.crypto.timingSafeEqual(authPayload.csrfToken, formCsrf) ||
              (pinnedTarget && authPayload.accountId && authPayload.accountId !== pinnedTarget.accountId)
            ) {
              throw new XenoError(
                "oauth_session_expired_or_mismatch",
                "Cloudflare OAuth session expired or failed CSRF/account binding.",
                403
              );
            }
            if (isDiscoveryMode) {
              const allowlist = Array.isArray(authPayload.discoveredAccounts)
                ? authPayload.discoveredAccounts
                : [];
              const normalizedRequestedAcc = submittedAccountId.toLowerCase();
              const matched = allowlist.find(
                (a) => typeof a?.accountId === "string" && a.accountId.toLowerCase() === normalizedRequestedAcc
              );
              if (!matched) {
                throw new XenoError(
                  "foreign_account_rejected",
                  "Submitted account_id is not in your OAuth-authorized discovered Cloudflare accounts.",
                  403,
                  undefined,
                  "portable_pinning"
                );
              }
              if (!CF_SCRIPT_NAME_RE.test(scriptName)) {
                throw new XenoError(
                  "invalid_script_name",
                  "Invalid Cloudflare Worker script name.",
                  400,
                  undefined,
                  "portable_pinning"
                );
              }
              if (!matched.subdomain || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(matched.subdomain)) {
                throw new XenoError(
                  "workers_subdomain_missing",
                  "Selected Cloudflare account does not have an active workers.dev subdomain.",
                  400,
                  undefined,
                  "portable_pinning"
                );
              }
              const derivedOrigin = `https://${scriptName}.${matched.subdomain}.workers.dev`;
              if (submittedOrigin && validatePublicOrigin(submittedOrigin) !== derivedOrigin) {
                throw new XenoError(
                  "target_subdomain_mismatch",
                  "Submitted public_origin does not match your account's verified workers.dev subdomain.",
                  403,
                  undefined,
                  "portable_pinning"
                );
              }
              const portableOk = verifyPortableDiscoveryPinningProved({
                oauthVerified: true,
                discoveredAllowlistSealedInHttpOnlyCookie: true,
                requestedAccountInSealedAllowlist: true,
                subdomainVerifiedForAccount: true,
                targetOriginMatchesScriptAndSubdomain: true,
                targetWorkerVerifiedInAccount: true,
                targetNotYetEnrolled: true,
                hardcodedPersonalDomainUsed: false,
                tokenExposedInHtmlDom: false,
                preservesStorageAndProviderSecrets: true,
                usesZeroTrustAccess: false
              });
              if (!portableOk) {
                throw new XenoError(
                  "portable_pinning_rejected",
                  "Portable discovery per-instance pinning guard failed.",
                  403,
                  undefined,
                  "portable_pinning"
                );
              }
              accountId = matched.accountId.toLowerCase();
              targetOrigin = derivedOrigin;
              effectivePinnedTarget = {
                accountId,
                scriptName,
                targetWorkerOrigin: derivedOrigin
              };
            }
            auth = {
              mode: "self_managed_oauth_pkce",
              clientId: validatedOAuthConfig.clientId,
              accessToken: authPayload.accessToken
            };
          } else {
            if (!allowApiTokenFallback) {
              throw new XenoError(
                "api_token_fallback_disabled",
                "Scoped API token fallback is disabled on this OAuth-configured personal installer.",
                403
              );
            }
            const cfToken = (form.get("cf_token") ?? "").trim();
            auth = {
              mode: "scoped_api_token",
              apiToken: cfToken
            };
          }

          const deployer = new ZeroCliCloudflareDeployer({
            auth,
            crypto: options.crypto,
            clock: options.clock,
            cfHttp: options.cfHttp,
            workerHttp: options.workerHttp,
            logger: options.logger
          });

          const effectiveInstallerOrigin = options.allowInsecureOriginForLocalTestOnly
            ? "https://installer.xeno-test.example"
            : installerOrigin;

          const result = await deployer.migrateExistingWorkerForMobile({
            installerOrigin: effectiveInstallerOrigin,
            accountId,
            scriptName,
            publicOrigin: targetOrigin,
            ...(effectivePinnedTarget ? { pinnedTarget: effectivePinnedTarget } : {}),
            ...(options.propagationTimeoutMs !== undefined
              ? { propagationTimeoutMs: options.propagationTimeoutMs }
              : {}),
            ...(options.propagationPollIntervalMs !== undefined
              ? { propagationPollIntervalMs: options.propagationPollIntervalMs }
              : {}),
            oauthConfigured: validatedOAuthConfig !== null,
            apiTokenFallbackAllowed: allowApiTokenFallback,
            confirmation: {
              confirmedAccount: form.get("confirm_account") === "1",
              confirmedTarget: form.get("confirm_target") === "1",
              confirmedPermissions: form.get("confirm_permissions") === "1",
              allowWrite: false,
              explicitWriteApproval: false
            },
            ...(enableAccess
              ? {
                  cloudflareAccess: {
                    teamDomain: accessTeam,
                    ownerEmails: accessEmail
                      .split(",")
                      .map((e) => e.trim())
                      .filter(Boolean)
                  }
                }
              : { provisionHandoffToken: true })
          });

          const clearCsrf = formatCookie(COOKIE_INSTALLER_CSRF, "", {
            httpOnly: true,
            secure: isSecure,
            sameSite: "Lax",
            path: "/",
            maxAgeSeconds: 0
          });

          if (result.accessProvisioned) {
            const headers = new Headers(mobileHtmlHeaders("same-origin", "'self'"));
            headers.append("Set-Cookie", clearCsrf);
            headers.append("Set-Cookie", clearAuthCookie);
            const html = mobileLayout(
              "Cloudflare Access Ready — Open Admin",
              `<div class="card">
  <h1>Safe Migration &amp; Cloudflare Access Complete</h1>
  <div class="ok"><strong>Existing secrets &amp; SQLite DO preserved:</strong> <code>XENO_STORAGE_KEY</code> and Zotero consumer secrets were untouched.</div>
  <p><strong>Protected Admin Paths:</strong> ${result.accessProtectedPaths?.map((p) => `<code>${escapeHtml(p)}</code>`).join(", ") ?? "<code>/admin</code>"}</p>
  <p><strong>MCP &amp; OAuth Client Compatibility:</strong> <code>/mcp</code>, <code>/mcp/c/*</code>, <code>/oauth/token</code>, <code>/oauth/register</code>, <code>/.well-known/*</code>, and <code>/health</code> remain unblocked.</p>
  <p><strong>Access Team:</strong> <code>${escapeHtml(result.accessTeamDomain ?? "")}</code></p>
  <p>Tap below in iPhone Safari to sign in through Cloudflare Access and connect Zotero directly:</p>
  <div class="actions">
    <a class="btn primary" href="${escapeHtml(result.nextBrowserUrl)}">Open Access-Protected XENO Admin</a>
  </div>
</div>`
            );
            return new Response(html, { status: 200, headers });
          }

          // Browser-bound HTTPS POST handoff (Access-free default! Secret strictly in hidden POST body!)
          const handoffActionUrl =
            options.allowInsecureOriginForLocalTestOnly && options.handoffActionUrlOverrideForLocalTestOnly
              ? options.handoffActionUrlOverrideForLocalTestOnly
              : result.handoffActionUrl!;
          const handoffOrigin = new URL(handoffActionUrl).origin;
          const headers = new Headers(
            mobileHtmlHeaders("strict-origin-when-cross-origin", `'self' ${handoffOrigin}`)
          );
          headers.append("Set-Cookie", clearCsrf);
          headers.append("Set-Cookie", clearAuthCookie);
          const html =
            selectedOwnerMode === "independent"
              ? mobileLayout(
                  "Create Administrator",
                  `<div class="card">
  <h1>Ready to Create Administrator</h1>
  <p>Your deployment at <code>${escapeHtml(result.workerOrigin)}</code> is verified and ready. Continue to create your administrator account.</p>
  <form method="POST" action="${escapeHtml(handoffActionUrl)}" autocomplete="off">
    <input type="hidden" name="handoff_token" value="${escapeHtml(result.handoffToken!)}" />
    <input type="hidden" name="owner_mode" value="independent" />
    <div class="actions">
      <button type="submit" class="primary">Continue</button>
    </div>
  </form>
</div>`
                )
              : mobileLayout(
                  "Continue Browser-Bound Handoff",
                  `<div class="card">
  <h1>One-Use Handoff Ready (Zero Copy/Paste, No Access Needed)</h1>
  <div class="ok"><strong>Existing configuration &amp; data preserved:</strong> Deployment verified and ready for owner sign-in.</div>
  <p>Tap below to continue directly to <code>${escapeHtml(result.workerOrigin)}</code>:</p>
  <form method="POST" action="${escapeHtml(handoffActionUrl)}" autocomplete="off">
    <input type="hidden" name="handoff_token" value="${escapeHtml(result.handoffToken!)}" />
    ${selectedOwnerMode ? `<input type="hidden" name="owner_mode" value="${escapeHtml(selectedOwnerMode)}" />` : ""}
    <div class="actions">
      <button type="submit" class="primary">Continue</button>
    </div>
  </form>
</div>`
                );
          return new Response(html, { status: 200, headers });
        }

        return new Response(JSON.stringify({ error: "not_found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" }
        });
      } catch (err) {
        const acceptHtml = (request.headers.get("accept") ?? "").toLowerCase().includes("text/html");
        if (err instanceof XenoError) {
          options.logger.warn("https_installer_rejected", {
            code: err.code,
            status: err.httpStatus,
            ...(err.stage ? { stage: err.stage } : {})
          });
          if (acceptHtml) {
            const html = mobileLayout(
              "Setup Could Not Continue",
              `<div class="card">
  <h1>Setup Could Not Continue</h1>
  <div class="err"><strong>Error:</strong> <code>${escapeHtml(err.code)}</code>${
    err.stage ? `<br /><strong>Stage:</strong> <code>${escapeHtml(err.stage)}</code>` : ""
  }</div>
  <p>${escapeHtml(err.message)}</p>
  <p class="muted">Existing deployment settings and data were not modified.</p>
  <div class="actions">
    <a class="btn primary" href="/">Back to Setup</a>
  </div>
</div>`
            );
            return new Response(html, {
              status: err.httpStatus,
              headers: mobileHtmlHeaders("same-origin", "'self'")
            });
          }
          return new Response(
            JSON.stringify({
              error: err.code,
              ...(err.stage ? { stage: err.stage } : {}),
              error_description: err.message
            }),
            {
              status: err.httpStatus,
              headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
            }
          );
        }
        options.logger.error("https_installer_error", {
          name: err instanceof Error ? err.name : "unknown"
        });
        return new Response(
          JSON.stringify({ error: "server_error", error_description: "Internal installer error" }),
          {
            status: 500,
            headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
          }
        );
      }
    }
  };
}
