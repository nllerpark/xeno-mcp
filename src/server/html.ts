/**
 * XENO — Hardened HTML views for owner enrollment, owner re-auth, consent, and revocation.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { PublicConnectionSummary } from "../core/control-plane-store.js";
import type { XenoScope } from "../core/types.js";
import { escapeHtml } from "../core/validation.js";
import { PROVED_FORM_HTML_SECURITY_HEADERS } from "../verified/proved-zero-cli-install.js";
import { CONNECTION_STYLES, XENO_BASE_STYLES } from "./connection-styles.js";
import { connectionActivity, connectionCards } from "./connection-dashboard-ui.js";
import type { ConnectionAppearance } from "./connection-icon-ui.js";
import { lifecyclePanel } from "./connection-lifecycle-ui.js";
import { BRAND_ICON_LINKS } from "./branding.js";

/**
 * Form-hosting HTML responses use `Referrer-Policy: same-origin` (from Lean-proved
 * `PROVED_FORM_HTML_SECURITY_HEADERS`) rather than `no-referrer`: cross-origin Referer
 * leakage stays completely blocked, while compliant browsers (e.g. Firefox/WebKit) send
 * the real `Origin: <publicOrigin>` header instead of `Origin: null` on same-origin
 * `<form method="POST">` submissions so strict CSRF `Origin` checks never need to relax.
 */
export function htmlSecurityHeaders(
  extraFormActionOrigins: readonly string[] = [],
  options?: { allowSelfScript?: boolean }
): Record<string, string> {
  const headers: Record<string, string> = { ...PROVED_FORM_HTML_SECURITY_HEADERS };
  const safeOrigins = extraFormActionOrigins.filter(
    (o) => /^https?:\/\/[A-Za-z0-9.\-:\[\]]+$/.test(o) && !o.includes(";") && !o.includes(" ")
  );
  const allowSelfScript = options?.allowSelfScript === true;
  if (safeOrigins.length > 0 || allowSelfScript) {
    const formAction =
      safeOrigins.length > 0 ? `'self' ${safeOrigins.join(" ")}` : "'self'";
    const scriptDirectives = allowSelfScript ? " script-src 'self'; connect-src 'self';" : "";
    headers["Content-Security-Policy"] =
      `default-src 'none';${scriptDirectives} style-src 'unsafe-inline'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`;
  }
  headers["Content-Security-Policy"] += "; img-src 'self'";
  return headers;
}

function layout(
  title: string,
  bodyHtml: string,
  options?: { includePasskeyUi?: boolean; integration?: "providers" | "form"; workspace?: string }
): string {
  const management = options?.workspace !== undefined || options?.integration !== undefined;
  const content = options?.workspace
    ? `<div class="shell workspace">${options.workspace}<main id="main-content" class="workspace-main" tabindex="-1">${bodyHtml}</main></div>`
    : options?.integration
      ? `<main class="shell" id="main-content" tabindex="-1"><div class="integration${options.integration === "form" ? " integration--form" : ""}">
<nav class="subnav" aria-label="Connections"><a href="/admin#connections">← Connected Services</a></nav>
${bodyHtml}
</div></main>`
      : `<main class="shell shell--form" id="main-content" tabindex="-1"><div class="card">${bodyHtml}</div></main>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<meta name="apple-mobile-web-app-capable" content="yes" />
<title>${escapeHtml(title)} — XENO</title>
${BRAND_ICON_LINKS}
<style>${XENO_BASE_STYLES}${management ? CONNECTION_STYLES : ""}</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to content</a>
<header class="brand-bar"><div class="brand-inner">
<span class="wordmark"><img src="/favicon.svg" width="32" height="32" alt="" />XENO</span>
${management ? '<span class="brand-context">Control plane</span>' : ""}
</div></header>
${content}
${options?.includePasskeyUi ? `<script src="/admin/assets/passkey-ui.js" defer></script>` : ""}
</body>
</html>`;
}

export function renderIntegrationPage(title: string, content: string, variant: "providers" | "form" = "form", includePasskeyUi = false): string {
  return layout(title, content, { integration: variant, includePasskeyUi });
}

export function renderAccessEnrollPage(params: {
  csrfToken: string;
  publicOrigin: string;
  serviceId: string;
  accessEmail: string;
  isZoteroOAuth1: boolean;
}): string {
  const heading = params.isZoteroOAuth1
    ? "Bind Owner via Cloudflare Access & Zotero"
    : `Bind Owner via Cloudflare Access ('${params.serviceId}')`;
  const buttonLabel = params.isZoteroOAuth1
    ? "Sign in with Zotero to Complete Setup"
    : "Bind Owner & Open Dashboard";
  return layout(
    "Cloudflare Access Owner Setup",
    `<h1>${escapeHtml(heading)}</h1>
<div class="badge-access"><strong>Cloudflare Access Verified:</strong> <code>${escapeHtml(params.accessEmail)}</code></div>
<p><strong>Deployment:</strong> <code>${escapeHtml(params.publicOrigin)}</code></p>
<p>Your owner identity was cryptographically verified by Cloudflare Access (RS256 JWKS). No manual bootstrap token or localhost server is needed on iPhone Safari. Tap below to bind your Zotero account and keep your session cookie first-party.</p>
<form method="POST" action="/admin/access-enroll" autocomplete="off">
  <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
  <div class="actions">
    <button type="submit" class="primary">${escapeHtml(buttonLabel)}</button>
  </div>
</form>`
  );
}

export function renderInstallConfirmPage(params: {
  csrfToken: string;
  publicOrigin: string;
  serviceId: string;
  isZoteroOAuth1: boolean;
  isIndependentOwner?: boolean;
}): string {
  const isIndependent = params.isIndependentOwner === true;
  if (isIndependent) {
    return layout(
      "Create Administrator",
      `<h1>Create Administrator</h1>
<p><strong>Deployment:</strong> <code>${escapeHtml(params.publicOrigin)}</code></p>
<p>Confirm below to create the administrator account for this XENO deployment and generate your one-time recovery code.</p>
<form method="POST" action="/admin/install/complete" autocomplete="off">
  <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
  <input type="hidden" name="owner_mode" value="independent" />
  <div class="actions">
    <button type="submit" class="primary">Create Administrator</button>
  </div>
</form>`
    );
  }
  const heading = params.isZoteroOAuth1
    ? "Confirm Owner Binding & Sign in with Zotero"
    : `Confirm Owner Binding for '${params.serviceId}'`;
  const detail = params.isZoteroOAuth1
    ? "Your one-use deployment handoff was verified and consumed. Click below to start Zotero OAuth 1.0a directly in this browser so your callback cookie stays bound to this session."
    : `Your one-use deployment handoff was verified and consumed. Click below to bind owner authority on '${params.publicOrigin}' and open your authenticated dashboard.`;
  const buttonLabel = params.isZoteroOAuth1
    ? "Sign in with Zotero to Bind Owner"
    : "Complete Owner Binding & Open Dashboard";

  return layout(
    "Confirm Owner Binding",
    `<h1>${escapeHtml(heading)}</h1>
<p><strong>Target Deployment:</strong> <code>${escapeHtml(params.publicOrigin)}</code></p>
<p><strong>Service:</strong> <code>${escapeHtml(params.serviceId)}</code> (read-only default; no credentials displayed)</p>
<p>${escapeHtml(detail)}</p>
<form method="POST" action="/admin/install/complete" autocomplete="off">
  <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
  <div class="actions">
    <button type="submit" class="primary">${escapeHtml(buttonLabel)}</button>
  </div>
</form>`
  );
}

export function renderRecoveryCodePage(params: {
  ownerPrincipal: string;
  recoveryCode: string;
  title: string;
  subtitle: string;
}): string {
  return layout(
    params.title,
    `<h1>${escapeHtml(params.title)}</h1>
<p><strong>Administrator:</strong> <code>${escapeHtml(params.ownerPrincipal)}</code></p>
<p>${escapeHtml(params.subtitle)}</p>
<div class="warn">
  <p style="margin-top:0;"><strong>One-Time Recovery Code (Shown Once):</strong></p>
  <p style="margin-bottom:0;"><code id="xeno-recovery-code" style="font-size:1rem;display:inline-block;padding:0.4rem 0.6rem;">${escapeHtml(params.recoveryCode)}</code></p>
</div>
<p>This recovery code can be used once. You can generate a new code anytime from the dashboard, and register a passkey on the next screen.</p>
<div class="actions">
  <a href="/admin" class="btn primary">Continue</a>
</div>`
  );
}

export function renderEnrollPage(csrfToken: string, serviceId = "zotero", isZoteroOAuth1 = true, independent = false): string {
  const subtitle = independent
    ? "Create the owner of this XENO instance using the one-time bootstrap token generated by your setup helper. Keep the token out of URLs. Save the recovery code and register a passkey after enrollment."
    : isZoteroOAuth1
    ? "Bind this single-owner deployment to your Zotero account via OAuth 1.0a. Enter the one-time bootstrap token created by your local setup helper. Never place bootstrap tokens in a URL."
    : `Bind this single-owner deployment for service '${serviceId}' using host-managed secret references. Enter the one-time bootstrap token created by your local setup helper. Never place bootstrap tokens in a URL.`;
  const buttonLabel = independent ? "Create administrator" : isZoteroOAuth1
    ? "Continue to Zotero OAuth 1.0a"
    : "Complete Operator Enrollment";
  return layout(
    "Owner Enrollment",
    `<h1>XENO Owner Enrollment</h1>
<p>${escapeHtml(subtitle)}</p>
<form method="POST" action="/admin/enroll" autocomplete="off">
  <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}" />
  <label for="bootstrap_token">One-time bootstrap token</label>
  <input id="bootstrap_token" name="bootstrap_token" type="password" required minlength="16" placeholder="xeno_boot_..." />
  <div class="actions">
    <button type="submit" class="primary">${escapeHtml(buttonLabel)}</button>
  </div>
</form>`
  );
}

export function renderOwnerLoginPage(
  csrfToken: string,
  returnTo: string | null,
  passkeyCount = 0,
  options?: {
    isIndependentOwner?: boolean;
    recoveryCsrfToken?: string;
    cfOAuthRequired?: boolean;
    cfOAuthVerified?: boolean;
    cfOAuthCsrfToken?: string;
  }
): string {
  const isIndependent = options?.isIndependentOwner === true;
  const passkeySection =
    passkeyCount > 0
      ? `<div class="badge-access"><strong>Optional Passkey Enrolled (${escapeHtml(String(passkeyCount))}):</strong> Sign in directly with your passkey.</div>
<div class="actions">
  <button id="xeno-passkey-login-btn" type="button" class="primary"${returnTo ? ` data-return-to="${escapeHtml(returnTo)}"` : ""}>Sign in with Passkey</button>
</div>
<div id="xeno-passkey-status" role="status" aria-live="polite" style="display:none;"></div>`
      : "";

  if (isIndependent) {
    const recCsrf = options?.recoveryCsrfToken ?? csrfToken;
    const cfRequired = options?.cfOAuthRequired === true;
    const cfVerified = options?.cfOAuthVerified === true;
    const cfCsrf = options?.cfOAuthCsrfToken ?? csrfToken;

    let primaryAuthBlock: string;
    if (cfRequired) {
      const step1 = cfVerified
        ? `<div class="badge-access">Step 1 complete: Cloudflare account verified. Complete Step 2 with your passkey below.</div>`
        : `<p>Step 1: Verify your Cloudflare account, then sign in with your passkey.</p>
<form method="POST" action="/admin/oauth/start" autocomplete="off">
  <input type="hidden" name="csrf_token" value="${escapeHtml(cfCsrf)}" />
  <input type="hidden" name="purpose" value="login" />
  ${returnTo ? `<input type="hidden" name="return_to" value="${escapeHtml(returnTo)}" />` : ""}
  <div class="actions">
    <button type="submit" class="primary">Continue with Cloudflare</button>
  </div>
</form>`;
      const step2 =
        passkeyCount > 0
          ? `<div class="actions">
  <button id="xeno-passkey-login-btn" type="button" class="${cfVerified ? "primary" : "secondary"}"${cfVerified ? "" : " disabled"}${returnTo ? ` data-return-to="${escapeHtml(returnTo)}"` : ""}>Sign in with Passkey</button>
</div>
<div id="xeno-passkey-status" role="status" aria-live="polite" style="display:none;"></div>`
          : `<p>No passkey is registered on this instance yet.</p>`;
      primaryAuthBlock = `${step1}
${step2}
<p style="margin-top:1rem;"><a href="/admin/reset">Lost all passkeys? Reset administrator authentication</a></p>`;
    } else {
      primaryAuthBlock =
        passkeyCount > 0
          ? `<div class="actions">
  <button id="xeno-passkey-login-btn" type="button" class="primary"${returnTo ? ` data-return-to="${escapeHtml(returnTo)}"` : ""}>Sign in with Passkey</button>
</div>
<div id="xeno-passkey-status" role="status" aria-live="polite" style="display:none;"></div>
<p style="margin-top:0.75rem;"><a href="/admin/reset">Lost all passkeys? Reset administrator authentication</a></p>`
          : `<p style="margin-top:0.75rem;"><a href="/admin/reset">Reset administrator authentication</a></p>`;
    }

    return layout(
      "Sign In",
      `<h1>Sign In</h1>
${primaryAuthBlock}
${
  !cfRequired
    ? `<hr />
<h2>Sign in with Recovery Code</h2>
<p>Enter your single-use recovery code to sign in to this XENO deployment.</p>
<form method="POST" action="/admin/recovery/login" autocomplete="off">
  <input type="hidden" name="csrf_token" value="${escapeHtml(recCsrf)}" />
  ${returnTo ? `<input type="hidden" name="return_to" value="${escapeHtml(returnTo)}" />` : ""}
  <label for="recovery_code">Recovery code</label>
  <input id="recovery_code" name="recovery_code" type="password" required minlength="16" placeholder="xeno_rec_..." />
  <div class="actions">
    <button type="submit" class="secondary">Sign In</button>
  </div>
</form>`
    : ""
}`,
      { includePasskeyUi: passkeyCount > 0 }
    );
  }

  return layout(
    "Owner Authentication",
    `<h1>Authenticate as Deployment Owner</h1>
${passkeySection}
<p>Verify ownership with Zotero OAuth 1.0a to approve MCP client requests or manage active grants. Only the originally enrolled Zotero account will be accepted. Zotero OAuth 1.0a always remains available for device/passkey recovery.</p>
<form method="POST" action="/admin/login">
  <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}" />
  ${returnTo ? `<input type="hidden" name="return_to" value="${escapeHtml(returnTo)}" />` : ""}
  <div class="actions">
    <button type="submit" class="primary">Sign in with Zotero</button>
  </div>
</form>`,
    { includePasskeyUi: passkeyCount > 0 }
  );
}

export function renderClientRecovery(kind: "registration" | "login" | "consent", restart?: string | null): string {
  const explanation = kind === "registration"
    ? "XENO could not match this client and callback. Ask your MCP client to register again with its exact callback."
    : kind === "login" ? "Your owner session is missing. Sign in to XENO, then start again from the client."
    : "This approval form is no longer valid. No new access was granted.";
  return layout("Reconnect to XENO", `<h1>Reconnect to XENO</h1><p>${explanation}</p>
${restart ? `<p><a href="${escapeHtml(restart)}">Review a new consent request</a>. Sign in again if prompted and check the permissions before you approve.</p>`
    : kind === "login" ? '<p><a href="/admin/login">Sign in to XENO</a></p>' : ""}
<p>In your MCP client, reconnect using the current endpoint for the same resource. After a domain change, update the endpoint and re-register the client. If the client stopped waiting, start a new request there.</p>
<p><a href="/admin#client-access">Find the endpoint in XENO client access</a></p>`);
}

export function renderConsentPage(params: {
  txId: string;
  csrfToken: string;
  clientName: string;
  clientId: string;
  redirectUri: string;
  resource: string;
  scopes: readonly XenoScope[];
  writeScopes?: readonly XenoScope[];
  scopeDescriptions?: Readonly<Record<string, string>>;
  serviceId?: string;
  ownerPrincipal: string;
}): string {
  const writeSet = new Set<string>(params.writeScopes ?? ["zotero:write"]);
  const requestedWriteScopes = params.scopes.filter((s) => writeSet.has(s));
  const hasWrite = requestedWriteScopes.length > 0;
  const serviceLabel = params.serviceId ?? "zotero";
  const scopeItems = params.scopes
    .map((scope) => {
      const customDesc = params.scopeDescriptions?.[scope];
      const desc =
        customDesc ??
        (writeSet.has(scope)
          ? `Write authority on your bound '${serviceLabel}' service operations`
          : `Read authority on your bound '${serviceLabel}' service operations`);
      return `<li><code>${escapeHtml(scope)}</code> — ${escapeHtml(desc)}</li>`;
    })
    .join("\n");

  return layout(
    "Authorize MCP Client",
    `<h1>Authorize MCP Client</h1>
<p>Signed in as owner <code>${escapeHtml(params.ownerPrincipal)}</code>.</p>
<p><strong>Client:</strong> ${escapeHtml(params.clientName)} (<code>${escapeHtml(params.clientId)}</code>)</p>
<p><strong>Redirect URI:</strong> <code>${escapeHtml(params.redirectUri)}</code></p>
<p><strong>Target MCP Resource:</strong> <code>${escapeHtml(params.resource)}</code></p>
<p><strong>Requested Scopes:</strong></p>
<ul>
${scopeItems}
</ul>
${
  hasWrite
    ? `<div class="warn"><strong>Write access requested:</strong> Approving ${requestedWriteScopes
        .map((s) => `<code>${escapeHtml(s)}</code>`)
        .join(", ")} allows this client to perform mutating operations on your bound '${escapeHtml(serviceLabel)}' service until revoked or expired.</div>`
    : ""
}
<form method="POST" action="/oauth/authorize/decision">
  <input type="hidden" name="tx_id" value="${escapeHtml(params.txId)}" />
  <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
  <div class="actions">
    <button type="submit" name="decision" value="approve" class="primary">Approve</button>
    <button type="submit" name="decision" value="deny" class="secondary">Deny</button>
  </div>
</form>`
  );
}

export interface PublicPasskeySummary {
  readonly credentialId: string;
  readonly label: string;
  readonly coseAlg: number;
  readonly signCount: number;
  readonly createdAtMs: number;
}

export function renderAdminResetPage(params: {
  csrfToken: string;
  oauthCsrfToken?: string;
  cfOAuthRequired: boolean;
  cfOAuthVerified: boolean;
  publicOrigin: string;
}): string {
  const cfStep = params.cfOAuthRequired
    ? params.cfOAuthVerified
      ? `<div class="badge-access">Cloudflare account verified for reset. Complete confirmation below.</div>`
      : `<p>Step 1: Verify your Cloudflare account first.</p>
<form method="POST" action="/admin/oauth/start" autocomplete="off">
  <input type="hidden" name="csrf_token" value="${escapeHtml(params.oauthCsrfToken ?? params.csrfToken)}" />
  <input type="hidden" name="purpose" value="reset" />
  <div class="actions">
    <button type="submit" class="primary">Continue with Cloudflare</button>
  </div>
</form>
<hr />`
    : "";
  const canSubmit = !params.cfOAuthRequired || params.cfOAuthVerified;
  return layout(
    "Reset Administrator Authentication",
    `<h1>Reset Administrator Authentication</h1>
<p><strong>Deployment:</strong> <code>${escapeHtml(params.publicOrigin)}</code></p>
<div class="warn"><strong>What this resets:</strong> Removes all existing administrator passkeys and signs out all administrator sessions. Connected services, MCP configuration, and stored data are preserved. You must register a new passkey before normal administration resumes.</div>
${cfStep}
<form method="POST" action="/admin/reset" autocomplete="off">
  <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
  <label for="reset_token">One-time deployment reset token</label>
  <input id="reset_token" name="reset_token" type="password" required minlength="16" placeholder="Paste your one-time deployment reset token" />
  <label style="display:flex;align-items:flex-start;gap:0.5rem;font-weight:500;">
    <input type="checkbox" name="confirm_reset" value="1" required style="width:20px;height:20px;margin-top:0.15rem;" />
    <span>I confirm I want to revoke all existing administrator passkeys and sessions and register a new passkey.</span>
  </label>
  <div class="actions">
    <button type="submit" class="danger"${canSubmit ? "" : " disabled"}>Reset Administrator Passkeys</button>
  </div>
</form>`
  );
}

export function renderAdminDashboard(params: {
  ownerPrincipal: string;
  libraryId: string;
  revocationGeneration: number;
  canonicalResource: string;
  csrfToken: string;
  controlPlaneCsrfToken?: string;
  connections?: readonly PublicConnectionSummary[];
  connectionAppearance?: ReadonlyMap<string, ConnectionAppearance>;
  canImportConnections?: boolean;
  graphOAuth?: boolean;
  graphDevice?: boolean;
  zoteroOAuth?: boolean;
  passkeys?: readonly PublicPasskeySummary[];
  accessOwnerEmail?: string;
  isIndependentOwner?: boolean;
  hasActiveRecoveryCode?: boolean;
  requirePasskeyEnrollment?: boolean;
  stepUpFresh?: boolean;
  releaseUpdate?: { enabled: boolean; mirror: boolean; mode: "manual" | "local-stage"; currentVersion: string };
}): string {
  const cpCsrf = params.controlPlaneCsrfToken ?? params.csrfToken;
  const conns = params.connections ?? [];
  const passkeys = params.passkeys ?? [];
  const isIndependent = params.isIndependentOwner === true;
  const passkeyRows =
    passkeys.length === 0
      ? isIndependent
        ? `<p>No passkeys registered yet. Register a passkey for faster sign-in on this device.</p>`
        : `<p>No WebAuthn passkeys enrolled yet. Passkeys (Face ID / Touch ID) are optional and additive — Zotero OAuth 1.0a always remains your independent recovery login.</p>`
      : passkeys
          .map(
            (pk) => `<div class="card passkey-card">
  <p><strong>${escapeHtml(pk.label)}</strong> (<code>${escapeHtml(pk.credentialId.slice(0, 16))}&hellip;</code> &middot; alg <code>${escapeHtml(String(pk.coseAlg))}</code> &middot; signCount <code>${escapeHtml(String(pk.signCount))}</code>)</p>
  ${
    isIndependent
      ? `<form method="POST" action="/admin/passkeys/${escapeHtml(pk.credentialId)}/rename" style="margin-bottom:0.5rem;">
    <input type="hidden" name="csrf_token" value="${escapeHtml(cpCsrf)}" />
    <input type="text" name="label" maxlength="64" required value="${escapeHtml(pk.label)}" aria-label="Passkey name" />
    <div class="actions"><button type="submit" class="secondary">Rename Passkey</button></div>
  </form>`
      : ""
  }
  <form method="POST" action="/admin/passkeys/${escapeHtml(pk.credentialId)}/delete">
    <input type="hidden" name="csrf_token" value="${escapeHtml(cpCsrf)}" />
    <button type="submit" class="danger"${isIndependent && passkeys.length <= 1 ? " disabled title=\"Register another passkey before removing your last passkey\"" : ""}>Remove Passkey</button>
  </form>
</div>`
          )
          .join("\n");
  const importSection = params.canImportConnections ? `<div class="imports">${lifecyclePanel(Boolean(params.graphOAuth), Boolean(params.zoteroOAuth), Boolean(params.graphDevice))}<details id="xeno-api-import">
<summary><strong>Import specification</strong></summary>
<p>Paste or upload a trusted OpenAPI 3.0/3.1 or Swagger 2.0 JSON/YAML file (up to 512 KiB). Enter credentials in the separate password field. You can choose an icon after connecting.</p>
<details id="import-template-panel">
<summary>Create from template</summary>
<label for="import-template-dialect">Specification dialect</label><select id="import-template-dialect"></select>
<label for="import-template-auth">Authentication</label><select id="import-template-auth"></select>
<label for="import-template-server">API HTTPS server (including base path)</label><input id="import-template-server" type="url" placeholder="https://api.example.com/v1" autocomplete="off" autocapitalize="none" spellcheck="false" />
<label for="import-template-path">Read-only operation path</label><input id="import-template-path" type="text" placeholder="/records" autocomplete="off" autocapitalize="none" spellcheck="false" />
<p>Enter your actual server and GET path. Customize the generated specification before inspection. OAuth authorization-code templates require a separately configured compiled host. Swagger 2.0 supports no authentication and header API keys.</p>
<div class="actions"><button id="import-template-generate" type="button" class="secondary">Generate specification</button></div>
</details>
<label for="import-file">Specification file</label>
<input id="import-file" type="file" accept=".json,.yaml,.yml,application/json,application/yaml,text/yaml" />
<label for="import-spec">Specification text</label>
<textarea id="import-spec" rows="9" style="width:100%;font-size:16px;" autocomplete="off" spellcheck="false"></textarea>
<div class="actions"><button id="import-inspect" type="button" class="secondary">Inspect specification</button></div>
<p id="import-managed-microsoft" hidden><a href="/admin/connections/providers">Connect Microsoft To Do or OneNote with XENO’s configured app</a></p>
<div id="import-review" hidden>
<p id="import-destination"></p>
<label><input id="import-confirm" type="checkbox" /> I approve this HTTPS destination for the selected operations and credential.</label>
<label for="import-service">Service ID</label><input id="import-service" type="text" maxlength="32" placeholder="example_api" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="import-service-help" />
<p id="import-service-help">2–32 lowercase letters, digits, underscores or hyphens. Start with a letter.</p>
<label for="import-alias">Connection alias</label><input id="import-alias" type="text" maxlength="32" placeholder="example_account" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="import-alias-help" />
<p id="import-alias-help">2–32 lowercase letters, digits or underscores. Start with a letter. Use a single underscore between words.</p>
<label for="import-subject">Provider account identifier</label><input id="import-subject" type="text" maxlength="256" autocomplete="off" autocapitalize="none" spellcheck="false" />
<p>The account identifier is operator supplied. XENO does not verify the provider identity during import.</p>
<label for="import-auth">Authentication scheme</label><select id="import-auth"></select>
<label id="import-credential-label" for="import-credential">Credential (opaque API key or bearer token)</label>
<input id="import-credential" type="password" maxlength="4096" autocomplete="new-password" spellcheck="false" />
<fieldset>
<legend>Operations to expose</legend>
<p>Choose categories or customize individual operations below. Every selected write requires your explicit approval.</p>
<label><input id="import-read-all" type="checkbox" /> Read — select all (<span id="import-read-count">0 of 0</span>)</label>
<label><input id="import-write-all" type="checkbox" /> Write — approve all (<span id="import-write-count">0 of 0</span>)</label>
<label><input id="import-delete-all" type="checkbox" /> Delete — select all (<span id="import-delete-count">0 of 0</span>)</label>
<p id="import-selection-count" role="status" aria-live="polite"></p>
<div id="import-delete-confirmation" class="warn" hidden>
<label><input id="import-delete-confirm" type="checkbox" /> I explicitly approve the selected destructive DELETE operations, which may permanently remove provider data.</label>
</div>
<details id="import-advanced">
<summary>Advanced — individual operations</summary>
<p>Customize the selection and classify any side-effecting GET or HEAD as write. Reclassification clears that operation’s selection.</p>
<div id="import-operations"></div>
</details>
</fieldset>
<div class="actions"><button id="import-register" type="button" class="primary">Register connection</button></div>
</div>
<p id="import-status" role="status" aria-live="polite"></p>
</details></div><script src="/admin/assets/openapi-import.js" defer></script>` : "";

  const connectionSection = `<section class="workspace-section" id="connections" aria-labelledby="service-title" tabindex="-1">
<div class="heading"><div><h2 id="service-title">Connected Services (${conns.length})</h2>
<p class="muted">Manage provider accounts and the scopes available to MCP clients.</p></div>
${params.canImportConnections ? '<div class="actions"><a href="/admin/connections/providers">Connect a provider account</a><a href="/admin/connections/academic">Add Academic Search</a><a href="/admin/connections/provider-settings">Provider settings</a></div>' : ""}</div>
${params.canImportConnections && !conns.some((conn) => conn.authMode === "zenodo_public") ? `<form method="POST" action="/admin/connections/scholarly" class="actions">
  <input type="hidden" name="csrf_token" value="${escapeHtml(cpCsrf)}" />
  <input type="hidden" name="catalog" value="zenodo" />
  <button type="submit" class="secondary">Add Zenodo public records</button>
</form>` : ""}
${connectionCards(conns, cpCsrf, isIndependent, params.connectionAppearance)}
${importSection}
${conns.length === 0 && !isIndependent
    ? `<form method="POST" action="/admin/connections/migrate-legacy" class="actions">
  <input type="hidden" name="csrf_token" value="${escapeHtml(cpCsrf)}" />
  <button type="submit" class="secondary">Migrate Legacy Single-Owner Binding</button>
</form>`
    : ""}
</section>`;

  const updatesSection = isIndependent && params.releaseUpdate ? `<section class="workspace-section" id="updates" aria-labelledby="updates-title" tabindex="-1">
<h2 id="updates-title">Software updates</h2>
<p>Running version <code>${escapeHtml(params.releaseUpdate.currentVersion)}</code>.</p>
${params.releaseUpdate.enabled ? `<p>Check a signed package, review its version and digest, then authorize installation with a passkey.</p>
<label for="xeno-update-file">Signed release package</label><input type="file" id="xeno-update-file" accept=".json,application/json" />
<div class="actions"><button type="button" id="xeno-update-check">Check package</button>${params.releaseUpdate.mirror ? `<button type="button" id="xeno-update-mirror">Check configured mirror</button>` : ""}</div>
<pre id="xeno-update-review" hidden></pre>
<div class="actions"><button type="button" id="xeno-update-install" hidden>${params.releaseUpdate.mode === "local-stage" ? "Authorize and stage update" : "Authorize manual installation package"}</button></div>
<p id="xeno-update-status" role="status" aria-live="polite"></p>` : `<p>Updates require operator-provisioned release trust roots.</p>`}</section>` : "";

  const recoverySection = isIndependent
    ? `<hr />
<h3>Recovery Code</h3>
${
  params.hasActiveRecoveryCode
    ? `<div class="badge-access">An unused recovery code is active. Generating a new code replaces the previous one.</div>`
    : `<div class="warn"><strong>No unused recovery code active:</strong> Generate a new one-time recovery code now for account recovery.</div>`
}
<form method="POST" action="/admin/recovery/rotate">
  <input type="hidden" name="csrf_token" value="${escapeHtml(cpCsrf)}" />
  <div class="actions">
    <button type="submit" class="secondary">Generate New Recovery Code</button>
  </div>
</form>`
    : "";

  if (isIndependent && params.requirePasskeyEnrollment) {
    return layout(
      "Register Replacement Passkey",
      `<h1>Register Replacement Passkey</h1>
<div class="warn"><strong>Action required:</strong> Administrator authentication was reset. Register a new passkey to unlock normal dashboard administration. Connected services and stored data remain intact.</div>
<label for="xeno-passkey-label">Device name (optional)</label>
<input id="xeno-passkey-label" type="text" maxlength="64" placeholder="Phone or Laptop" />
<div class="actions">
  <button id="xeno-passkey-enroll-btn" type="button" class="primary">Register Passkey</button>
</div>
<div id="xeno-passkey-status" role="status" aria-live="polite" style="display:none;"></div>`,
      { includePasskeyUi: true }
    );
  }

  const stepUpBanner =
    isIndependent && passkeys.length > 0 && params.stepUpFresh === false
      ? `<div class="warn"><strong>Passkey verification required for passkey changes:</strong> Verify an existing passkey before registering, renaming, or removing passkeys.
  <div class="actions"><button id="xeno-passkey-stepup-btn" type="button" class="secondary">Verify Passkey</button></div>
</div>`
      : "";
  const workspace = `<nav class="workspace-nav" aria-label="Administration"><ul>
<li><a href="#connections">Connections</a></li><li><a href="#activity">Activity</a></li>
<li><a href="#client-access">XENO client access</a></li>
<li><a href="#deployment">Deployment</a></li><li><a href="#security">Security</a></li>
${updatesSection ? '<li><a href="#updates">Software updates</a></li>' : ""}
</ul></nav>`;
  const passkeyHeading = isIndependent ? "Passkeys" : "Optional passkeys &middot; Face ID / Touch ID";
  return layout(
    isIndependent ? "Administration" : "Owner Dashboard",
    `<header class="page-heading">
<h1>${isIndependent ? "XENO Administration" : "XENO Owner Dashboard"}</h1>
<p>Manage the services and client access for this XENO instance.</p>
</header>
${connectionSection}
${connectionActivity(conns)}
<section class="workspace-section" id="client-access" aria-labelledby="client-access-title" tabindex="-1">
<h2 id="client-access-title">XENO client access</h2>
<p>When your AI app or MCP client asks you to sign in again, start the reconnect in that client. This authorizes the client to use XENO. Provider sign-in is separate.</p>
<ol>
<li>Keep the same resource. For one connection, copy its MCP endpoint from <strong>Details &amp; access</strong>. For unified access, use <code>${escapeHtml(params.canonicalResource)}</code>.</li>
<li>After a domain change, update the endpoint and re-register the client. If it remembers the old registration, remove that saved XENO entry and add it again.</li>
<li>Choose reconnect in the client. Sign in to XENO when prompted. Check the client, resource and scopes on the consent page before approving.</li>
</ol>
<p>If a write was interrupted, check its outcome before retrying. Use <strong>Reconnect</strong> on a service card only when the provider needs attention.</p>
</section>
<section class="workspace-section" id="deployment" aria-labelledby="deployment-title" tabindex="-1">
<h2 id="deployment-title">Deployment</h2>
<dl class="metadata instance">
<dt>${isIndependent ? "Administrator" : "Owner principal"}</dt><dd><code>${escapeHtml(params.ownerPrincipal)}</code></dd>
${isIndependent ? "" : `<dt>Bound library</dt><dd><code>${escapeHtml(params.libraryId)}</code></dd>`}
<dt>Unified MCP endpoint</dt><dd><code>${escapeHtml(params.canonicalResource)}</code></dd>
<dt>${isIndependent ? "Session generation" : "Revocation generation"}</dt><dd><code>${escapeHtml(String(params.revocationGeneration))}</code></dd>
</dl>
</section>
<section class="workspace-section" id="security" aria-labelledby="security-title" tabindex="-1">
<h2 id="security-title">Security</h2>
${params.accessOwnerEmail ? `<div class="badge-access"><strong>Cloudflare Access protection active</strong> <code>${escapeHtml(params.accessOwnerEmail)}</code></div>` : ""}
<h3 class="security-heading">${passkeyHeading} (${passkeys.length})</h3>
${stepUpBanner}
${passkeyRows}
<label for="xeno-passkey-label">Device name (optional)</label>
<input id="xeno-passkey-label" type="text" maxlength="64" placeholder="Phone or laptop" />
<div class="actions">
  <button id="xeno-passkey-enroll-btn" type="button" class="primary">${isIndependent ? "Register Passkey" : "Enroll Passkey (Face ID / Touch ID)"}</button>
</div>
<div id="xeno-passkey-status" role="status" aria-live="polite" style="display:none;"></div>
${recoverySection}
<hr />
<form method="POST" action="/admin/revoke-all">
  <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
  <button type="submit" class="danger">${isIndependent ? "Revoke All Tokens &amp; Sign Out" : "Revoke All MCP Tokens &amp; Sessions"}</button>
</form>
</section>
${updatesSection}`,
    { includePasskeyUi: true, workspace }
  );
}
