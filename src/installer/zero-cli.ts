/**
 * XENO — Zero-CLI Installation & Automatic Ownership Handoff Orchestrator.
 *
 * Security & Honesty Contract:
 *   - Automatically generates internal cryptographic secrets (`XENO_STORAGE_KEY` and one-time
 *     `xeno_ih_...` handoff token + SHA-256 `XENO_INSTALL_HANDOFF_HASH`) — zero manual bootstrap tokens.
 *   - Binds owner automatically via authenticated `POST /admin/install/claim` using the
 *     `X-Xeno-Install-Handoff` header (never in URLs, fragments, or logs).
 *   - Uses a scoped user-provided Cloudflare API token (held strictly in memory for the active
 *     deployment session; never persisted or centrally retained) OR an operator-owned self-managed
 *     Cloudflare OAuth 2.0 PKCE client. Strictly FORBIDS impersonating/reusing Wrangler's first-party
 *     OAuth client.
 *   - Enforces explicit user confirmation of account, target, and permissions via Lean-proved
 *     `verifyZeroCliInstallPlanProved` with read-only default (`allowWrite: false`).
 *   - Safe retries & cleanup: never deletes a pre-existing live Worker on retry; deletes only a
 *     brand-new script created during the failed attempt.
 *   - Portable (zero `node:*` imports; works in Node, local installer server, and Workers/workerd).
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import {
  buildAdminOnlyAccessAppPayload,
  normalizeCloudflareAccessTeamDomain,
  validateAccessPolicyMcpCompatibility
} from "../core/cloudflare-access.js";
import type { CryptoProvider } from "../core/crypto.js";
import type { Clock, HttpFetchResponse, HttpTransport, Logger } from "../core/runtime.js";
import { XenoError } from "../core/types.js";
import { validatePublicOrigin } from "../core/validation.js";
import {
  MAX_INSTALL_HANDOFF_TTL_MS,
  verifyZeroCliInstallPlanProved
} from "../verified/proved-zero-cli-install.js";
import { verifyHttpsMobileInstallerPlanProved } from "../verified/proved-phase16-access.js";
import { verifyNoAccessMobilePlanProved } from "../verified/proved-phase17-passkey.js";
import { verifyPinnedInstallerExecutionProved } from "../verified/proved-phase18-oauth-pinning.js";
import { MAX_DISCOVERED_ACCOUNTS } from "../verified/proved-phase20-independent.js";

export const CLOUDFLARE_API_ORIGIN = "https://api.cloudflare.com";
export const ZOTERO_OAUTH_APPS_URL = "https://www.zotero.org/oauth/apps";

/**
 * Known Wrangler first-party Cloudflare OAuth client identifier(s) that third-party installers
 * MUST NEVER impersonate or pretend are public reusable OAuth clients.
 */
const FORBIDDEN_WRANGLER_CLIENT_IDS = new Set([
  "54d11594-84e4-41aa-b438-e81b8fa78ee7",
  "wrangler",
  "cloudflare-wrangler"
]);

const CF_ACCOUNT_ID_RE = /^[0-9a-f]{32}$/i;
const CF_SCRIPT_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;

export function isForbiddenWranglerOAuthClientId(clientId: string): boolean {
  const normalized = clientId.trim().toLowerCase();
  return FORBIDDEN_WRANGLER_CLIENT_IDS.has(normalized) || normalized.includes("wrangler");
}

export type CloudflareDeployerAuth =
  | {
      readonly mode: "scoped_api_token";
      /** Scoped API token (Workers Scripts:Edit + Account Settings:Read), held in memory only */
      readonly apiToken: string;
    }
  | {
      readonly mode: "self_managed_oauth_pkce";
      /** Operator-registered self-managed Cloudflare OAuth client ID (NEVER Wrangler's) */
      readonly clientId: string;
      /** Access token acquired via PKCE S256 for this active deployment session only */
      readonly accessToken: string;
    };

export interface ZeroCliInstallConfirmation {
  readonly confirmedAccount: boolean;
  readonly confirmedTarget: boolean;
  readonly confirmedPermissions: boolean;
  /** Default false (read-only); must be explicitly true when allowWrite is true */
  readonly allowWrite?: boolean;
  readonly explicitWriteApproval?: boolean;
}

export interface ZeroCliCloudflareDeployPlan {
  readonly accountId: string;
  readonly scriptName: string;
  /** Exact workers.dev subdomain (e.g. "my-subdomain") or custom https:// public origin */
  readonly publicOrigin: string;
  /** Compiled ES module bundle for the Worker (`XenoLedgerDO` + default fetch export) */
  readonly workerModuleCode: string;
  readonly compatibilityDate?: string;
  /** Optional provider secrets to provision (e.g. ZOTERO_CONSUMER_KEY, ZOTERO_CONSUMER_SECRET, API_TOKEN) */
  readonly providerSecrets?: Readonly<Record<string, string>>;
  /** Optional allowlisted browser origins for `/mcp` */
  readonly allowedMcpOrigins?: readonly string[];
  readonly confirmation: ZeroCliInstallConfirmation;
}

export interface CloudflareAccountPreview {
  readonly accountId: string;
  readonly accountName: string;
  readonly workersSubdomain: string | null;
  readonly previewOrigin: string | null;
}

export interface DiscoveredCloudflareAccount {
  readonly accountId: string;
  readonly accountName: string;
  readonly subdomain: string | null;
}

export interface AutoGeneratedInstallSecrets {
  readonly storageKeyHex: string;
  readonly bootstrapToken: string;
  readonly bootstrapTokenHash: string;
  readonly resetToken: string;
  readonly resetTokenHash: string;
  readonly handoffToken: string;
  readonly handoffTokenHash: string;
}

export interface ZeroCliClaimResult {
  readonly claimed: true;
  readonly enrolled: boolean;
  readonly principal?: string;
  readonly service?: string;
  readonly authorizeUrl?: string;
  readonly setCookieHeader: string | null;
}

export interface ZeroCliDeployAndClaimResult {
  readonly workerOrigin: string;
  readonly mcpResource: string;
  readonly zoteroCallbackUrl: string;
  readonly createdFreshScript: boolean;
  readonly permissionsMode: "read-only" | "read+write";
  readonly handoffExpiresAtMs: number;
  readonly claim: ZeroCliClaimResult;
  /** Deliver directly to the operator through an authenticated private channel. */
  readonly resetToken: string;
  readonly bootstrapToken: string;
}

export interface ZeroCliBrowserHandoffPrepared {
  readonly workerOrigin: string;
  readonly mcpResource: string;
  readonly zoteroCallbackUrl: string;
  readonly handoffActionUrl: string;
  /** Held strictly in memory for the local browser POST form; never put in URLs or logs */
  readonly handoffToken: string;
  readonly handoffExpiresAtMs: number;
  readonly preservedExistingSecrets: boolean;
  readonly createdFreshScript: boolean;
}

export interface ZeroCliExistingWorkerRecoveryPlan {
  readonly accountId: string;
  readonly scriptName: string;
  readonly publicOrigin: string;
  readonly confirmation: ZeroCliInstallConfirmation;
}

export interface PinnedDeploymentTarget {
  readonly accountId: string;
  readonly scriptName: string;
  readonly targetWorkerOrigin: string;
}

export interface MobileHttpsAccessMigrationPlan {
  readonly installerOrigin: string;
  readonly accountId: string;
  readonly scriptName: string;
  readonly publicOrigin: string;
  readonly confirmation: ZeroCliInstallConfirmation;
  /**
   * Server-side fixed deployment target (MANDATORY for personal live HTTPS installer):
   * prevents attacker-controlled account/script/origin substitution and enforces live
   * pre-handoff verification of account ownership, Worker existence, and workers.dev subdomain.
   */
  readonly pinnedTarget?: PinnedDeploymentTarget;
  /** Whether OAuth PKCE is configured on the installer (used to enforce API token fallback policy) */
  readonly oauthConfigured?: boolean;
  /** Explicit opt-in flag allowing scoped API token fallback when OAuth PKCE is configured */
  readonly apiTokenFallbackAllowed?: boolean;
  /** Optional Cloudflare Access admin-only provisioning (requires Zero Trust enabled on account) */
  readonly cloudflareAccess?: {
    readonly teamDomain: string;
    readonly ownerEmails: readonly string[];
    readonly appName?: string;
    readonly sessionDuration?: string;
  };
  /** Also provision one-use XENO_INSTALL_HANDOFF_HASH if worker is unenrolled and Access is not requested */
  readonly provisionHandoffToken?: boolean;
  /** Optional bounded timeout (ms) to wait for live Worker secret propagation (defaults to 12000ms) */
  readonly propagationTimeoutMs?: number;
  /** Optional poll interval (ms) during secret propagation wait (defaults to 500ms) */
  readonly propagationPollIntervalMs?: number;
}

export interface MobileHttpsAccessMigrationResult {
  readonly workerOrigin: string;
  readonly mcpResource: string;
  readonly zoteroCallbackUrl: string;
  readonly preservedExistingSecrets: true;
  readonly preservedDoState: true;
  readonly workerAlreadyEnrolled: boolean;
  readonly accessProvisioned: boolean;
  readonly pinnedInstallerOrigin?: string;
  readonly accessAppId?: string;
  readonly accessAud?: string;
  readonly accessTeamDomain?: string;
  readonly accessProtectedPaths?: readonly string[];
  readonly nextBrowserUrl: string;
  readonly handoffActionUrl?: string;
  readonly handoffToken?: string;
  readonly handoffExpiresAtMs?: number;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Automatically generate internal deployment secrets without exposing manual bootstrap tokens:
 *   - 32-byte AES-256-GCM `XENO_STORAGE_KEY`
 *   - high-entropy one-use `xeno_ih_...` ownership handoff token + SHA-256 `XENO_INSTALL_HANDOFF_HASH`
 */
export async function generateAutoInstallSecrets(
  crypto: CryptoProvider
): Promise<AutoGeneratedInstallSecrets> {
  const storageKeyHex = bytesToHex(crypto.randomBytes(32));
  const handoffToken = crypto.randomToken("xeno_ih_", 32);
  const handoffTokenHash = await crypto.sha256Hex(handoffToken);
  const bootstrapToken = crypto.randomToken("xeno_boot_", 32);
  const resetToken = crypto.randomToken("xeno_reset_", 32);
  const [bootstrapTokenHash, resetTokenHash] = await Promise.all([crypto.sha256Hex(bootstrapToken), crypto.sha256Hex(resetToken)]);
  return { storageKeyHex, handoffToken, handoffTokenHash, bootstrapToken, bootstrapTokenHash, resetToken, resetTokenHash };
}

/**
 * Validate a zero-CLI deployment plan via the Lean-proved `verifyZeroCliInstallPlanProved` gate.
 */
export function validateZeroCliInstallPlan(params: {
  target: "cloudflare" | "node";
  confirmation: ZeroCliInstallConfirmation;
  usesWranglerOauthClient: boolean;
  retainsCentralCredentials: boolean;
  hasKvBinding: boolean;
  usesSqliteDo: boolean;
}): void {
  const gate = verifyZeroCliInstallPlanProved({
    confirmedAccount: params.confirmation.confirmedAccount === true,
    confirmedTarget: params.confirmation.confirmedTarget === true,
    confirmedPermissions: params.confirmation.confirmedPermissions === true,
    usesWranglerOauthClient: params.usesWranglerOauthClient,
    retainsCentralCredentials: params.retainsCentralCredentials,
    isCloudflareTarget: params.target === "cloudflare",
    hasKvBinding: params.hasKvBinding,
    usesSqliteDo: params.usesSqliteDo,
    allowWrite: params.confirmation.allowWrite === true,
    explicitWriteApproval: params.confirmation.explicitWriteApproval === true
  });
  if (!gate.accept) {
    throw new XenoError(
      gate.reason,
      `Zero-CLI installation plan rejected by proved policy (${gate.reason})`,
      400
    );
  }
}

/**
 * Construct the official Cloudflare Workers multipart `metadata` payload with
 * SQLite-backed `XenoLedgerDO` migration and strictly zero KV namespaces.
 */
export function buildZeroCliWorkerMetadata(params: {
  publicOrigin: string;
  compatibilityDate?: string;
  allowedMcpOrigins?: readonly string[];
  includeSqliteMigration: boolean;
}): Record<string, unknown> {
  const validOrigin = validatePublicOrigin(params.publicOrigin);
  const bindings: Array<Record<string, unknown>> = [
    {
      name: "XENO_LEDGER",
      type: "durable_object_namespace",
      class_name: "XenoLedgerDO"
    },
    {
      name: "XENO_PUBLIC_ORIGIN",
      type: "plain_text",
      text: validOrigin
    }
  ];
  if (params.allowedMcpOrigins && params.allowedMcpOrigins.length > 0) {
    bindings.push({
      name: "XENO_ALLOWED_MCP_ORIGINS",
      type: "plain_text",
      text: params.allowedMcpOrigins.map((o) => validatePublicOrigin(o)).join(",")
    });
  }
  return {
    main_module: "worker.mjs",
    compatibility_date: params.compatibilityDate ?? "2026-01-15",
    compatibility_flags: ["nodejs_compat"],
    bindings,
    ...(params.includeSqliteMigration
      ? {
          migrations: {
            new_tag: "v1",
            steps: [{ new_sqlite_classes: ["XenoLedgerDO"] }]
          }
        }
      : {})
  };
}

function buildMultipartWorkerUpload(
  metadata: Record<string, unknown>,
  workerModuleCode: string,
  boundaryHex: string
): { contentType: string; body: string } {
  const boundary = `xeno_cf_${boundaryHex}`;
  const body =
    `--${boundary}\r\n` +
    `Content-Disposition: form-data; name="metadata"\r\n` +
    `Content-Type: application/json\r\n\r\n` +
    `${JSON.stringify(metadata)}\r\n` +
    `--${boundary}\r\n` +
    `Content-Disposition: form-data; name="worker.mjs"; filename="worker.mjs"\r\n` +
    `Content-Type: application/javascript+module\r\n\r\n` +
    `${workerModuleCode}\r\n` +
    `--${boundary}--\r\n`;
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body
  };
}

/**
 * Zero-CLI Cloudflare Workers + SQLite Durable Object deployer with automatic
 * one-use ownership handoff (`POST /admin/install/claim`) and safe partial-failure cleanup.
 */
export class ZeroCliCloudflareDeployer {
  private readonly auth: CloudflareDeployerAuth;
  private readonly cfHttp: HttpTransport;
  private readonly workerHttp: HttpTransport;
  private readonly crypto: CryptoProvider;
  private readonly clock: Clock;
  private readonly logger: Logger;

  constructor(params: {
    auth: CloudflareDeployerAuth;
    cfHttp: HttpTransport;
    workerHttp: HttpTransport;
    crypto: CryptoProvider;
    clock: Clock;
    logger: Logger;
  }) {
    if (params.auth.mode === "self_managed_oauth_pkce") {
      if (isForbiddenWranglerOAuthClientId(params.auth.clientId)) {
        throw new XenoError(
          "wrangler_oauth_client_forbidden",
          "Impersonating or reusing Wrangler's first-party OAuth client is strictly forbidden; register a self-managed Cloudflare OAuth client or use a scoped API token",
          400
        );
      }
      if (!params.auth.accessToken || /[\x00-\x1f\x7f\s]/.test(params.auth.accessToken)) {
        throw new XenoError("invalid_cloudflare_token", "Invalid Cloudflare OAuth access token", 400);
      }
    } else {
      if (!params.auth.apiToken || /[\x00-\x1f\x7f\s]/.test(params.auth.apiToken)) {
        throw new XenoError("invalid_cloudflare_token", "Invalid scoped Cloudflare API token", 400);
      }
    }
    this.auth = params.auth;
    this.cfHttp = params.cfHttp;
    this.workerHttp = params.workerHttp;
    this.crypto = params.crypto;
    this.clock = params.clock;
    this.logger = params.logger;
  }

  private bearerHeader(): string {
    return this.auth.mode === "scoped_api_token"
      ? `Bearer ${this.auth.apiToken}`
      : `Bearer ${this.auth.accessToken}`;
  }

  /**
   * Verify scoped token & enumerate candidate Cloudflare accounts + workers.dev subdomains
   * so the browser UI can present explicit account/target confirmation before any write.
   */
  async inspectTargetAccounts(defaultScriptName = "xeno-mcp"): Promise<CloudflareAccountPreview[]> {
    if (!CF_SCRIPT_NAME_RE.test(defaultScriptName)) {
      throw new XenoError("invalid_script_name", "Invalid Cloudflare Worker script name", 400);
    }

    if (this.auth.mode === "scoped_api_token") {
      const verifyRes = await this.cfHttp.send({
        url: `${CLOUDFLARE_API_ORIGIN}/client/v4/user/tokens/verify`,
        method: "GET",
        headers: { Authorization: this.bearerHeader(), Accept: "application/json" }
      });
      if (verifyRes.status !== 200) {
        throw new XenoError(
          "cloudflare_token_invalid",
          `Scoped Cloudflare API token verification failed (HTTP ${verifyRes.status})`,
          401
        );
      }
      const verifyJson = JSON.parse(verifyRes.bodyText) as {
        success?: boolean;
        result?: { status?: string };
      };
      if (!verifyJson.success || verifyJson.result?.status !== "active") {
        throw new XenoError("cloudflare_token_inactive", "Cloudflare API token is not active", 401);
      }
    }

    const acctRes = await this.cfHttp.send({
      url: `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts`,
      method: "GET",
      headers: { Authorization: this.bearerHeader(), Accept: "application/json" }
    });
    if (acctRes.status !== 200) {
      throw new XenoError(
        "cloudflare_accounts_failed",
        `Failed to list Cloudflare accounts (HTTP ${acctRes.status})`,
        502
      );
    }
    const acctJson = JSON.parse(acctRes.bodyText) as {
      success?: boolean;
      result?: Array<{ id?: string; name?: string }>;
    };
    const accounts = Array.isArray(acctJson.result) ? acctJson.result : [];
    const previews: CloudflareAccountPreview[] = [];

    for (const acct of accounts) {
      if (!acct.id || !CF_ACCOUNT_ID_RE.test(acct.id)) continue;
      let workersSubdomain: string | null = null;
      const subRes = await this.cfHttp.send({
        url: `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${acct.id}/workers/subdomain`,
        method: "GET",
        headers: { Authorization: this.bearerHeader(), Accept: "application/json" }
      });
      if (subRes.status === 200) {
        try {
          const subJson = JSON.parse(subRes.bodyText) as {
            success?: boolean;
            result?: { subdomain?: string };
          };
          if (subJson.success && typeof subJson.result?.subdomain === "string") {
            workersSubdomain = subJson.result.subdomain;
          }
        } catch {
          workersSubdomain = null;
        }
      }
      previews.push({
        accountId: acct.id,
        accountName: typeof acct.name === "string" ? acct.name : acct.id,
        workersSubdomain,
        previewOrigin: workersSubdomain ? `https://${defaultScriptName}.${workersSubdomain}.workers.dev` : null
      });
    }
    return previews;
  }

  /**
   * Bounded portable discovery for OAuth-authorized Cloudflare accounts & `workers.dev` subdomains.
   * Uses `account-settings.read` (`GET /client/v4/accounts`) and `workers-scripts.edit`
   * (`GET /client/v4/accounts/{id}/workers/subdomain`), capped at `MAX_DISCOVERED_ACCOUNTS` (5)
   * so portable deployments never hardcode any personal domain or account ID.
   */
  async discoverAuthorizedAccountsAndSubdomains(
    maxAccounts = MAX_DISCOVERED_ACCOUNTS
  ): Promise<DiscoveredCloudflareAccount[]> {
    const cap = Math.max(1, Math.min(MAX_DISCOVERED_ACCOUNTS, Math.floor(maxAccounts)));
    const acctRes = await this.cfHttp.send({
      url: `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts`,
      method: "GET",
      headers: { Authorization: this.bearerHeader(), Accept: "application/json" }
    });
    if (acctRes.status < 200 || acctRes.status >= 300) {
      throw new XenoError(
        "cloudflare_accounts_discovery_failed",
        `Failed to discover authorized Cloudflare accounts (HTTP ${acctRes.status})`,
        502,
        undefined,
        "discover_accounts"
      );
    }
    let parsed: { success?: boolean; result?: Array<{ id?: string; name?: string }> };
    try {
      parsed = JSON.parse(acctRes.bodyText) as typeof parsed;
    } catch {
      throw new XenoError(
        "cloudflare_accounts_discovery_invalid",
        "Malformed JSON from Cloudflare accounts discovery endpoint",
        502,
        undefined,
        "discover_accounts"
      );
    }
    if (parsed.success === false || !Array.isArray(parsed.result)) {
      throw new XenoError(
        "cloudflare_accounts_discovery_failed",
        "Cloudflare accounts discovery returned unsuccessful response",
        502,
        undefined,
        "discover_accounts"
      );
    }
    const discovered: DiscoveredCloudflareAccount[] = [];
    for (const acct of parsed.result) {
      if (discovered.length >= cap) break;
      const rawId = typeof acct?.id === "string" ? acct.id.trim().toLowerCase() : "";
      if (!CF_ACCOUNT_ID_RE.test(rawId)) continue;
      const accountName =
        typeof acct?.name === "string" && acct.name.trim().length > 0
          ? acct.name.trim().slice(0, 96)
          : rawId;
      let subdomain: string | null = null;
      const subRes = await this.cfHttp.send({
        url: `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${rawId}/workers/subdomain`,
        method: "GET",
        headers: { Authorization: this.bearerHeader(), Accept: "application/json" }
      });
      if (subRes.status >= 200 && subRes.status < 300) {
        try {
          const subJson = JSON.parse(subRes.bodyText) as {
            success?: boolean;
            result?: { subdomain?: string };
          };
          const cand = subJson.result?.subdomain?.trim().toLowerCase() ?? "";
          if (subJson.success !== false && /^[a-z0-9][a-z0-9-]{0,62}$/.test(cand)) {
            subdomain = cand;
          }
        } catch {
          subdomain = null;
        }
      }
      discovered.push({ accountId: rawId, accountName, subdomain });
    }
    return discovered;
  }

  /**
   * Deploy user-owned Worker + SQLite Durable Object (`XenoLedgerDO`, zero KV), provision
   * auto-generated internal secrets (`XENO_STORAGE_KEY`, `XENO_INSTALL_HANDOFF_HASH`),
   * clean up safely on partial failure (ONLY if this call created a fresh script),
   * and immediately bind ownership via one-use `POST /admin/install/claim`.
   */
  async deployAndClaim(plan: ZeroCliCloudflareDeployPlan): Promise<ZeroCliDeployAndClaimResult> {
    validateZeroCliInstallPlan({
      target: "cloudflare",
      confirmation: plan.confirmation,
      usesWranglerOauthClient:
        this.auth.mode === "self_managed_oauth_pkce" &&
        isForbiddenWranglerOAuthClientId(this.auth.clientId),
      retainsCentralCredentials: false,
      hasKvBinding: false,
      usesSqliteDo: true
    });

    if (!CF_ACCOUNT_ID_RE.test(plan.accountId)) {
      throw new XenoError("invalid_account_id", "Cloudflare accountId must be a 32-char hex ID", 400);
    }
    if (!CF_SCRIPT_NAME_RE.test(plan.scriptName)) {
      throw new XenoError("invalid_script_name", "Cloudflare Worker scriptName is invalid", 400);
    }
    const validOrigin = validatePublicOrigin(plan.publicOrigin);
    if (!validOrigin.startsWith("https://")) {
      throw new XenoError("https_origin_required", "Cloudflare Worker publicOrigin must use https://", 400);
    }
    if (!plan.workerModuleCode || plan.workerModuleCode.trim().length === 0) {
      throw new XenoError("missing_worker_bundle", "Worker ES module bundle is required", 400);
    }

    // Validate optional provider secret names before making any network calls
    const providerSecrets = plan.providerSecrets ?? {};
    for (const [k, v] of Object.entries(providerSecrets)) {
      if (!SECRET_NAME_RE.test(k) || typeof v !== "string" || v.length === 0) {
        throw new XenoError("invalid_provider_secret", `Invalid provider secret '${k}'`, 400);
      }
      if (["XENO_STORAGE_KEY", "XENO_INSTALL_HANDOFF_HASH", "XENO_BOOTSTRAP_TOKEN_HASH", "XENO_ADMIN_RESET_TOKEN_HASH"].includes(k)) {
        throw new XenoError(
          "reserved_internal_secret",
          `Internal secret '${k}' is generated automatically by the zero-CLI installer`,
          400
        );
      }
    }

    const scriptBaseUrl = `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${plan.accountId}/workers/scripts/${plan.scriptName}`;

    // Safe retry detection: check whether script already exists so cleanup NEVER deletes a live Worker
    const existsRes = await this.cfHttp.send({
      url: scriptBaseUrl,
      method: "GET",
      headers: { Authorization: this.bearerHeader(), Accept: "application/json" }
    });
    const existedBefore = existsRes.status === 200;
    if (existedBefore) throw new XenoError("worker_exists", "Existing Worker must use the non-destructive recovery or upgrade path", 409);
    if (existsRes.status !== 404) throw new XenoError("worker_existence_unverified", "Cannot confirm that the chosen Worker name is unused", 502);
    let createdFreshScript = false;

    const generated = await generateAutoInstallSecrets(this.crypto);
    const nowMs = this.clock.nowMs();
    const handoffExpiresAtMs = nowMs + MAX_INSTALL_HANDOFF_TTL_MS;

    try {
      const metadata = buildZeroCliWorkerMetadata({
        publicOrigin: validOrigin,
        compatibilityDate: plan.compatibilityDate,
        allowedMcpOrigins: plan.allowedMcpOrigins,
        includeSqliteMigration: !existedBefore
      });
      const boundaryHex = bytesToHex(this.crypto.randomBytes(12));
      const mp = buildMultipartWorkerUpload(metadata, plan.workerModuleCode, boundaryHex);

      const uploadRes = await this.cfHttp.send({
        url: scriptBaseUrl,
        method: "PUT",
        headers: {
          Authorization: this.bearerHeader(),
          "Content-Type": mp.contentType,
          Accept: "application/json"
        },
        body: mp.body
      });
      if (uploadRes.status < 200 || uploadRes.status >= 300) {
        throw new XenoError(
          "cloudflare_worker_upload_failed",
          `Cloudflare Worker script upload failed (HTTP ${uploadRes.status})`,
          502
        );
      }
      if (!existedBefore) {
        createdFreshScript = true;
      }

      // Provision auto-generated internal secrets + optional provider secrets via Cloudflare Secrets API
      const secretsToProvision: Array<[string, string]> = [
        ["XENO_STORAGE_KEY", generated.storageKeyHex],
        ["XENO_INSTALL_HANDOFF_HASH", generated.handoffTokenHash],
        ["XENO_BOOTSTRAP_TOKEN_HASH", generated.bootstrapTokenHash],
        ["XENO_ADMIN_RESET_TOKEN_HASH", generated.resetTokenHash],
        ...Object.entries(providerSecrets)
      ];
      for (const [name, text] of secretsToProvision) {
        const secRes = await this.cfHttp.send({
          url: `${scriptBaseUrl}/secrets`,
          method: "PUT",
          headers: {
            Authorization: this.bearerHeader(),
            "Content-Type": "application/json",
            Accept: "application/json"
          },
          body: JSON.stringify({ name, text, type: "secret_text" })
        });
        if (secRes.status < 200 || secRes.status >= 300) {
          throw new XenoError(
            "cloudflare_secret_provision_failed",
            `Failed to provision Worker secret '${name}' (HTTP ${secRes.status})`,
            502
          );
        }
      }

      // Enable workers.dev route
      const subRes = await this.cfHttp.send({
        url: `${scriptBaseUrl}/subdomain`,
        method: "POST",
        headers: {
          Authorization: this.bearerHeader(),
          "Content-Type": "application/json",
          Accept: "application/json"
        },
        body: JSON.stringify({ enabled: true })
      });
      if (subRes.status < 200 || subRes.status >= 300) {
        throw new XenoError(
          "cloudflare_subdomain_enable_failed",
          `Failed to enable workers.dev subdomain (HTTP ${subRes.status})`,
          502
        );
      }

      // Immediately execute one-use authenticated ownership handoff (NEVER in URLs or logs!)
      const claimRes = await this.workerHttp.send({
        url: `${validOrigin}/admin/install/claim`,
        method: "POST",
        headers: {
          Origin: validOrigin,
          Accept: "application/json",
          "X-Xeno-Install-Handoff": generated.handoffToken
        }
      });
      if (claimRes.status < 200 || claimRes.status >= 300) {
        throw new XenoError(
          "install_handoff_claim_failed",
          `Automatic ownership handoff claim failed (HTTP ${claimRes.status})`,
          claimRes.status === 409 ? 409 : 502
        );
      }
      const claimJson = JSON.parse(claimRes.bodyText) as {
        claimed?: boolean;
        enrolled?: boolean;
        principal?: string;
        service?: string;
        authorize_url?: string;
      };
      if (!claimJson.claimed) {
        throw new XenoError("install_handoff_claim_failed", "Unexpected install claim response", 502);
      }

      this.logger.info("zero_cli_cloudflare_deploy_and_claim_complete", {
        accountId: plan.accountId,
        scriptName: plan.scriptName,
        workerOrigin: validOrigin,
        createdFreshScript,
        enrolled: Boolean(claimJson.enrolled),
        permissionsMode: plan.confirmation.allowWrite ? "read+write" : "read-only"
      });

      return {
        workerOrigin: validOrigin,
        mcpResource: `${validOrigin}/mcp`,
        zoteroCallbackUrl: `${validOrigin}/admin/zotero/callback`,
        createdFreshScript,
        permissionsMode: plan.confirmation.allowWrite ? "read+write" : "read-only",
        handoffExpiresAtMs,
        resetToken: generated.resetToken,
        bootstrapToken: generated.bootstrapToken,
        claim: {
          claimed: true,
          enrolled: Boolean(claimJson.enrolled),
          ...(claimJson.principal ? { principal: claimJson.principal } : {}),
          ...(claimJson.service ? { service: claimJson.service } : {}),
          ...(claimJson.authorize_url ? { authorizeUrl: claimJson.authorize_url } : {}),
          setCookieHeader: claimRes.headers.get("set-cookie")
        }
      };
    } catch (err) {
      // Safe rollback cleanup: ONLY delete a freshly created script on partial failure;
      // NEVER delete a pre-existing live Worker!
      if (createdFreshScript) {
        this.logger.warn("zero_cli_partial_failure_cleanup", {
          accountId: plan.accountId,
          scriptName: plan.scriptName
        });
        await this.cfHttp
          .send({
            url: scriptBaseUrl,
            method: "DELETE",
            headers: { Authorization: this.bearerHeader(), Accept: "application/json" }
          })
          .catch(() => {});
      }
      throw err;
    }
  }

  /**
   * Non-destructive recovery for an ALREADY-DEPLOYED Cloudflare Worker whose owner is not yet enrolled:
   *   1. Verifies `GET ${workerOrigin}/health` reports `enrolled === false` (refuses to touch enrolled Workers).
   *   2. Generates ONLY a fresh one-use `xeno_ih_...` handoff token + SHA-256 `XENO_INSTALL_HANDOFF_HASH`.
   *   3. Calls ONLY `PUT .../secrets` for `XENO_INSTALL_HANDOFF_HASH` — NEVER redeploys the script,
   *      NEVER overwrites `XENO_STORAGE_KEY`, `ZOTERO_CONSUMER_KEY`, or `ZOTERO_CONSUMER_SECRET`.
   *   4. Returns the in-memory handoff token + `${workerOrigin}/admin/install/browser-handoff` POST target
   *      for the user's real browser so all OAuth 1.0a cookies stay bound to the browser cookie jar!
   */
  async recoverExistingWorkerHandoff(
    plan: ZeroCliExistingWorkerRecoveryPlan
  ): Promise<ZeroCliBrowserHandoffPrepared> {
    validateZeroCliInstallPlan({
      target: "cloudflare",
      confirmation: plan.confirmation,
      usesWranglerOauthClient:
        this.auth.mode === "self_managed_oauth_pkce" &&
        isForbiddenWranglerOAuthClientId(this.auth.clientId),
      retainsCentralCredentials: false,
      hasKvBinding: false,
      usesSqliteDo: true
    });

    if (!CF_ACCOUNT_ID_RE.test(plan.accountId)) {
      throw new XenoError("invalid_account_id", "Cloudflare accountId must be a 32-char hex ID", 400);
    }
    if (!CF_SCRIPT_NAME_RE.test(plan.scriptName)) {
      throw new XenoError("invalid_script_name", "Cloudflare Worker scriptName is invalid", 400);
    }
    const validOrigin = validatePublicOrigin(plan.publicOrigin);
    if (!validOrigin.startsWith("https://")) {
      throw new XenoError("https_origin_required", "Cloudflare Worker publicOrigin must use https://", 400);
    }

    // 1. Inspect /health first — refuse if owner is already bound!
    const healthRes = await this.workerHttp.send({
      url: `${validOrigin}/health`,
      method: "GET",
      headers: { Accept: "application/json" }
    });
    if (healthRes.status !== 200) {
      throw new XenoError(
        "worker_health_check_failed",
        `Existing Worker health check failed (HTTP ${healthRes.status})`,
        502
      );
    }
    const healthJson = JSON.parse(healthRes.bodyText) as { enrolled?: boolean };
    if (healthJson.enrolled === true) {
      throw new XenoError(
        "already_enrolled",
        "Existing Worker already has a bound owner; recovery handoff is forbidden",
        409
      );
    }

    // 2. Provision ONLY XENO_INSTALL_HANDOFF_HASH (preserves XENO_STORAGE_KEY & Zotero secrets!)
    const handoffToken = this.crypto.randomToken("xeno_ih_", 32);
    const handoffTokenHash = await this.crypto.sha256Hex(handoffToken);
    const nowMs = this.clock.nowMs();
    const handoffExpiresAtMs = nowMs + MAX_INSTALL_HANDOFF_TTL_MS;

    const secretUrl = `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${plan.accountId}/workers/scripts/${plan.scriptName}/secrets`;
    const secRes = await this.cfHttp.send({
      url: secretUrl,
      method: "PUT",
      headers: {
        Authorization: this.bearerHeader(),
        "Content-Type": "application/json",
        Accept: "application/json"
      },
      body: JSON.stringify({
        name: "XENO_INSTALL_HANDOFF_HASH",
        text: handoffTokenHash,
        type: "secret_text"
      })
    });
    if (secRes.status < 200 || secRes.status >= 300) {
      throw new XenoError(
        "cloudflare_secret_provision_failed",
        `Failed to update XENO_INSTALL_HANDOFF_HASH (HTTP ${secRes.status})`,
        502
      );
    }

    this.logger.info("zero_cli_existing_worker_handoff_provisioned", {
      accountId: plan.accountId,
      scriptName: plan.scriptName,
      workerOrigin: validOrigin,
      preservedExistingSecrets: true
    });

    return {
      workerOrigin: validOrigin,
      mcpResource: `${validOrigin}/mcp`,
      zoteroCallbackUrl: `${validOrigin}/admin/zotero/callback`,
      handoffActionUrl: `${validOrigin}/admin/install/browser-handoff`,
      handoffToken,
      handoffExpiresAtMs,
      preservedExistingSecrets: true,
      createdFreshScript: false
    };
  }

  /**
   * Phase 16 iPhone Safari HTTPS Existing-Worker Safe Migration & Optional Cloudflare Access Setup:
   *   - Strictly enforces Lean-proved `verifyHttpsMobileInstallerPlanProved` (non-localhost https://
   *     installer & target origins, explicit confirmation, zero Wrangler reuse, zero central retention,
   *     read-only default, and preservation of `XENO_STORAGE_KEY`, Zotero/provider secrets, and DO state).
   *   - NEVER overwrites `XENO_STORAGE_KEY`, `ZOTERO_CONSUMER_KEY`, `ZOTERO_CONSUMER_SECRET`, or script code.
   *   - When `cloudflareAccess` is provided:
   *       1. Builds and verifies an admin-only Access Self-Hosted App (`/admin` + `/admin/*` only;
   *          `/mcp`, `/mcp/c/*`, `/oauth/token`, `/oauth/register`, `/oauth/revoke`, `/.well-known/*`,
   *          and `/health` remain strictly unblocked).
   *       2. Calls `POST /accounts/{accountId}/access/apps`, captures the returned `aud` tag.
   *       3. Sets ONLY `XENO_CF_ACCESS_TEAM_DOMAIN`, `XENO_CF_ACCESS_AUD`, and
   *          `XENO_CF_ACCESS_ALLOWED_EMAILS` on the existing Worker (preserving all other secrets!).
   *   - When `provisionHandoffToken` is true (and Worker is unenrolled), sets ONLY
   *     `XENO_INSTALL_HANDOFF_HASH` and returns the memory-only token for HTTPS browser POST handoff.
   */
  async migrateExistingWorkerForMobile(
    plan: MobileHttpsAccessMigrationPlan
  ): Promise<MobileHttpsAccessMigrationResult> {
    const installerOrigin = validatePublicOrigin(plan.installerOrigin);
    const installerUrl = new URL(installerOrigin);
    const installerIsLocal =
      installerUrl.hostname === "localhost" ||
      installerUrl.hostname === "127.0.0.1" ||
      installerUrl.hostname === "[::1]";

    const workerOrigin = validatePublicOrigin(plan.publicOrigin);
    const usesWrangler =
      this.auth.mode === "self_managed_oauth_pkce" &&
      isForbiddenWranglerOAuthClientId(this.auth.clientId);

    let accessPayload: ReturnType<typeof buildAdminOnlyAccessAppPayload> | null = null;
    let normalizedTeamDomain = "";
    let accessConfigValid = true;
    if (plan.cloudflareAccess) {
      try {
        normalizedTeamDomain = normalizeCloudflareAccessTeamDomain(plan.cloudflareAccess.teamDomain);
        accessPayload = buildAdminOnlyAccessAppPayload({
          workerOrigin,
          ownerEmails: plan.cloudflareAccess.ownerEmails,
          appName: plan.cloudflareAccess.appName,
          sessionDuration: plan.cloudflareAccess.sessionDuration
        });
        const compat = validateAccessPolicyMcpCompatibility({
          workerOrigin,
          protectedDestinations: accessPayload.destinations.map((d) => d.uri),
          hasOwnerEmailAllowRule: accessPayload.policies.length > 0
        });
        accessConfigValid = compat.valid;
      } catch {
        accessConfigValid = false;
      }
    }

    const planOk = verifyHttpsMobileInstallerPlanProved({
      installerOriginIsHttps: installerOrigin.startsWith("https://"),
      installerOriginIsLocalhost: installerIsLocal,
      targetWorkerOriginIsHttps: workerOrigin.startsWith("https://"),
      confirmedAccount: plan.confirmation.confirmedAccount === true,
      confirmedTarget: plan.confirmation.confirmedTarget === true,
      confirmedPermissions: plan.confirmation.confirmedPermissions === true,
      usesWranglerOauthClient: usesWrangler,
      embedsClientSecret: false,
      retainsCentralCredentials: false,
      hasKvBinding: false,
      usesSqliteDo: true,
      allowWrite: plan.confirmation.allowWrite === true,
      explicitWriteApproval: plan.confirmation.explicitWriteApproval === true,
      isExistingWorkerMigration: true,
      preservesStorageKey: true,
      preservesProviderSecrets: true,
      preservesDoState: true,
      secretInUrl: false,
      accessRequested: Boolean(plan.cloudflareAccess),
      accessConfigValid
    });

    const noAccessPlanOk = plan.cloudflareAccess
      ? true
      : verifyNoAccessMobilePlanProved({
          installerOriginIsHttps: installerOrigin.startsWith("https://"),
          installerOriginIsLocalhost: installerIsLocal,
          targetWorkerOriginIsHttps: workerOrigin.startsWith("https://"),
          confirmedAccount: plan.confirmation.confirmedAccount === true,
          confirmedTarget: plan.confirmation.confirmedTarget === true,
          confirmedPermissions: plan.confirmation.confirmedPermissions === true,
          usesWranglerOauthClient: usesWrangler,
          embedsClientSecret: false,
          retainsCentralCredentials: false,
          hasKvBinding: false,
          usesSqliteDo: true,
          allowWrite: plan.confirmation.allowWrite === true,
          explicitWriteApproval: plan.confirmation.explicitWriteApproval === true,
          preservesStorageKey: true,
          preservesProviderSecrets: true,
          preservesDoState: true,
          pinsInstallerOrigin: true,
          provisionsOneUseHandoff: true,
          requiresZeroTrustOrBilling: false,
          secretInUrl: false
        });

    if (!planOk || !noAccessPlanOk) {
      throw new XenoError(
        "mobile_installer_plan_rejected",
        "HTTPS mobile migration plan failed proved safety invariants (HTTPS non-localhost origin, explicit confirmations, no Wrangler client, preserved secrets required).",
        400
      );
    }

    if (!CF_ACCOUNT_ID_RE.test(plan.accountId)) {
      throw new XenoError("invalid_account_id", "Cloudflare accountId must be a 32-char hex ID", 400);
    }
    if (!CF_SCRIPT_NAME_RE.test(plan.scriptName)) {
      throw new XenoError("invalid_script_name", "Cloudflare Worker scriptName is invalid", 400);
    }

    // 0. Server-side target pinning & live pre-handoff Cloudflare account/Worker/subdomain verification!
    if (plan.pinnedTarget) {
      const pinnedAcc = plan.pinnedTarget.accountId.trim().toLowerCase();
      const pinnedScript = plan.pinnedTarget.scriptName.trim();
      const pinnedOrigin = validatePublicOrigin(plan.pinnedTarget.targetWorkerOrigin);
      const requestedAccountMatchesPinned = plan.accountId.trim().toLowerCase() === pinnedAcc;
      const requestedScriptMatchesPinned = plan.scriptName.trim() === pinnedScript;
      const requestedOriginMatchesPinned = workerOrigin === pinnedOrigin;
      if (!requestedAccountMatchesPinned || !requestedScriptMatchesPinned || !requestedOriginMatchesPinned) {
        throw new XenoError(
          "target_mismatch",
          "Requested Cloudflare account, script, or Worker origin does not match this installer's server-pinned deployment target.",
          403
        );
      }
      if (
        plan.oauthConfigured === true &&
        this.auth.mode === "scoped_api_token" &&
        plan.apiTokenFallbackAllowed !== true
      ) {
        throw new XenoError(
          "api_token_fallback_disabled",
          "Scoped API token fallback is disabled on this OAuth-configured personal installer.",
          403
        );
      }

      const runStage = async <T>(stage: string, fn: () => Promise<T>): Promise<T> => {
        try {
          return await fn();
        } catch (err) {
          if (err instanceof XenoError) {
            if (err.stage) throw err;
            throw new XenoError(err.code, `[${stage}] ${err.message}`, err.httpStatus, err.oauthError, stage);
          }
          throw new XenoError(
            "upstream_stage_failed",
            `[${stage}] Upstream Cloudflare or Worker verification request failed.`,
            502,
            undefined,
            stage
          );
        }
      };

      // Live Check A: Verify presented Cloudflare credential is authorized for EXACT pinned account!
      const accRes = await runStage("verify_account", () =>
        this.cfHttp.send({
          url: `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${pinnedAcc}`,
          method: "GET",
          headers: {
            Authorization: this.bearerHeader(),
            Accept: "application/json"
          }
        })
      );
      let authorizedAccountMatchesPinned = false;
      if (accRes.status >= 200 && accRes.status < 300) {
        try {
          const parsedAcc = JSON.parse(accRes.bodyText) as {
            success?: boolean;
            result?: { id?: string };
          };
          authorizedAccountMatchesPinned =
            parsedAcc.success !== false &&
            typeof parsedAcc.result?.id === "string" &&
            parsedAcc.result.id.trim().toLowerCase() === pinnedAcc;
        } catch {
          authorizedAccountMatchesPinned = false;
        }
      }
      if (!authorizedAccountMatchesPinned) {
        throw new XenoError(
          "foreign_account_rejected",
          "Authorized Cloudflare credential does not have access to this installer's pinned Cloudflare account.",
          403,
          undefined,
          "verify_account"
        );
      }

      // Live Check B: Verify exact pinned Worker script exists inside that authorized account
      // using bounded `/script-settings` metadata endpoint (~1 KB JSON; NEVER downloads multi-MiB Worker source!).
      const scriptRes = await runStage("verify_worker_script", () =>
        this.cfHttp.send({
          url: `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${pinnedAcc}/workers/scripts/${pinnedScript}/script-settings`,
          method: "GET",
          headers: {
            Authorization: this.bearerHeader(),
            Accept: "application/json"
          }
        })
      );
      let targetWorkerVerifiedInAccount = false;
      if (scriptRes.status >= 200 && scriptRes.status < 300) {
        try {
          const parsedScript = JSON.parse(scriptRes.bodyText) as {
            success?: boolean;
            result?: unknown;
          };
          targetWorkerVerifiedInAccount =
            parsedScript.success !== false &&
            typeof parsedScript.result === "object" &&
            parsedScript.result !== null;
        } catch {
          targetWorkerVerifiedInAccount = false;
        }
      }
      if (!targetWorkerVerifiedInAccount) {
        throw new XenoError(
          "target_worker_not_authorized",
          `Pinned Worker script '${pinnedScript}' metadata could not be verified in the authorized Cloudflare account (HTTP ${scriptRes.status}).`,
          403,
          undefined,
          "verify_worker_script"
        );
      }

      // Live Check C: For *.workers.dev origins, verify the account's workers.dev subdomain matches target origin!
      const targetHost = new URL(pinnedOrigin).hostname.toLowerCase();
      let subdomainMatchesTargetOrigin = true;
      if (targetHost.endsWith(".workers.dev")) {
        const subRes = await runStage("verify_workers_subdomain", () =>
          this.cfHttp.send({
            url: `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${pinnedAcc}/workers/subdomain`,
            method: "GET",
            headers: {
              Authorization: this.bearerHeader(),
              Accept: "application/json"
            }
          })
        );
        subdomainMatchesTargetOrigin = false;
        if (subRes.status >= 200 && subRes.status < 300) {
          try {
            const parsedSub = JSON.parse(subRes.bodyText) as {
              success?: boolean;
              result?: { subdomain?: string };
            };
            const subd = parsedSub.result?.subdomain?.trim().toLowerCase() ?? "";
            subdomainMatchesTargetOrigin =
              parsedSub.success !== false &&
              subd.length > 0 &&
              targetHost === `${pinnedScript.toLowerCase()}.${subd}.workers.dev`;
          } catch {
            subdomainMatchesTargetOrigin = false;
          }
        }
        if (!subdomainMatchesTargetOrigin) {
          throw new XenoError(
            "target_subdomain_mismatch",
            "Target workers.dev origin does not match the authorized Cloudflare account's verified workers.dev subdomain.",
            403,
            undefined,
            "verify_workers_subdomain"
          );
        }
      }

      // Live Check D: Inspect target Worker /health BEFORE any mutation!
      const preHealthRes = await runStage("verify_worker_health", () =>
        this.workerHttp.send({
          url: `${pinnedOrigin}/health`,
          method: "GET",
          headers: { Accept: "application/json" }
        })
      );
      if (preHealthRes.status !== 200) {
        throw new XenoError(
          "worker_health_check_failed",
          `Pinned Worker health check failed (HTTP ${preHealthRes.status})`,
          502,
          undefined,
          "verify_worker_health"
        );
      }
      let preHealthJson: { status?: string; enrolled?: boolean };
      try {
        preHealthJson = JSON.parse(preHealthRes.bodyText) as { status?: string; enrolled?: boolean };
      } catch {
        throw new XenoError(
          "worker_health_check_failed",
          "Pinned Worker health check returned invalid JSON.",
          502,
          undefined,
          "verify_worker_health"
        );
      }
      if (preHealthJson.status !== "ok" || typeof preHealthJson.enrolled !== "boolean") {
        throw new XenoError(
          "worker_health_check_failed",
          "Pinned Worker health check returned unexpected health payload.",
          502,
          undefined,
          "verify_worker_health"
        );
      }
      const targetNotYetEnrolled = preHealthJson.enrolled !== true;
      if (!targetNotYetEnrolled && !plan.cloudflareAccess) {
        throw new XenoError(
          "already_enrolled",
          "Pinned Worker already has a bound owner; handoff is forbidden.",
          409,
          undefined,
          "verify_worker_health"
        );
      }

      if (!plan.cloudflareAccess) {
        const pinnedOk = verifyPinnedInstallerExecutionProved({
          serverTargetPinned: true,
          requestedAccountMatchesPinned,
          requestedScriptMatchesPinned,
          requestedOriginMatchesPinned,
          authorizedAccountMatchesPinned,
          targetWorkerVerifiedInAccount,
          subdomainMatchesTargetOrigin,
          targetNotYetEnrolled,
          oauthConfigured: plan.oauthConfigured === true,
          usingApiTokenFallback: this.auth.mode === "scoped_api_token",
          apiTokenFallbackAllowed: plan.apiTokenFallbackAllowed === true,
          tokenExposedInHtmlDom: false,
          preservesStorageAndProviderSecrets: true,
          usesZeroTrustAccess: false
        });
        if (!pinnedOk) {
          throw new XenoError(
            "pinned_installer_policy_rejected",
            "Pinned installer pre-handoff security invariants failed.",
            403
          );
        }
      }
    }

    // 1. Inspect existing Worker /health (read-only)
    const healthRes = await this.workerHttp.send({
      url: `${workerOrigin}/health`,
      method: "GET",
      headers: { Accept: "application/json" }
    });
    if (healthRes.status !== 200) {
      throw new XenoError(
        "worker_health_check_failed",
        `Existing Worker health check failed (HTTP ${healthRes.status})`,
        502
      );
    }
    const healthJson = JSON.parse(healthRes.bodyText) as { enrolled?: boolean };
    const workerAlreadyEnrolled = healthJson.enrolled === true;

    const putSecret = async (name: string, text: string): Promise<void> => {
      // Hard guard: migration path MUST NEVER overwrite XENO_STORAGE_KEY or provider secrets!
      if (
        name === "XENO_STORAGE_KEY" ||
        name === "ZOTERO_CONSUMER_KEY" ||
        name === "ZOTERO_CONSUMER_SECRET"
      ) {
        throw new XenoError(
          "destructive_secret_overwrite_forbidden",
          `Existing-worker migration forbids overwriting ${name}`,
          500
        );
      }
      const secretUrl = `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${plan.accountId}/workers/scripts/${plan.scriptName}/secrets`;
      let res: HttpFetchResponse;
      try {
        res = await this.cfHttp.send({
          url: secretUrl,
          method: "PUT",
          headers: {
            Authorization: this.bearerHeader(),
            "Content-Type": "application/json",
            Accept: "application/json"
          },
          body: JSON.stringify({ name, text, type: "secret_text" })
        });
      } catch (err) {
        if (err instanceof XenoError) {
          throw new XenoError(
            err.code,
            `[write_handoff_secrets] ${err.message}`,
            err.httpStatus,
            err.oauthError,
            "write_handoff_secrets"
          );
        }
        throw new XenoError(
          "cloudflare_secret_provision_failed",
          `[write_handoff_secrets] Transport failure while setting ${name}.`,
          502,
          undefined,
          "write_handoff_secrets"
        );
      }
      let secretSuccess = res.status >= 200 && res.status < 300;
      if (secretSuccess && res.bodyText.trim().length > 0) {
        try {
          const parsedSec = JSON.parse(res.bodyText) as { success?: boolean };
          if (parsedSec.success === false) secretSuccess = false;
        } catch {
          secretSuccess = false;
        }
      }
      if (!secretSuccess) {
        throw new XenoError(
          "cloudflare_secret_provision_failed",
          `Failed to set ${name} on existing Worker (HTTP ${res.status})`,
          502,
          undefined,
          "write_handoff_secrets"
        );
      }
    };

    let accessProvisioned = false;
    let accessAppId: string | undefined;
    let accessAud: string | undefined;
    let accessProtectedPaths: readonly string[] | undefined;

    if (plan.cloudflareAccess && accessPayload) {
      const accessUrl = `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${plan.accountId}/access/apps`;
      const appRes = await this.cfHttp.send({
        url: accessUrl,
        method: "POST",
        headers: {
          Authorization: this.bearerHeader(),
          "Content-Type": "application/json",
          Accept: "application/json"
        },
        body: JSON.stringify(accessPayload)
      });
      if (appRes.status < 200 || appRes.status >= 300) {
        throw new XenoError(
          "cloudflare_access_provision_failed",
          `Failed to create admin-only Cloudflare Access app (HTTP ${appRes.status}). Ensure Zero Trust is enabled on this account and token has Access: Apps and Policies Write.`,
          502
        );
      }
      const parsed = JSON.parse(appRes.bodyText) as {
        success?: boolean;
        result?: { id?: string; aud?: string };
      };
      const returnedAud = parsed.result?.aud?.trim() ?? "";
      if (!returnedAud) {
        throw new XenoError(
          "cloudflare_access_missing_aud",
          "Cloudflare Access API response did not include an application AUD tag.",
          502
        );
      }
      accessAppId = parsed.result?.id;
      accessAud = returnedAud;
      accessProtectedPaths = accessPayload.destinations.map((d) => d.uri);

      const normalizedEmails = Array.from(
        new Set(plan.cloudflareAccess.ownerEmails.map((e) => e.trim().toLowerCase()).filter(Boolean))
      ).join(",");

      await putSecret("XENO_CF_ACCESS_TEAM_DOMAIN", normalizedTeamDomain);
      await putSecret("XENO_CF_ACCESS_AUD", returnedAud);
      await putSecret("XENO_CF_ACCESS_ALLOWED_EMAILS", normalizedEmails);
      accessProvisioned = true;
    }

    let handoffToken: string | undefined;
    let handoffExpiresAtMs: number | undefined;
    let handoffActionUrl: string | undefined;
    let pinnedInstallerOrigin: string | undefined;

    const shouldProvisionHandoff =
      plan.provisionHandoffToken === true || (!accessProvisioned && !workerAlreadyEnrolled);

    if (shouldProvisionHandoff) {
      if (workerAlreadyEnrolled) {
        throw new XenoError(
          "already_enrolled",
          "Existing Worker already has a bound owner; recovery handoff token is forbidden",
          409
        );
      }
      handoffToken = this.crypto.randomToken("xeno_ih_", 32);
      const handoffHash = await this.crypto.sha256Hex(handoffToken);
      handoffExpiresAtMs = this.clock.nowMs() + MAX_INSTALL_HANDOFF_TTL_MS;
      handoffActionUrl = `${workerOrigin}/admin/install/browser-handoff`;
      pinnedInstallerOrigin = installerOrigin;
      // Pin ONLY XENO_INSTALLER_ORIGIN + XENO_INSTALL_HANDOFF_HASH (preserves XENO_STORAGE_KEY & Zotero secrets!)
      await putSecret("XENO_INSTALLER_ORIGIN", installerOrigin);
      await putSecret("XENO_INSTALL_HANDOFF_HASH", handoffHash);

      // Wait until the live target Worker isolate reports that BOTH installerOriginConfigured
      // AND the newly written handoffReadyRevision are active (prevents immediate post-write
      // csrf_origin_mismatch / stale-hash race on Cloudflare Workers / Durable Objects).
      const expectedRevision = (
        await this.crypto.sha256Hex(`xeno-handoff-ready-v1:${handoffHash}`)
      ).slice(0, 16);
      const maxWaitMs = Math.max(0, Math.min(20_000, plan.propagationTimeoutMs ?? 12_000));
      const pollIntervalMs = Math.max(25, Math.min(2_000, plan.propagationPollIntervalMs ?? 500));
      const deadlineMs = Date.now() + maxWaitMs;
      let propagated = false;
      for (let attempt = 0; attempt < 25; attempt++) {
        const probeRes = await this.workerHttp.send({
          url: `${workerOrigin}/health`,
          method: "GET",
          headers: { Accept: "application/json" }
        });
        if (probeRes.status === 200) {
          try {
            const probeJson = JSON.parse(probeRes.bodyText) as {
              installerOriginConfigured?: unknown;
              handoffReadyRevision?: unknown;
            };
            // Minimal mocks / legacy Workers that do not emit readiness metadata skip polling cleanly.
            if (
              probeJson.installerOriginConfigured === undefined &&
              probeJson.handoffReadyRevision === undefined
            ) {
              propagated = true;
              break;
            }
            if (
              probeJson.installerOriginConfigured === true &&
              probeJson.handoffReadyRevision === expectedRevision
            ) {
              propagated = true;
              break;
            }
          } catch {
            // Keep retrying within bounded window
          }
        }
        if (Date.now() >= deadlineMs) break;
        await new Promise<void>((resolveDelay) => setTimeout(resolveDelay, pollIntervalMs));
      }
      if (!propagated) {
        throw new XenoError(
          "handoff_propagation_pending",
          "Updated setup configuration is still propagating to your deployment. Wait a few seconds and tap Continue again.",
          503,
          undefined,
          "verify_handoff_propagation"
        );
      }
    }

    this.logger.info("mobile_https_existing_worker_migrated", {
      accountId: plan.accountId,
      scriptName: plan.scriptName,
      workerOrigin,
      accessProvisioned,
      pinnedInstallerOrigin: pinnedInstallerOrigin ?? null,
      workerAlreadyEnrolled,
      preservedExistingSecrets: true
    });

    return {
      workerOrigin,
      mcpResource: `${workerOrigin}/mcp`,
      zoteroCallbackUrl: `${workerOrigin}/admin/zotero/callback`,
      preservedExistingSecrets: true,
      preservedDoState: true,
      workerAlreadyEnrolled,
      accessProvisioned,
      ...(pinnedInstallerOrigin ? { pinnedInstallerOrigin } : {}),
      ...(accessAppId ? { accessAppId } : {}),
      ...(accessAud ? { accessAud } : {}),
      ...(accessProvisioned ? { accessTeamDomain: normalizedTeamDomain } : {}),
      ...(accessProtectedPaths ? { accessProtectedPaths } : {}),
      nextBrowserUrl: `${workerOrigin}/admin`,
      ...(handoffActionUrl ? { handoffActionUrl } : {}),
      ...(handoffToken ? { handoffToken } : {}),
      ...(handoffExpiresAtMs ? { handoffExpiresAtMs } : {})
    };
  }
}
