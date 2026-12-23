/**
 * XENO — Portable HostEnvironment and ServiceAdapter contracts.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { GraphDeviceConfig, GraphOAuthConfig } from "../services/microsoft/graph-oauth.js";
import type { CloudflareAccessConfig } from "./cloudflare-access.js";
import type { HostReleaseUpdate } from "./release-update.js";
import type { Clock, EgressRule, HttpTransport, Logger, SecretStore } from "./runtime.js";
import type { CryptoProvider } from "./crypto.js";
import type { AtomicStateStore } from "./store.js";
import type { AuthenticatedTokenContext, OwnerBinding, XenoScope } from "./types.js";

export interface ServiceAdapterContext {
  readonly token: AuthenticatedTokenContext;
  readonly owner: OwnerBinding;
  readonly store: AtomicStateStore;
  readonly secrets: SecretStore;
  readonly crypto: CryptoProvider;
  readonly clock: Clock;
  readonly http: HttpTransport;
  readonly logger: Logger;
  readonly canonicalResource: string;
  readonly requestSignal?: AbortSignal;
}

export type ProviderAuthMode = "zotero_oauth1" | "host_secret_ref";

export interface ServiceAdapter {
  readonly id: string;
  readonly supportedScopes: readonly XenoScope[];
  /** Default read-only scopes requested when OAuth authorize omits `scope` (never includes write scopes) */
  readonly defaultReadScopes?: readonly XenoScope[];
  /** Scopes classified as write authority (highlighted with explicit warning on consent screens) */
  readonly writeScopes?: readonly XenoScope[];
  /** Provider authentication/enrollment mode (defaults to "zotero_oauth1" for Zotero) */
  readonly authMode?: ProviderAuthMode;
  /** Host secret reference names required before owner enrollment for host_secret_ref adapters */
  readonly requiredSecretRefs?: readonly string[];
  /**
   * Register MCP tools onto a per-request McpServer instance.
   * Each tool handler MUST independently enforce scope and live token re-verification
   * via verifyLiveAuthority before calling upstream APIs.
   */
  registerTools(
    mcpServer: McpServer,
    context: ServiceAdapterContext,
    verifyLiveAuthority: (requiredScope: XenoScope) => Promise<{
      token: AuthenticatedTokenContext;
      owner: OwnerBinding;
    }>
  ): void;
}

export interface AdminCloudflareOAuthConfig {
  /** Operator-registered public PKCE Cloudflare OAuth client ID (NEVER Wrangler's) */
  readonly clientId: string;
  /** Exact 32-char hex Cloudflare Account ID pinned to this single-tenant instance */
  readonly pinnedAccountId: string;
  /** Minimal read-only scopes (defaults to ["account-settings.read"]; write/edit scopes forbidden) */
  readonly scopes?: readonly string[];
  /** Optional test-only override for Cloudflare OAuth origin (defaults to https://dash.cloudflare.com) */
  readonly authOriginOverride?: string;
  /** Optional test-only override for Cloudflare API origin (defaults to https://api.cloudflare.com) */
  readonly apiOriginOverride?: string;
  /** If true, fails closed when GET /client/v4/user does not return a stable user subject ID */
  readonly requireSubjectVerification?: boolean;
}

export interface HostEnvironment {
  readonly hostName: string;
  readonly microsoftGraphOAuth?: GraphOAuthConfig;
  readonly microsoftGraphDevice?: GraphDeviceConfig;
  readonly publicOrigin: string;
  readonly explicitDomainConfig?: boolean;
  readonly singleWriterMigration?: boolean;
  readonly domainStage?: import("./domain-migration.js").DomainStage;
  readonly adminOrigin?: string;
  readonly mcpOrigin?: string;
  /** RP ID defaults to the exact canonical admin hostname. */
  readonly webAuthnRpId?: string;
  readonly releaseUpdate?: HostReleaseUpdate;
  /** Optional explicit allowlist of browser Origin headers permitted on /mcp (defaults to the MCP origin) */
  readonly allowedMcpOrigins?: readonly string[];
  /** Optional exact https:// user-owned installer origins permitted to POST /admin/install/browser-handoff */
  readonly trustedInstallerOrigins?: readonly string[];
  /** Optional Cloudflare Access (Zero Trust) cryptographic JWT verification for /admin and /admin/* */
  readonly cloudflareAccess?: CloudflareAccessConfig;
  /** Optional Cloudflare OAuth + WebAuthn two-factor admin authentication config (minimal read-only scopes) */
  readonly adminCloudflareOAuth?: AdminCloudflareOAuthConfig;
  /**
   * Optional owner authentication mode:
   * - "auto" (default): uses independent XENO owner enrollment when Zotero OAuth keys are not provisioned
   *   (or when requested by handoff), preserving legacy Zotero enrollment whenever Zotero keys exist.
   * - "independent": always enrolls a provider-independent XENO owner (`service: "xeno"`) without Zotero.
   * - "zotero_oauth1": forces legacy Zotero OAuth 1.0a owner enrollment.
   */
  readonly ownerAuthMode?: "auto" | "independent" | "zotero_oauth1";
  readonly store: AtomicStateStore;
  readonly secrets: SecretStore;
  readonly clock: Clock;
  readonly crypto: CryptoProvider;
  readonly http: HttpTransport;
  /** Per-connection transport built only from compiled, stored egress rules. */
  readonly connectionHttp?: (rules: readonly EgressRule[]) => HttpTransport;
  readonly logger: Logger;
  readonly serviceAdapter?: ServiceAdapter;
  /** Optional policy overrides (safe defaults applied when omitted) */
  readonly accessTokenTtlSeconds?: number;
  readonly refreshTokenTtlSeconds?: number;
  readonly authCodeTtlSeconds?: number;
  readonly consentTxTtlSeconds?: number;
  readonly ownerSessionTtlSeconds?: number;
  readonly bootstrapTokenTtlSeconds?: number;
  readonly installHandoffTtlSeconds?: number;
  readonly inboundBodyTimeoutMs?: number;
}

export interface XenoApp {
  readonly canonicalResource: string;
  fetch(request: Request): Promise<Response>;
}
