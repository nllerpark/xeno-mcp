/**
 * XENO — Cloudflare Workers + SQLite Durable Object first hosting target.
 * Routes all requests to a single strongly-consistent owner Durable Object (`XenoLedgerDO`).
 * Uses zero Cloudflare KV for authentication-critical state.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { resolveDomains, type DomainBindings } from "../../core/domains.js";
import { RELEASE_SEQUENCE, RELEASE_VERSION, releaseRoots } from "../../core/release-update.js";
import { WebCryptoProvider } from "../../core/crypto.js";
import {
  createCloudflareAccessEgressRule,
  type CloudflareAccessConfig
} from "../../core/cloudflare-access.js";
import type { AdminCloudflareOAuthConfig, XenoApp } from "../../core/host.js";
import { CLOUDFLARE_MANAGEMENT_OAUTH_EGRESS_RULES } from "../../installer/cloudflare-management-oauth.js";
import { CLOUDFLARE_API_ORIGIN } from "../../installer/zero-cli.js";
import {
  PinnedEgressTransport,
  RecordSecretStore,
  RedactingLogger,
  SystemClock,
  type EgressRule,
  type XenoSecretName
} from "../../core/runtime.js";
import { SqlAtomicStateStore } from "../../core/sql-store.js";
import { createXenoApp } from "../../server/app.js";
import { graphDeviceConfig } from "../../services/microsoft/graph-oauth.js";
import { ZOTERO_EGRESS_RULES } from "../../services/zotero/oauth1.js";
import {
  DurableObjectSqlDriver,
  type DurableObjectSqlStorageLike
} from "./do-sql-driver.js";

export interface CloudflareXenoEnv extends DomainBindings {
  XENO_LEDGER: DurableObjectNamespace;
  XENO_RELEASE_TRUST_ROOTS?: string;
  XENO_ALLOWED_MCP_ORIGINS?: string;
  XENO_INSTALLER_ORIGIN?: string;
  XENO_OWNER_MODE?: string;
  MS_GRAPH_DEVICE_CLIENT_ID?: string;
  MS_GRAPH_DEVICE_TENANT?: string;
  MS_GRAPH_CLIENT_ID?: string;
  MS_GRAPH_REDIRECT_URI?: string;
  MS_GRAPH_TENANT?: string;
  MS_GRAPH_CLIENT_SECRET?: string;
  XENO_ADMIN_CF_OAUTH_CLIENT_ID?: string;
  XENO_PINNED_CF_ACCOUNT_ID?: string;
  XENO_ADMIN_CF_OAUTH_SCOPES?: string;
  XENO_CF_ACCESS_TEAM_DOMAIN?: string;
  XENO_CF_ACCESS_AUD?: string;
  XENO_CF_ACCESS_ALLOWED_EMAILS?: string;
  ZOTERO_CONSUMER_KEY?: string;
  ZOTERO_CONSUMER_SECRET?: string;
  XENO_STORAGE_KEY?: string;
  XENO_BOOTSTRAP_TOKEN_HASH?: string;
  XENO_INSTALL_HANDOFF_HASH?: string;
  XENO_ADMIN_RESET_TOKEN_HASH?: string;
}

const SINGLE_OWNER_DO_NAME = "xeno-primary";

export class XenoLedgerDO {
  private readonly app: XenoApp;

  constructor(state: DurableObjectState, env: CloudflareXenoEnv) {
    const secretValues: Partial<Record<XenoSecretName, string>> = {
      ZOTERO_CONSUMER_KEY: env.ZOTERO_CONSUMER_KEY,
      ZOTERO_CONSUMER_SECRET: env.ZOTERO_CONSUMER_SECRET,
      XENO_STORAGE_KEY: env.XENO_STORAGE_KEY,
      XENO_BOOTSTRAP_TOKEN_HASH: env.XENO_BOOTSTRAP_TOKEN_HASH,
      XENO_INSTALL_HANDOFF_HASH: env.XENO_INSTALL_HANDOFF_HASH,
      XENO_ADMIN_RESET_TOKEN_HASH: env.XENO_ADMIN_RESET_TOKEN_HASH
    };

    const driver = new DurableObjectSqlDriver(
      state.storage as unknown as DurableObjectSqlStorageLike
    );
    const store = new SqlAtomicStateStore(driver);
    const logger = new RedactingLogger(undefined, () =>
      [...Object.values(secretValues), env.MS_GRAPH_CLIENT_SECRET].filter((v): v is string => typeof v === "string" && v.length > 0)
    );

    const allowedMcpOrigins = env.XENO_ALLOWED_MCP_ORIGINS
      ? env.XENO_ALLOWED_MCP_ORIGINS.split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;

    const trustedInstallerOrigins = env.XENO_INSTALLER_ORIGIN
      ? env.XENO_INSTALLER_ORIGIN.split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;

    const egressRules: EgressRule[] = [...ZOTERO_EGRESS_RULES];
    let cloudflareAccess: CloudflareAccessConfig | undefined;
    const accessVarsPresent = [
      Boolean(env.XENO_CF_ACCESS_TEAM_DOMAIN?.trim()),
      Boolean(env.XENO_CF_ACCESS_AUD?.trim()),
      Boolean(env.XENO_CF_ACCESS_ALLOWED_EMAILS?.trim())
    ];
    const accessVarCount = accessVarsPresent.filter(Boolean).length;
    if (accessVarCount > 0 && accessVarCount < 3) {
      throw new Error(
        "Partial Cloudflare Access configuration is forbidden (fail-closed): set all three of XENO_CF_ACCESS_TEAM_DOMAIN, XENO_CF_ACCESS_AUD, and XENO_CF_ACCESS_ALLOWED_EMAILS."
      );
    }
    if (accessVarCount === 3) {
      const allowedEmails = env.XENO_CF_ACCESS_ALLOWED_EMAILS!.split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      cloudflareAccess = {
        teamDomain: env.XENO_CF_ACCESS_TEAM_DOMAIN!,
        aud: env.XENO_CF_ACCESS_AUD!,
        allowedEmails
      };
      egressRules.push(createCloudflareAccessEgressRule(env.XENO_CF_ACCESS_TEAM_DOMAIN!));
    }

    let adminCloudflareOAuth: AdminCloudflareOAuthConfig | undefined;
    const cfClientId = env.XENO_ADMIN_CF_OAUTH_CLIENT_ID?.trim() ?? "";
    const cfPinnedAcc = env.XENO_PINNED_CF_ACCOUNT_ID?.trim().toLowerCase() ?? "";
    if (cfClientId || cfPinnedAcc) {
      if (!cfClientId || !/^[0-9a-f]{32}$/.test(cfPinnedAcc)) {
        throw new Error(
          "Partial admin Cloudflare OAuth configuration is forbidden (fail-closed): set both XENO_ADMIN_CF_OAUTH_CLIENT_ID and 32-char hex XENO_PINNED_CF_ACCOUNT_ID."
        );
      }
      const scopes = env.XENO_ADMIN_CF_OAUTH_SCOPES
        ? env.XENO_ADMIN_CF_OAUTH_SCOPES.split(/[\s,]+/)
            .map((s) => s.trim())
            .filter(Boolean)
        : ["account-settings.read"];
      adminCloudflareOAuth = {
        clientId: cfClientId,
        pinnedAccountId: cfPinnedAcc,
        scopes
      };
      // Minimal read-only egress pinning for admin login verification (NEVER workers-scripts or secrets!)
      egressRules.push(
        {
          origin: CLOUDFLARE_API_ORIGIN,
          exactPaths: [`/client/v4/accounts/${cfPinnedAcc}`, "/client/v4/user"]
        },
        ...CLOUDFLARE_MANAGEMENT_OAUTH_EGRESS_RULES
      );
    }

    const rawOwnerMode = env.XENO_OWNER_MODE?.trim().toLowerCase();
    const ownerAuthMode =
      rawOwnerMode === "independent" || rawOwnerMode === "zotero_oauth1" || rawOwnerMode === "auto"
        ? rawOwnerMode
        : "auto";

    this.app = createXenoApp({
      hostName: "cloudflare-workers-do",
      ...resolveDomains(env),
      singleWriterMigration: true,
      releaseUpdate: { mode: "manual", policy: { target: "cloudflare", kind: "update", roots: releaseRoots(env.XENO_RELEASE_TRUST_ROOTS), currentSequence: RELEASE_SEQUENCE, currentVersion: RELEASE_VERSION } },
      allowedMcpOrigins,
      trustedInstallerOrigins,
      cloudflareAccess,
      adminCloudflareOAuth,
      ownerAuthMode,
      microsoftGraphDevice: graphDeviceConfig(env.MS_GRAPH_DEVICE_CLIENT_ID, env.MS_GRAPH_DEVICE_TENANT),
      microsoftGraphOAuth: env.MS_GRAPH_CLIENT_ID ? {
        clientId: env.MS_GRAPH_CLIENT_ID,
        tenant: env.MS_GRAPH_TENANT ?? "common",
        redirectUri: env.MS_GRAPH_REDIRECT_URI,
        clientSecret: env.MS_GRAPH_CLIENT_SECRET
      } : undefined,
      store,
      secrets: new RecordSecretStore(secretValues),
      clock: new SystemClock(),
      crypto: new WebCryptoProvider(),
      http: new PinnedEgressTransport({
        rules: egressRules
      }),
      connectionHttp: (rules) => new PinnedEgressTransport({ rules }),
      logger
    });
  }

  async fetch(request: Request): Promise<Response> {
    return this.app.fetch(request);
  }
}

export default {
  async fetch(request: Request, env: CloudflareXenoEnv): Promise<Response> {
    const id = env.XENO_LEDGER.idFromName(SINGLE_OWNER_DO_NAME);
    const stub = env.XENO_LEDGER.get(id);
    // Cloudflare supplies the authoritative request URL; the transport Host can be rewritten
    // by an internal proxy (including workerd). Normalize it before forwarding to the private DO.
    const headers = new Headers(request.headers);
    headers.set("host", new URL(request.url).host);
    const forwarded = new Request(request, { headers });
    return stub.fetch(forwarded as unknown as Parameters<DurableObjectStub["fetch"]>[0]) as unknown as Promise<Response>;
  }
};
