/**
 * XENO — Hardened User-Owned Cloudflare Worker Entrypoint for the iPhone Safari HTTPS Installer.
 *
 * Security & Pinning Guarantees (Phase 18):
 *   - Completely stateless (zero KV, zero Durable Object, zero central credential retention).
 *   - ZERO Zero Trust / Cloudflare Access (`allowOptionalAccess: false`, zero `/access/` egress).
 *   - MANDATORY server-side deployment pinning (`XENO_TARGET_ACCOUNT_ID`, `XENO_TARGET_SCRIPT_NAME`,
 *     `XENO_TARGET_WORKER_ORIGIN`):
 *       * Both application logic AND egress transport (`PinnedEgressTransport` `exactPaths`) pin
 *         Cloudflare API access exclusively to the single owner account and single target Worker.
 *       * Foreign Cloudflare accounts, mismatched targets, and attacker-controlled account/script/
 *         origin substitutions fail closed (`403`) BEFORE any secret write or handoff!
 *   - Mandatory `XENO_INSTALLER_COOKIE_KEY` (64-char hex secret) so stateless AES-256-GCM HttpOnly
 *     CSRF, PKCE, and ephemeral OAuth session cookies verify reliably across Worker isolates.
 *   - Scoped API token fallback is DISABLED by default when `XENO_CF_OAUTH_CLIENT_ID` is configured
 *     unless explicitly enabled via `XENO_ALLOW_API_TOKEN_FALLBACK="true"`.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { WebCryptoProvider } from "../../core/crypto.js";
import {
  PinnedEgressTransport,
  RedactingLogger,
  SystemClock,
  type EgressRule,
  type HttpFetchRequest,
  type HttpFetchResponse,
  type HttpTransport
} from "../../core/runtime.js";
import { XenoError } from "../../core/types.js";
import { validatePublicOrigin } from "../../core/validation.js";
import { CLOUDFLARE_MANAGEMENT_OAUTH_EGRESS_RULES } from "../../installer/cloudflare-management-oauth.js";
import { createHttpsInstallerApp } from "../../installer/https-installer.js";
import { CLOUDFLARE_API_ORIGIN } from "../../installer/zero-cli.js";

const CF_ACCOUNT_ID_RE = /^[0-9a-f]{32}$/i;
const CF_SCRIPT_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const PORTABLE_CF_API_ALLOWED_PATH_RE =
  /^\/client\/v4\/accounts(?:\/[0-9a-f]{32}(?:\/workers\/(?:subdomain|scripts\/[a-z0-9][a-z0-9-]{0,62}\/(?:script-settings|secrets)))?)?$/i;

function createPortableCloudflareEgressTransport(): HttpTransport {
  const oauthTransport = new PinnedEgressTransport({
    rules: CLOUDFLARE_MANAGEMENT_OAUTH_EGRESS_RULES
  });
  return {
    async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
      const parsed = new URL(req.url);
      if (parsed.origin === CLOUDFLARE_API_ORIGIN) {
        if (!PORTABLE_CF_API_ALLOWED_PATH_RE.test(parsed.pathname)) {
          throw new XenoError(
            "egress_path_blocked",
            `Blocked disallowed Cloudflare API path '${parsed.pathname}' in portable discovery mode.`,
            403
          );
        }
        const pinnedSingle = new PinnedEgressTransport({
          rules: [{ origin: CLOUDFLARE_API_ORIGIN, exactPaths: [parsed.pathname] }]
        });
        return pinnedSingle.send(req);
      }
      return oauthTransport.send(req);
    }
  };
}

function createPortableWorkersDevHealthTransport(): HttpTransport {
  return {
    async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
      const parsed = new URL(req.url);
      const host = parsed.hostname.toLowerCase();
      if (
        parsed.protocol !== "https:" ||
        !host.endsWith(".workers.dev") ||
        parsed.pathname !== "/health" ||
        parsed.search !== ""
      ) {
        throw new XenoError(
          "egress_path_blocked",
          "Portable worker health transport only allows https://*.workers.dev/health.",
          403
        );
      }
      const pinnedHealth = new PinnedEgressTransport({
        rules: [{ origin: parsed.origin, exactPaths: ["/health"] }]
      });
      return pinnedHealth.send(req);
    }
  };
}

export interface CloudflareHttpsInstallerEnv {
  /** Exact https:// non-localhost origin of this user-owned installer Worker */
  XENO_HTTPS_INSTALLER_ORIGIN: string;
  /**
   * Optional mode selector:
   * - "pinned" (default): requires server-pinned XENO_TARGET_ACCOUNT_ID/SCRIPT_NAME/WORKER_ORIGIN.
   * - "portable": auto-discovers authorized Cloudflare accounts & workers.dev subdomains after
   *   OAuth PKCE and pins each session to the user's verified account & subdomain.
   */
  XENO_INSTALLER_MODE?: string;
  /** 32-char hex Cloudflare Account ID (mandatory in server-pinned mode; omitted in portable mode) */
  XENO_TARGET_ACCOUNT_ID?: string;
  /** Target Worker script name (e.g. "xeno-mcp") */
  XENO_TARGET_SCRIPT_NAME?: string;
  /** Exact https:// origin of the user's XENO target Worker (mandatory in server-pinned mode) */
  XENO_TARGET_WORKER_ORIGIN?: string;
  /** MANDATORY 64-char hex secret for stateless AES-256-GCM HttpOnly CSRF/PKCE/auth cookies */
  XENO_INSTALLER_COOKIE_KEY: string;
  /** Operator-registered Cloudflare Management OAuth public PKCE client ID (NEVER Wrangler's) */
  XENO_CF_OAUTH_CLIENT_ID?: string;
  /** Exact space/comma-separated dot-notation scopes matching the registered CF OAuth client */
  XENO_CF_OAUTH_SCOPES?: string;
  /** Optional default owner auth mode ("independent" | "zotero") shown in pinned installer UI */
  XENO_DEFAULT_OWNER_MODE?: string;
  /** Optional explicit opt-in ("true") to allow scoped API token fallback alongside OAuth PKCE */
  XENO_ALLOW_API_TOKEN_FALLBACK?: string;
  /**
   * Optional Cloudflare Service Binding to the pinned target XENO Worker (`services: [{ binding: "XENO_TARGET_WORKER", service: "xeno-mcp" }]`).
   * Used exclusively in server-pinned mode underneath `PinnedEgressTransport` (`exactPaths: ["/health"]`)
   * so same-account `*.workers.dev` Worker-to-Worker `/health` checks avoid Cloudflare Error 1042 / HTTP 404
   * while preserving strict origin, path, redirect, size, and enrollment checks.
   */
  XENO_TARGET_WORKER?: {
    fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  };
}

function configError(code: string, description: string): Response {
  return new Response(JSON.stringify({ error: code, error_description: description }), {
    status: 500,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
  });
}

export default {
  async fetch(request: Request, env: CloudflareHttpsInstallerEnv): Promise<Response> {
    if (!env.XENO_INSTALLER_COOKIE_KEY || !/^[0-9a-f]{64}$/i.test(env.XENO_INSTALLER_COOKIE_KEY.trim())) {
      return configError(
        "installer_cookie_key_required",
        "XENO_INSTALLER_COOKIE_KEY (64-char hex secret) is required on Cloudflare Workers so stateless CSRF and PKCE cookies verify across isolates."
      );
    }

    const installerMode = (env.XENO_INSTALLER_MODE ?? "pinned").trim().toLowerCase();
    const hasOAuthClient = Boolean(env.XENO_CF_OAUTH_CLIENT_ID && env.XENO_CF_OAUTH_CLIENT_ID.trim().length > 0);

    if (installerMode === "portable") {
      if (!hasOAuthClient) {
        return configError(
          "oauth_client_required_for_portable_mode",
          "XENO_CF_OAUTH_CLIENT_ID is required in portable discovery mode so accounts and workers.dev subdomains are discovered exclusively from the user's OAuth token."
        );
      }
      const defaultScript =
        env.XENO_TARGET_SCRIPT_NAME && CF_SCRIPT_NAME_RE.test(env.XENO_TARGET_SCRIPT_NAME.trim())
          ? env.XENO_TARGET_SCRIPT_NAME.trim()
          : "xeno-mcp";
      const app = createHttpsInstallerApp({
        installerOrigin: env.XENO_HTTPS_INSTALLER_ORIGIN,
        discoveryMode: true,
        defaultScriptName: defaultScript,
        cfOAuthClientId: env.XENO_CF_OAUTH_CLIENT_ID,
        cfOAuthScopes: env.XENO_CF_OAUTH_SCOPES,
        allowApiTokenFallback: false,
        allowOptionalAccess: false,
        cookieEncryptionKeyHex: env.XENO_INSTALLER_COOKIE_KEY.trim(),
        crypto: new WebCryptoProvider(),
        clock: new SystemClock(),
        cfHttp: createPortableCloudflareEgressTransport(),
        workerHttp: createPortableWorkersDevHealthTransport(),
        logger: new RedactingLogger()
      });
      return app.fetch(request);
    }

    const pinnedAccountId = (env.XENO_TARGET_ACCOUNT_ID ?? "").trim().toLowerCase();
    if (!CF_ACCOUNT_ID_RE.test(pinnedAccountId)) {
      return configError(
        "pinned_account_id_required",
        "XENO_TARGET_ACCOUNT_ID (32-char hex Cloudflare Account ID) is mandatory in server-pinned mode (or set XENO_INSTALLER_MODE=\"portable\" with OAuth PKCE)."
      );
    }
    const pinnedScriptName = (env.XENO_TARGET_SCRIPT_NAME ?? "").trim();
    if (!CF_SCRIPT_NAME_RE.test(pinnedScriptName)) {
      return configError(
        "pinned_script_name_required",
        "XENO_TARGET_SCRIPT_NAME is mandatory on the personal live installer Worker."
      );
    }
    let targetOrigin: string;
    try {
      targetOrigin = validatePublicOrigin(env.XENO_TARGET_WORKER_ORIGIN ?? "");
      if (!targetOrigin.startsWith("https://")) throw new Error("https required");
    } catch {
      return configError(
        "pinned_target_origin_required",
        "XENO_TARGET_WORKER_ORIGIN must be a valid https:// origin."
      );
    }

    // Strict exact-path egress pinning: physically blocks API calls to ANY other account, script, or /access/!
    // Uses bounded `/script-settings` JSON metadata endpoint (NEVER downloads multi-MiB Worker script source!).
    const cfRules: EgressRule[] = [
      {
        origin: CLOUDFLARE_API_ORIGIN,
        exactPaths: [
          `/client/v4/accounts/${pinnedAccountId}`,
          `/client/v4/accounts/${pinnedAccountId}/workers/subdomain`,
          `/client/v4/accounts/${pinnedAccountId}/workers/scripts/${pinnedScriptName}/script-settings`,
          `/client/v4/accounts/${pinnedAccountId}/workers/scripts/${pinnedScriptName}/secrets`
        ]
      },
      ...CLOUDFLARE_MANAGEMENT_OAUTH_EGRESS_RULES
    ];
    const workerRules: EgressRule[] = [
      {
        origin: targetOrigin,
        exactPaths: ["/health"]
      }
    ];
    const targetWorkerBinding = env.XENO_TARGET_WORKER;
    const workerHttp = new PinnedEgressTransport({
      rules: workerRules,
      ...(targetWorkerBinding
        ? {
            fetchImpl: (input, init) =>
              targetWorkerBinding.fetch(input as RequestInfo | URL, init)
          }
        : {})
    });

    const allowApiTokenFallback = hasOAuthClient
      ? env.XENO_ALLOW_API_TOKEN_FALLBACK === "true"
      : true;

    const rawDefaultOwnerMode = (env.XENO_DEFAULT_OWNER_MODE ?? "").trim().toLowerCase();
    const defaultOwnerMode =
      rawDefaultOwnerMode === "independent" || rawDefaultOwnerMode === "zotero"
        ? rawDefaultOwnerMode
        : undefined;

    const app = createHttpsInstallerApp({
      installerOrigin: env.XENO_HTTPS_INSTALLER_ORIGIN,
      pinnedTarget: {
        accountId: pinnedAccountId,
        scriptName: pinnedScriptName,
        targetWorkerOrigin: targetOrigin
      },
      ...(defaultOwnerMode ? { defaultOwnerMode } : {}),
      cfOAuthClientId: env.XENO_CF_OAUTH_CLIENT_ID,
      cfOAuthScopes: env.XENO_CF_OAUTH_SCOPES,
      allowApiTokenFallback,
      allowOptionalAccess: false,
      cookieEncryptionKeyHex: env.XENO_INSTALLER_COOKIE_KEY.trim(),
      crypto: new WebCryptoProvider(),
      clock: new SystemClock(),
      cfHttp: new PinnedEgressTransport({ rules: cfRules }),
      workerHttp,
      logger: new RedactingLogger()
    });
    return app.fetch(request);
  }
};
