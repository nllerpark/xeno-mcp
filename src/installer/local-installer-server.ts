/**
 * XENO — User-Owned Local Browser Handoff Installer Server (Phase 15).
 *
 * Runs strictly on loopback `127.0.0.1` (zero central server, zero credential retention,
 * strict Host-header validation, `Referrer-Policy: same-origin` so real browsers emit exact
 * `Origin: http://127.0.0.1:<port>` on the POST handoff).
 *
 * Solves the Phase 13 HTTP-client cookie-jar break: hands the one-use `handoff_token` from
 * the user's local installer directly into the user's REAL browser via a POST body form to
 * `${workerOrigin}/admin/install/browser-handoff` (ZERO URL secrets, ZERO token copy/paste),
 * so the Worker sets `xeno_form_bind` -> `xeno_oauth1_bind` -> `xeno_owner_session` directly
 * inside the user's real browser cookie jar!
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import http from "node:http";
import { domainSetup } from "./domain-setup.js";
import type { AddressInfo } from "node:net";
import { WebCryptoProvider } from "../core/crypto.js";
import { RedactingLogger, SystemClock, type HttpTransport, type Logger } from "../core/runtime.js";
import { escapeHtml, validatePublicOrigin } from "../core/validation.js";
import { NodeDnsPinnedHttpTransport } from "../hosts/node/dns-pinned-fetch.js";
import { BRAND_ICON_LINKS, brandIconResponse } from "../server/branding.js";
import { XENO_BASE_STYLES } from "../server/connection-styles.js";
import {
  CLOUDFLARE_API_ORIGIN,
  ZeroCliCloudflareDeployer,
  type ZeroCliBrowserHandoffPrepared
} from "./zero-cli.js";

export interface LocalInstallerServerOptions {
  /** Loopback bind port (default 0 for OS-assigned ephemeral port) */
  port?: number;
  /** Optional pre-prepared one-use browser handoff (e.g. from local CLI or test) */
  initialHandoff?: ZeroCliBrowserHandoffPrepared;
  /** Optional default target Worker origin shown in the recovery UI */
  defaultWorkerOrigin?: string;
  defaultAccountId?: string;
  defaultScriptName?: string;
  /** Optional auto-submit on the local handoff page (for browser E2E testing) */
  autoSubmitHandoff?: boolean;
  /** Optional transport overrides (defaults to NodeDnsPinnedHttpTransport) */
  cfHttpFactory?: (rules: readonly { origin: string; pathPrefixes?: readonly string[]; exactPaths?: readonly string[] }[]) => HttpTransport;
  workerHttpFactory?: (workerOrigin: string) => HttpTransport;
  logger?: Logger;
}

export interface RunningLocalInstallerServer {
  readonly server: http.Server;
  readonly listenUrl: string;
  readonly port: number;
  close(): Promise<void>;
}

function renderLocalLayout(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(title)} — XENO Local Installer</title>
${BRAND_ICON_LINKS}
<style>${XENO_BASE_STYLES}</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to content</a>
<header class="brand-bar"><div class="brand-inner">
<span class="wordmark"><img src="/favicon.svg" width="32" height="32" alt="" />XENO</span>
<span class="brand-context">Local setup</span>
</div></header>
<main class="shell shell--form" id="main-content" tabindex="-1"><div class="card">${body}</div></main>
</body>
</html>`;
}

function renderBrowserHandoffFormPage(
  handoff: ZeroCliBrowserHandoffPrepared,
  autoSubmit: boolean
): string {
  return renderLocalLayout(
    "Automatic Browser Handoff Ready",
    `<h1>Continue to Your XENO Deployment</h1>
<p><strong>Target Worker:</strong> <code>${escapeHtml(handoff.workerOrigin)}</code></p>
<p><strong>Existing Secrets Preserved:</strong> ${handoff.preservedExistingSecrets ? "Yes (XENO_STORAGE_KEY and Zotero consumer credentials untouched)" : "Fresh deployment secrets provisioned"}</p>
<div class="note">
  No bootstrap token copy/paste and zero URL secrets: clicking below submits the one-use handoff in the POST body directly to your Worker so your browser receives the OAuth 1.0a callback cookie directly.
</div>
<form id="handoff-form" method="POST" action="${escapeHtml(handoff.handoffActionUrl)}" autocomplete="off">
  <input type="hidden" name="handoff_token" value="${escapeHtml(handoff.handoffToken)}" />
  <button type="submit">Continue to Worker &amp; Bind Owner</button>
</form>${autoSubmit ? `<script>document.getElementById("handoff-form").submit();</script>` : ""}`
  );
}

function renderRecoveryInputPage(defaults: {
  workerOrigin: string;
  accountId: string;
  scriptName: string;
  errorMessage?: string;
}): string {
  return renderLocalLayout(
    "Zero-CLI Existing Worker Recovery",
    `<h1>XENO User-Owned Local Installer (Non-Destructive Recovery)</h1>
<p><a href="/domains">Plan domains for Cloudflare or self-hosting</a></p>
<p>Safely bind owner authority on your already-deployed Cloudflare Worker without touching <code>XENO_STORAGE_KEY</code> or Zotero consumer credentials and without redeploying.</p>
${defaults.errorMessage ? `<p class="err" role="alert">Error: ${escapeHtml(defaults.errorMessage)}</p>` : ""}
<form method="POST" action="/prepare-recovery" autocomplete="off">
  <label for="worker_origin">Existing Worker Public Origin</label>
  <input id="worker_origin" name="worker_origin" type="url" required value="${escapeHtml(defaults.workerOrigin)}" placeholder="https://xeno-mcp.your-subdomain.workers.dev" />
  <label for="account_id">Cloudflare Account ID (32-char hex)</label>
  <input id="account_id" name="account_id" type="text" required value="${escapeHtml(defaults.accountId)}" placeholder="0123456789abcdef0123456789abcdef" />
  <label for="script_name">Cloudflare Worker Script Name</label>
  <input id="script_name" name="script_name" type="text" required value="${escapeHtml(defaults.scriptName)}" />
  <label for="cf_api_token">Scoped Cloudflare API Token (Workers Scripts:Edit + Account Settings:Read — memory-only, never saved)</label>
  <input id="cf_api_token" name="cf_api_token" type="password" required />
  <label class="check"><input type="checkbox" name="confirm_account" value="1" required /><span>I confirm this is my own Cloudflare account.</span></label>
  <label class="check"><input type="checkbox" name="confirm_target" value="1" required /><span>I confirm ONLY <code>XENO_INSTALL_HANDOFF_HASH</code> will be updated (preserving existing storage key &amp; Zotero secrets; zero redeploy).</span></label>
  <label class="check"><input type="checkbox" name="confirm_permissions" value="1" required /><span>I confirm read-only default permissions and browser-bound Zotero OAuth 1.0a login.</span></label>
  <button type="submit">Provision One-Use Handoff &amp; Open Worker</button>
</form>`
  );
}

async function readLocalBody(req: http.IncomingMessage, maxBytes = 16 * 1024): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const ch of req) {
    const buf = Buffer.isBuffer(ch) ? ch : Buffer.from(ch as Uint8Array);
    total += buf.byteLength;
    if (total > maxBytes) throw new Error("Request body too large");
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function startLocalZeroCliInstallerServer(
  options: LocalInstallerServerOptions = {}
): Promise<RunningLocalInstallerServer> {
  const logger = options.logger ?? new RedactingLogger();
  const crypto = new WebCryptoProvider();
  const clock = new SystemClock();

  // Single-use in-memory handoff slot (cleared immediately after serving once!)
  let pendingHandoff: ZeroCliBrowserHandoffPrepared | null = options.initialHandoff ?? null;

  let boundPort = 0;
  const server = http.createServer(async (req, res) => {
    const expectedHost = `127.0.0.1:${boundPort}`;
    const incomingHost = (req.headers.host ?? "").trim().toLowerCase();
    if (incomingHost !== expectedHost && incomingHost !== `localhost:${boundPort}`) {
      res.writeHead(403, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
      res.end("Forbidden host");
      return;
    }

    const baseHeaders = {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      // Must be `strict-origin-when-cross-origin` (NOT `same-origin`) on the local loopback
      // installer page so real browsers (Firefox/WebKit) send `Origin: http://127.0.0.1:<port>`
      // rather than `Origin: null` when POSTing the handoff form to the remote https:// Worker!
      "Referrer-Policy": "strict-origin-when-cross-origin"
    };

    const url = new URL(req.url ?? "/", `http://${expectedHost}`);
    const method = (req.method ?? "GET").toUpperCase();

    try {
      if (url.origin === `http://${expectedHost}`) {
        const icon = brandIconResponse(url.pathname, method);
        if (icon) {
          res.writeHead(icon.status, Object.fromEntries(icon.headers));
          res.end(icon.body ? Buffer.from(await icon.arrayBuffer()) : undefined);
          return;
        }
      }

      if (url.pathname === "/domains" && !url.search && url.origin === `http://${expectedHost}`) {
        const response = domainSetup(method, req.headers.origin ?? null, `http://${incomingHost}`,
          req.headers["content-type"] ?? "", method === "POST" ? await readLocalBody(req) : "");
        res.writeHead(response.status, Object.fromEntries(response.headers));
        res.end(await response.text());
        return;
      }

      if (method === "GET" && url.pathname === "/") {
        if (pendingHandoff) {
          const handoff = pendingHandoff;
          pendingHandoff = null; // One-time render; never retain handoff token in memory!
          res.writeHead(200, baseHeaders);
          res.end(renderBrowserHandoffFormPage(handoff, options.autoSubmitHandoff === true));
          return;
        }
        res.writeHead(200, baseHeaders);
        res.end(
          renderRecoveryInputPage({
            workerOrigin: options.defaultWorkerOrigin ?? "",
            accountId: options.defaultAccountId ?? "",
            scriptName: options.defaultScriptName ?? "xeno-mcp"
          })
        );
        return;
      }

      if (method === "POST" && url.pathname === "/prepare-recovery") {
        const reqOrigin = req.headers.origin;
        if (reqOrigin && reqOrigin !== `http://${expectedHost}` && reqOrigin !== `http://localhost:${boundPort}`) {
          res.writeHead(403, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
          res.end("Cross-origin POST rejected");
          return;
        }
        const raw = await readLocalBody(req);
        const form = new URLSearchParams(raw);
        const workerOrigin = validatePublicOrigin((form.get("worker_origin") ?? "").trim());
        const accountId = (form.get("account_id") ?? "").trim();
        const scriptName = (form.get("script_name") ?? "").trim();
        const apiToken = (form.get("cf_api_token") ?? "").trim();

        const cfRules = [{ origin: CLOUDFLARE_API_ORIGIN, pathPrefixes: ["/client/v4/"] }];
        const cfHttp = options.cfHttpFactory
          ? options.cfHttpFactory(cfRules)
          : new NodeDnsPinnedHttpTransport({ rules: cfRules });
        const workerHttp = options.workerHttpFactory
          ? options.workerHttpFactory(workerOrigin)
          : new NodeDnsPinnedHttpTransport({
              rules: [{ origin: workerOrigin, exactPaths: ["/health"] }]
            });

        const deployer = new ZeroCliCloudflareDeployer({
          auth: { mode: "scoped_api_token", apiToken },
          cfHttp,
          workerHttp,
          crypto,
          clock,
          logger
        });

        const prepared = await deployer.recoverExistingWorkerHandoff({
          accountId,
          scriptName,
          publicOrigin: workerOrigin,
          confirmation: {
            confirmedAccount: form.get("confirm_account") === "1",
            confirmedTarget: form.get("confirm_target") === "1",
            confirmedPermissions: form.get("confirm_permissions") === "1",
            allowWrite: false,
            explicitWriteApproval: false
          }
        });

        res.writeHead(200, baseHeaders);
        res.end(renderBrowserHandoffFormPage(prepared, options.autoSubmitHandoff === true));
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
      res.end("Not found");
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Recovery failed";
      res.writeHead(400, baseHeaders);
      res.end(
        renderRecoveryInputPage({
          workerOrigin: options.defaultWorkerOrigin ?? "",
          accountId: options.defaultAccountId ?? "",
          scriptName: options.defaultScriptName ?? "xeno-mcp",
          errorMessage: msg
        })
      );
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });

  boundPort = (server.address() as AddressInfo).port;
  const listenUrl = `http://127.0.0.1:${boundPort}`;

  return {
    server,
    listenUrl,
    port: boundPort,
    async close(): Promise<void> {
      pendingHandoff = null;
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    }
  };
}
