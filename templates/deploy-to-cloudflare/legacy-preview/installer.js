/**
 * XENO — Zero-CLI browser installer UI logic (Phase 13).
 * Pure client-side Web Crypto secret/handoff preview + explicit account/target/permissions
 * confirmation, read-only default, Wrangler OAuth client misuse guard, and zero central
 * credential retention.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

(function () {
  const hostSelect = document.getElementById("host-target");
  const cfAccountFields = document.getElementById("cf-account-fields");
  const cfAccountIdInput = document.getElementById("cf-account-id");
  const cfScriptNameInput = document.getElementById("cf-script-name");
  const cfAuthModeSelect = document.getElementById("cf-auth-mode");
  const cfOauthClientRow = document.getElementById("cf-oauth-client-row");
  const cfOauthClientIdInput = document.getElementById("cf-oauth-client-id");
  const originInput = document.getElementById("public-origin");
  const originError = document.getElementById("origin-error");
  const allowWriteOptin = document.getElementById("allow-write-optin");
  const permModeLabel = document.getElementById("perm-mode-label");
  const confirmAccount = document.getElementById("confirm-account");
  const confirmTarget = document.getElementById("confirm-target");
  const confirmPermissions = document.getElementById("confirm-permissions");
  const confirmError = document.getElementById("confirm-error");
  const callbackPreview = document.getElementById("callback-url-preview");
  const mcpPreview = document.getElementById("mcp-url-preview");
  const claimPreview = document.getElementById("claim-url-preview");
  const enrollPreview = document.getElementById("enroll-url-preview");
  const clientMcpUrl = document.getElementById("client-mcp-url");
  const generateBtn = document.getElementById("generate-btn");
  const cloudflareSecretsPanel = document.getElementById("cloudflare-secrets-panel");
  const nodeSecretsPanel = document.getElementById("node-secrets-panel");
  const secretsOutput = document.getElementById("secrets-output");
  const outStorageKey = document.getElementById("out-storage-key");
  const outBootstrapHash = document.getElementById("out-bootstrap-hash");
  const outBootstrapToken = document.getElementById("out-bootstrap-token");
  const deployCommands = document.getElementById("deploy-commands");

  const FORBIDDEN_WRANGLER_IDS = new Set([
    "54d11594-84e4-41aa-b438-e81b8fa78ee7",
    "wrangler",
    "cloudflare-wrangler"
  ]);

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function bytesToBase64Url(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function validateOrigin(raw) {
    const trimmed = raw.trim();
    if (!trimmed) return { ok: false, error: "" };
    if (/[\x00-\x1f\x7f\s#?\\]/.test(trimmed)) {
      return { ok: false, error: "Origin must not include whitespace, query, fragment, or backslashes." };
    }
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { ok: false, error: "Enter a valid bare origin, e.g. https://xeno-mcp.example.workers.dev" };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, error: "Origin must not contain userinfo." };
    }
    if (parsed.pathname !== "/" && parsed.pathname !== "") {
      return { ok: false, error: "Origin must not include a path." };
    }
    if (trimmed !== parsed.origin) {
      return { ok: false, error: "Remove any trailing slash so the origin is in canonical form." };
    }
    const isHttps = parsed.protocol === "https:";
    const isLoopback =
      parsed.protocol === "http:" &&
      (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]");
    if (!isHttps && !isLoopback) {
      return { ok: false, error: "Use https:// (or loopback http://127.0.0.1:<port> for local Node host)." };
    }
    return { ok: true, origin: parsed.origin };
  }

  function shellSingleQuote(s) {
    return "'" + s.replace(/'/g, "'\"'\"'") + "'";
  }

  function validateConfirmation(isCloudflare) {
    if (!confirmAccount.checked || !confirmTarget.checked || !confirmPermissions.checked) {
      return {
        ok: false,
        error: "Check all three explicit confirmation boxes (account, target, and permissions) first."
      };
    }
    if (isCloudflare && cfAuthModeSelect.value === "self_managed_oauth_pkce") {
      const cid = (cfOauthClientIdInput.value || "").trim().toLowerCase();
      if (!cid || FORBIDDEN_WRANGLER_IDS.has(cid) || cid.includes("wrangler")) {
        return {
          ok: false,
          error: "Wrangler's first-party OAuth client is strictly forbidden; enter your own domain-verified Cloudflare OAuth client_id or switch to Scoped API Token."
        };
      }
    }
    return { ok: true };
  }

  function render() {
    const target = hostSelect.value;
    const isCloudflare = target === "cloudflare";
    cloudflareSecretsPanel.hidden = !isCloudflare;
    cfAccountFields.hidden = !isCloudflare;
    nodeSecretsPanel.hidden = isCloudflare;
    cfOauthClientRow.hidden = !(isCloudflare && cfAuthModeSelect.value === "self_managed_oauth_pkce");
    permModeLabel.textContent = allowWriteOptin.checked
      ? "read + explicit write opt-in"
      : "read-only default";

    const v = validateOrigin(originInput.value);
    if (!v.ok) {
      if (v.error) {
        originError.textContent = v.error;
        originError.hidden = false;
      } else {
        originError.hidden = true;
      }
      callbackPreview.textContent = "Enter a valid origin above";
      mcpPreview.textContent = "Enter a valid origin above";
      claimPreview.textContent = "Enter a valid origin above";
      enrollPreview.textContent = "<your-origin>/admin/enroll";
      clientMcpUrl.textContent = "<your-origin>/mcp";
      deployCommands.textContent = "Enter a valid origin and confirm account/target/permissions above.";
      return;
    }

    originError.hidden = true;
    const origin = v.origin;
    callbackPreview.textContent = origin + "/admin/zotero/callback";
    mcpPreview.textContent = origin + "/mcp";
    claimPreview.textContent = "POST " + origin + "/admin/install/claim (X-Xeno-Install-Handoff header)";
    enrollPreview.textContent = origin + "/admin/enroll";
    clientMcpUrl.textContent = origin + "/mcp";

    const modeText = allowWriteOptin.checked ? "read+write (explicit opt-in)" : "read-only (default)";
    if (isCloudflare) {
      const acct = (cfAccountIdInput.value || "<your-32-hex-account-id>").trim();
      const script = (cfScriptNameInput.value || "xeno-mcp").trim();
      const authSummary =
        cfAuthModeSelect.value === "scoped_api_token"
          ? "Scoped Cloudflare API Token (Workers Scripts:Edit + Account Settings:Read; memory-only session)"
          : "Operator Self-Managed Cloudflare OAuth 2.0 PKCE client (never Wrangler's client)";
      deployCommands.textContent = JSON.stringify(
        {
          target: "cloudflare-workers-sqlite-do",
          accountId: acct,
          scriptName: script,
          publicOrigin: origin,
          durableObjectBinding: "XENO_LEDGER (XenoLedgerDO, new_sqlite_classes)",
          kvNamespaces: 0,
          authMode: authSummary,
          permissionsMode: modeText,
          centralCredentialRetention: false,
          automaticSecrets: ["XENO_STORAGE_KEY", "XENO_INSTALL_HANDOFF_HASH"],
          ownershipHandoff: `POST ${origin}/admin/install/claim (header X-Xeno-Install-Handoff; never in URL)`,
          zoteroManualPrereq: {
            url: "https://www.zotero.org/oauth/apps",
            callbackUrl: `${origin}/admin/zotero/callback`,
            note: "Zotero has no programmatic app registration API; register once and supply consumer key/secret to your own Worker."
          }
        },
        null,
        2
      );
    } else {
      deployCommands.textContent = [
        "# Zero-CLI / Local Node SQLite Host (loopback 127.0.0.1, DNS-to-connect pinning, rollback witness)",
        "npm ci && npm run build",
        `npm run setup:local -- --origin ${shellSingleQuote(origin)}`,
        "# Permissions mode: " + modeText,
        "# Automatic ownership handoff: POST " + origin + "/admin/install/claim (header X-Xeno-Install-Handoff)"
      ].join("\n");
    }
  }

  generateBtn.addEventListener("click", async () => {
    const isCloudflare = hostSelect.value === "cloudflare";
    const conf = validateConfirmation(isCloudflare);
    if (!conf.ok) {
      confirmError.textContent = conf.error;
      confirmError.hidden = false;
      return;
    }
    confirmError.hidden = true;

    const keyBytes = new Uint8Array(32);
    const handoffBytes = new Uint8Array(32);
    crypto.getRandomValues(keyBytes);
    crypto.getRandomValues(handoffBytes);

    const storageKey = bytesToHex(keyBytes);
    const handoffToken = "xeno_ih_" + bytesToBase64Url(handoffBytes);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(handoffToken));
    const handoffHash = bytesToHex(new Uint8Array(digest));

    outStorageKey.textContent = storageKey;
    outBootstrapHash.textContent = handoffHash;
    outBootstrapToken.textContent = handoffToken;
    secretsOutput.hidden = false;
    render();
  });

  hostSelect.addEventListener("change", render);
  cfAuthModeSelect.addEventListener("change", render);
  cfAccountIdInput.addEventListener("input", render);
  cfScriptNameInput.addEventListener("input", render);
  cfOauthClientIdInput.addEventListener("input", render);
  allowWriteOptin.addEventListener("change", render);
  originInput.addEventListener("input", render);
  render();
})();
