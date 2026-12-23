import { escapeHtml as esc } from "../core/validation.js";
import { renderProviderMark } from "./connection-icon-ui.js";
import { PROVIDER_SETTINGS_PATH, ZOTERO_APP_FIELD_LIMIT, type ZoteroProviderSettings } from "./provider-settings.js";

export function renderProviderSettings(input: {
  zotero: Awaited<ReturnType<ZoteroProviderSettings["status"]>>;
  callbackUrl: string;
  csrfToken?: string;
  canVerify: boolean;
  secure: boolean;
  microsoft: { device: "official" | "host" | "unavailable"; authority?: string; browserOAuth: boolean };
  notice?: string;
}) {
  const { zotero, microsoft } = input;
  const status = zotero.environment === "configured" ? "Configured on the host"
    : zotero.environment === "incomplete" ? "Incomplete host configuration"
    : zotero.stored ? "Configured in the vault" : "Unconfigured";
  const verb = zotero.stored ? "Replace" : "Save";
  const fields = (action: string) => `
<input type="hidden" name="csrf_token" value="${esc(input.csrfToken ?? "")}">
<input type="hidden" name="revision" value="${zotero.revision}">
<input type="hidden" name="grant">
<input type="hidden" name="action" value="${action}">`;
  const controls = !input.secure ? "<p>Provider credential changes require HTTPS.</p>"
    : !zotero.storageSupported ? "<p>This host does not support vault configuration for Zotero.</p>"
    : zotero.environment !== "absent" ? `<p>${zotero.environment === "incomplete"
      ? "Set both host values to enable Zotero sign-in." : "The host pair is active for Zotero sign-in."}
Manage both values on the host.${zotero.stored ? " The vault pair is inactive while host credentials are set." : ""}</p>`
    : !input.canVerify ? '<p><a href="/admin#security">Register an owner passkey</a> to change Zotero app credentials.</p>'
    : `<div data-provider-step-up="${zotero.revision}">
<div class="actions"><button id="xeno-passkey-stepup-btn" type="button" class="secondary">Verify with passkey</button></div>
<p id="xeno-passkey-status" role="status" aria-live="polite" style="display:none;"></p>
<form method="post" action="${PROVIDER_SETTINGS_PATH}" autocomplete="off">${fields("save")}
<label>Zotero client key <input type="password" name="clientKey" maxlength="${ZOTERO_APP_FIELD_LIMIT}" required autocomplete="new-password" spellcheck="false"></label>
<label>Zotero client secret <input type="password" name="clientSecret" maxlength="${ZOTERO_APP_FIELD_LIMIT}" required autocomplete="new-password" spellcheck="false"></label>
${zotero.stored ? '<label><input type="checkbox" name="confirm" value="yes" required> Replace the stored app credentials.</label>' : ""}
<div class="actions"><button type="submit" class="primary" disabled>${verb} credentials</button></div>
</form>
${zotero.stored ? `<details><summary>Remove stored credentials</summary>
<form method="post" action="${PROVIDER_SETTINGS_PATH}">${fields("remove")}
<p>Removing the stored app disables Zotero OAuth sign-in until another app is configured.</p>
<label><input type="checkbox" name="confirm" value="yes" required> Remove the stored app credentials.</label>
<div class="actions"><button type="submit" class="danger" disabled>Remove credentials</button></div>
</form></details>` : ""}
</div>`;

  const deviceStatus = microsoft.device === "official" ? "Official XENO public client is active."
    : microsoft.device === "host" ? "A host-configured public client is active." : "Device sign-in is unavailable on this host.";
  return `<header class="page-heading"><h1>Provider settings</h1>
<p><a href="/admin/connections/providers">Connect provider accounts</a></p></header>
${input.notice ? `<p role="status">${esc(input.notice)}</p>` : ""}
<div class="provider-grid">
<section class="card" aria-labelledby="settings-zotero">
<div class="provider-heading">${renderProviderMark("zotero")}<h2 id="settings-zotero">Zotero OAuth</h2></div>
<p><strong>${status}</strong></p>
<p><a href="https://www.zotero.org/oauth/apps" rel="noreferrer">Register an app in Zotero</a> with this callback URL.</p>
<label>Callback URL <textarea id="zotero-provider-callback" rows="2" readonly spellcheck="false">${esc(input.callbackUrl)}</textarea></label>
<div class="actions"><button type="button" class="secondary" id="zotero-copy-callback">Copy callback URL</button></div>
<p id="zotero-copy-status" role="status" hidden></p>
<p>Saved credentials apply to new and reconnecting personal-library OAuth sign-ins. Changes cancel unfinished sign-ins. Existing library API keys, MCP grants, and legacy Zotero owner sign-in are preserved.</p>
${controls}
</section>
<section class="card" aria-labelledby="settings-microsoft">
<div class="provider-heading">${renderProviderMark("microsoft")}<h2 id="settings-microsoft">Microsoft</h2></div>
<h3>Device sign-in</h3>
<p><strong>${deviceStatus}</strong>${microsoft.authority ? ` Authority <code>${esc(microsoft.authority)}</code>.` : ""} Device sign-in uses a public client ID.</p>
<p>An authorized Entra public client can be configured on the host. Changing the client or authority can interrupt refresh and reconnection for existing Microsoft device connections.</p>
<h3>Browser OAuth</h3>
<p><strong>${microsoft.browserOAuth ? "Configured on the host" : "Unconfigured"}</strong></p>
<p>Browser OAuth uses a separate Entra app and host configuration. Existing Access Token connections use their own tokens.</p>
</section>
</div>
<script src="/admin/assets/passkey-ui.js" defer></script>`;
}
