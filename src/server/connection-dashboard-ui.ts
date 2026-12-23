import type { PublicConnectionSummary } from "../core/control-plane-store.js";
import { escapeHtml as esc } from "../core/validation.js";
import { lifecycleActions } from "./connection-lifecycle-ui.js";
import { appearancePath, renderProviderMark, type ConnectionAppearance } from "./connection-icon-ui.js";

const dateFormat = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });

function dateTime(ms: number): string {
  const date = new Date(ms);
  return Number.isFinite(date.getTime()) ? `<time datetime="${date.toISOString()}">${dateFormat.format(date)} UTC</time>` : "Unavailable";
}

function credentialGuidance(conn: PublicConnectionSummary): string {
  if (conn.status === "disabled") return "Enable this connection before using its tools or renewing credentials.";
  if (conn.graphGrant === "manual") {
    return "Manual Access Tokens expire. Replace the token for the same account and authorize your MCP clients again.";
  }
  const managed = conn.authMode === "oauth2_graph_managed" || conn.authMode === "zotero_personal_read";
  if (conn.status === "needs_reauth") {
    if (managed) return "Reconnect with the original account, then authorize your MCP clients again.";
    if (conn.verificationUrl) return "Reauthenticate with the original account, then authorize your MCP clients again.";
    return "Return to this connection’s original provider setup to restore access.";
  }
  if (conn.authMode === "oauth2_graph_managed") {
    return "An ordinary read can refresh Microsoft credentials before you start a new batch. XENO never replays batches automatically. If Microsoft asks you to sign in again, use Reconnect.";
  }
  if (conn.authMode === "oauth2_authorization_code") {
    return "Use Refresh credentials to renew the provider token. If sign-in is required, use your original provider setup.";
  }
  if (conn.authMode === "zotero_personal_read") return "If your Zotero key changes, use Reconnect with a key from the same library.";
  return "";
}

function connectionCard(conn: PublicConnectionSummary, csrf: string, appearance?: ConnectionAppearance): string {
  const id = esc(conn.connectionId);
  const status = conn.status === "active" ? "Active" : conn.status === "disabled" ? "Disabled" :
    conn.graphGrant === "manual" ? "Access Token required" : "Sign-in required";
  const refreshable = (conn.authMode === "oauth2_graph_managed" && conn.graphGrant !== "manual") ||
    conn.authMode === "oauth2_authorization_code";
  const action = (name: string, label: string, danger = false) =>
    `<form method="POST" action="/admin/connections/${id}/${name}"><input type="hidden" name="csrf_token" value="${esc(csrf)}" />
<button type="submit" class="${danger ? "danger" : "secondary"}">${label}</button></form>`;
  const guidance = credentialGuidance(conn);
  return `<article class="card service" id="${id}" aria-labelledby="name-${id}" tabindex="-1"
    data-status="${esc(conn.status)}" data-search="${esc([conn.displayName, conn.alias, conn.providerId, conn.providerSubject].join(" "))}">
  <div class="service-id">${renderProviderMark(appearance?.mark ?? "generic-0", appearance?.icon?.hasIcon ? conn.connectionId : undefined)}
    <div><h3 id="name-${id}">${esc(conn.displayName)}</h3><p class="muted">${esc(conn.alias)}</p></div>
  </div>
  <p class="service-state"><span class="state ${esc(conn.status)}">${status}</span><span class="muted">${conn.toolCount} ${conn.toolCount === 1 ? "tool" : "tools"}</span></p>
  <div><p class="scope-label">Approved scopes</p>
  ${conn.approvedScopes.length ? `<ul class="scope-list" role="list">${conn.approvedScopes.map(s => `<li><code>${esc(s)}</code></li>`).join("")}</ul>`
    : '<p class="muted">No approved scopes</p>'}</div>
  ${guidance ? `<p class="service-guidance${conn.status === "needs_reauth" ? " attention" : ""}">${guidance}</p>` : ""}
  <div class="service-tools">
    ${lifecycleActions(conn)}
    ${appearance?.icon ? `<a class="icon-settings-link" href="${esc(appearancePath(conn.connectionId))}" aria-label="${appearance.icon.hasIcon ? "Change icon" : "Add icon"} for ${esc(conn.alias)}">${appearance.icon.hasIcon ? "Change icon" : "Add icon"}</a>` : ""}
    <details><summary>Details &amp; access</summary>
      <p>Each MCP client needs a separate grant from XENO for this connection.</p>
      <dl class="metadata">
        <dt>Provider account</dt><dd>${esc(conn.providerSubject)}</dd>
        <dt>Provider</dt><dd><code>${esc(conn.providerId)}</code></dd>
        <dt>MCP endpoint</dt><dd><code>${esc(conn.perConnectionMcpPath)}</code></dd>
        <dt>Unified prefix</dt><dd><code>${esc(conn.toolPrefix)}</code></dd>
        <dt>Generation</dt><dd>${conn.connectionGeneration}</dd>
        <dt>Created</dt><dd>${dateTime(conn.createdAtMs)}</dd>
        <dt>Last updated</dt><dd>${dateTime(conn.updatedAtMs)}</dd>
        ${conn.credentialExpiresAtMs === null ? "" : `<dt>Credential expiry</dt><dd>${dateTime(conn.credentialExpiresAtMs)}</dd>`}
      </dl>
      <div class="actions">
        ${conn.status === "disabled" ? action("enable", "Enable") : action("disable", "Disable")}
        ${refreshable && conn.status === "active" ? action("refresh", "Refresh credentials") : ""}
        ${action("delete", "Delete", true)}
      </div>
    </details>
  </div>
</article>`;
}

export function connectionCards(connections: readonly PublicConnectionSummary[], csrf: string, independent: boolean,
  appearance?: ReadonlyMap<string, ConnectionAppearance>): string {
  if (!connections.length) {
    return `<div class="card"><h3>No connections yet</h3><p class="muted">${independent
      ? "Connect a provider account or import an API specification to make approved operations available to MCP clients."
      : "Migrate the existing binding or connect another service to give MCP clients access to its tools."}</p></div>`;
  }
  return `<div class="filters">
<label for="lc-search"><span class="search-label">Search connections <kbd class="search-shortcut" aria-hidden="true" hidden></kbd></span>
<input type="search" id="lc-search" autocomplete="off" placeholder="Service, alias or account"></label>
<label for="lc-filter">Status<select id="lc-filter"><option value="">All statuses</option><option value="active">Active</option>
<option value="needs_reauth">Sign-in required</option><option value="disabled">Disabled</option></select></label>
</div>
<p id="lc-count" role="status" aria-live="polite">Showing all ${connections.length}</p>
<div class="connection-grid">${connections.map(conn => connectionCard(conn, csrf, appearance?.get(conn.connectionId))).join("\n")}</div>`;
}

export function connectionActivity(connections: readonly PublicConnectionSummary[]): string {
  const latest = [...connections].sort((a, b) => b.updatedAtMs - a.updatedAtMs).slice(0, 6);
  return `<section class="workspace-section" id="activity" aria-labelledby="activity-title" tabindex="-1">
<h2 id="activity-title">Connection activity</h2>
${latest.length ? `<p class="muted">Most recent change recorded for each connection shown.</p>
<ul class="activity-list" role="list">${latest.map(conn => `<li><a href="#${esc(conn.connectionId)}" data-activity-connection>${esc(conn.displayName)} <span class="muted">· ${esc(conn.alias)}</span></a>${dateTime(conn.updatedAtMs)}</li>`).join("")}</ul>`
    : '<p class="muted">Connection updates will appear here after you connect a service.</p>'}
</section>`;
}
