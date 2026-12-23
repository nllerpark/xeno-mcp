import type { PublicConnectionSummary } from "../core/control-plane-store.js";
import { escapeHtml as esc } from "../core/validation.js";
import { CONSUMER_TENANT, GRAPH_PROFILES } from "../services/microsoft/graph-oauth.js";
import { GRAPH_ACCESS_TOKEN_MAX_LENGTH } from "../services/microsoft/graph-access-token.js";
import { TODO_STATUSES } from "../services/migration/todo-mapping.js";
import type { TodoMigration } from "../services/migration/todo-migration.js";
import { renderProviderMark } from "./connection-icon-ui.js";
import { PROVIDER_SETTINGS_PATH } from "./provider-settings.js";

const root = "/admin/connections";
const csrfInput = (csrf: string) => `<input type="hidden" name="csrf_token" value="${esc(csrf)}">`;
const hidden = (name: string, value: string) => `<input type="hidden" name="${name}" value="${esc(value)}">`;
const alias = '<label>Connection alias <input type="text" name="alias" maxlength="32" required autocomplete="off"></label>';
const optionalAlias = `<details><summary>Choose a connection alias (optional)</summary>
<label>Alias <input type="text" name="alias" minlength="2" maxlength="32" autocomplete="off"></label>
<p>Leave blank for an automatic name, or use lowercase letters, digits and single underscores. Start with a letter.</p></details>`;
const button = (text: string) => `<div class="actions"><button type="submit">${text}</button></div>`;

export function providerForms(csrf: string, connections: PublicConnectionSummary[], graphAuthority: string | undefined, zoteroOAuth: boolean, deviceAuthority?: string): string {
  const audience = (value: string) => {
    const authority = value.toLowerCase();
    const personal = "a personal Microsoft account (Outlook.com, Hotmail, Live, Xbox or Microsoft 365 Personal)";
    return authority === "common" ? `${personal} or a work or school account`
      : authority === "consumers" || authority === CONSUMER_TENANT ? personal
      : authority === "organizations" ? "a work or school account" : "an account in the configured Microsoft tenant";
  };
  const microsoft = Object.entries(GRAPH_PROFILES).map(([profile, { name, scope }]) => {
    const managed = connections.filter((conn) => conn.authMode === "oauth2_graph_managed" && conn.providerId === profile &&
      conn.status !== "disabled" && conn.graphGrant !== "manual" && (conn.graphGrant === "device" ? deviceAuthority : graphAuthority));
    const reads = profile === "ms-todo" ? "Read task lists and tasks" : "Read notebook, section and page metadata";
    const codeStart = root + "/microsoft/start";
    const deviceStart = root + "/microsoft/device/start";
    return `<section class="card" aria-labelledby="provider-${profile}">
<div class="provider-heading">${renderProviderMark("microsoft")}<h2 id="provider-${profile}">${name}</h2></div>
<p>${reads} (<code>${scope}</code>).</p>
${graphAuthority || deviceAuthority ? `<form class="provider-methods" method="post" action="${graphAuthority ? codeStart : deviceStart}">${csrfInput(csrf)}${hidden("profile", profile)}${optionalAlias}
${graphAuthority ? `<p>Browser sign-in supports ${audience(graphAuthority)}.</p>${button("Connect " + name)}` : ""}
${deviceAuthority ? `<p>Device-code sign-in supports ${audience(deviceAuthority)}.</p>
<div class="actions"><button class="primary" type="submit" formaction="${deviceStart}">Connect ${name} with a device code</button></div>` : ""}</form>` : ""}
<details${graphAuthority || deviceAuthority ? "" : " open"}><summary>${graphAuthority || deviceAuthority ? "Use an Access Token instead" : "Connect with an Access Token"}</summary>
<form method="post" action="${root}/microsoft/access-token">${csrfInput(csrf)}${hidden("profile", profile)}${optionalAlias}
<label>Access Token <input type="password" name="accessToken" maxlength="${GRAPH_ACCESS_TOKEN_MAX_LENGTH}" required autocomplete="new-password" spellcheck="false"></label>
<p>Use a delegated Microsoft Graph token with <code>User.Read</code> and <code>${scope}</code>. XENO uses it for up to one hour. It does not refresh automatically.</p>
${button("Verify and connect with Access Token")}</form></details>
${managed.length ? '<p class="muted">Reconnect with the original account. MCP clients will need new consent.</p>' : ""}
${managed.map((conn) => {
  const device = conn.graphGrant === "device";
  return `<form method="post" action="${device ? deviceStart : codeStart}">${csrfInput(csrf)}${hidden("profile", profile)}
${hidden("connectionId", conn.connectionId)}${button(`Reconnect ${esc(conn.alias)}${device ? " with a device code" : ""}`)}</form>`;
}).join("")}</section>`;
  }).join("");
  return `<header class="page-heading"><h1>Connect provider accounts</h1>
<p>Choose a service and review what XENO can access. You can add a connection icon after sign-in. Each MCP client needs a separate grant.</p>
<p><a href="${PROVIDER_SETTINGS_PATH}">Provider settings</a>${graphAuthority ? "" : " · Microsoft browser OAuth is unconfigured"}</p></header>
<div class="provider-grid">
<section class="card" aria-labelledby="provider-zotero">
<div class="provider-heading">${renderProviderMark("zotero")}<h2 id="provider-zotero">Zotero personal library</h2></div>
<p>Read items and collections (<code>zotero:read</code>). Enable note access on the key if you need note content.</p>
<form method="post" action="${root}/zotero/key">${csrfInput(csrf)}${alias}
<label>Personal API key <input type="password" name="key" maxlength="128" required autocomplete="new-password"></label>
<div class="actions"><button class="primary" type="submit">Verify key and connect</button></div></form>
${zoteroOAuth ? `<form method="post" action="${root}/zotero/start">${csrfInput(csrf)}${alias}${button("Connect with Zotero OAuth")}</form>`
  : `<p>Zotero OAuth is unconfigured. <a href="${PROVIDER_SETTINGS_PATH}#settings-zotero">Set up Zotero OAuth</a></p>`}
</section>
${microsoft}
</div>`;
}

export function migrationForm(csrf: string, connections: PublicConnectionSummary[], previews: { id: string }[]): string {
  const options = (match: (c: PublicConnectionSummary) => boolean) => connections.filter((c) => c.status === "active" && match(c))
    .map((c) => `<option value="${esc(c.connectionId)}">${esc(c.alias)}</option>`).join("");
  return `<h1>Microsoft To Do to ClickUp</h1>
<form method="post" action="${root}/migration/preview">${csrfInput(csrf)}
<label>Microsoft To Do connection <select name="sourceConnection" required><option value="">Select a connection</option>${options((c) => c.authMode === "oauth2_graph_managed" && c.providerId === "ms-todo")}</select></label>
<label>Source task list ID <input type="text" name="sourceList" required maxlength="256"></label>
<label>ClickUp connection <select name="targetConnection" required><option value="">Select a connection</option>${options((c) => c.authMode === "api_key_authorization")}</select></label>
<label>Destination list ID <input type="text" name="targetList" required inputmode="numeric" maxlength="24"></label>
<label>ClickUp assignee user ID <input type="text" name="assignee" inputmode="numeric" maxlength="10" placeholder="Leave blank to create unassigned tasks"></label>
<fieldset><legend>Destination status names</legend>
${TODO_STATUSES.map((status) => `<label>${status} <input type="text" name="${status}" required maxlength="128"></label>`).join("")}
</fieldset>
<label><input type="checkbox" name="fieldDecisions" required> Copy titles and plain text. Preserve exact UTC due times. Skip tasks that require other body or date conversions.</label>
<p>Related checklist items, linked resources, attachments and source history require separate review. The preview checks fields present on the Graph task response.</p>
<label><input type="checkbox" name="acknowledgeUnmapped" required> I have reviewed which fields are in scope.</label>
${button("Preview without creating tasks")}</form>
${previews.length ? `<h2>Saved previews</h2><ul>${previews.map(({ id }) =>
  `<li><a href="${root}/migration?preview=${encodeURIComponent(id)}">${esc(id)}</a></li>`).join("")}</ul>` : ""}
<p><a href="/admin">Back to admin</a></p>`;
}

export function migrationReview(csrf: string, preview: Awaited<ReturnType<TodoMigration["view"]>>): string {
  return `<h1>Review migration preview</h1>
<p>Microsoft list <code>${esc(preview.input.sourceList)}</code> to ClickUp list <code>${esc(preview.input.targetList)}</code>. ${preview.tasks.length} source tasks.</p>
<p>Review the proposed fields before creating each task. To check an uncertain write, XENO searches ClickUp for its migration marker.</p>
${preview.tasks.map((task) => {
  const receipt = task.receipt;
  const verification = receipt?.verification;
  const displayed = receipt?.originalDraft ?? (receipt?.state === "confirmed" ? null : task.body);
  const canCheck = receipt && (receipt.state !== "confirmed" ||
    (receipt.originalDraft !== null && verification?.state !== "verified"));
  return `<section class="card"><h2>${esc(displayed?.name || task.title || task.id)}</h2>
${!receipt && task.findings.length ? `<ul>${task.findings.map((entry) => `<li>${esc(entry)}</li>`).join("")}</ul>` : ""}
${receipt?.state === "confirmed" && receipt.targetId ? `<p>ClickUp task <code>${esc(receipt.targetId)}</code> located.</p>` : ""}
${receipt?.draftChanged ? "<p>This task already has a migration receipt under an earlier mapping. The original request is shown below.</p>" : ""}
${receipt && receipt.state !== "confirmed" ? "<p>Write outcome unconfirmed.</p>" : ""}
${verification?.state === "verified" ? "<p>ClickUp readback matched the original task fields.</p>" : ""}
${verification?.state === "unverified" ? "<p>Applied fields remain unverified. Check ClickUp again to confirm them.</p>" : ""}
${verification?.mismatched.length ? `<p>Fields differing from the original request include ${esc(verification.mismatched.join(", "))}.</p>` : ""}
${verification?.unavailable.length ? `<p>Fields ClickUp did not return in a verifiable form include ${esc(verification.unavailable.join(", "))}.</p>` : ""}
${receipt?.state === "confirmed" && !receipt.originalDraft ? "<p>The original request is unavailable. The marker identifies the task, and the applied fields remain unverified.</p>" : ""}
${displayed ? `<p>${receipt?.originalDraft ? "Original request. " : ""}Status <strong>${esc(displayed.status)}</strong>. Assignee ${displayed.assignees.join(", ") || "unassigned"}.
Due ${displayed.due_date === undefined ? "unset" : esc(new Date(displayed.due_date).toISOString())}.</p>
<pre style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(displayed.description)}</pre>` : ""}
${canCheck || (!receipt && task.body) ? `<form method="post" action="${root}/migration/execute">${csrfInput(csrf)}${hidden("preview", preview.id)}
    ${hidden("digest", preview.digest)}${hidden("task", task.id)}${button(receipt ? "Check ClickUp for the task" : "Create this task")}</form>` : ""}
</section>`;
}).join("")}
<form method="post" action="${root}/migration/discard">${csrfInput(csrf)}${hidden("preview", preview.id)}${button("Discard preview")}</form>
<p><a href="${root}/migration">Back to migration setup</a></p>`;
}
