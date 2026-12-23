import type { ServiceConnectionRecord } from "../core/control-plane-store.js";
import { XenoError } from "../core/types.js";
import { escapeHtml as esc } from "../core/validation.js";
import { ACADEMIC_FIELDS, academicSettings, type AcademicSettings } from "../services/academic/contract.js";

export const ACADEMIC_PATH = "/admin/connections/academic";
const LABELS: Record<typeof ACADEMIC_FIELDS[number], string> = {
  openAlexKey: "OpenAlex API key",
  semanticScholarKey: "Semantic Scholar API key",
  crossrefKey: "Crossref Metadata Plus key",
  crossrefEmail: "Crossref contact email"
};

export function readAcademicForm(form: URLSearchParams, previous: AcademicSettings, connection?: ServiceConnectionRecord) {
  const allowed = new Set(["csrf_token", ...(connection ? ["generation", "version"] : ["alias"]),
    ...ACADEMIC_FIELDS.flatMap(field => connection ? [field, "remove_" + field] : [field])]);
  for (const name of form.keys()) {
    if (!allowed.delete(name)) throw new XenoError("invalid_academic_form", "Review the Academic Search fields.", 400);
  }
  if (connection && (form.get("generation") !== String(connection.connectionGeneration) ||
      form.get("version") !== String(connection.credentialVersion))) {
    throw new XenoError("stale_connection", "This connection changed. Reload the settings and try again.", 409);
  }

  const settings = { ...previous };
  for (const field of ACADEMIC_FIELDS) {
    const value = form.get(field)?.trim();
    const remove = form.get("remove_" + field);
    if (remove !== null && (remove !== "yes" || value)) {
      throw new XenoError("invalid_academic_form", "Choose either a replacement or removal for each field.", 400);
    }
    if (remove === "yes") delete settings[field];
    else if (value) settings[field] = value;
  }
  return {
    alias: connection?.alias ?? (form.get("alias")?.trim() || "academic"),
    settings: academicSettings(settings),
    changed: ACADEMIC_FIELDS.some(field => settings[field] !== previous[field])
  };
}

export function renderAcademicSettings(input: {
  csrf?: string;
  connection?: ServiceConnectionRecord;
  configured: Record<keyof AcademicSettings, boolean>;
  verify: boolean;
  saved: boolean;
}): string {
  const { connection, configured, csrf, verify, saved } = input;
  const path = connection ? ACADEMIC_PATH + "/" + connection.connectionId : ACADEMIC_PATH;
  const hidden = (name: string, value: string | number) =>
    `<input type="hidden" name="${name}" value="${esc(String(value))}">`;
  const fields = ACADEMIC_FIELDS.map(field => {
    const email = field === "crossrefEmail";
    return `<div class="card"><label>${LABELS[field]} <span class="muted">(${configured[field] ? "Configured" : "Unconfigured"})</span>
<input type="${email ? "email" : "password"}" name="${field}" maxlength="${email ? 254 : 512}"
  autocomplete="${email ? "off" : "new-password"}" spellcheck="false"></label>
${connection && configured[field] ? `<label><input type="checkbox" name="remove_${field}" value="yes"> Remove saved ${email ? "contact email" : "key"}</label>` : ""}</div>`;
  }).join("");
  return `<h1>${connection ? "Academic Search settings" : "Add Academic Search"}</h1>
<p>Search OpenAlex, arXiv, Crossref and Semantic Scholar from one read-only connection. Start with every credential blank to use public access. arXiv uses no API key.</p>
${connection ? `<p>Connection alias <code>${esc(connection.alias)}</code></p>` : ""}
${saved ? '<p role="status">Settings saved. <a href="/admin#client-access">Authorize your MCP clients</a> to use the updated connection.</p>' : ""}
${verify ? `<p>Verify your passkey before saving Academic Search settings.</p>
<div class="actions"><button id="xeno-passkey-stepup-btn" data-return-here="true" type="button">Verify passkey</button></div>
<p id="xeno-passkey-status" role="status" aria-live="polite"></p>` : ""}
${connection?.status === "disabled" ? "<p>Enable this connection in Connected Services before editing its settings.</p>" : ""}
<form method="post" action="${esc(path)}"><fieldset${!csrf ? " disabled" : ""}><legend>Optional provider credentials</legend>
${csrf ? hidden("csrf_token", csrf) : ""}
${connection ? hidden("generation", connection.connectionGeneration) + hidden("version", connection.credentialVersion)
  : '<label>Connection alias <input name="alias" value="academic" minlength="2" maxlength="32" autocomplete="off"></label>'}
${connection ? "<p>Leave a field blank to keep its saved value. Select its removal checkbox to clear it. Credential changes require MCP clients to authorize again.</p>" : ""}
${fields}
<p>Crossref receives the contact email when supplied. Metadata Plus uses an existing subscription. Each MCP client needs an explicit read grant.</p>
<div class="actions"><button type="submit">${connection ? "Save settings" : "Add connection"}</button></div>
</fieldset></form>
<p><a href="/admin#connections">Back to Connected Services</a></p>`;
}
