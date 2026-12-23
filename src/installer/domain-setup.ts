import { dnsName, domainOrigins, effectiveDomains, parseDomainConfig, previewDomains } from "../core/domains.js";
import { escapeHtml as esc } from "../core/validation.js";
import { BRAND_ICON_LINKS } from "../server/branding.js";
import { XENO_BASE_STYLES } from "../server/connection-styles.js";

const headers = {
  "Cache-Control": "no-store", "Content-Type": "text/html; charset=utf-8", "Referrer-Policy": "same-origin",
  "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
  "Content-Security-Policy": "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
};
const form = '<form method="post" action="/domains" autocomplete="off">';
const button = (path: string, label: string) => `<button name="path" value="${path}">${label}</button>`;
const self = button("self", "Use a self-hosted server");
const workers = button("workers", "Use my workers.dev address");

export function renderDomainSetup(content?: string) {
  return `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Domain setup · XENO</title>${BRAND_ICON_LINKS}
<style>${XENO_BASE_STYLES}
.choices{display:grid;gap:.7rem;margin-top:1.2rem}.choices button{width:100%}
pre{font-size:.875rem;white-space:pre-wrap;overflow-wrap:anywhere;background:var(--tint);padding:1rem;border-radius:8px}
textarea{width:100%;min-height:9rem}nav{margin-top:1.5rem}nav a+a{margin-left:1rem}
</style></head>
<body>
<header class="brand-bar"><div class="brand-inner">
<span class="wordmark"><img src="/favicon.svg" width="32" height="32" alt="">XENO</span>
<span class="brand-context">Domain setup</span></div></header>
<main class="shell shell--form"><section class="card">
${content ?? `<h1>Where will XENO run?</h1>
<p>Choose a hosting path, then review the public, administrator and MCP addresses.</p>
${form}<div class="choices">${button("account", "I have a Cloudflare account")}
${button("no-account", "I don’t have a Cloudflare account")}${self}</div></form>
<p class="hint">This preview needs no credentials. It cannot change DNS, deploy software or switch an existing instance.</p>`}
<nav><a href="/domains">Start over</a><a href="/">Installer</a></nav>
</section></main></body></html>`;
}

function addressForm(path: string) {
  const provider = path === "workers";
  return `<h1>${provider ? "Worker address" : path === "zone" ? "Cloudflare custom domain" : "Self-hosted HTTPS"}</h1>
<p>${provider ? "Use the exact HTTPS address from your Worker settings. No custom zone is required."
    : path === "zone" ? "Use DNS names in the selected active zone. Keep the same Worker and storage namespace."
    : "Use your own DNS and TLS proxy. Preserve the verified Host header. Cloudflare is optional."}</p>
${form}<input type="hidden" name="path" value="${path}">
${path === "zone" ? '<label>Active zone<input required name="zone" placeholder="example.org"></label>' : ""}
<label>Public origin<input required type="url" name="public" placeholder="${provider ? "https://script.account.workers.dev" : "https://example.org"}"></label>
${provider ? "" : `<label>Admin and OAuth issuer<input type="url" name="admin" placeholder="Defaults to public origin"></label>
<label>MCP resource origin<input type="url" name="mcp" placeholder="Defaults to admin origin"></label>`}
<label>Installation<select name="mode" required><option value="">Choose one</option>
<option value="new">New installation</option><option value="existing">Existing installation</option></select></label>
<label>Current domain JSON for an existing installation<textarea name="before" maxlength="4096" spellcheck="false"></textarea></label>
<p>Enter only the five public fields. Never paste an environment file, token or credential.</p>
<button type="submit" name="action" value="preview">Preview configuration</button></form>`;
}

/** Both installers share a pure, stateless, same-origin planning surface. */
export function domainSetup(method: string, origin: string | null, expected: string, contentType: string, body: string) {
  const page = (content?: string, status = 200) => new Response(renderDomainSetup(content), { headers, status });
  if (method === "GET") return page();
  if (method !== "POST" || origin !== expected || !/^application\/x-www-form-urlencoded(?:;|$)/i.test(contentType)) {
    return page("<h1>Same-origin form required</h1>", 403);
  }
  try {
    const params = new URLSearchParams(body);
    const get = (key: string) => params.get(key) ?? "";
    const path = get("path");
    const allowed = ["path", "action", "public", "admin", "mcp", "zone", "mode", "before"];
    params.forEach((_, k) => { if (!allowed.includes(k) || params.getAll(k).length !== 1) throw new Error(); });
    if (path === "no-account") return page(`<h1>Choose your next step</h1>
<p>Run Node with SQLite on your own server, or create a Cloudflare account independently and return here.</p>
${form}<div class="choices">${self}${button("account", "I now have an account")}</div></form>`);
    if (path === "account") return page(`<h1>Is your Cloudflare zone active?</h1>
<p>Check the zone in the account that owns the Worker. If it is missing, pending or unknown, use the Worker address or self-host.</p>
${form}<div class="choices">${button("zone", "Yes, use my active zone")}${workers}${self}</div></form>`);
    if (!["zone", "workers", "self"].includes(path)) throw new Error();
    if (!get("action")) return page(addressForm(path));
    if (!["new", "existing"].includes(get("mode"))) throw new Error();
    const source = get("mode") === "existing" ? parseDomainConfig(get("before")) : undefined;
    if (!source && get("before")) throw new Error();
    const config = parseDomainConfig(JSON.stringify(effectiveDomains({
      publicOrigin: get("public"), adminOrigin: get("admin") || undefined, mcpOrigin: get("mcp") || undefined
    })));
    const zone = get("zone");
    if (path === "zone" && (!dnsName(zone) || /(^|\.)workers\.dev$/.test(zone) ||
        domainOrigins(config).some(origin => {
          const host = new URL(origin).hostname;
          return host !== zone && !host.endsWith("." + zone);
        }))) throw new Error();
    if (path === "workers" && (domainOrigins(config).length !== 1 ||
        !/^https:\/\/[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev$/.test(config.publicOrigin))) throw new Error();
    const json = JSON.stringify(config, null, 2);
    const changed = source && JSON.stringify(source) !== JSON.stringify(config);
    const name = changed ? "xeno.domains.proposed.json" : "xeno.domains.json";
    if (get("action") === "download") {
      return new Response(json + "\n", { headers: { ...headers, "Content-Type": "application/json",
        "Content-Disposition": 'attachment; filename="' + name + '"' } });
    }
    if (get("action") !== "preview") throw new Error();
    const plan = previewDomains(source ?? config, config);
    let fields = "";
    params.forEach((v, k) => { if (k !== "action") fields += `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`; });
    return page(`<h1>${changed ? "Migration required" : source ? "Current addresses match" : "Review your addresses"}</h1>
<pre>${esc(json)}</pre>
<p>OAuth issuer <code>${esc(config.adminOrigin)}</code><br>MCP resource <code>${esc(plan.target.resource)}</code></p>
<p>Review the exact Zotero and Microsoft callbacks with each provider.</p><pre>${esc(plan.target.callbacks.slice(0, 2).join("\n"))}</pre>
${changed ? `<p class="warn">Keep the original configuration. A signed migration requires DNS and TLS checks on both routes, a deployment reset token and a saved recovery file.</p>
<p>${plan.changeRp ? "Old passkeys cannot move. Use the new recovery code and register a replacement passkey." : "The RP ID stays the same."} Reauthorize MCP clients and verify login and provider access before retiring any route.</p>
<details><summary>Full migration preview</summary><pre>${esc(JSON.stringify(plan, null, 2))}</pre></details>` :
    source ? "<p>Start once with the unchanged legacy settings before adopting the matching file.</p>" :
    path === "self" ? "<p>Use <code>npm run setup:local -- --domains xeno.domains.json</code> for a new server.</p>" :
      "<p>Use the JSON text as XENO_DOMAIN_CONFIG on the Worker. Verify account, route and TLS before enrollment.</p>"}
${form}${fields}<button name="action" value="download">Download ${name}</button></form>`);
  } catch {
    return page("<h1>Check your addresses</h1><p>Use exact HTTPS origins without trailing slashes, matching DNS names and a valid current file for existing installations.</p>", 400);
  }
}
