#!/usr/bin/env node

import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const repository = fileURLToPath(new URL("../", import.meta.url));
const outputDirectory = join(repository, "docs", "images", "provider-setup");
const previewDirectory = join(outputDirectory, "previews");
const guidePath = join(repository, "docs", "PROVIDER_SETUP_GUIDE.md");
const exampleOrigin = "https://example.invalid";
const macFirefox = "/Applications/Firefox.app/Contents/MacOS/firefox";
const firefox = process.env.XENO_CAPTURE_FIREFOX ?? (existsSync(macFirefox) ? macFirefox : "firefox");
const [mode, ...extra] = process.argv.slice(2);
const domainsOnly = mode === "--domain-scenes";
const renderOnly = mode === "--render-only" || (domainsOnly && extra[0] === "--render-only");
if (extra.length > (domainsOnly && renderOnly ? 1 : 0) || (mode && !renderOnly && !domainsOnly)) {
  throw new Error("Usage: node scripts/capture-provider-setup.mjs [--domain-scenes] [--render-only]");
}

const compiled = name => new URL(`../dist/${name}.js`, import.meta.url);
const sources = ["server/html", "server/integration-ui", "server/graph-device-ui", "server/branding",
  "server/connection-icon-ui", "core/connection-icons"].map(compiled);
if (sources.some(source => !existsSync(source))) {
  throw new Error("The compiled XENO renderers are missing. Run npm run build from a source checkout.");
}
const [{ renderIntegrationPage, renderAdminDashboard }, { providerForms }, { graphDevicePanel }, { BRAND_ICON_LINKS },
  { renderIconSettings }, { CONNECTION_ICON_SIZE: iconSize, encodeConnectionIcon }] =
  await Promise.all(sources.map(source => import(source.href)));
const logo = "data:image/svg+xml;base64," + readFileSync(join(repository, "public", "favicon.svg")).toString("base64");
const pixels = new Uint8Array(iconSize * iconSize * 4);
for (let y = 0; y < iconSize; y++) {
  for (let x = 0; x < iconSize; x++) {
    const ink = (x / iconSize - 0.52) ** 2 + (y / iconSize - 0.46) ** 2 < 0.053;
    pixels.set(ink ? [243, 188, 107, 255] : [30, 100, 94, 255], (y * iconSize + x) * 4);
  }
}
const sampleIcon = "data:image/png;base64," + encodeConnectionIcon(pixels);

function connection(alias, providerId, displayName, authMode, scope, toolCount, status = "active") {
  return {
    alias, providerId, displayName, authMode, toolCount,
    connectionId: providerId === "zotero" ? "conn_0000000000000001" : "conn_0000000000000002",
    providerSubject: "Example account",
    status,
    connectionGeneration: 1,
    contractRevision: 1,
    credentialVersion: 1,
    hasCredential: true,
    credentialExpiresAtMs: null,
    approvedScopes: [scope],
    toolPrefix: alias + "__",
    perConnectionMcpPath: "/mcp/c/" + (providerId === "zotero" ? "conn_0000000000000001" : "conn_0000000000000002"),
    createdAtMs: Date.UTC(2026, 11, 14, 9),
    updatedAtMs: Date.UTC(2026, 11, providerId === "zotero" ? 18 : 20, 14, 30),
    ...(authMode === "oauth2_graph_managed" ? { graphGrant: "device" } : {})
  };
}

const connections = [
  connection("demo_zotero", "zotero", "Zotero personal library", "zotero_personal_read", "zotero:read", 3),
  connection("demo_todo", "ms-todo", "Microsoft To Do", "oauth2_graph_managed", "Tasks.Read", 3, "needs_reauth")
];
const zoteroAppearance = { ...connections[0], compiledIr: {
  serviceId: "zotero", baseOrigin: "https://api.zotero.org", auth: { type: "apiKeyHeader" }
} };
const microsoftAppearance = { ...connections[1], compiledIr: {
  serviceId: "ms-todo", baseOrigin: "https://graph.microsoft.com", auth: { type: "oauth2AuthorizationCode" }, graphGrant: "device"
} };
const appearances = new Map([
  [connections[0].connectionId, { mark: "zotero", icon: { revision: 0, hasIcon: false } }],
  [connections[1].connectionId, { mark: "microsoft", icon: { revision: 1, hasIcon: true } }]
]);
const providerPage = renderIntegrationPage("Provider accounts", providerForms("", [], undefined, false, "common"), "providers");
const devicePage = renderIntegrationPage("Microsoft device sign-in",
  "<h1>Connect Microsoft</h1>" + graphDevicePanel({ handle: "", userCode: "SAMPLE-00", expiresInMs: 900000, retryAfterMs: 5000 }));
const dashboard = {
  ownerPrincipal: "Example administrator",
  libraryId: "",
  revocationGeneration: 1,
  canonicalResource: exampleOrigin + "/mcp",
  csrfToken: "",
  connections,
  connectionAppearance: appearances,
  canImportConnections: true,
  graphDevice: true,
  isIndependentOwner: true
};
const dashboardPage = renderAdminDashboard(dashboard);
const activeDashboard = renderAdminDashboard({
  ...dashboard,
  connections: connections.map(conn => ({ ...conn, status: "active" }))
}).replaceAll("<details><summary>Details &amp; access</summary>", "<details open><summary>Details &amp; access</summary>");
const dashboardFocus = ".workspace-main > :not(.page-heading, #connections, #activity) { display: none }";

const { renderProviderSettings } = await import(compiled("server/provider-settings-ui"));
const { renderDomainSetup, domainSetup } = await import(compiled("installer/domain-setup"));
const settingsPage = renderIntegrationPage("Provider settings", renderProviderSettings({
  zotero: { revision: 0, stored: false, environment: "absent", storageSupported: true },
  callbackUrl: exampleOrigin + "/admin/connections/zotero/callback",
  canVerify: true, secure: true, microsoft: { device: "official", authority: "common", browserOAuth: false }
}), "providers");
const addressPreview = domainSetup("POST", exampleOrigin, exampleOrigin, "application/x-www-form-urlencoded",
  new URLSearchParams({ path: "self", mode: "new", public: exampleOrigin, action: "preview" }).toString());
if (!addressPreview.ok) throw new Error("Domain preview failed.");
const newScenes = [
  { name: "domain-preview", width: 900, height: 860, markup: await addressPreview.text(),
    alt: "Review of the example HTTPS addresses, passkey RP ID, MCP resource and exact provider callbacks" },
  { name: "client-access", width: 1200, height: 680, markup: dashboardPage,
    focus: ".workspace-main > :not(.page-heading, #client-access) { display: none }",
    alt: "XENO client access instructions for reconnecting an MCP client and reviewing permissions" },
  { name: "provider-settings", width: 1240, height: 1100, markup: settingsPage,
    alt: "Provider settings with empty Zotero OAuth credentials and Microsoft sign-in options" },
  { name: "domain-setup", width: 880, height: 700, markup: renderDomainSetup(),
    alt: "Domain setup for Cloudflare with or without an account, or self-hosted HTTPS" }
];
const scenes = domainsOnly ? newScenes : [
  ...newScenes,
  {
    name: "zotero-key", width: 880, height: 820,
    alt: "Zotero personal library connection with a sample alias and empty key field",
    markup: providerPage.replace('name="alias" maxlength="32" required', 'name="alias" value="demo_zotero" maxlength="32" required'),
    focus: ".provider-grid { grid-template-columns: minmax(0, 32rem) } .provider-grid > :not([aria-labelledby=provider-zotero]) { display: none }"
  },
  {
    name: "microsoft-options", width: 1100, height: 680,
    markup: providerPage.replace(
      /(<details)(><summary>[^<]+<\/summary>\s*<form[^>]+action="\/admin\/connections\/microsoft\/access-token")/g,
      "$1 open$2"
    ),
    alt: "Provider setup with Zotero, Microsoft To Do device sign-in, and Microsoft OneNote"
  },
  {
    name: "microsoft-device", width: 900, height: 820, markup: devicePage,
    alt: "Microsoft device sign-in showing the verification link and sample code SAMPLE-00"
  },
  {
    name: "connected-services", width: 1200, height: 920, markup: dashboardPage, focus: dashboardFocus,
    alt: "XENO dashboard with an active Zotero connection and a Microsoft To Do connection that needs sign-in"
  },
  {
    name: "connection-access-dark", width: 1200, height: 1120, markup: activeDashboard, focus: dashboardFocus, dark: true,
    alt: "Dark XENO dashboard with scopes, connection activity, and Microsoft refresh credentials"
  },
  {
    name: "zotero-icon-setup", width: 700, height: 800,
    markup: renderIntegrationPage("Connection icon", renderIconSettings(zoteroAppearance, { revision: 0, hasIcon: false }, true)),
    alt: "Optional icon step after connecting the example Zotero library"
  },
  {
    name: "microsoft-icon-settings", width: 700, height: 820,
    markup: renderIntegrationPage("Connection icon", renderIconSettings(microsoftAppearance, { revision: 1, hasIcon: true }, false)),
    alt: "Example Microsoft To Do connection with a custom image and a Restore default icon button"
  },
  {
    name: "microsoft-icon-restored", width: 700, height: 800,
    markup: renderIntegrationPage("Connection icon", renderIconSettings(microsoftAppearance, { revision: 2, hasIcon: false }, false, "Default icon restored.")),
    alt: "Example Microsoft To Do connection after restoration of its default icon"
  },
  {
    name: "microsoft-device-mobile", width: 390, height: 820, markup: devicePage, mobile: true, dark: true,
    alt: "Microsoft device sign-in at mobile width in dark mode"
  }
];
const publicScenes = domainsOnly ? [] : [
  { name: "deployment", file: "index.html", width: 1280, height: 920 },
  { name: "deployment-mobile-dark", file: "index.html", width: 390, height: 950, dark: true },
  { name: "policy-wizard", file: "compiler.html", width: 1200, height: 900 }
];

function makePreview({ markup, focus = "", dark = false }) {
  // Keep the real rendered controls and styling. The demo strip and section framing
  // are capture-only. No page script, credential submission or navigation can run.
  if (dark) {
    markup = markup.replace("color-scheme: light dark;", "color-scheme: dark;")
      .replace("@media (prefers-color-scheme:dark)", "@media all");
  }
  const preview = markup
    .replace(BRAND_ICON_LINKS, "")
    .replaceAll('src="/favicon.svg"', `src="${logo}"`)
    .replaceAll(`src="/admin/connections/${connections[1].connectionId}/icon"`, `src="${sampleIcon}"`)
    .replace(/ data-endpoint="\/admin\/connections\/conn_[a-f0-9]{16}\/icon"/g, "")
    .replaceAll("https://www.zotero.org/oauth/apps", exampleOrigin + "/oauth/apps")
    .replaceAll("https://api.example.com/", exampleOrigin + "/")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace("<head>", `<head>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'">
<style>
  .capture-label { margin-left: auto; color: var(--soft); font-size: .78rem; font-weight: 600 }
  ${focus}
</style>`)
    .replace('<body>', '<body inert>')
    .replace('</div></header>', '<span class="capture-label">Example instance</span></div></header>');
  if (!preview.includes('class="capture-label"') || /type="password"[^>]*\bvalue\s*=|<script\b/i.test(preview)) {
    throw new Error("The rendered preview is missing its demo label or includes executable markup or a populated password field.");
  }
  if (/\/admin\/connections\/conn_[a-f0-9]{16}\/icon/.test(preview)) {
    throw new Error("A private icon URL remained in the preview.");
  }
  const hosts = [...preview.matchAll(/https?:\/\/([^/\s"'&<>]+)/g)].map(match => match[1]);
  if (hosts.some(host => host !== "example.invalid" && host !== "microsoft.com") ||
      /[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|file:\/\/|gdf_[A-Za-z0-9_-]+|ClickUp|Zenodo/i.test(preview)) {
    throw new Error("The rendered preview contains a URL or identifier outside the demo fixtures.");
  }
  return preview.replace(/data-flow="[^"]*"/g, "").replace(/[ \t]+$/gm, "");
}

function mobilePreview(scene) {
  const page = makePreview(scene).replaceAll("&", "&amp;").replaceAll('"', "&quot;");
  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; frame-src 'self' about:; style-src 'unsafe-inline'; img-src data:">
<title>Microsoft device sign-in · Mobile demo</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; background: #151418; }
  iframe { display: block; margin: 0 auto; border: 0; width: min(100%, ${scene.width}px); height: ${scene.height}px; }
</style>
<iframe title="Microsoft device sign-in in a mobile viewport" sandbox srcdoc="${page}"></iframe>
</html>\n`;
}

function writePreviews(destination, frameMobile = false) {
  mkdirSync(destination, { recursive: true });
  for (const scene of scenes) {
    writeFileSync(join(destination, scene.name + ".html"), frameMobile && scene.mobile ? mobilePreview(scene) : makePreview(scene));
  }
}

function guideWithCaptures() {
  let guide = readFileSync(guidePath, "utf8");
  for (const { name, alt } of scenes) {
    const start = `<!-- capture:${name} -->`;
    const end = `<!-- /capture:${name} -->`;
    const imageBlock = new RegExp(`${start}[\\s\\S]*?${end}`);
    if (!imageBlock.test(guide)) throw new Error(`The guide is missing its ${name} capture placeholder.`);
    guide = guide.replace(imageBlock, `${start}\n\n![${alt}](images/provider-setup/${name}.png)\n\n${end}`);
  }
  return guide;
}

function capture(destination) {
  writePreviews(destination);
  const options = [
    'user_pref("app.normandy.enabled", false);',
    'user_pref("app.update.auto", false);',
    'user_pref("browser.aboutwelcome.enabled", false);',
    'user_pref("browser.shell.checkDefaultBrowser", false);',
    'user_pref("browser.startup.page", 0);',
    'user_pref("browser.startup.homepage_override.mstone", "ignore");',
    'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
    'user_pref("layout.css.devPixelsPerPx", "1.0");',
    'user_pref("network.captive-portal-service.enabled", false);',
    'user_pref("network.connectivity-service.enabled", false);',
    'user_pref("network.dns.disablePrefetch", true);',
    'user_pref("network.prefetch-next", false);',
    'user_pref("signon.rememberSignons", false);'
  ];
  const profiles = { light: join(destination, "firefox-light"), dark: join(destination, "firefox-dark") };
  for (const [scheme, path] of Object.entries(profiles)) {
    mkdirSync(path);
    const color = scheme === "dark" ? 0 : 1;
    writeFileSync(join(path, "user.js"),
      options.concat(`user_pref("layout.css.prefers-color-scheme.content-override", ${color});`).join("\n") + "\n");
  }

  for (const { name, width, height, dark, file } of [...scenes, ...publicScenes]) {
    const png = join(destination, name + ".png");
    const filename = file ? join(repository, "public", file) : join(destination, name + ".html");
    const html = pathToFileURL(filename).href;
    execFileSync(firefox, ["--headless", "--no-remote", "--profile", dark ? profiles.dark : profiles.light,
      "--screenshot", png, "--window-size", `${width},${height}`, html], {
      cwd: destination, timeout: 30_000, stdio: "pipe",
      env: { ...process.env, MOZ_CRASHREPORTER_DISABLE: "1", MOZ_HEADLESS: "1" }
    });
    const bytes = readFileSync(png);
    if (bytes.length < 1000 || bytes.subarray(0, 8).toString("hex") !== "89504e470d0a1a0a" ||
        bytes.readUInt32BE(16) !== width || bytes.readUInt32BE(20) !== height) {
      throw new Error(`Firefox did not return a ${width} × ${height} PNG for ${name}.`);
    }
  }
  const guide = guideWithCaptures();
  writePreviews(previewDirectory, true);
  for (const { name } of [...scenes, ...publicScenes]) copyFileSync(join(destination, name + ".png"), join(outputDirectory, name + ".png"));
  writeFileSync(guidePath, guide);
}

if (renderOnly) {
  writePreviews(previewDirectory, true);
  console.log(`Wrote ${scenes.length} inert example HTML previews.`);
} else {
  const scratch = mkdtempSync(join(tmpdir(), "xeno-provider-guide-"));
  try {
    capture(scratch);
    console.log(`Wrote ${scenes.length + publicScenes.length} Firefox PNGs under docs/images/provider-setup/.`);
  } catch (error) {
    // Do not log browser arguments. They contain temporary machine paths.
    console.error("Provider screenshots were not written. Check Firefox availability and headless execution permissions.",
      error.code ?? error.signal ?? error.status ?? error.message);
    process.exitCode = 1;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}
