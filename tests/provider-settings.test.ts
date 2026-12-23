import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { fixturePasskey } from "./fixtures/integrations/fixture-passkey.js";
import { expect, it } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { RecordSecretStore, RedactingLogger, type HttpTransport } from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { ZoteroProviderSettings } from "../src/server/provider-settings.js";
import { MultiServiceControlPlane } from "../src/server/control-plane.js";
import { createXenoApp } from "../src/server/app.js";
import { PROVIDER_SETTINGS_PATH as settings, ZOTERO_PERSONAL_CALLBACK } from "../src/server/provider-settings.js";

const origin = "https://owner.example.test";
const cookie = "xeno_owner_session=owner-session";
const providers = "/admin/connections/providers";
const start = "/admin/connections/zotero/start";
const appPair = { clientKey: "fixture-client-key", clientSecret: "fixture-client-secret" };
const replacement = { clientKey: "second-client-key", clientSecret: "second-client-secret" };
const secret = /(?:fixture|second|environment)-client-(?:key|secret)|temporary-secret|personal-key/;
const digest = (value: string | Buffer) => createHash("sha256").update(value).digest();

async function setup(driver: NodeSqliteDriver) {
  let now = Date.now(), sequence = 0;
  const store = new SqlAtomicStateStore(driver);
  const crypto = new WebCryptoProvider();
  await store.bindOperatorOwner({
    service: "control-plane", accountId: "fixture", displayName: "Test", resourceScopeId: "fixture",
    sessionIdHash: await crypto.sha256Hex("owner-session"), nowMs: now, sessionExpiresAtMs: now + 3600_000
  });
  const principal = (await store.getOwner())!.principal;
  const { credentialId, publicKeyJwkJson, signAssertion } = fixturePasskey(origin);
  const enroll = () => store.saveOwnerPasskey({ ownerPrincipal: principal, credentialId, label: "test", coseAlg: -7,
    publicKeyJwkJson, signCount: 0, createdAtMs: now, lastUsedAtMs: null });
  const wire: string[] = [], logs: unknown[] = [];
  const options = { reflect: false, beforeDispatch: async () => {}, duringVerification: async () => {} };
  const http: HttpTransport = { async send(req) {
    await options.beforeDispatch();
    req.beforeDispatch?.();
    const headers = new Headers(req.headers);
    const result = (bodyText: string) => ({ status: 200, headers: new Headers(), bodyText });
    if (req.url === "https://api.zotero.org/keys/current") {
      expect(headers.get("zotero-api-key")).toBe("personal-key");
      await options.duringVerification();
      return result(JSON.stringify({ userID: 123, access: { user: { library: true } } }));
    }
    const auth = decodeURIComponent(headers.get("authorization")!);
    wire.push(auth);
    if (req.url === "https://www.zotero.org/oauth/request") {
      const token = options.reflect ? appPair.clientKey : "request" + ++sequence;
      return result("oauth_token=" + token + "&oauth_token_secret=temporary-secret&oauth_callback_confirmed=true");
    }
    if (req.url === "https://www.zotero.org/oauth/access") {
      return result("oauth_token=access&oauth_token_secret=personal-key&userID=123");
    }
    throw new Error("Unexpected provider request");
  } };
  const host = (values = {}, device?: { clientId: string; tenant: string }) => createXenoApp({
    hostName: "test", publicOrigin: origin, mcpOrigin: "https://mcp.example.test", ownerAuthMode: "independent",
    store, crypto, clock: { nowMs: () => now }, logger: new RedactingLogger((entry) => logs.push(entry)),
    microsoftGraphDevice: device, http, connectionHttp: () => http,
    secrets: new RecordSecretStore({ XENO_STORAGE_KEY: "52".repeat(32), ...values })
  });
  let app = host();
  const request = async (path: string, init?: RequestInit) => {
    const response = await app.fetch(new Request(origin + path, init));
    expect(JSON.stringify([...response.headers]) + await response.clone().text() + JSON.stringify(logs)).not.toMatch(secret);
    return response;
  };
  const get = (path = settings, session = cookie) => request(path, { headers: { Cookie: session } });
  const post = (path: string, body: object) => request(path, { method: "POST", headers: { Cookie: cookie,
    Origin: origin, "X-Xeno-Control-Plane": "1", "Content-Type": "application/json" }, body: JSON.stringify(body) });
  async function verify(revision: string) {
    const context = { providerSettingsRevision: revision };
    const opts = await (await post("/admin/passkeys/step-up/options", context)).json();
    const assertion = signAssertion(opts);
    const path = "/admin/passkeys/step-up/verify";
    expect((await post(path, assertion)).status).toBe(403);
    expect((await post(path, { ...assertion, providerSettingsRevision: "99" })).status).toBe(409);
    const response = await post(path, { ...assertion, ...context });
    expect(response.status).toBe(200);
    expect((await post(path, { ...assertion, ...context })).status).toBe(403);
    return (await response.json()).providerSettingsGrant as string;
  }
  async function form() {
    const page = await get();
    expect(page.status).toBe(200);
    expect(page.headers.get("cache-control")).toContain("no-store");
    expect(page.headers.get("referrer-policy")).toBe("same-origin");
    const html = await page.text();
    const revision = /name="revision" value="(\d+)"/.exec(html)![1]!;
    const csrf_token = /name="csrf_token" value="([^"]+)"/.exec(html)![1]!;
    const headers = { Cookie: cookie + "; " + page.headers.get("set-cookie")!.split(";")[0], Origin: origin };
    const grant = await verify(revision);
    return (fields: Record<string, string>, overrides = {}, extra = "", otherSession = cookie) =>
      request(settings, { method: "POST", headers: { ...headers, Cookie: headers.Cookie.replace(cookie, otherSession),
        "Content-Type": "application/x-www-form-urlencoded", ...overrides },
        body: new URLSearchParams({ action: "save", revision, csrf_token, grant, ...fields }).toString() + extra });
  }
  async function begin(alias: string) {
    const response = await post(start, { alias });
    expect(response.status).toBe(303);
    const location = new URL(response.headers.get("location")!);
    expect(location.searchParams.get("write_access")).toBe("0");
    return () => get(ZOTERO_PERSONAL_CALLBACK + "?oauth_token=" + location.searchParams.get("oauth_token") + "&oauth_verifier=ok",
      cookie + "; " + response.headers.get("set-cookie")!.split(";")[0]);
  }
  return { get, post, form, request, begin, enroll, signAssertion, store, wire, options, principal, advance: () => { now += 301_000; },
    restart: (values = {}, device?: { clientId: string; tenant: string }) => { app = host(values, device); } };
}

it("requires owner, origin, passkey and one-use form proof for each exact revision", async () => {
  const driver = new NodeSqliteDriver(":memory:");
  try {
    const h = await setup(driver);
    expect((await h.get(settings, "")).headers.get("location")).toBe("/admin/login");
    expect((await h.request(settings, { method: "POST" })).status).toBe(401);
    const page = await (await h.get()).text();
    expect(page).toContain(origin + ZOTERO_PERSONAL_CALLBACK);
    expect(page).toContain("Official XENO public client");
    expect(page).toContain("Register an owner passkey");
    expect(page).not.toContain('name="clientSecret"');
    expect(await (await h.get(providers)).text()).toContain("Set up Zotero OAuth");
    expect((await h.post(start, { alias: "books" })).status).toBe(503);
    await h.enroll();
    const save = await h.form();
    expect((await save(appPair, { Origin: "https://wrong.example" })).status).toBe(403);
    const second = await h.store.createOwnerSessionForExistingOwner({ expectedService: "control-plane",
      sessionIdHash: digest("second-session").toString("hex"), nowMs: Date.now(), sessionExpiresAtMs: Date.now() + 3600_000 });
    expect(second.ok).toBe(true);
    expect((await save(appPair, {}, "", "xeno_owner_session=second-session")).status).toBe(403);
    expect((await save({ ...appPair, csrf_token: "wrong" })).status).toBe(403);
    expect((await save({ ...appPair, grant: "g".repeat(43) })).status).toBe(403);
    expect((await save(appPair, {}, "&clientKey=another")).status).toBe(400);
    expect((await save({ ...appPair, clientSecret: " " })).status).toBe(400);
    expect((await h.post(settings, appPair)).status).toBe(400);
    expect(h.store.readZoteroProviderSettings()).toEqual({ revision: 0, sealedPair: null });
    h.advance();
    expect((await save(appPair)).status).toBe(403);
    const create = await h.form();
    expect((await create(appPair)).status).toBe(303);
    expect((await create(appPair)).status).toBe(409);
    expect((await create({ ...replacement, revision: "1", confirm: "yes" })).status).toBe(403);
    expect(h.store.readZoteroProviderSettings().sealedPair).not.toMatch(secret);
    // Replaying a ciphertext at a newer revision must not decrypt under the new AAD.
    driver.run("UPDATE zotero_provider_settings SET revision = revision + 1", []);
    expect((await h.post(start, { alias: "tampered" })).status).toBe(503);
    expect(h.wire).toEqual([]);
  } finally { driver.close(); }
});

it("rotates and removes encrypted app credentials without touching connected libraries or admitting stale OAuth", async () => {
  const driver = new NodeSqliteDriver(":memory:");
  try {
    const h = await setup(driver);
    await h.enroll();
    expect((await (await h.form())(appPair)).status).toBe(303);
    h.restart();
    const page = await (await h.get()).text();
    expect(page).toContain("Replace credentials");
    expect(page).toContain("Remove stored credentials");
    expect(await (await h.get(providers)).text()).toContain("Connect with Zotero OAuth");
    h.options.reflect = true;
    expect((await h.post(start, { alias: "bad" })).status).toBe(502);
    h.options.reflect = false;
    expect((await (await h.begin("books"))()).status).toBe(303);
    expect(h.wire[1]).toContain(appPair.clientKey);
    expect(h.wire[1]).toContain(origin + ZOTERO_PERSONAL_CALLBACK);
    const connections = await h.store.listConnections(h.principal);
    expect(connections).toHaveLength(1);
    const stale = await h.begin("stale");
    const replace = await h.form();
    expect((await replace(replacement)).status).toBe(400);
    expect((await replace({ ...replacement, confirm: "yes" })).status).toBe(303);
    expect((await stale()).status).toBe(409);
    const finish = await h.begin("removed");
    expect(h.wire.at(-1)).toContain(replacement.clientKey);
    const remove = await h.form();
    expect((await remove({ action: "remove" })).status).toBe(400);
    h.options.duringVerification = async () => {
      expect((await remove({ action: "remove", confirm: "yes" })).status).toBe(303);
    };
    expect((await finish()).status).toBe(503);
    expect(h.store.readZoteroProviderSettings()).toEqual({ revision: 3, sealedPair: null });
    expect(await h.store.listConnections(h.principal)).toEqual(connections);
    expect((await h.post(start, { alias: "missing" })).status).toBe(503);
    expect(await (await h.get(providers)).text()).toContain("Set up Zotero OAuth");
  } finally { driver.close(); }
});

it("keeps host credentials authoritative and rejects partial configuration and changed host pairs", async () => {
  const driver = new NodeSqliteDriver(":memory:");
  try {
    const h = await setup(driver);
    await h.enroll();
    const save = await h.form();
    const values = { ZOTERO_CONSUMER_KEY: "environment-client-key", ZOTERO_CONSUMER_SECRET: "environment-client-secret" };
    h.restart(values, { clientId: "custom-client", tenant: "organizations" });
    const page = await (await h.get()).text();
    expect(page).toContain("Configured on the host");
    expect(page).toContain("host-configured public client");
    expect(page).not.toContain('name="clientSecret"');
    expect((await save(appPair)).status).toBe(409);
    const finish = await h.begin("changed");
    h.restart({ ...values, ZOTERO_CONSUMER_SECRET: "different-secret" });
    expect((await finish()).status).toBe(409);
    h.restart({ ZOTERO_CONSUMER_KEY: values.ZOTERO_CONSUMER_KEY });
    expect(await (await h.get()).text()).toContain("Incomplete host configuration");
    expect((await h.post(start, { alias: "missing" })).status).toBe(503);
    expect(h.wire).toHaveLength(1);
  } finally { driver.close(); }
});

const firefox = process.env.XENO_TEST_FIREFOX ?? "/Applications/Firefox.app/Contents/MacOS/firefox";

it.skipIf(!existsSync(firefox))("submits the owner settings forms in mobile Firefox with a simulated authenticator", async () => {
  const driver = new NodeSqliteDriver(":memory:");
  const h = await setup(driver);
  await h.enroll();
  const profile = mkdtempSync(join(tmpdir(), "xeno-settings-firefox-"));
  let finish!: (result: string) => void;
  const completed = new Promise<string>(resolve => { finish = resolve; });
  let session = cookie, local = "";
  const browserScript = `(async () => {
    const report = message => fetch('/report', { method: 'POST', body: message });
    try {
      const panel = document.querySelector('[data-provider-step-up]');
      if (!panel || document.documentElement.scrollWidth > innerWidth) throw Error('settings layout');
      const version = panel.dataset.providerStepUp;
      if (version === '3') return report('done');
      if (version === '2') panel.querySelector('details').open = true;
      const form = panel.querySelectorAll('form')[version === '2' ? 1 : 0];
      const submit = form.querySelector('button[type=submit]');
      if (!submit.disabled || form.elements.grant.value) throw Error('missing step-up gate');
      for (const input of panel.querySelectorAll('input[type=password]')) {
        if (input.value) throw Error('secret prefilled');
        input.value = input.name + version;
      }
      if (form.elements.confirm) form.elements.confirm.checked = true;
      const decode = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)).buffer;
      Object.defineProperty(navigator.credentials, 'get', { value: async ({publicKey}) => {
        if (publicKey.userVerification !== 'required') throw Error('user verification');
        const a = await (await fetch('/assert', { method: 'POST', body: publicKey.challenge })).json();
        return { id: a.credentialId, response: { clientDataJSON: decode(a.clientDataJSON),
          authenticatorData: decode(a.authenticatorData), signature: decode(a.signature) } };
      } });
      new MutationObserver((_, observer) => {
        if (!submit.disabled) { observer.disconnect(); submit.click(); }
      }).observe(submit, { attributes: true });
      document.getElementById('xeno-passkey-stepup-btn').click();
    } catch (e) { report(e.message); }
  })();`;
  const server = createServer(async (req, res) => {
    try {
      const parts: Buffer[] = [];
      for await (const part of req) parts.push(part);
      const body = Buffer.concat(parts);
      if (req.url === "/report") {
        finish(body.toString());
        return res.end();
      }
      if (req.url === "/exercise.js") return res.writeHead(200, { "Content-Type": "application/javascript" }).end(browserScript);
      if (req.url === "/assert") {
        const assertion = h.signAssertion({ challenge: body.toString("base64url"), rpId: new URL(origin).hostname });
        return res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(assertion));
      }
      if (!req.url?.startsWith("/admin/")) return res.writeHead(404).end();
      const headers = new Headers({ Cookie: session });
      if (req.headers.origin === local) headers.set("Origin", origin);
      for (const name of ["content-type", "x-xeno-control-plane"]) {
        const value = req.headers[name];
        if (typeof value === "string") headers.set(name, value);
      }
      const response = await h.request(req.url, { method: req.method, headers, body: req.method === "POST" ? body : undefined });
      if (response.status >= 400) throw Error(req.url + " rejected " + response.status + " origin " + req.headers.origin);
      const setCookie = response.headers.get("set-cookie");
      if (setCookie) session = cookie + "; " + setCookie.split(";")[0];
      const text = await response.text();
      const output = text.replace("</body>", '<script src="/exercise.js" defer></script></body>');
      res.writeHead(response.status, Object.fromEntries(response.headers)).end(output);
    } catch (e) {
      res.writeHead(500).end();
      finish(String(e));
    }
  });
  let child: ReturnType<typeof spawn> | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    local = "http://127.0.0.1:" + (server.address() as AddressInfo).port;
    child = spawn(firefox, ["--headless", "--no-remote", "--width", "390", "--height", "844",
      "--profile", profile, local + settings], { stdio: "ignore" });
    child.once("error", e => finish(e.message));
    child.once("exit", code => finish("Firefox exit " + code));
    timer = setTimeout(() => finish("settings form timeout"), 15000);
    expect(await completed).toBe("done");
    expect(h.store.readZoteroProviderSettings()).toEqual({ revision: 3, sealedPair: null });
  } finally {
    clearTimeout(timer);
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const exited = new Promise(resolve => child!.once("exit", resolve));
      child.kill("SIGKILL");
      await exited;
    }
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
    driver.close();
    rmSync(profile, { recursive: true, force: true });
  }
}, 22000);

it("rejects rotation between OAuth signing and final transport admission", async () => {
  const driver = new NodeSqliteDriver(":memory:");
  try {
    const h = await setup(driver);
    await h.enroll();
    expect((await (await h.form())(appPair)).status).toBe(303);
    const finish = await h.begin("waiting");
    const replace = await h.form();
    h.options.beforeDispatch = async () => {
      expect((await replace({ ...replacement, confirm: "yes" })).status).toBe(303);
    };
    expect((await finish()).status).toBe(409);
    expect(h.wire).toHaveLength(1);
    expect(await h.store.listConnections(h.principal)).toEqual([]);
  } finally { driver.close(); }
});

it("samples authorization time after acquiring the settings write transaction", async () => {
  const driver = new NodeSqliteDriver(":memory:");
  try {
    const h = await setup(driver);
    await h.enroll();
    const submit = await h.form();
    const write = h.store.writeZoteroProviderSettings.bind(h.store);
    h.store.writeZoteroProviderSettings = input => { h.advance(); write(input); };
    expect((await submit(appPair)).status).toBe(403);
    expect(h.store.readZoteroProviderSettings().revision).toBe(0);
  } finally { driver.close(); }
});

it("keeps a host-only store usable without introducing a vault fallback", async () => {
  const driver = new NodeSqliteDriver(":memory:");
  try {
    const store = new SqlAtomicStateStore(driver);
    const env = {
      hostName: "legacy", publicOrigin: origin, store, crypto: new WebCryptoProvider(),
      clock: { nowMs: Date.now }, logger: new RedactingLogger(() => {}),
      http: { async send(): Promise<never> { throw new Error("network disabled"); } },
      secrets: new RecordSecretStore({ ZOTERO_CONSUMER_KEY: appPair.clientKey, ZOTERO_CONSUMER_SECRET: appPair.clientSecret })
    };
    const settings = new ZoteroProviderSettings(env, store, new MultiServiceControlPlane(env));
    Object.defineProperty(store, "assertZoteroDispatch", { value: undefined });
    expect(await settings.configured()).toBe(false);
    await expect(settings.resolve("owner", origin + ZOTERO_PERSONAL_CALLBACK)).rejects.toMatchObject({
      code: "provider_settings_unavailable"
    });
    Object.defineProperty(store, "writeZoteroProviderSettings", { value: undefined });
    expect(await settings.configured()).toBe(false);
    Object.defineProperty(store, "readZoteroProviderSettings", { value: undefined });
    expect(await settings.configured()).toBe(true);
    const { revision, binding } = await settings.resolve("owner", origin + ZOTERO_PERSONAL_CALLBACK);
    expect(revision).toBe(0);
    await expect(settings.requireMatch("owner", origin + "/changed", revision, binding)).rejects.toMatchObject({
      code: "stale_provider_settings"
    });
  } finally { driver.close(); }
});

it("rechecks the owner session inside the final OAuth connection transaction", async () => {
  const driver = new NodeSqliteDriver(":memory:");
  try {
    const h = await setup(driver);
    await h.enroll();
    expect((await (await h.form())(appPair)).status).toBe(303);
    const finish = await h.begin("late");
    const create = h.store.createConnection.bind(h.store);
    h.store.createConnection = input => {
      for (let i = 0; i < 12; ++i) h.advance();
      return create(input);
    };
    expect((await finish()).status).toBe(409);
    expect(await h.store.listConnections(h.principal)).toEqual([]);
  } finally { driver.close(); }
});
