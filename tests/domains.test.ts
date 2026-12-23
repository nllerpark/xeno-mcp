import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { DOMAIN_COMMIT } from "../src/core/domain-migration.js";
import { effectiveDomains, parseDomainConfig, previewDomains, resolveDomains } from "../src/core/domains.js";
import { RedactingLogger, type HttpTransport } from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { createXenoApp } from "../src/server/app.js";
import { MultiServiceControlPlane } from "../src/server/control-plane.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { applyDomainMigration, domainReview, savePrivate } from "../src/hosts/node/domain-verifier.js";
import { createHttpsInstallerApp } from "../src/installer/https-installer.js";
import { startLocalZeroCliInstallerServer } from "../src/installer/local-installer-server.js";
import { domainSetup } from "../src/installer/domain-setup.js";
import { migrationAllowed, migrationChecks } from "../src/verified/proved-domains.js";
import { fixturePasskey } from "./fixtures/integrations/fixture-passkey.js";

const old = effectiveDomains({ publicOrigin: "https://demo.example.workers.dev" });
const next = effectiveDomains({ publicOrigin: "https://example.invalid",
  adminOrigin: "https://admin.example.invalid", mcpOrigin: "https://mcp.example.invalid" });
const hash = (s: string) => createHash("sha256").update(s).digest("hex");
const json = JSON.stringify(next);
const clean: (() => void)[] = [];
afterEach(() => { while (clean.length) clean.pop()!(); });

it("round trips the v1 file, resolves legacy split defaults and rejects noncanonical or secret-bearing settings", () => {
  expect(parseDomainConfig(readFileSync("xeno.domains.example.json", "utf8"))).toEqual(next);
  expect(resolveDomains({ XENO_DOMAIN_CONFIG: json })).toMatchObject(next);
  expect(resolveDomains({ XENO_PUBLIC_ORIGIN: old.publicOrigin, XENO_ADMIN_ORIGIN: next.adminOrigin }))
    .toMatchObject({ adminOrigin: next.adminOrigin, mcpOrigin: next.adminOrigin, webAuthnRpId: next.webAuthnRpId });
  expect(() => resolveDomains({ XENO_DOMAIN_CONFIG: json, XENO_PUBLIC_ORIGIN: old.publicOrigin })).toThrow();
  expect(() => resolveDomains({ XENO_DOMAIN_TARGET: json, XENO_PUBLIC_ORIGIN: old.publicOrigin })).toThrow();
  for (const bad of ["https://admin.example.invalid/", "https://USER:secret@host.test", "https://a.invalid:443",
    "http://localhost", "https://127.0.0.1", "https://[::1]", "https://x.local", "https://a.invalid.",
    "https://*.test", "https://a.invalid?x", "https://a.invalid#z", "https://x.invalid:0", "https://a.invalid/.."]) {
    expect(() => parseDomainConfig(JSON.stringify({ ...next, mcpOrigin: bad }))).toThrow();
  }
  for (const bad of [{ ...next, version: 2 }, { ...next, webAuthnRpId: "example.invalid" },
    { ...next, privateKey: "SENSITIVE" }, { ...next, adminOrigin: null }, { ...next, hosting: "cloudflare" }]) {
    expect(() => parseDomainConfig(JSON.stringify(bad))).toThrow(/^Expected a v1/);
  }
  expect(() => parseDomainConfig('{"public\\u004frigin":"https://secret.invalid",' + json.slice(1))).toThrow();
  expect(previewDomains(old, next).target.callbacks).toContain(next.adminOrigin + "/admin/connections/zotero/callback");
});

it("branches on account and zone, refuses suffix tricks and downloads only canonical public fields", async () => {
  const send = (fields: Record<string, string>, origin = old.adminOrigin) =>
    domainSetup("POST", origin, old.adminOrigin, "application/x-www-form-urlencoded", new URLSearchParams(fields).toString());
  expect(await send({ path: "no-account" }).text()).toContain("self-hosted");
  expect(await send({ path: "account" }).text()).toContain("zone active");
  expect(await send({ path: "workers" }).text()).toContain("workers.dev");
  expect(await send({ path: "self" }).text()).toContain("TLS proxy");
  const custom = { path: "zone", mode: "existing", zone: "example.invalid", before: JSON.stringify(old),
    admin: next.adminOrigin, mcp: next.mcpOrigin, public: next.publicOrigin, action: "download" };
  expect(send(custom, "https://other.invalid").status).toBe(403);
  expect(send({ ...custom, admin: "https://notexample.invalid" }).status).toBe(400);
  expect(send({ ...custom, path: "workers" }).status).toBe(400);
  expect(send({ ...custom, key: "forbidden" }).status).toBe(400);
  expect(send({ ...custom, before: "" }).status).toBe(400);
  const response = send(custom);
  expect(response.headers.get("content-disposition")).toContain("proposed.json");
  expect(await response.json()).toEqual(next);
  expect(await send({ ...custom, action: "preview" }).text()).toContain("Old passkeys cannot move");
  expect(await send({ path: "workers", public: old.publicOrigin, action: "download", mode: "new" }).json()).toEqual(old);
});

it("serves the same public planner on both installers without a Cloudflare credential or outbound request", async () => {
  const offline = { async send(): Promise<never> { throw Error("Unexpected provider call"); } };
  const remote = createHttpsInstallerApp({
    installerOrigin: "https://setup.example.invalid", cfHttp: offline, workerHttp: offline,
    crypto: new WebCryptoProvider(), clock: { nowMs: Date.now }, logger: new RedactingLogger(() => {})
  });
  const local = await startLocalZeroCliInstallerServer({ port: 0 });
  try {
    for (const [origin, serve] of [[remote.installerOrigin, remote.fetch], [local.listenUrl, fetch]] as const) {
      const url = origin + "/domains";
      const landing = await serve(new Request(url));
      expect(landing.status).toBe(200);
      expect(landing.headers.get("set-cookie")).toBeNull();
      expect(await landing.text()).toContain("I don’t have a Cloudflare account");
      const body = new URLSearchParams({ mode: "new", path: "self", action: "download",
        public: next.publicOrigin, admin: next.adminOrigin, mcp: next.mcpOrigin });
      const post = (source: string) => serve(new Request(url, { method: "POST", headers: { origin: source }, body }));
      expect((await post("https://evil.invalid")).status).toBe(403);
      expect(await (await post(origin)).json()).toEqual(next);
    }
  } finally { await local.close(); }
});

it("uses the public document for fresh local setup with a separate loopback listener and private environment", () => {
  const dir = mkdtempSync(join(tmpdir(), "xeno-domain-setup-"));
  clean.push(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(process.cwd(), "xeno.domains.example.json");
  const out = join(dir, ".env.local");
  const stdout = execFileSync(process.execPath, ["scripts/setup-local.mjs", "--domains", path, "--out", out],
    { encoding: "utf8" });
  expect(stdout).toContain(next.adminOrigin + "/admin/enroll");
  expect(stdout).not.toMatch(/xeno_boot_|xeno_reset_/);
  const env = readFileSync(out, "utf8");
  expect(env).toContain("XENO_DOMAIN_CONFIG_FILE=" + path);
  expect(env).toContain("XENO_HOST=127.0.0.1");
  expect(env).not.toContain("XENO_PUBLIC_ORIGIN=");
  expect(parseDomainConfig(readFileSync(path, "utf8"))).toEqual(next);
});

it("rejects missing, inherited or false evidence, stale epochs and cross-plan replay", () => {
  const all = Object.fromEntries(migrationChecks.map(k => [k, true])) as Record<typeof migrationChecks[number], boolean>;
  expect(migrationAllowed("a", "a", "b", 1, 1, all)).toBe(true);
  for (const k of migrationChecks) {
    expect(migrationAllowed("a", "a", "b", 1, 1, { ...all, [k]: false })).toBe(false);
    expect(migrationAllowed("a", "a", "b", 1, 1, { ...all, [k]: 1 })).toBe(false);
  }
  expect(migrationAllowed("a", "a", "b", 1, 1, Object.create(all))).toBe(false);
  expect(migrationAllowed("a", "a", "b", 1, 2, all)).toBe(false);
  expect(migrationAllowed("a", "b", "c", 1, 1, all)).toBe(false);
  expect(migrationAllowed("a", "a", "a", 1, 1, all)).toBe(false);
});

function files() {
  const dir = mkdtempSync(join(tmpdir(), "xeno-domain-"));
  clean.push(() => rmSync(dir, { recursive: true, force: true }));
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const key = join(dir, "key.pem");
  savePrivate(key, privateKey.export({ type: "pkcs8", format: "pem" }).toString());
  const verifierKey = publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  const resetToken = "xeno_reset_" + randomBytes(32).toString("base64url");
  const reset = join(dir, "reset.json");
  savePrivate(reset, JSON.stringify({ resetToken }));
  return { dir, key, reset, resetToken, verifierKey };
}

type Fetch = (r: Request) => Promise<Response>;
function transport(serve: Fetch): HttpTransport {
  return { async send(req) {
    const r = await serve(new Request(req.url, { method: req.method, headers: req.headers, body: req.body as string }));
    return { status: r.status, bodyText: await r.text(), headers: r.headers };
  } };
}

async function fixture() {
  const f = files();
  const driver = new NodeSqliteDriver(join(f.dir, "ledger.sqlite"));
  clean.push(() => driver.close());
  const store = new SqlAtomicStateStore(driver);
  const nowMs = Date.now();
  const sessionIdHash = hash("session");
  const reset = { value: hash(f.resetToken) };
  const secret = { key: "42".repeat(32) };
  let offset = 0;
  let calls = 0;
  const env = {
    hostName: "fixture", ...old, store, crypto: new WebCryptoProvider(), clock: { nowMs: () => Date.now() + offset },
    secrets: { async get(k: string) { return k === "XENO_STORAGE_KEY" ? secret.key : k === "XENO_ADMIN_RESET_TOKEN_HASH" ? reset.value : undefined; } },
    logger: new RedactingLogger(() => {}), singleWriterMigration: true,
    http: { async send(req: {url: string}) {
      expect(req.url).toBe("https://api.zotero.org/keys/current");
      return { status: 200, bodyText: JSON.stringify({ userID: ++calls, access: { user: { library: true } } }), headers: new Headers() };
    } }
  };
  await store.bindIndependentOwnerWithRecoveryCode({ accountId: "fixture", displayName: "Demo",
    recoveryCodeHash: hash("xeno_rec_old_fixture_123"), nowMs, sessionIdHash, sessionExpiresAtMs: nowMs + 900000 });
  const owner = (await store.getOwner())!;
  const cp = new MultiServiceControlPlane(env);
  for (const alias of ["one", "two", "three", "four"]) await cp.connectZotero(owner, sessionIdHash, alias, "fixture-" + alias);
  const pair = await cp.sealConnectionData({ ownerPrincipal: owner.principal, providerId: "zotero", providerSubject: "1",
    connectionId: "provider-settings" }, { consumerKey: "demo-key", consumerSecret: "demo-secret" });
  driver.run("INSERT INTO zotero_provider_settings VALUES (1,1,?)", [pair]);
  const oldKey = fixturePasskey(old.adminOrigin);
  await store.saveOwnerPasskey({ ownerPrincipal: owner.principal, credentialId: oldKey.credentialId, coseAlg: -7,
    label: "Old", signCount: 0, publicKeyJwkJson: oldKey.publicKeyJwkJson, createdAtMs: nowMs, lastUsedAtMs: null });
  const resource = old.mcpOrigin + "/mcp";
  const clientId = "demo";
  const redirectUri = "https://client.invalid/cb";
  const challenge = await env.crypto.sha256Base64Url("v".repeat(48));
  await store.saveAuthorizationCode({ codeHash: hash("code"), ownerPrincipal: owner.principal,
    zoteroUserId: owner.zoteroUserId, libraryId: owner.libraryId, clientId, redirectUri, resource,
    scopes: ["zotero:read"], codeChallenge: challenge, codeChallengeMethod: "S256", revocationGeneration: 1,
    createdAtMs: nowMs, expiresAtMs: nowMs + 60_000, spent: false });
  const tokens = await store.consumeCodeAndMintTokens({ codeHash: hash("code"), clientId, redirectUri, resource,
    presentedChallenge: challenge, nowMs, familyId: "family", newAccessToken: { tokenHash: hash("access"), createdAtMs: nowMs, expiresAtMs: nowMs + 900000 },
    newRefreshToken: { tokenHash: hash("refresh"), createdAtMs: nowMs, expiresAtMs: nowMs + 900000 } });
  expect(tokens.ok).toBe(true);
  driver.run("INSERT INTO oauth1_pending VALUES ('oauth','sealed','cookie','enroll',1,NULL,0,99999,0)");
  driver.run("INSERT INTO connection_oauth_pending VALUES ('state','id',?,'zotero',NULL,'issuer','cookie','sealed','[]','connect',1,0,99999,0)", [owner.principal]);
  driver.run("INSERT INTO graph_device_pending VALUES ('flow','owner','session',1,'id','sealed',99999,0,10,0,0)");
  const bindings = { XENO_PUBLIC_ORIGIN: old.publicOrigin, XENO_DOMAIN_TARGET: json, XENO_DOMAIN_VERIFIER_KEY: f.verifierKey };
  const stage = () => createXenoApp({ ...env, ...resolveDomains(bindings) });
  expect(stage).toThrow(/existing origin/);
  expect(() => createXenoApp({ ...env, ...resolveDomains({ XENO_DOMAIN_CONFIG: json }) })).toThrow();
  createXenoApp(env); // Pin unchanged legacy environment.
  expect(() => createXenoApp({ ...env, ...next })).toThrow();
  const app = stage();
  let seq = 0;
  const migrate = async (fetch = app.fetch, from = old, to = next, resetFile = f.reset) => {
    const output = join(f.dir, "recovery-" + ++seq);
    const result = await applyDomainMigration(from, to, "approve-" + domainReview(from, to).digest,
      f.key, resetFile, output, transport(fetch));
    return { ...result, recovery: JSON.parse(readFileSync(output, "utf8")).recoveryCode };
  };
  return { ...f, env, store, driver, owner, app, stage, cp, migrate, pair, resetHash: reset, secret, advance(ms: number) { offset = ms; } };
}

async function recover(fetch: Fetch, code: string, origin = next.adminOrigin) {
  const page = await fetch(new Request(origin + "/admin/login"));
  const cookie = page.headers.get("set-cookie")!.split(";")[0]!;
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(await page.text())![1]!;
  return fetch(new Request(origin + "/admin/recovery/login", { method: "POST", headers: { cookie, origin },
    body: new URLSearchParams({ csrf_token: csrf, recovery_code: code }) }));
}

async function replacePasskey(fetch: Fetch, cookie: string, origin = next.adminOrigin) {
  const device = fixturePasskey(origin);
  const post = (path: string, data: object) => fetch(new Request(origin + "/admin/passkeys/" + path, { method: "POST",
    headers: { cookie, origin, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1" }, body: JSON.stringify(data) }));
  const jwk = JSON.parse(device.publicKeyJwkJson);
  const cose = Buffer.concat([Buffer.from("a5010203262001215820", "hex"), Buffer.from(jwk.x, "base64url"),
    Buffer.from("225820", "hex"), Buffer.from(jwk.y, "base64url")]);
  async function register(rp: string) {
    const options = await (await post("register/options", {})).json();
    expect(options.rp.id).toBe(new URL(origin).hostname);
    const client = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: options.challenge, origin, crossOrigin: false }));
    const data = Buffer.concat([Buffer.from(hash(rp), "hex"), Buffer.from([0x45]), Buffer.alloc(21),
      Buffer.from([24]), Buffer.from(device.credentialId, "base64url"), cose]);
    return post("register/verify", { challenge: options.challenge, credentialId: device.credentialId,
      clientDataJSON: client.toString("base64url"), authenticatorData: data.toString("base64url") });
  }
  expect((await register(old.webAuthnRpId)).status).toBeGreaterThanOrEqual(400);
  expect((await post("login/options", {})).status).toBe(423);
  expect((await register(new URL(origin).hostname)).status).toBe(201);
  const options = await (await post("login/options", {})).json();
  expect((await post("login/verify", device.signAssertion(options))).status).toBe(200);
}

it("preserves four sealed connections and Zotero settings, revokes authority and requires verified RP replacement", async () => {
  const h = await fixture();
  const snapshot = () => h.driver.all("SELECT * FROM service_connections ORDER BY alias");
  const before = snapshot();
  const view = await h.migrate();
  expect(view).toMatchObject({ epoch: 2, connections: 4, registerPasskey: true });
  expect(h.app.canonicalResource).toBe(next.mcpOrigin + "/mcp");
  expect(() => createXenoApp(h.env)).toThrow();
  const app = h.stage(); // DO eviction / restart with unchanged staging bindings
  const get = (url: string, cookie = "") => app.fetch(new Request(url, { headers: { Cookie: cookie } }));
  expect((await get(old.adminOrigin + "/admin")).status).toBe(421);
  expect(await (await get(old.adminOrigin + "/health")).json()).toEqual({ status: "standby" });
  expect((await get(next.adminOrigin + "/admin", "xeno_owner_session=session")).status).toBe(303);
  expect((await get(next.publicOrigin + "/admin")).status).toBe(421);
  expect(await (await get(next.mcpOrigin + "/.well-known/oauth-protected-resource")).json()).toMatchObject({
    resource: next.mcpOrigin + "/mcp", authorization_servers: [next.adminOrigin] });
  expect(await (await get(next.adminOrigin + "/.well-known/oauth-authorization-server")).json()).toMatchObject({ issuer: next.adminOrigin });
  expect(await h.store.authenticateAccessToken(hash("access"), old.mcpOrigin + "/mcp", Date.now())).toBeNull();
  expect(h.driver.get("SELECT revoked FROM refresh_tokens")?.revoked).toBe(1);
  for (const table of ["oauth1_pending", "connection_oauth_pending", "graph_device_pending", "owner_passkeys"]) {
    expect(h.driver.all("SELECT * FROM " + table)).toHaveLength(0);
  }
  expect((await recover(app.fetch, "xeno_rec_old_fixture_123")).status).toBe(403);
  const response = await recover(app.fetch, view.recovery);
  expect(response.status).toBe(303);
  expect((await recover(app.fetch, view.recovery)).status).toBe(403);
  const cookie = response.headers.get("set-cookie")!.match(/xeno_owner_session=[^;, ]+/)![0];
  expect((await get(next.adminOrigin + "/oauth/authorize", cookie)).status).toBe(423);
  expect((await get(next.adminOrigin + "/admin/connections", cookie)).status).toBe(423);
  await replacePasskey(app.fetch, cookie);
  const page = await (await get(next.adminOrigin + "/admin/connections/provider-settings", cookie)).text();
  expect(page).toContain(next.adminOrigin + "/admin/connections/zotero/callback");
  expect(page).not.toContain("demo-secret");
  expect(snapshot()).toEqual(before);
  expect(h.store.readZoteroProviderSettings().sealedPair).toBe(h.pair);
  for (const c of await h.store.listConnections(h.owner.principal)) {
    expect(await h.cp.decryptPayloadForConnection(c)).toMatchObject({ apiKey: "fixture-" + c.alias });
  }
});

it("retains same-RP keys while dropping client registrations and refusing stale refresh and reset authority", async () => {
  const h = await fixture();
  const destination = { ...old, mcpOrigin: next.mcpOrigin };
  const env = { ...h.env, ...resolveDomains({ XENO_PUBLIC_ORIGIN: old.publicOrigin,
    XENO_DOMAIN_TARGET: JSON.stringify(destination), XENO_DOMAIN_VERIFIER_KEY: h.verifierKey }) };
  expect(() => createXenoApp({ ...env, singleWriterMigration: false })).toThrow(/does not support/);
  expect(() => createXenoApp({ ...env, ownerAuthMode: "zotero_oauth1" })).toThrow(/does not support/);
  const app = createXenoApp(env);
  const registration = await app.fetch(new Request(old.adminOrigin + "/oauth/register", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: ["https://client.invalid/callback"] })
  }));
  expect(registration.status).toBe(201);
  const { client_id } = await registration.json() as { client_id: string };
  expect(await h.store.getClient(client_id)).toBeTruthy();
  const before = h.driver.all("SELECT * FROM owner_passkeys");
  expect(before).toHaveLength(1);
  const result = await h.migrate(app.fetch, old, destination);
  expect(result.registerPasskey).toBe(false);
  expect(h.driver.all("SELECT * FROM owner_passkeys")).toEqual(before);
  expect((await h.store.getOwnerAuthState(h.owner.principal))?.requirePasskeyEnrollment).toBe(false);
  expect(await h.store.getClient(client_id)).toBeNull();
  const refresh = await app.fetch(new Request(old.adminOrigin + "/oauth/token", {
    method: "POST", headers: { accept: "text/html" }, body: new URLSearchParams({ client_id,
      grant_type: "refresh_token", refresh_token: "refresh", resource: destination.mcpOrigin + "/mcp" })
  }));
  expect(refresh.status).toBe(401);
  expect(await refresh.json()).toMatchObject({ error: "invalid_client", error_description: expect.stringContaining("Re-register") });
  await expect(h.migrate(app.fetch, destination, old)).rejects.toThrow();
});

it("rejects forged observations, browser flags, stale proofs, lost keys and failed transactions without spending recovery", async () => {
  const h = await fixture();
  const fetch = h.app.fetch;
  const forged = (body: object) => fetch(new Request(old.adminOrigin + DOMAIN_COMMIT, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }));
  expect((await forged({ resetToken: h.resetToken, dns: true, tls: true, passkey: true })).status).toBe(403);
  await expect(h.migrate(async request => {
    const r = await fetch(request);
    if (request.method === "GET" && new URL(request.url).origin === next.adminOrigin) {
      return Response.json({ ...await r.json(), proof: "f".repeat(64) });
    }
    return r;
  })).rejects.toThrow();
  h.advance(301_000);
  await expect(h.migrate()).rejects.toThrow();
  h.advance(0);
  h.secret.key = "aa".repeat(32);
  await expect(h.migrate()).rejects.toThrow();
  h.secret.key = "42".repeat(32);
  h.driver.exec("CREATE TRIGGER fault BEFORE UPDATE ON domain_pin BEGIN SELECT RAISE(ABORT, 'rollback'); END");
  await expect(h.migrate()).rejects.toThrow();
  expect((await h.store.getOwner())!.revocationGeneration).toBe(1);
  expect(h.driver.all("SELECT * FROM admin_reset_tokens")).toHaveLength(0);
  expect(h.driver.all("SELECT * FROM owner_passkeys")).toHaveLength(1);
  expect(h.driver.get("SELECT revoked FROM access_tokens")?.revoked).toBe(0);
  h.driver.exec("DROP TRIGGER fault");
  let captured = "";
  await h.migrate(async request => {
    if (request.method === "POST") {
      captured = await request.clone().text();
      expect((await forged({ ...JSON.parse(captured), recoveryHash: "f".repeat(64) })).status).toBe(403);
      expect((await fetch(new Request(request.clone(), { headers: { "content-type": "application/json", origin: old.adminOrigin } }))).status).toBe(403);
    }
    return fetch(request);
  });
  await expect(h.migrate(fetch, next, old)).rejects.toThrow();
  const secondReset = "xeno_reset_" + randomBytes(32).toString("base64url");
  h.resetHash.value = hash(secondReset);
  const newResetFile = join(h.dir, "new-reset");
  savePrivate(newResetFile, JSON.stringify({ resetToken: secondReset }));
  expect(await h.migrate(fetch, next, old, newResetFile)).toMatchObject({ epoch: 3 });
  expect((await forged(JSON.parse(captured))).status).toBe(403);
  expect(h.driver.get("SELECT revoked FROM access_tokens")?.revoked).toBe(1);
  expect(h.driver.all("SELECT * FROM service_connections")).toHaveLength(4);
});

it("migrates the same production Worker DO across legacy, staging and final bindings", async () => {
  const f = files();
  const { outputFiles } = await build({
    entryPoints: ["src/hosts/cloudflare/worker.ts"], bundle: true, write: false, format: "esm",
    platform: "browser", target: "es2022", conditions: ["workerd", "worker", "browser"], external: ["node:*", "cloudflare:*"]
  });
  const bootstrap = "xeno_boot_" + randomBytes(32).toString("base64url");
  const options = (bindings: Record<string, string>) => {
    const opts = convertV4MiniflareOptions({
      host: "127.0.0.1", port: 0, cf: false, telemetry: { enabled: false },
      resourcePersistencePath: join(f.dir, "state"), resourceTmpPath: join(f.dir, "runtime"),
      workers: [{ name: "xeno-domain-test", modules: true, script: outputFiles[0]!.text, compatibilityDate: "2026-01-15",
        compatibilityFlags: ["nodejs_compat"], durableObjects: { XENO_LEDGER: { className: "XenoLedgerDO", useSQLite: true } },
        bindings: { XENO_OWNER_MODE: "independent", XENO_STORAGE_KEY: "a1".repeat(32),
          XENO_BOOTSTRAP_TOKEN_HASH: hash(bootstrap), XENO_ADMIN_RESET_TOKEN_HASH: hash(f.resetToken), ...bindings },
        outboundService() { throw new Error("No network"); } }]
    });
    opts.enableDevRegistry = false;
    return opts;
  };
  const base = { XENO_PUBLIC_ORIGIN: old.publicOrigin };
  const mf = new Miniflare(options(base));
  const serve = async (request: Request) => {
    const r = await mf.dispatchFetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers),
      body: request.method === "POST" ? await request.text() : undefined, redirect: "manual" });
    return new Response(await r.text(), { status: r.status, headers: Object.fromEntries(r.headers) });
  };
  try {
    const enrollment = await serve(new Request(old.adminOrigin + "/admin/enroll", {
      method: "POST", headers: { Origin: old.adminOrigin, "X-Xeno-Bootstrap-Token": bootstrap }
    }));
    expect(enrollment.status).toBe(200);
    await mf.setOptions(options({ ...base, XENO_DOMAIN_TARGET: json, XENO_DOMAIN_VERIFIER_KEY: f.verifierKey }));
    const output = join(f.dir, "private.json");
    const result = await applyDomainMigration(old, next, "approve-" + domainReview(old, next).digest, f.key, f.reset, output, transport(serve));
    expect(result.epoch).toBe(2);
    await mf.setOptions(options({ XENO_DOMAIN_CONFIG: json }));
    const login = await recover(serve, JSON.parse(readFileSync(output, "utf8")).recoveryCode);
    expect(login.status).toBe(303);
    await replacePasskey(serve, login.headers.get("set-cookie")!.match(/xeno_owner_session=[^;, ]+/)![0]);
    expect((await serve(new Request(old.adminOrigin + "/admin"))).status).toBe(421);
  } finally { await mf.dispose(); }
}, 30_000);
