import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { DOMAIN_COMMIT, DOMAIN_WINDOW } from "../src/core/domain-migration.js";
import { effectiveDomains, resolveDomains } from "../src/core/domains.js";
import type { HostEnvironment, XenoApp } from "../src/core/host.js";
import { RedactingLogger, type HttpTransport } from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { applyDomainMigration, domainReview, savePrivate } from "../src/hosts/node/domain-verifier.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createXenoApp } from "../src/server/app.js";
import { MultiServiceControlPlane } from "../src/server/control-plane.js";
import { ZoteroProviderSettings, ZOTERO_PERSONAL_CALLBACK } from "../src/server/provider-settings.js";
import { fixturePasskey } from "./fixtures/integrations/fixture-passkey.js";

const source = effectiveDomains({ publicOrigin: "https://old.domain-review.invalid" });
const target = effectiveDomains({
  publicOrigin: "https://domain-review.invalid",
  adminOrigin: "https://admin.domain-review.invalid",
  mcpOrigin: "https://mcp.domain-review.invalid"
});
const hash = (value: string) => createHash("sha256").update(value).digest("hex");
const clean: (() => void)[] = [];
afterEach(() => { while (clean.length) clean.pop()!(); });

// Every request stays in process; these regressions do not attest live DNS or TLS.
function transport(fetch: XenoApp["fetch"]): HttpTransport {
  return { async send(request) {
    const response = await fetch(new Request(request.url, {
      method: request.method, headers: request.headers, body: request.body as string | undefined
    }));
    return { status: response.status, headers: response.headers, bodyText: await response.text() };
  } };
}

async function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "xeno-domain-review-"));
  clean.push(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, "ledger.sqlite");
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const keyFile = join(dir, "verifier.pem");
  savePrivate(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }).toString());
  const verifierKey = publicKey.export({ type: "spki", format: "der" }).toString("base64url");
  const resetToken = "xeno_reset_" + randomBytes(32).toString("base64url");
  const resetHash = hash(resetToken);
  const resetFile = join(dir, "reset.json");
  savePrivate(resetFile, JSON.stringify({ resetToken }));
  const storageKey = randomBytes(32).toString("hex");
  const session = "domain-review-fixture-session";
  const sessionHash = hash(session);
  const oldRecovery = "xeno_rec_" + randomBytes(32).toString("base64url");
  const appPair = { consumerKey: "review-consumer-key", consumerSecret: "review-consumer-secret" };

  function environment(store: SqlAtomicStateStore): HostEnvironment {
    return {
      hostName: "domain-review-fixture", ...source, store, ownerAuthMode: "independent",
      singleWriterMigration: true, crypto: new WebCryptoProvider(), clock: { nowMs: () => Date.now() },
      secrets: { async get(name) {
        return name === "XENO_STORAGE_KEY" ? storageKey :
          name === "XENO_ADMIN_RESET_TOKEN_HASH" ? resetHash : undefined;
      } },
      logger: new RedactingLogger(() => {}),
      http: { async send(request) {
        expect(request.url).toBe("https://api.zotero.org/keys/current");
        return { status: 200, headers: new Headers(),
          bodyText: JSON.stringify({ userID: 1, access: { user: { library: true } } }) };
      } }
    };
  }

  let openDriver: NodeSqliteDriver | null = null;
  function close() {
    openDriver?.close();
    openDriver = null;
  }
  clean.push(close);
  function open() {
    if (openDriver) throw new Error("Close the fixture database before reopening");
    const driver = openDriver = new NodeSqliteDriver(dbPath, true);
    const store = new SqlAtomicStateStore(driver);
    return { driver, store, env: environment(store) };
  }
  const initial = open();
  const { driver, store, env } = initial;
  const nowMs = Date.now();
  await store.bindIndependentOwnerWithRecoveryCode({
    accountId: "domain-review", displayName: "Domain review",
    recoveryCodeHash: hash(oldRecovery), nowMs, sessionIdHash: sessionHash,
    sessionExpiresAtMs: nowMs + 900_000
  });
  const owner = (await store.getOwner())!;
  const cp = new MultiServiceControlPlane(env);
  await cp.connectZotero(owner, sessionHash, "library", "domain-review-api-key");
  const sealedPair = await cp.sealConnectionData({
    ownerPrincipal: owner.principal, connectionId: "provider-settings",
    providerId: "zotero", providerSubject: "1"
  }, appPair);
  driver.run("INSERT INTO zotero_provider_settings VALUES (1,1,?)", [sealedPair]);
  const passkey = fixturePasskey(source.adminOrigin);
  await store.saveOwnerPasskey({
    ownerPrincipal: owner.principal, credentialId: passkey.credentialId, coseAlg: -7,
    label: "Previous domain", signCount: 0, publicKeyJwkJson: passkey.publicKeyJwkJson,
    createdAtMs: nowMs, lastUsedAtMs: null
  });
  createXenoApp(env); // Adopt the unchanged legacy origin before staging.
  const app = createXenoApp({
    ...env, ...resolveDomains({
      XENO_PUBLIC_ORIGIN: source.publicOrigin,
      XENO_DOMAIN_TARGET: JSON.stringify(target),
      XENO_DOMAIN_VERIFIER_KEY: verifierKey
    })
  });
  let sequence = 0;
  async function captureApproval() {
    const output = join(dir, "recovery-" + ++sequence + ".json");
    let body: string | undefined;
    await expect(applyDomainMigration(source, target,
      "approve-" + domainReview(source, target).digest, keyFile, resetFile, output,
      transport(async request => {
        if (request.method === "POST" && new URL(request.url).pathname === DOMAIN_COMMIT) {
          body = await request.text();
          // Capture a genuinely signed approval without submitting or spending it.
          return Response.json({ error: "fixture_capture_only" }, { status: 409 });
        }
        return app.fetch(request);
      }))).rejects.toThrow("Migration rejected");
    expect(body).toBeTypeOf("string");
    return { body: body!, recoveryCode: JSON.parse(readFileSync(output, "utf8")).recoveryCode as string };
  }
  const submit = (body: string) => app.fetch(new Request(source.adminOrigin + DOMAIN_COMMIT, {
    method: "POST", headers: { "content-type": "application/json" }, body
  }));
  return { ...initial, owner, app, session, resetHash, resetToken, oldRecovery, appPair,
    sealedPair, captureApproval, submit, close, open };
}

function migrationState(driver: NodeSqliteDriver) {
  return Object.fromEntries([
    "domain_pin", "owner_binding", "owner_auth_state", "admin_reset_tokens",
    "owner_recovery_codes", "owner_passkeys", "owner_sessions",
    "service_connections", "zotero_provider_settings"
  ].map(table => [table, driver.all("SELECT * FROM " + table + " ORDER BY 1")]));
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>(done => { resolve = done; });
  return { promise, resolve };
}

async function recoveryLogin(app: XenoApp, recoveryCode: string) {
  const page = await app.fetch(new Request(target.adminOrigin + "/admin/login"));
  expect(page.status).toBe(200);
  const cookie = page.headers.get("set-cookie")!.split(";")[0]!;
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(await page.text())![1]!;
  return app.fetch(new Request(target.adminOrigin + "/admin/recovery/login", {
    method: "POST", headers: { cookie, origin: target.adminOrigin },
    body: new URLSearchParams({ csrf_token: csrf, recovery_code: recoveryCode })
  }));
}

it("rejects a stale signed approval with unchanged unspent reset authority, then accepts a fresh review", async () => {
  const h = await fixture();
  const stale = await h.captureApproval();
  expect(JSON.parse(stale.body).resetToken).toBe(h.resetToken);
  expect(h.driver.all("SELECT * FROM admin_reset_tokens")).toHaveLength(0);
  expect(await h.store.revokeAllForOwner(Date.now())).toBe(2);
  const before = migrationState(h.driver);
  const age = Date.now() - JSON.parse(stale.body).issued;
  expect(age).toBeGreaterThanOrEqual(0);
  expect(age).toBeLessThan(DOMAIN_WINDOW);
  expect(await h.env.secrets.get("XENO_ADMIN_RESET_TOKEN_HASH")).toBe(h.resetHash);

  const rejected = await h.submit(stale.body);
  expect(rejected.status).toBe(403);
  expect(await rejected.json()).toEqual({ error: "migration_rejected" });
  expect(migrationState(h.driver)).toEqual(before);
  expect(h.app.canonicalResource).toBe(source.mcpOrigin + "/mcp");

  // A new review succeeds with exactly the same reset token and verifier key.
  const fresh = await h.captureApproval();
  expect(JSON.parse(fresh.body).resetToken).toBe(h.resetToken);
  const accepted = await h.submit(fresh.body);
  expect(accepted.status).toBe(200);
  expect(await accepted.json()).toMatchObject({ epoch: 3, adminOrigin: target.adminOrigin });
  expect(h.driver.get("SELECT spent FROM admin_reset_tokens WHERE token_hash = ?", [h.resetHash])?.spent).toBe(1);
});

it("refuses migration while an authenticated application request is in flight and accepts it after draining", async () => {
  const h = await fixture();
  const approval = await h.captureApproval();
  const entered = deferred(), release = deferred();
  const list = h.store.listConnections.bind(h.store);
  let held = false;
  const spy = vi.spyOn(h.store, "listConnections").mockImplementation(async principal => {
    if (!held) {
      held = true;
      entered.resolve();
      await release.promise;
    }
    return list(principal);
  });
  const pending = h.app.fetch(new Request(source.adminOrigin + "/admin", {
    headers: { cookie: "xeno_owner_session=" + h.session }
  }));
  try {
    await Promise.race([
      entered.promise,
      pending.then(response => { throw new Error("Request returned before drain barrier: " + response.status); })
    ]);
    const before = migrationState(h.driver);
    const rejected = await h.submit(approval.body);
    expect(rejected.status).toBe(409);
    expect(await rejected.json()).toEqual({ error: "drain_required" });
    expect(migrationState(h.driver)).toEqual(before);
    expect(h.driver.all("SELECT * FROM admin_reset_tokens")).toHaveLength(0);
    expect(h.app.canonicalResource).toBe(source.mcpOrigin + "/mcp");
  } finally {
    release.resolve();
    try { expect((await pending).status).toBe(200); }
    finally { spy.mockRestore(); }
  }

  const accepted = await h.submit(approval.body);
  expect(accepted.status).toBe(200);
  expect(await accepted.json()).toMatchObject({ epoch: 2, connections: 1 });
  expect(h.app.canonicalResource).toBe(target.mcpOrigin + "/mcp");
});

it("cold reopens the committed SQLite ledger with target bindings and preserves recovery, credentials and enrollment lock", async () => {
  const h = await fixture();
  const connections = h.driver.all("SELECT * FROM service_connections ORDER BY alias");
  const approval = await h.captureApproval();
  const committed = await h.submit(approval.body);
  expect(committed.status).toBe(200);
  expect(await committed.json()).toMatchObject({ epoch: 2, rpChanged: true });
  h.close(); // Close the real SQLite handle; do not reuse the old app or store below.

  const reopened = h.open();
  expect(reopened.store).not.toBe(h.store);
  const env: HostEnvironment = {
    ...reopened.env, ...resolveDomains({ XENO_DOMAIN_CONFIG: JSON.stringify(target) })
  };
  const app = createXenoApp(env);
  const cp = new MultiServiceControlPlane(env);
  expect(app.canonicalResource).toBe(target.mcpOrigin + "/mcp");
  expect((await reopened.store.getOwner())!).toMatchObject({
    principal: h.owner.principal, revocationGeneration: 2
  });
  expect(reopened.driver.get("SELECT config FROM domain_pin")?.config).toBe(JSON.stringify(target));
  expect(reopened.driver.all("SELECT * FROM service_connections ORDER BY alias")).toEqual(connections);
  for (const connection of await reopened.store.listConnections(h.owner.principal)) {
    expect(await cp.decryptPayloadForConnection(connection)).toMatchObject({ apiKey: "domain-review-api-key" });
  }
  expect(reopened.store.readZoteroProviderSettings().sealedPair).toBe(h.sealedPair);
  const settings = new ZoteroProviderSettings(env, reopened.store, cp);
  expect((await settings.resolve(h.owner.principal, target.adminOrigin + ZOTERO_PERSONAL_CALLBACK)).pair).toEqual(h.appPair);
  expect((await reopened.store.getOwnerAuthState(h.owner.principal))?.requirePasskeyEnrollment).toBe(true);
  expect(reopened.driver.all("SELECT * FROM owner_passkeys")).toHaveLength(0);
  expect(reopened.driver.get("SELECT spent FROM admin_reset_tokens WHERE token_hash = ?", [h.resetHash])?.spent).toBe(1);
  expect((await app.fetch(new Request(source.adminOrigin + "/admin"))).status).toBe(421);
  expect(await (await app.fetch(new Request(target.adminOrigin + "/.well-known/oauth-authorization-server"))).json())
    .toMatchObject({ issuer: target.adminOrigin });

  expect((await recoveryLogin(app, h.oldRecovery)).status).toBe(403);
  const recovered = await recoveryLogin(app, approval.recoveryCode);
  expect(recovered.status).toBe(303);
  expect((await recoveryLogin(app, approval.recoveryCode)).status).toBe(403);
  const cookie = recovered.headers.get("set-cookie")!.match(/xeno_owner_session=[^;, ]+/)![0];
  expect((await app.fetch(new Request(target.adminOrigin + "/oauth/authorize", { headers: { cookie } }))).status).toBe(423);
  const registration = await app.fetch(new Request(target.adminOrigin + "/admin/passkeys/register/options", {
    method: "POST", headers: {
      cookie, origin: target.adminOrigin, "content-type": "application/json", "X-Xeno-Control-Plane": "1"
    }, body: "{}"
  }));
  expect(registration.status).toBe(200);
  expect(await registration.json()).toMatchObject({ rp: { id: target.webAuthnRpId } });
});
