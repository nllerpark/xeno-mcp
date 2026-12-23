import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { expect, it } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { RecordSecretStore, RedactingLogger } from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createXenoApp } from "../src/server/app.js";
import { createNodeReleaseAdapter, rollbackNodeRelease, selectedNodeRelease } from "../src/hosts/node/release-adapter.js";
import { verifySignedRelease, RELEASE_SCHEMA, RELEASE_SEQUENCE, RELEASE_VERSION, type ReleasePolicy } from "../src/core/release-update.js";

const admin = "https://admin.example.test", mcp = "https://mcp.example.test";
const bootstrap = "xeno_boot_test_unique_0123456789";
const reset = "xeno_reset_test_unique_0123456789";
const hash = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const digest = (value: string | Buffer) => createHash("sha256").update(value).digest();
const key = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const roots = { test: key.publicKey.export({ type: "spki", format: "der" }).toString("base64url") };
const policy: ReleasePolicy = { roots, target: "node", kind: "update", currentSequence: RELEASE_SEQUENCE, currentVersion: RELEASE_VERSION };
const [major, minor, patch] = RELEASE_VERSION.split(".");
const nextVersion = `${major}.${minor}.${Number(patch) + 1}`;
const secondVersion = `${major}.${minor}.${Number(patch) + 2}`;
const nextSequence = RELEASE_SEQUENCE + 1;
const secondSequence = RELEASE_SEQUENCE + 2;

function signed(sequence = nextSequence, version = nextVersion, changes: Record<string, unknown> = {}) {
  const asset = Buffer.from(`// release ${sequence}\n`);
  const manifest = JSON.stringify({ format: 1, kind: "update", target: "node", version, sequence, schema: RELEASE_SCHEMA, keyId: "test", bytes: asset.length, sha256: hash(asset), ...changes });
  return { manifest, signature: sign("sha256", Buffer.from(manifest), { key: key.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url"), asset: asset.toString("base64url") };
}
function harness(options = {}) {
  const driver = new NodeSqliteDriver(":memory:");
  const store = new SqlAtomicStateStore(driver);
  const app = createXenoApp({ hostName: "test", publicOrigin: admin, mcpOrigin: mcp, ownerAuthMode: "independent", store, crypto: new WebCryptoProvider(), clock: { nowMs: () => 1_800_000_000_000 }, secrets: new RecordSecretStore({ XENO_STORAGE_KEY: "42".repeat(32), XENO_BOOTSTRAP_TOKEN_HASH: hash(bootstrap), XENO_ADMIN_RESET_TOKEN_HASH: hash(reset) }), logger: new RedactingLogger(() => {}), http: { async send() { throw new Error("unexpected outbound"); } }, releaseUpdate: { policy, mode: "manual" }, ...options });
  return { app, store, driver };
}
const enroll = (app: ReturnType<typeof createXenoApp>, token = bootstrap, extra = {}) => app.fetch(new Request(admin + "/admin/enroll", { method: "POST", headers: { Origin: admin, "X-Xeno-Bootstrap-Token": token, ...extra } }));

it("pins route authority and OAuth metadata, isolates cookies and rejects bootstrap replay and reset substitution", async () => {
  const { app, store, driver } = harness();
  try {
    expect((await app.fetch(new Request(admin + "/health", { headers: { Host: "hostile.example" } }))).status).toBe(421);
    expect((await app.fetch(new Request("https://old.example/health"))).status).toBe(421);
    expect((await app.fetch(new Request(mcp + "/admin/enroll"))).status).toBe(421);
    expect((await app.fetch(new Request(admin + "/mcp"))).status).toBe(421);
    expect((await app.fetch(new Request(mcp + "/.well-known/oauth-authorization-server"))).status).toBe(421);
    expect(await (await app.fetch(new Request(mcp + "/.well-known/oauth-protected-resource/mcp"))).json()).toMatchObject({ resource: mcp + "/mcp", authorization_servers: [admin] });
    expect(await (await app.fetch(new Request(admin + "/.well-known/oauth-authorization-server"))).json()).toMatchObject({ issuer: admin, token_endpoint: admin + "/oauth/token" });
    expect((await enroll(app, reset)).status).toBe(403);
    expect((await enroll(app, bootstrap, { Origin: mcp })).status).toBe(403);
    const results = await Promise.all([enroll(app), enroll(app)]);
    expect(results.map(r => r.status).sort()).toEqual([200, 409]);
    const cookie = results.find(r => r.status === 200)!.headers.get("set-cookie")!;
    expect(cookie).toMatch(/Secure/i); expect(cookie).not.toMatch(/Domain=/i);
    expect((await store.getOwner())?.service).toBe("xeno");
    expect((await enroll(app)).status).toBe(409);
    expect((await app.fetch(new Request(mcp + "/mcp", { method: "POST", headers: { Origin: "https://evil.example" } }))).status).toBe(403);
  } finally { driver.close(); }
});

it("rejects a configuration that reuses the bootstrap hash for reset", async () => {
  const { app, store, driver } = harness({ secrets: new RecordSecretStore({ XENO_STORAGE_KEY: "42".repeat(32), XENO_BOOTSTRAP_TOKEN_HASH: hash(bootstrap), XENO_ADMIN_RESET_TOKEN_HASH: hash(bootstrap) }) });
  try {
    expect((await enroll(app)).status).toBe(500);
    expect(await store.getOwner()).toBeNull();
  } finally { driver.close(); }
});

it("rolls back bootstrap consumption if owner/recovery creation fails", async () => {
  const { app, store, driver } = harness();
  try {
    driver.exec("CREATE TRIGGER fail_recovery BEFORE INSERT ON owner_recovery_codes BEGIN SELECT RAISE(ABORT, 'synthetic storage failure'); END");
    expect((await enroll(app)).status).toBe(500);
    expect(await store.getOwner()).toBeNull();
    driver.exec("DROP TRIGGER fail_recovery");
    expect((await enroll(app)).status).toBe(200);
    expect((await enroll(app)).status).toBe(409);
  } finally { driver.close(); }
});

it("verifies trust, exact manifest bytes, artifact length, target, schema, version and sequence", async () => {
  const release = signed();
  expect((await verifySignedRelease(release, policy)).manifest).toMatchObject({ version: nextVersion, sequence: nextSequence });
  for (const candidate of [
    signed(RELEASE_SEQUENCE, nextVersion),
    signed(nextSequence, RELEASE_VERSION),
    signed(nextSequence, nextVersion, { schema: RELEASE_SCHEMA + 1 }),
    signed(nextSequence, nextVersion, { target: "cloudflare" }),
    signed(nextSequence, nextVersion, { kind: "install" }),
    signed(nextSequence, nextVersion, { keyId: "unknown" }),
    { ...release, asset: Buffer.from("arbitrary code").toString("base64url") },
    { ...release, manifest: release.manifest + " " },
    { ...release, signature: "a".repeat(86) }
  ]) {
    await expect(verifySignedRelease(candidate, policy)).rejects.toThrow();
  }
  await expect(verifySignedRelease(release, { ...policy, roots: {} })).rejects.toThrow();
});

it("requires a session-bound, review-specific fresh passkey assertion and consumes update grant once", async () => {
  const { app, store, driver } = harness();
  try {
    const enrolled = await enroll(app);
    const cookie = enrolled.headers.get("set-cookie")!.split(";")[0]!;
    const owner = (await store.getOwner())!;
    const passkey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const credentialId = Buffer.alloc(24, 8).toString("base64url");
    await store.saveOwnerPasskey({ credentialId, ownerPrincipal: owner.principal, label: "test", coseAlg: -7, publicKeyJwkJson: JSON.stringify(passkey.publicKey.export({ format: "jwk" })), signCount: 0, createdAtMs: 1_800_000_000_000, lastUsedAtMs: null });
    const post = (path: string, body: unknown, origin = admin, session = cookie) => app.fetch(new Request(admin + path, { method: "POST", headers: { Origin: origin, Cookie: session, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1" }, body: JSON.stringify(body) }));
    const release = signed();
    expect((await post("/admin/updates/check", { release }, mcp)).status).toBe(403);
    expect((await post("/admin/updates/check", { release }, admin, "")).status).toBe(401);
    const review = await (await post("/admin/updates/check", { release })).json() as { reviewId: string };
    expect(review.reviewId).toMatch(/^[0-9a-f]{64}$/);
    expect((await post("/admin/updates/install", { release, reviewId: review.reviewId, confirm: true })).status).toBe(403);
    const opts = await (await post("/admin/passkeys/step-up/options", { updateReviewId: review.reviewId })).json() as { challenge: string; rpId: string };
    const client = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: opts.challenge, origin: admin, crossOrigin: false }));
    const authenticator = Buffer.alloc(37); digest(opts.rpId).copy(authenticator); authenticator[32] = 5; authenticator.writeUInt32BE(1, 33);
    const signature = sign("sha256", Buffer.concat([authenticator, digest(client)]), { key: passkey.privateKey, dsaEncoding: "ieee-p1363" });
    const assertion = { updateReviewId: review.reviewId, challenge: opts.challenge, credentialId, clientDataJSON: client.toString("base64url"), authenticatorData: authenticator.toString("base64url"), signature: signature.toString("base64url") };
    expect((await post("/admin/passkeys/step-up/verify", { ...assertion, updateReviewId: "f".repeat(64) })).status).toBe(403);
    const verified = await post("/admin/passkeys/step-up/verify", assertion);
    expect(verified.status).toBe(200);
    const { updateGrant } = await verified.json() as { updateGrant: string };
    const other = signed(secondSequence, secondVersion);
    const otherReview = (await verifySignedRelease(other, policy)).reviewId;
    expect((await post("/admin/updates/install", { release: other, reviewId: otherReview, grant: updateGrant, confirm: true })).status).toBe(403);
    const body = { release, reviewId: review.reviewId, grant: updateGrant, confirm: true };
    const response = await post("/admin/updates/install", body);
    expect(response.status).toBe(200); expect(await response.json()).toMatchObject({ status: "manual_install_required" });
    expect((await post("/admin/updates/install", body)).status).toBe(403);
    expect((await post("/admin/passkeys/step-up/verify", assertion)).status).toBe(403);
  } finally { driver.close(); }
});

it("atomically stages Node releases, blocks replay and rollback, and retains high water across explicit rollback", async () => {
  const directory = mkdtempSync(join(tmpdir(), "xeno-release-test-"));
  try {
    const adapter = createNodeReleaseAdapter({ roots: JSON.stringify(roots), directory });
    const first = await verifySignedRelease(signed(), adapter.policy);
    await adapter.stage!(first);
    await expect(adapter.stage!(first)).rejects.toThrow();
    const second = await verifySignedRelease(signed(secondSequence, secondVersion), adapter.policy);
    await adapter.stage!(second);
    expect(Buffer.from(await selectedNodeRelease(directory, JSON.stringify(roots)))).toEqual(Buffer.from(second.asset));
    await rollbackNodeRelease(directory, JSON.stringify(roots));
    expect(Buffer.from(await selectedNodeRelease(directory, JSON.stringify(roots)))).toEqual(Buffer.from(first.asset));
    expect(JSON.parse(readFileSync(join(directory, "active.json"), "utf8"))).toMatchObject({
      highestSequence: secondSequence, highestVersion: secondVersion
    });
    await expect(adapter.stage!(second)).rejects.toThrow();
    expect(() => createNodeReleaseAdapter({ mirror: "http://127.0.0.1/release.json" })).toThrow();
    const blockedMirror = createNodeReleaseAdapter({ mirror: "https://127.0.0.1/release.json" });
    await expect(blockedMirror.checkMirror!()).rejects.toThrow(/private|link-local|pinning/i);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});
