/**
 * Independent XENO security regressions. SPDX-License-Identifier: BSD-3-Clause.
 * Install as tests/review.store.test.ts in the XENO repository.
 *
 * This exercises the public store contract over real SQLite transactions.
 * It does not establish equivalence between TypeScript and the Lean models,
 * nor does this fixture validate either production hosting adapter.
 */

import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import type { SqlParam, SyncSqlDriver } from "../src/core/sql-store.js";
import type { ConsumeCodeInput, RotateRefreshInput } from "../src/core/store.js";
import type { ConsentTxRecord, OAuth1PendingTx, OwnerBinding } from "../src/core/types.js";

/** No mocked SQL or rollback: uniqueness failures are raised by SQLite itself. */
class ReviewSqliteDriver implements SyncSqlDriver {
  readonly backendName = "review-node-sqlite";
  private readonly database = new DatabaseSync(":memory:");

  exec(sql: string): void {
    this.database.exec(sql);
  }

  run(sql: string, params: readonly SqlParam[] = []): { changes: number } {
    return { changes: Number(this.database.prepare(sql).run(...params).changes) };
  }

  get<T extends Record<string, unknown>>(sql: string, params: readonly SqlParam[] = []): T | undefined {
    return this.database.prepare(sql).get(...params) as T | undefined;
  }

  all<T extends Record<string, unknown>>(sql: string, params: readonly SqlParam[] = []): T[] {
    return this.database.prepare(sql).all(...params) as T[];
  }

  transaction<T>(fn: () => T): T {
    this.database.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.database.exec("COMMIT");
      return result;
    } catch (error) {
      this.database.exec("ROLLBACK");
      throw error;
    }
  }

  close(): void {
    this.database.close();
  }
}

const NOW = 1_700_000_000_000;
const RESOURCE = "https://xeno.example/mcp";
const CALLBACK = "https://client.example/oauth/callback";
const CLIENT_A = "review-client-a";
const CLIENT_B = "review-client-b";
const SESSION_DEADLINE = NOW + 60_000;
const REFRESH_DEADLINE = NOW + 86_400_000;
const digest = (label: string): string => createHash("sha256").update(label).digest("hex");
const SESSION = digest("review-owner-session");
const CHALLENGE = createHash("sha256").update("review-code-verifier".repeat(3)).digest("base64url");

describe("independent atomic-store security regressions", () => {
  let driver: ReviewSqliteDriver;
  let store: SqlAtomicStateStore;
  let owner: OwnerBinding;

  beforeEach(async () => {
    driver = new ReviewSqliteDriver();
    store = new SqlAtomicStateStore(driver);
    for (const clientId of [CLIENT_A, CLIENT_B]) {
      await store.createClient({
        clientId,
        clientName: clientId,
        redirectUris: [CALLBACK],
        grantTypes: ["authorization_code", "refresh_token"],
        responseTypes: ["code"],
        tokenEndpointAuthMethod: "none",
        clientSecretHash: null,
        createdAtMs: NOW
      });
    }
    // Trusted-store fixture: upstream OAuth verification is covered separately.
    const enrolled = await store.bindOwnerFromOAuth1({
      purpose: "enroll",
      expectedRevocationGeneration: 0,
      zoteroUserId: "42",
      zoteroUsername: "review-owner",
      encryptedApiKey: "opaque-ciphertext-before-revocation",
      nowMs: NOW,
      sessionIdHash: SESSION,
      sessionExpiresAtMs: SESSION_DEADLINE
    });
    if (!enrolled.ok) throw new Error("Review fixture could not enroll its owner");
    owner = enrolled.owner;
  });

  afterEach(() => driver?.close());

  function exchangeInput(label: string, nowMs = NOW + 10): ConsumeCodeInput {
    return {
      codeHash: digest(`${label}:code`),
      clientId: CLIENT_A,
      redirectUri: CALLBACK,
      resource: RESOURCE,
      presentedChallenge: CHALLENGE,
      nowMs,
      familyId: digest(`${label}:family`),
      newAccessToken: {
        tokenHash: digest(`${label}:access`),
        createdAtMs: nowMs,
        expiresAtMs: NOW + 300_000
      },
      newRefreshToken: {
        tokenHash: digest(`${label}:refresh`),
        createdAtMs: nowMs,
        expiresAtMs: REFRESH_DEADLINE
      }
    };
  }

  async function seedCode(label: string): Promise<ConsumeCodeInput> {
    const input = exchangeInput(label);
    await store.saveAuthorizationCode({
      codeHash: input.codeHash,
      ownerPrincipal: owner.principal,
      zoteroUserId: owner.zoteroUserId,
      libraryId: owner.libraryId,
      clientId: CLIENT_A,
      redirectUri: CALLBACK,
      resource: RESOURCE,
      scopes: ["zotero:read"],
      codeChallenge: CHALLENGE,
      codeChallengeMethod: "S256",
      revocationGeneration: owner.revocationGeneration,
      createdAtMs: NOW + 1,
      expiresAtMs: NOW + 10_000,
      spent: false
    });
    return input;
  }

  async function grant(label: string): Promise<ConsumeCodeInput> {
    const input = await seedCode(label);
    expect(await store.consumeCodeAndMintTokens(input)).toMatchObject({ ok: true });
    return input;
  }

  function rotation(refreshTokenHash: string, label: string, nowMs = NOW + 20): RotateRefreshInput {
    return {
      refreshTokenHash,
      clientId: CLIENT_A,
      resource: RESOURCE,
      requestedScopes: null,
      nowMs,
      newAccessToken: {
        tokenHash: digest(`${label}:access`),
        createdAtMs: nowMs,
        expiresAtMs: NOW + 300_000
      },
      newRefreshToken: {
        tokenHash: digest(`${label}:refresh`),
        createdAtMs: nowMs,
        expiresAtMs: REFRESH_DEADLINE
      }
    };
  }

  async function consent(label: string): Promise<ConsentTxRecord> {
    const record: ConsentTxRecord = {
      txId: digest(`${label}:consent`),
      csrfTokenHash: digest(`${label}:csrf`),
      ownerSessionIdHash: SESSION,
      ownerPrincipal: owner.principal,
      revocationGeneration: owner.revocationGeneration,
      clientId: CLIENT_A,
      redirectUri: CALLBACK,
      codeChallenge: CHALLENGE,
      codeChallengeMethod: "S256",
      scopes: ["zotero:read"],
      resource: RESOURCE,
      state: "client-state",
      createdAtMs: NOW + 1,
      expiresAtMs: NOW + 120_000,
      spent: false
    };
    await store.saveConsentTx(record);
    return record;
  }

  function approve(record: ConsentTxRecord, label: string, nowMs: number) {
    return store.consumeConsentAndMintCode({
      txId: record.txId,
      csrfTokenHash: record.csrfTokenHash,
      ownerSessionIdHash: record.ownerSessionIdHash,
      decision: "approve",
      nowMs,
      codeHash: digest(`${label}:code`),
      codeExpiresAtMs: nowMs + 10_000
    });
  }

  const active = (tokenHash: string, nowMs = NOW + 30) =>
    store.authenticateAccessToken(tokenHash, RESOURCE, nowMs);

  it("rejects a saved consent when revocation wins after the handler's session precheck", async () => {
    const saved = await consent("stale-consent");
    expect(await store.getActiveOwnerSession(SESSION, NOW + 2)).not.toBeNull();
    expect(await store.revokeAllForOwner(NOW + 3)).toBe(owner.revocationGeneration + 1);

    expect((await approve(saved, "stale-consent-code", NOW + 4)).ok).toBe(false);
    const attempted = exchangeInput("stale-consent-code", NOW + 5);
    expect((await store.consumeCodeAndMintTokens(attempted)).ok).toBe(false);
    expect(await active(attempted.newAccessToken.tokenHash)).toBeNull();
    expect(await store.getActiveOwnerSession(SESSION, NOW + 5)).toBeNull();
  });

  it("rechecks session expiry inside consent consumption even while the consent itself is live", async () => {
    const saved = await consent("session-expiry");
    expect(saved.expiresAtMs).toBeGreaterThan(SESSION_DEADLINE);
    expect((await approve(saved, "expired-session-code", SESSION_DEADLINE)).ok).toBe(false);
    expect((await store.consumeCodeAndMintTokens(exchangeInput("expired-session-code", SESSION_DEADLINE))).ok)
      .toBe(false);
  });

  it("cannot finish a reauthentication begun before revocation, but accepts a fresh generation", async () => {
    const pending: OAuth1PendingTx = {
      oauthToken: "review-upstream-request-token",
      encryptedTokenSecret: "opaque-review-request-secret",
      cookieBindingHash: digest("review-oauth-cookie"),
      purpose: "reauth",
      revocationGeneration: owner.revocationGeneration,
      returnTo: null,
      createdAtMs: NOW + 1,
      expiresAtMs: NOW + 50_000,
      spent: false
    };
    await store.saveOAuth1PendingTx(pending);
    const consumed = await store.consumeOAuth1PendingTx(pending.oauthToken, pending.cookieBindingHash, NOW + 2);
    if (!consumed.ok || !consumed.record) throw new Error("Pending transaction fixture did not consume");

    // Upstream token exchange can be in flight here; its callback has the old snapshot.
    const nextGeneration = await store.revokeAllForOwner(NOW + 3);
    const staleSession = digest("review-stale-reauth-session");
    const staleBind = {
      purpose: "reauth" as const,
      expectedRevocationGeneration: consumed.record.revocationGeneration,
      zoteroUserId: owner.zoteroUserId,
      zoteroUsername: "stale-username",
      encryptedApiKey: "stale-callback-ciphertext",
      nowMs: NOW + 4,
      sessionIdHash: staleSession,
      sessionExpiresAtMs: SESSION_DEADLINE
    };
    expect((await store.bindOwnerFromOAuth1(staleBind)).ok).toBe(false);
    expect(await store.getActiveOwnerSession(staleSession, NOW + 5)).toBeNull();
    expect(await store.getOwner()).toMatchObject({
      encryptedApiKey: owner.encryptedApiKey,
      zoteroUsername: owner.zoteroUsername,
      revocationGeneration: nextGeneration
    });

    if (nextGeneration === null) throw new Error("Owner unexpectedly disappeared");
    const freshSession = digest("review-fresh-reauth-session");
    expect((await store.bindOwnerFromOAuth1({
      ...staleBind,
      expectedRevocationGeneration: nextGeneration,
      encryptedApiKey: "fresh-callback-ciphertext",
      sessionIdHash: freshSession,
      nowMs: NOW + 6
    })).ok).toBe(true);
    expect(await store.getActiveOwnerSession(freshSession, NOW + 7)).toMatchObject({
      ownerPrincipal: owner.principal,
      revocationGeneration: nextGeneration
    });
  });

  it.each([
    { label: "another registered client", clientId: CLIENT_B, resource: RESOURCE },
    { label: "another resource", clientId: CLIENT_A, resource: "https://another.example/mcp" }
  ])("rejects stale refresh replay from $label without revoking the legitimate family", async ({ clientId, resource }) => {
    const initial = await grant("binding-parent");
    const legitimate = rotation(initial.newRefreshToken.tokenHash, "binding-child");
    expect((await store.rotateRefreshToken(legitimate)).ok).toBe(true);

    const foreign = { ...rotation(initial.newRefreshToken.tokenHash, "foreign-replay"), clientId, resource };
    expect((await store.rotateRefreshToken(foreign)).ok).toBe(false);
    expect(await active(foreign.newAccessToken.tokenHash)).toBeNull();
    expect(await active(legitimate.newAccessToken.tokenHash)).toMatchObject({
      clientId: CLIENT_A,
      resource: RESOURCE,
      ownerPrincipal: owner.principal,
      libraryId: owner.libraryId
    });
    expect((await store.rotateRefreshToken(rotation(legitimate.newRefreshToken.tokenHash, "binding-grandchild"))).ok)
      .toBe(true);
  });

  it("rolls back code consumption and the first insert if persisting the refresh token fails", async () => {
    const existing = await grant("code-rollback-existing");
    const candidate = await seedCode("code-rollback-candidate");
    const collision = {
      ...candidate,
      newRefreshToken: { ...candidate.newRefreshToken, tokenHash: existing.newRefreshToken.tokenHash }
    };

    await expect(store.consumeCodeAndMintTokens(collision)).rejects.toThrow(/UNIQUE constraint failed/);
    expect(await active(candidate.newAccessToken.tokenHash)).toBeNull();
    expect(await active(existing.newAccessToken.tokenHash)).not.toBeNull();
    // This reuses the same code AND access hash. Both must have survived rollback correctly.
    expect((await store.consumeCodeAndMintTokens(candidate)).ok).toBe(true);
    expect(await active(candidate.newAccessToken.tokenHash)).not.toBeNull();
  });

  it("rolls back refresh consumption and the first insert if persisting its successor fails", async () => {
    const existing = await grant("refresh-rollback-parent");
    const other = await grant("refresh-rollback-other");
    const candidate = rotation(existing.newRefreshToken.tokenHash, "refresh-rollback-child");
    const collision = {
      ...candidate,
      newRefreshToken: { ...candidate.newRefreshToken, tokenHash: other.newRefreshToken.tokenHash }
    };

    await expect(store.rotateRefreshToken(collision)).rejects.toThrow(/UNIQUE constraint failed/);
    expect(await active(candidate.newAccessToken.tokenHash)).toBeNull();
    expect(await active(existing.newAccessToken.tokenHash)).not.toBeNull();
    expect(await active(other.newAccessToken.tokenHash)).not.toBeNull();
    expect((await store.rotateRefreshToken(candidate)).ok).toBe(true);
    expect(await active(candidate.newAccessToken.tokenHash)).not.toBeNull();
  });

  it("replay by the bound client revokes every descendant of its family and preserves another grant", async () => {
    const initial = await grant("family-parent");
    const unrelated = await grant("family-unrelated");
    const child = rotation(initial.newRefreshToken.tokenHash, "family-child");
    expect((await store.rotateRefreshToken(child)).ok).toBe(true);
    const grandchild = rotation(child.newRefreshToken.tokenHash, "family-grandchild");
    expect((await store.rotateRefreshToken(grandchild)).ok).toBe(true);

    const descendants = [initial.newAccessToken, child.newAccessToken, grandchild.newAccessToken];
    for (const token of descendants) {
      expect(await active(token.tokenHash)).toMatchObject({ familyId: initial.familyId });
    }
    expect((await store.rotateRefreshToken(rotation(initial.newRefreshToken.tokenHash, "family-replay"))).ok)
      .toBe(false);
    for (const token of descendants) expect(await active(token.tokenHash)).toBeNull();
    expect((await store.rotateRefreshToken(rotation(grandchild.newRefreshToken.tokenHash, "revoked-child"))).ok)
      .toBe(false);
    expect(await active(unrelated.newAccessToken.tokenHash)).not.toBeNull();
    expect((await store.rotateRefreshToken(rotation(unrelated.newRefreshToken.tokenHash, "unrelated-child"))).ok)
      .toBe(true);
  });

  it("explicit refresh revocation also invalidates its initially issued access token", async () => {
    const initial = await grant("family-explicit-revocation");
    expect(await store.revokeToken(initial.newRefreshToken.tokenHash, CLIENT_A)).toBe(true);
    expect(await active(initial.newAccessToken.tokenHash)).toBeNull();
    expect((await store.rotateRefreshToken(rotation(initial.newRefreshToken.tokenHash, "explicit-revoked-child"))).ok)
      .toBe(false);
  });

  it("caps rotated access and refresh lifetime at the original refresh deadline over repeated rotations", async () => {
    const initial = await seedCode("absolute-expiry");
    const deadline = NOW + 2_000;
    initial.newAccessToken.expiresAtMs = NOW + 1_000;
    initial.newRefreshToken.expiresAtMs = deadline;
    expect((await store.consumeCodeAndMintTokens(initial)).ok).toBe(true);

    const child = rotation(initial.newRefreshToken.tokenHash, "absolute-child", NOW + 20);
    expect(await store.rotateRefreshToken(child)).toMatchObject({ ok: true, expiresAtMs: deadline });
    expect(await active(child.newAccessToken.tokenHash, deadline - 1)).toMatchObject({ expiresAtMs: deadline });

    const grandchild = rotation(child.newRefreshToken.tokenHash, "absolute-grandchild", NOW + 30);
    expect(await store.rotateRefreshToken(grandchild)).toMatchObject({ ok: true, expiresAtMs: deadline });
    expect(await active(grandchild.newAccessToken.tokenHash, deadline - 1)).toMatchObject({ expiresAtMs: deadline });
    expect(await active(child.newAccessToken.tokenHash, deadline)).toBeNull();
    expect(await active(grandchild.newAccessToken.tokenHash, deadline)).toBeNull();
    expect((await store.rotateRefreshToken(rotation(grandchild.newRefreshToken.tokenHash, "expired-family", deadline))).ok)
      .toBe(false);
  });

  it("treats code expiry as an exchange deadline rather than the lifetime of an already issued grant", async () => {
    const initial = await grant("code-deadline");
    const afterCodeDeadline = NOW + 10_001;
    expect(await active(initial.newAccessToken.tokenHash, afterCodeDeadline)).not.toBeNull();
    expect((await store.rotateRefreshToken(rotation(
      initial.newRefreshToken.tokenHash, "after-code-deadline", afterCodeDeadline
    ))).ok).toBe(true);
  });

  it("preserves shorter requested lifetimes when rotating instead of extending them to the parent deadline", async () => {
    const initial = await grant("narrower-expiry");
    const child = rotation(initial.newRefreshToken.tokenHash, "narrower-child");
    child.newAccessToken.expiresAtMs = NOW + 100;
    child.newRefreshToken.expiresAtMs = NOW + 200;
    expect(await store.rotateRefreshToken(child)).toMatchObject({ ok: true, expiresAtMs: NOW + 100 });
    expect(await active(child.newAccessToken.tokenHash, NOW + 99)).not.toBeNull();
    expect(await active(child.newAccessToken.tokenHash, NOW + 100)).toBeNull();
    expect((await store.rotateRefreshToken(rotation(child.newRefreshToken.tokenHash, "narrower-expired", NOW + 200))).ok)
      .toBe(false);
  });
});
