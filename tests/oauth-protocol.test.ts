/**
 * XENO — OAuth 2.1 PKCE, Owner Enrollment, Zotero OAuth 1.0a, CSRF, Concurrency,
 * Refresh Rotation, Revocation, and Secret Redaction adversarial test suite.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { describe, expect, it } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import {
  type Clock,
  PinnedEgressTransport,
  RecordSecretStore,
  RedactingLogger
} from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createXenoApp } from "../src/server/app.js";
import { ZOTERO_EGRESS_RULES } from "../src/services/zotero/oauth1.js";

const TEST_ORIGIN = "https://xeno.example.test";
const TEST_RESOURCE = `${TEST_ORIGIN}/mcp`;
const STORAGE_KEY_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const CONSUMER_KEY = "zotero-consumer-key-test";
const CONSUMER_SECRET = "zotero-consumer-secret-test";
const API_KEY_SENTINEL = "ZOTERO_API_KEY_SECRET_SENTINEL_999";
const ACCESS_TOKEN_ID_SENTINEL = "ZOTERO_ACCESS_ID_NOT_THE_API_KEY";

class FakeClock implements Clock {
  now: number;
  constructor(startMs = 1_700_000_000_000) {
    this.now = startMs;
  }
  nowMs(): number {
    return this.now;
  }
  advanceMs(ms: number): void {
    this.now += ms;
  }
}

interface MockZoteroState {
  nextUserId: string;
  nextUsername: string;
  nextApiKey: string;
  lastOAuth1Requests: Array<{ url: string; auth: string | null }>;
}

function extractCookies(res: Response): Record<string, string> {
  const out: Record<string, string> = {};
  const headersAny = res.headers as Headers & { getSetCookie?: () => string[] };
  const list =
    typeof headersAny.getSetCookie === "function"
      ? headersAny.getSetCookie()
      : res.headers.get("set-cookie")
        ? [res.headers.get("set-cookie")!]
        : [];
  for (const header of list) {
    const first = header.split(";")[0] ?? "";
    const idx = first.indexOf("=");
    if (idx > 0) {
      out[first.slice(0, idx).trim()] = first.slice(idx + 1).trim();
    }
  }
  return out;
}

function cookieHeader(cookies: Record<string, string>): string {
  return Object.entries(cookies)
    .filter(([, v]) => v.length > 0)
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

function extractHiddenInput(html: string, name: string): string {
  const re = new RegExp(`name="${name}"\\s+value="([^"]+)"`);
  const m = re.exec(html);
  if (!m?.[1]) throw new Error(`Missing hidden input ${name}`);
  return m[1];
}

async function createTestHarness(opts?: {
  omitZoteroSecrets?: boolean;
  accessTokenTtlSeconds?: number;
  refreshTokenTtlSeconds?: number;
}) {
  const crypto = new WebCryptoProvider();
  const clock = new FakeClock();
  const bootstrapPlain = crypto.randomToken("xeno_boot_", 24);
  const bootstrapHash = await crypto.sha256Hex(bootstrapPlain);

  const zoteroState: MockZoteroState = {
    nextUserId: "424242",
    nextUsername: "researcher_owner",
    nextApiKey: API_KEY_SENTINEL,
    lastOAuth1Requests: []
  };

  let reqCounter = 0;
  const mockFetch: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const headers = new Headers(init?.headers);
    if (url === "https://www.zotero.org/oauth/request") {
      zoteroState.lastOAuth1Requests.push({ url, auth: headers.get("authorization") });
      reqCounter += 1;
      return new Response(
        `oauth_token=req_tok_${reqCounter}&oauth_token_secret=req_sec_${reqCounter}&oauth_callback_confirmed=true`,
        { status: 200, headers: { "Content-Type": "application/x-www-form-urlencoded" } }
      );
    }
    if (url === "https://www.zotero.org/oauth/access") {
      zoteroState.lastOAuth1Requests.push({ url, auth: headers.get("authorization") });
      // Distinct oauth_token vs oauth_token_secret per Zotero OAuth 1.0a contract (item #16)
      return new Response(
        `oauth_token=${ACCESS_TOKEN_ID_SENTINEL}&oauth_token_secret=${zoteroState.nextApiKey}&userID=${zoteroState.nextUserId}&username=${zoteroState.nextUsername}`,
        { status: 200, headers: { "Content-Type": "application/x-www-form-urlencoded" } }
      );
    }
    return new Response("unexpected upstream", { status: 500 });
  };

  const logLines: string[] = [];
  const secretValues = opts?.omitZoteroSecrets
    ? {
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        XENO_BOOTSTRAP_TOKEN_HASH: bootstrapHash
      }
    : {
        ZOTERO_CONSUMER_KEY: CONSUMER_KEY,
        ZOTERO_CONSUMER_SECRET: CONSUMER_SECRET,
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        XENO_BOOTSTRAP_TOKEN_HASH: bootstrapHash
      };

  const logger = new RedactingLogger(
    (_level, line) => logLines.push(line),
    () => [CONSUMER_SECRET, STORAGE_KEY_HEX, API_KEY_SENTINEL, bootstrapPlain]
  );

  const driver = new NodeSqliteDriver(":memory:");
  const store = new SqlAtomicStateStore(driver);
  const http = new PinnedEgressTransport({
    rules: ZOTERO_EGRESS_RULES,
    fetchImpl: mockFetch
  });

  const app = createXenoApp({
    hostName: "test-harness",
    publicOrigin: TEST_ORIGIN,
    store,
    secrets: new RecordSecretStore(secretValues),
    clock,
    crypto,
    http,
    logger,
    accessTokenTtlSeconds: opts?.accessTokenTtlSeconds ?? 900,
    refreshTokenTtlSeconds: opts?.refreshTokenTtlSeconds ?? 3600
  });

  return { app, store, driver, clock, crypto, bootstrapPlain, zoteroState, logLines };
}

async function enrollOwnerThroughBrowser(h: Awaited<ReturnType<typeof createTestHarness>>) {
  const getRes = await h.app.fetch(new Request(`${TEST_ORIGIN}/admin/enroll`));
  expect(getRes.status).toBe(200);
  const formCookies = extractCookies(getRes);
  const csrf = extractHiddenInput(await getRes.text(), "csrf_token");

  const postRes = await h.app.fetch(
    new Request(`${TEST_ORIGIN}/admin/enroll`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: cookieHeader(formCookies),
        Origin: TEST_ORIGIN
      },
      body: new URLSearchParams({
        csrf_token: csrf,
        bootstrap_token: h.bootstrapPlain
      })
    })
  );
  expect(postRes.status).toBe(303);
  const loc = new URL(postRes.headers.get("location")!);
  expect(loc.origin).toBe("https://www.zotero.org");
  expect(loc.pathname).toBe("/oauth/authorize");
  const oauthToken = loc.searchParams.get("oauth_token")!;
  const oauthCookies = extractCookies(postRes);

  const cbRes = await h.app.fetch(
    new Request(
      `${TEST_ORIGIN}/admin/zotero/callback?oauth_token=${encodeURIComponent(oauthToken)}&oauth_verifier=zotero_ver_1`,
      {
        headers: {
          Cookie: cookieHeader(oauthCookies)
        }
      }
    )
  );
  expect(cbRes.status).toBe(303);
  const ownerCookies = extractCookies(cbRes);
  expect(ownerCookies.xeno_owner_session).toBeTruthy();
  return ownerCookies;
}

async function registerClient(
  h: Awaited<ReturnType<typeof createTestHarness>>,
  redirectUri = "https://client.example.test/callback",
  authMethod: "none" | "client_secret_post" = "none"
) {
  const res = await h.app.fetch(
    new Request(`${TEST_ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Test MCP Client",
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: authMethod
      })
    })
  );
  expect(res.status).toBe(201);
  return (await res.json()) as { client_id: string; client_secret?: string };
}

async function approveAuthCode(
  h: Awaited<ReturnType<typeof createTestHarness>>,
  ownerCookies: Record<string, string>,
  params: {
    clientId: string;
    redirectUri: string;
    scope: string;
    verifier: string;
    state?: string;
  }
) {
  const challenge = await h.crypto.sha256Base64Url(params.verifier);
  const authUrl = new URL(`${TEST_ORIGIN}/oauth/authorize`);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", params.clientId);
  authUrl.searchParams.set("redirect_uri", params.redirectUri);
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  authUrl.searchParams.set("scope", params.scope);
  authUrl.searchParams.set("resource", TEST_RESOURCE);
  if (params.state) authUrl.searchParams.set("state", params.state);

  const consentGet = await h.app.fetch(
    new Request(authUrl.toString(), {
      headers: { Cookie: cookieHeader(ownerCookies) }
    })
  );
  expect(consentGet.status).toBe(200);
  const html = await consentGet.text();
  const txId = extractHiddenInput(html, "tx_id");
  const csrfToken = extractHiddenInput(html, "csrf_token");

  const decisionRes = await h.app.fetch(
    new Request(`${TEST_ORIGIN}/oauth/authorize/decision`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: cookieHeader(ownerCookies),
        Origin: TEST_ORIGIN
      },
      body: new URLSearchParams({
        tx_id: txId,
        csrf_token: csrfToken,
        decision: "approve"
      })
    })
  );
  expect(decisionRes.status).toBe(303);
  const redir = new URL(decisionRes.headers.get("location")!);
  const code = redir.searchParams.get("code")!;
  expect(code).toBeTruthy();
  return { code, redirectUrl: redir, txId, csrfToken, consentHtml: html };
}

describe("XENO OAuth 2.1, Enrollment, CSRF, and Concurrency Security", () => {
  it("prevents public first-visitor enrollment, URL bootstrap secrets, CSRF bypass, and silent owner rebinding", async () => {
    const h = await createTestHarness();

    // 1. Bootstrap token in URL query string is rejected
    const urlLeakGet = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/enroll?bootstrap_token=${h.bootstrapPlain}`)
    );
    expect(urlLeakGet.status).toBe(400);

    // 2. Form POST without CSRF cookie/token is rejected even when Origin header is absent
    const noCsrfPost = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ bootstrap_token: h.bootstrapPlain })
      })
    );
    expect(noCsrfPost.status).toBe(403);

    // 3. Invalid bootstrap token via header is rejected
    const wrongBoot = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/enroll`, {
        method: "POST",
        headers: { "X-Xeno-Bootstrap-Token": "xeno_boot_attacker_wrong_token_123456" }
      })
    );
    expect(wrongBoot.status).toBe(403);

    // 4. Legitimate owner enrollment binds owner and stores oauth_token_secret encrypted
    const ownerCookies = await enrollOwnerThroughBrowser(h);
    const owner = await h.store.getOwner();
    expect(owner?.zoteroUserId).toBe("424242");
    expect(owner?.encryptedApiKey).not.toContain(API_KEY_SENTINEL);
    expect(owner?.encryptedApiKey).not.toContain(ACCESS_TOKEN_ID_SENTINEL);
    const decrypted = await h.crypto.decryptSecret(owner!.encryptedApiKey, STORAGE_KEY_HEX);
    expect(decrypted).toBe(API_KEY_SENTINEL);

    // 5. Re-enrolling or replaying bootstrap token is refused (cannot silently rebind owner)
    const reEnrollGet = await h.app.fetch(new Request(`${TEST_ORIGIN}/admin/enroll`));
    expect(reEnrollGet.status).toBe(409);
    const reEnrollPost = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/enroll`, {
        method: "POST",
        headers: { "X-Xeno-Bootstrap-Token": h.bootstrapPlain }
      })
    );
    expect(reEnrollPost.status).toBe(409);

    // 6. Different Zotero account attempting /admin/login reauth is rejected (owner_mismatch)
    const loginGet = await h.app.fetch(new Request(`${TEST_ORIGIN}/admin/login`));
    expect(loginGet.status).toBe(200);
    const loginCookies = extractCookies(loginGet);
    const loginCsrf = extractHiddenInput(await loginGet.text(), "csrf_token");
    const loginPost = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: cookieHeader(loginCookies),
          Origin: TEST_ORIGIN
        },
        body: new URLSearchParams({ csrf_token: loginCsrf })
      })
    );
    expect(loginPost.status).toBe(303);
    const zLoc = new URL(loginPost.headers.get("location")!);
    const reauthCookies = extractCookies(loginPost);

    // Attacker authorizes with a DIFFERENT Zotero userID
    h.zoteroState.nextUserId = "999999";
    h.zoteroState.nextUsername = "attacker_account";
    const badCb = await h.app.fetch(
      new Request(
        `${TEST_ORIGIN}/admin/zotero/callback?oauth_token=${zLoc.searchParams.get("oauth_token")}&oauth_verifier=att_ver`,
        { headers: { Cookie: cookieHeader(reauthCookies) } }
      )
    );
    expect(badCb.status).toBe(403);
    expect((await h.store.getOwner())?.zoteroUserId).toBe("424242");

    // Existing owner session still intact and zero secrets leaked in logs
    const dash = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin`, { headers: { Cookie: cookieHeader(ownerCookies) } })
    );
    expect(dash.status).toBe(200);
    const dashHtml = await dash.text();
    expect(dashHtml).not.toContain(API_KEY_SENTINEL);
    expect(h.logLines.join("\n")).not.toContain(API_KEY_SENTINEL);
    expect(h.logLines.join("\n")).not.toContain(CONSUMER_SECRET);
    expect(h.logLines.join("\n")).not.toContain(STORAGE_KEY_HEX);
    h.driver.close();
  });

  it("checks Zotero/storage config BEFORE consuming the one-time bootstrap token", async () => {
    const h = await createTestHarness({ omitZoteroSecrets: true });
    const res = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/enroll`, {
        method: "POST",
        headers: { "X-Xeno-Bootstrap-Token": h.bootstrapPlain }
      })
    );
    expect(res.status).toBe(500);
    // Bootstrap token must NOT have been spent by the config failure
    const bootHash = await h.crypto.sha256Hex(h.bootstrapPlain);
    const check = await h.store.consumeBootstrapToken(bootHash, h.clock.nowMs());
    expect(check.ok).toBe(true);
    h.driver.close();
  });

  it("rejects OAuth 1.0a callback mix-up, wrong cookie, and callback replay", async () => {
    const h = await createTestHarness();
    const postRes = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/enroll`, {
        method: "POST",
        headers: {
          "X-Xeno-Bootstrap-Token": h.bootstrapPlain,
          Accept: "application/json"
        }
      })
    );
    expect(postRes.status).toBe(200);
    const { authorize_url } = (await postRes.json()) as { authorize_url: string };
    const token = new URL(authorize_url).searchParams.get("oauth_token")!;
    const bindCookies = extractCookies(postRes);

    // Wrong cookie
    const wrongCookie = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/zotero/callback?oauth_token=${token}&oauth_verifier=v1`, {
        headers: { Cookie: "xeno_oauth1_bind=wrong_cookie_value" }
      })
    );
    expect(wrongCookie.status).toBe(403);

    // Wrong oauth_token with valid cookie
    const wrongTok = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/zotero/callback?oauth_token=other_tok&oauth_verifier=v1`, {
        headers: { Cookie: cookieHeader(bindCookies) }
      })
    );
    expect(wrongTok.status).toBe(403);

    // Valid callback still succeeds because failed checks did NOT consume the pending tx
    const okCb = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/zotero/callback?oauth_token=${token}&oauth_verifier=v1`, {
        headers: { Cookie: cookieHeader(bindCookies) }
      })
    );
    expect(okCb.status).toBe(303);

    // Replay of the exact same callback is rejected
    const replayCb = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/zotero/callback?oauth_token=${token}&oauth_verifier=v1`, {
        headers: { Cookie: cookieHeader(bindCookies) }
      })
    );
    expect(replayCb.status).toBe(403);
    h.driver.close();
  });

  it("enforces exact redirect URI, S256 PKCE, explicit resource, scope bounds, and single-winner concurrent code redemption", async () => {
    const h = await createTestHarness();
    const ownerCookies = await enrollOwnerThroughBrowser(h);

    // Invalid redirect URIs rejected at DCR
    for (const badRedirect of [
      "https://evil.example/cb#",
      "https://evil.example/cb?a=1#frag",
      "https://evil.example/cb*",
      "http://evil.example/cb",
      "https://evil.example/\u0007bad"
    ]) {
      const r = await h.app.fetch(
        new Request(`${TEST_ORIGIN}/oauth/register`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ redirect_uris: [badRedirect] })
        })
      );
      expect(r.status).toBe(400);
    }

    const redirectUri = "https://mcp-client.example.test/oauth/cb";
    const clientA = await registerClient(h, redirectUri, "none");
    const clientB = await registerClient(h, "https://other.example.test/cb", "none");

    const verifier = "v".repeat(50);
    const challenge = await h.crypto.sha256Base64Url(verifier);

    // Reject wildcard scope, plain PKCE, missing resource, userinfo resource, unregistered redirect
    const badAuthQueries: Array<Record<string, string>> = [
      { scope: "*", resource: TEST_RESOURCE, code_challenge_method: "S256", redirect_uri: redirectUri },
      { scope: "zotero:read", resource: TEST_RESOURCE, code_challenge_method: "plain", redirect_uri: redirectUri },
      { scope: "zotero:read", code_challenge_method: "S256", redirect_uri: redirectUri }, // missing resource
      { scope: "zotero:read", resource: `https://user:pass@xeno.example.test/mcp`, code_challenge_method: "S256", redirect_uri: redirectUri },
      { scope: "zotero:read", resource: TEST_RESOURCE, code_challenge_method: "S256", redirect_uri: "https://mcp-client.example.test/oauth/cb2" }
    ];
    for (const q of badAuthQueries) {
      const u = new URL(`${TEST_ORIGIN}/oauth/authorize`);
      u.searchParams.set("response_type", "code");
      u.searchParams.set("client_id", clientA.client_id);
      u.searchParams.set("code_challenge", challenge);
      for (const [k, v] of Object.entries(q)) u.searchParams.set(k, v);
      const r = await h.app.fetch(new Request(u.toString(), { headers: { Cookie: cookieHeader(ownerCookies) } }));
      expect(r.status).toBe(400);
    }

    // Legitimate consent & code mint
    const { code, txId, csrfToken, consentHtml } = await approveAuthCode(h, ownerCookies, {
      clientId: clientA.client_id,
      redirectUri,
      scope: "zotero:read zotero:write",
      verifier,
      state: "st_123"
    });
    expect(consentHtml).toContain("Write access requested");

    // Consent tx cannot be replayed
    const replayConsent = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/oauth/authorize/decision`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: cookieHeader(ownerCookies),
          Origin: TEST_ORIGIN
        },
        body: new URLSearchParams({ tx_id: txId, csrf_token: csrfToken, decision: "approve" })
      })
    );
    expect(replayConsent.status).toBe(403);

    // Failed checks on /oauth/token MUST NOT consume the valid code:
    // (a) precomputed challenge sent as verifier, (b) wrong client, (c) wrong redirect, (d) wrong resource
    const invalidAttempts = [
      { client_id: clientA.client_id, redirect_uri: redirectUri, code_verifier: challenge, resource: TEST_RESOURCE },
      { client_id: clientB.client_id, redirect_uri: redirectUri, code_verifier: verifier, resource: TEST_RESOURCE },
      { client_id: clientA.client_id, redirect_uri: "https://other.example.test/cb", code_verifier: verifier, resource: TEST_RESOURCE },
      { client_id: clientA.client_id, redirect_uri: redirectUri, code_verifier: verifier, resource: "https://other-mcp.example.test/mcp" }
    ];
    for (const attempt of invalidAttempts) {
      const r = await h.app.fetch(
        new Request(`${TEST_ORIGIN}/oauth/token`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ grant_type: "authorization_code", code, ...attempt })
        })
      );
      expect(r.status).toBe(400);
    }

    // Concurrent redemption race: 10 parallel requests for the SAME valid code -> EXACTLY 1 succeeds!
    const concurrentResponses = await Promise.all(
      Array.from({ length: 10 }, () =>
        h.app.fetch(
          new Request(`${TEST_ORIGIN}/oauth/token`, {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              grant_type: "authorization_code",
              code,
              client_id: clientA.client_id,
              redirect_uri: redirectUri,
              code_verifier: verifier,
              resource: TEST_RESOURCE
            })
          })
        )
      )
    );
    const successes = concurrentResponses.filter((r) => r.status === 200);
    const failures = concurrentResponses.filter((r) => r.status === 400);
    expect(successes.length).toBe(1);
    expect(failures.length).toBe(9);

    const tokenPayload = (await successes[0]!.json()) as {
      access_token: string;
      refresh_token: string;
      expires_in: number;
      scope: string;
    };
    expect(tokenPayload.access_token).toMatch(/^xeno_at_/);
    expect(tokenPayload.refresh_token).toMatch(/^xeno_rt_/);
    expect(tokenPayload.expires_in).toBe(900);

    // Delayed replay rejected
    const replayRes = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: clientA.client_id,
          redirect_uri: redirectUri,
          code_verifier: verifier,
          resource: TEST_RESOURCE
        })
      })
    );
    expect(replayRes.status).toBe(400);
    h.driver.close();
  });

  it("enforces refresh rotation absolute deadline, wrong-client isolation, replay family revocation, and global owner revoke-all", async () => {
    const h = await createTestHarness({ accessTokenTtlSeconds: 600, refreshTokenTtlSeconds: 1000 });
    const ownerCookies = await enrollOwnerThroughBrowser(h);
    const redirectUri = "https://client.example.test/cb";
    const clientA = await registerClient(h, redirectUri);
    const clientB = await registerClient(h, "https://b.example.test/cb");
    const verifier = "w".repeat(64);

    const { code } = await approveAuthCode(h, ownerCookies, {
      clientId: clientA.client_id,
      redirectUri,
      scope: "zotero:read",
      verifier
    });

    const firstTokenRes = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: clientA.client_id,
          redirect_uri: redirectUri,
          code_verifier: verifier,
          resource: TEST_RESOURCE
        })
      })
    );
    const t1 = (await firstTokenRes.json()) as { access_token: string; refresh_token: string };

    // Scope escalation on refresh is refused
    const escalateRes = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: t1.refresh_token,
          client_id: clientA.client_id,
          resource: TEST_RESOURCE,
          scope: "zotero:read zotero:write"
        })
      })
    );
    expect(escalateRes.status).toBe(400);

    // Advance 700s (only 300s left before 1000s absolute refresh deadline; access TTL is 600s)
    h.clock.advanceMs(700_000);
    const rot1Res = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: t1.refresh_token,
          client_id: clientA.client_id,
          resource: TEST_RESOURCE
        })
      })
    );
    expect(rot1Res.status).toBe(200);
    const t2 = (await rot1Res.json()) as {
      access_token: string;
      refresh_token: string;
      expires_in: number;
    };
    // Access token expires_in MUST be capped at remaining 300s of parent refresh deadline!
    expect(t2.expires_in).toBe(300);

    // Wrong client replaying spent t1.refresh_token MUST NOT revoke clientA's active t2 tokens!
    const wrongClientReplay = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: t1.refresh_token,
          client_id: clientB.client_id,
          resource: TEST_RESOURCE
        })
      })
    );
    expect(wrongClientReplay.status).toBe(400);
    const t2ValidBefore = await h.store.authenticateAccessToken(
      await h.crypto.sha256Hex(t2.access_token),
      TEST_RESOURCE,
      h.clock.nowMs()
    );
    expect(t2ValidBefore).not.toBeNull();

    // Legitimate client replaying spent t1.refresh_token triggers family revocation!
    const sameClientReplay = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: t1.refresh_token,
          client_id: clientA.client_id,
          resource: TEST_RESOURCE
        })
      })
    );
    expect(sameClientReplay.status).toBe(400);
    const t2ValidAfter = await h.store.authenticateAccessToken(
      await h.crypto.sha256Hex(t2.access_token),
      TEST_RESOURCE,
      h.clock.nowMs()
    );
    expect(t2ValidAfter).toBeNull();

    // Owner revoke-all invalidates session & pending consent
    const dashRes = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin`, { headers: { Cookie: cookieHeader(ownerCookies) } })
    );
    const dashCookies = extractCookies(dashRes);
    const revokeForm = (await dashRes.text()).match(/<form[^>]*action="\/admin\/revoke-all"[^>]*>[\s\S]*?<\/form>/)?.[0] ?? "";
    const revokeCsrf = extractHiddenInput(revokeForm, "csrf_token");

    const revokeRes = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin/revoke-all`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: cookieHeader({ ...ownerCookies, ...dashCookies }),
          Origin: TEST_ORIGIN
        },
        body: new URLSearchParams({ csrf_token: revokeCsrf })
      })
    );
    expect(revokeRes.status).toBe(200);
    const revJson = (await revokeRes.json()) as { revoked: boolean; revocation_generation: number };
    expect(revJson.revoked).toBe(true);
    expect(revJson.revocation_generation).toBe(2);

    // Old owner session is now rejected
    const afterDash = await h.app.fetch(
      new Request(`${TEST_ORIGIN}/admin`, { headers: { Cookie: cookieHeader(ownerCookies) } })
    );
    expect(afterDash.status).toBe(303);
    expect(afterDash.headers.get("location")).toBe("/admin/login");
    h.driver.close();
  });
});
