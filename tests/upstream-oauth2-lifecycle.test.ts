/**
 * XENO — Adversarial tests for provider-neutral upstream OAuth 2.0 Authorization Code PKCE S256,
 * RFC 9207 issuer mix-up defense, state replay, encrypted durable vault, single-flight + CAS
 * refresh races, scope escalation, redirect blocking, reusable OAuth 1.0a extraction, and
 * end-to-end OpenAPI oauth2 authorizationCode MCP integration.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { afterEach, describe, expect, it } from "vitest";
import {
  CompiledApiServiceAdapter,
  compileOpenApiToIR,
  createCompiledEgressTransport
} from "../src/compiler/index.js";
import { WebCryptoProvider } from "../src/core/crypto.js";
import {
  type Clock,
  PinnedEgressTransport,
  RecordSecretStore,
  RedactingLogger
} from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import {
  extractStandardOAuth1TokenPair,
  UpstreamOAuth1Client
} from "../src/core/upstream-oauth1.js";
import {
  type UpstreamOAuth2Config,
  UpstreamOAuth2Manager
} from "../src/core/upstream-oauth2.js";
import { type RunningNodeHost, startNodeXenoHost } from "../src/hosts/node/server.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";

const STORAGE_KEY_HEX = "1111111111111111111111111111111111111111111111111111111111111111";
const UPSTREAM_CLIENT_ID = "up_client_123";
const UPSTREAM_CLIENT_SECRET = "UPSTREAM_CLIENT_SECRET_SENTINEL_777";
const INITIAL_ACCESS_TOKEN = "UP_AT_INITIAL_SECRET_AAA";
const INITIAL_REFRESH_TOKEN = "UP_RT_INITIAL_SECRET_BBB";
const ROTATED_ACCESS_TOKEN = "UP_AT_ROTATED_SECRET_CCC";
const ROTATED_REFRESH_TOKEN = "UP_RT_ROTATED_SECRET_DDD";

class StepClock implements Clock {
  now = 1_800_000_000_000;
  nowMs(): number {
    return this.now;
  }
  advanceMs(ms: number): void {
    this.now += ms;
  }
}

const BASE_UPSTREAM_CONFIG: UpstreamOAuth2Config = {
  providerId: "zenodo_mock",
  issuer: "https://auth.provider.example",
  authorizationEndpoint: "https://auth.provider.example/oauth/authorize",
  tokenEndpoint: "https://auth.provider.example/oauth/token",
  redirectUri: "https://xeno.example/admin/upstream/callback",
  clientIdSecretRef: "UPSTREAM_CLIENT_ID",
  clientSecretRef: "UPSTREAM_CLIENT_SECRET",
  allowedScopes: ["records:read", "records:write"],
  requireIssParam: true,
  requireRefreshRotation: true,
  expirySkewSeconds: 30
};

describe("Upstream OAuth 2.0 PKCE Lifecycle, Concurrency, and Security", () => {
  const hosts: RunningNodeHost[] = [];

  afterEach(async () => {
    while (hosts.length > 0) {
      await hosts.pop()!.close();
    }
  });

  it("enforces PKCE S256, state replay rejection, RFC 9207 issuer mix-up, redirect refusal, scope non-escalation, encrypted storage, and zero secret leaks", async () => {
    const driver = new NodeSqliteDriver(":memory:");
    const store = new SqlAtomicStateStore(driver);
    const crypto = new WebCryptoProvider();
    const clock = new StepClock();
    const logLines: string[] = [];
    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: STORAGE_KEY_HEX,
      UPSTREAM_CLIENT_ID,
      UPSTREAM_CLIENT_SECRET
    });

    let lastTokenRequestForm: URLSearchParams | null = null;
    let tokenMode: "ok" | "redirect" | "escalate" = "ok";

    const mockTokenFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      expect(url).toBe("https://auth.provider.example/oauth/token");
      lastTokenRequestForm = new URLSearchParams(String(init?.body ?? ""));

      if (tokenMode === "redirect") {
        return new Response(null, {
          status: 302,
          headers: { Location: "https://evil.example/steal" }
        });
      }
      if (tokenMode === "escalate") {
        return new Response(
          JSON.stringify({
            access_token: INITIAL_ACCESS_TOKEN,
            refresh_token: INITIAL_REFRESH_TOKEN,
            token_type: "Bearer",
            expires_in: 600,
            scope: "records:read admin:superuser"
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(
        JSON.stringify({
          access_token: INITIAL_ACCESS_TOKEN,
          refresh_token: INITIAL_REFRESH_TOKEN,
          token_type: "Bearer",
          expires_in: 600,
          scope: "records:read"
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    };

    const manager = new UpstreamOAuth2Manager({
      config: BASE_UPSTREAM_CONFIG,
      store,
      secrets,
      crypto,
      clock,
      fetchImpl: mockTokenFetch,
      logger: new RedactingLogger(
        (_l, line) => logLines.push(line),
        () => [
          STORAGE_KEY_HEX,
          UPSTREAM_CLIENT_SECRET,
          INITIAL_ACCESS_TOKEN,
          INITIAL_REFRESH_TOKEN
        ]
      )
    });

    // 1. Scope escalation on startAuthorization rejected
    await expect(manager.startAuthorization(["admin:all"])).rejects.toThrow(/allowedScopes/i);

    const started = await manager.startAuthorization(["records:read"]);
    const authUrl = new URL(started.authorizeUrl);
    expect(authUrl.searchParams.get("code_challenge_method")).toBe("S256");
    const sentChallenge = authUrl.searchParams.get("code_challenge")!;

    // 2. RFC 9207 issuer mix-up (wrong iss and missing iss) rejected WITHOUT consuming valid state
    await expect(
      manager.completeAuthorization({
        code: "code_1",
        state: started.state,
        cookieBinding: started.cookieBinding,
        iss: "https://evil-idp.example"
      })
    ).rejects.toThrow(/issuer/i);

    await expect(
      manager.completeAuthorization({
        code: "code_1",
        state: started.state,
        cookieBinding: started.cookieBinding,
        iss: null
      })
    ).rejects.toThrow(/iss/i);

    // 3. Wrong browser cookie rejected WITHOUT consuming valid state
    await expect(
      manager.completeAuthorization({
        code: "code_1",
        state: started.state,
        cookieBinding: "wrong_cookie",
        iss: BASE_UPSTREAM_CONFIG.issuer
      })
    ).rejects.toThrow(/cookie_mismatch/i);

    // 4. Valid callback completes exchange, verifies PKCE S256 verifier matches challenge, encrypts at rest
    const lease = await manager.completeAuthorization({
      code: "code_1",
      state: started.state,
      cookieBinding: started.cookieBinding,
      iss: BASE_UPSTREAM_CONFIG.issuer
    });
    expect(lease.accessToken).toBe(INITIAL_ACCESS_TOKEN);
    expect(lease.grantedScopes).toEqual(["records:read"]);
    const sentVerifier = lastTokenRequestForm!.get("code_verifier")!;
    expect(await crypto.sha256Base64Url(sentVerifier)).toBe(sentChallenge);

    // Raw tokens MUST NOT appear in durable SQLite rows
    const stored = await store.getUpstreamCredential(BASE_UPSTREAM_CONFIG.providerId);
    expect(stored?.encryptedAccessToken).not.toContain(INITIAL_ACCESS_TOKEN);
    expect(stored?.encryptedRefreshToken).not.toContain(INITIAL_REFRESH_TOKEN);

    // 5. Replaying the same state is rejected
    await expect(
      manager.completeAuthorization({
        code: "code_1",
        state: started.state,
        cookieBinding: started.cookieBinding,
        iss: BASE_UPSTREAM_CONFIG.issuer
      })
    ).rejects.toThrow(/already_spent/i);

    // 6. Token endpoint redirect is refused (credentials never forwarded)
    const startedRedir = await manager.startAuthorization(["records:read"]);
    tokenMode = "redirect";
    await expect(
      manager.completeAuthorization({
        code: "code_redir",
        state: startedRedir.state,
        cookieBinding: startedRedir.cookieBinding,
        iss: BASE_UPSTREAM_CONFIG.issuer
      })
    ).rejects.toThrow(/redirect/i);

    // 7. Upstream returning escalated scope outside allowedScopes is rejected fail-closed
    const startedEsc = await manager.startAuthorization(["records:read"]);
    tokenMode = "escalate";
    await expect(
      manager.completeAuthorization({
        code: "code_esc",
        state: startedEsc.state,
        cookieBinding: startedEsc.cookieBinding,
        iss: BASE_UPSTREAM_CONFIG.issuer
      })
    ).rejects.toThrow(/allowedScopes/i);

    // Zero secrets in captured logs
    const joinedLogs = logLines.join("\n");
    expect(joinedLogs).not.toContain(INITIAL_ACCESS_TOKEN);
    expect(joinedLogs).not.toContain(INITIAL_REFRESH_TOKEN);
    expect(joinedLogs).not.toContain(UPSTREAM_CLIENT_SECRET);
    expect(joinedLogs).not.toContain(STORAGE_KEY_HEX);
    driver.close();
  });

  it("coordinates concurrent refresh races single-flight + CAS and fails closed on upstream refresh rejection", async () => {
    const driver = new NodeSqliteDriver(":memory:");
    const store = new SqlAtomicStateStore(driver);
    const crypto = new WebCryptoProvider();
    const clock = new StepClock();
    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: STORAGE_KEY_HEX,
      UPSTREAM_CLIENT_ID,
      UPSTREAM_CLIENT_SECRET
    });

    let refreshHttpCalls = 0;
    let failRefresh = false;

    const mockTokenFetch: typeof fetch = async (_input, init) => {
      const form = new URLSearchParams(String(init?.body ?? ""));
      const grantType = form.get("grant_type");
      if (grantType === "authorization_code") {
        return new Response(
          JSON.stringify({
            access_token: INITIAL_ACCESS_TOKEN,
            refresh_token: INITIAL_REFRESH_TOKEN,
            token_type: "Bearer",
            expires_in: 120,
            scope: "records:read"
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      refreshHttpCalls += 1;
      await new Promise((r) => setTimeout(r, 15));
      if (failRefresh) {
        return new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 });
      }
      return new Response(
        JSON.stringify({
          access_token: ROTATED_ACCESS_TOKEN,
          refresh_token: ROTATED_REFRESH_TOKEN,
          token_type: "Bearer",
          expires_in: 600,
          scope: "records:read"
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    };

    const manager = new UpstreamOAuth2Manager({
      config: BASE_UPSTREAM_CONFIG,
      store,
      secrets,
      crypto,
      clock,
      fetchImpl: mockTokenFetch,
      logger: new RedactingLogger(() => {})
    });

    const started = await manager.startAuthorization(["records:read"]);
    await manager.completeAuthorization({
      code: "c1",
      state: started.state,
      cookieBinding: started.cookieBinding,
      iss: BASE_UPSTREAM_CONFIG.issuer
    });

    // Advance past 120s access token expiry; fire 8 concurrent callers -> single-flight makes ONLY 1 refresh HTTP call!
    clock.advanceMs(130_000);
    const results = await Promise.all(
      Array.from({ length: 8 }, () => manager.getValidAccessToken(["records:read"]))
    );
    expect(refreshHttpCalls).toBe(1);
    for (const r of results) {
      expect(r.accessToken).toBe(ROTATED_ACCESS_TOKEN);
      expect(r.version).toBe(2);
    }

    // Durable CAS stale-version check directly on store rejects stale writer cleanly
    const staleCas = await store.commitUpstreamRefreshCas({
      providerId: BASE_UPSTREAM_CONFIG.providerId,
      expectedVersion: 1, // stale! current version is 2
      encryptedAccessToken: "v1:stale:stale",
      encryptedRefreshToken: "v1:stale:stale",
      grantedScopes: ["records:read"],
      expiresAtMs: clock.nowMs() + 600_000,
      nowMs: clock.nowMs()
    });
    expect(staleCas.ok).toBe(false);
    if (!staleCas.ok) expect(staleCas.reason).toBe("stale_version");

    // Advance past rotated expiry with failing refresh -> fails closed and invalidates stored credential!
    clock.advanceMs(650_000);
    failRefresh = true;
    await expect(manager.getValidAccessToken(["records:read"])).rejects.toThrow(
      /invalidated|refresh/i
    );
    const afterInvalid = await store.getUpstreamCredential(BASE_UPSTREAM_CONFIG.providerId);
    expect(afterInvalid?.active).toBe(false);
    // Subsequent read fails closed without returning expired token
    await expect(manager.getValidAccessToken(["records:read"])).rejects.toThrow(
      /No active upstream credential/i
    );
    driver.close();
  });

  it("integrates OpenAPI oauth2 authorizationCode into CompiledApiServiceAdapter end-to-end and rejects unsupported OAuth2 flows", async () => {
    const oauth2Spec = {
      openapi: "3.1.0",
      info: { title: "OAuth2 Upstream API", version: "1.0" },
      servers: [{ url: "https://api.provider.example/v1" }],
      components: {
        securitySchemes: {
          providerOAuth: {
            type: "oauth2",
            flows: {
              authorizationCode: {
                authorizationUrl: "https://auth.provider.example/oauth/authorize",
                tokenUrl: "https://auth.provider.example/oauth/token",
                scopes: {
                  "records:read": "Read records",
                  "records:write": "Write records"
                }
              }
            }
          }
        }
      },
      paths: {
        "/records/{recordId}": {
          get: {
            operationId: "getRecord",
            security: [{ providerOAuth: ["records:read"] }],
            parameters: [{ name: "recordId", in: "path", required: true, schema: { type: "string" } }],
            responses: {
              "200": {
                description: "OK",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      additionalProperties: false,
                      required: ["id", "title"],
                      properties: {
                        id: { type: "string" },
                        title: { type: "string" }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    };

    // Reject unsupported flows (implicit, clientCredentials, password)
    for (const badFlow of ["implicit", "clientCredentials", "password"]) {
      const badSpec = structuredClone(oauth2Spec);
      (badSpec.components.securitySchemes.providerOAuth.flows as Record<string, unknown>)[badFlow] = {
        tokenUrl: "https://auth.provider.example/oauth/token",
        scopes: { "records:read": "Read" }
      };
      expect(() =>
        compileOpenApiToIR(badSpec, {
          serviceId: "zenodo_mock",
          baseOrigin: "https://api.provider.example",
          auth: {
            type: "oauth2AuthorizationCode",
            schemeName: "providerOAuth",
            issuer: BASE_UPSTREAM_CONFIG.issuer,
            authorizationUrl: BASE_UPSTREAM_CONFIG.authorizationEndpoint,
            tokenUrl: BASE_UPSTREAM_CONFIG.tokenEndpoint,
            clientIdSecretRef: "UPSTREAM_CLIENT_ID",
            clientSecretRef: "UPSTREAM_CLIENT_SECRET",
            allowedScopes: ["records:read"]
          },
          operations: [{ operationKey: "getRecord", effect: "read" }]
        })
      ).toThrow(/unsupported_oauth2_flow|ONLY the 'authorizationCode'/i);
    }

    const ir = compileOpenApiToIR(oauth2Spec, {
      serviceId: "zenodo_mock",
      baseOrigin: "https://api.provider.example",
      basePath: "/v1",
      auth: {
        type: "oauth2AuthorizationCode",
        schemeName: "providerOAuth",
        issuer: BASE_UPSTREAM_CONFIG.issuer,
        authorizationUrl: BASE_UPSTREAM_CONFIG.authorizationEndpoint,
        tokenUrl: BASE_UPSTREAM_CONFIG.tokenEndpoint,
        clientIdSecretRef: "UPSTREAM_CLIENT_ID",
        clientSecretRef: "UPSTREAM_CLIENT_SECRET",
        allowedScopes: ["records:read"]
      },
      operations: [{ operationKey: "getRecord", effect: "read" }]
    });
    expect(ir.oauthTokenEgressRules).toEqual([
      { origin: "https://auth.provider.example", exactPaths: ["/oauth/token"] }
    ]);

    const crypto = new WebCryptoProvider();
    const clock = new StepClock();
    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: STORAGE_KEY_HEX,
      UPSTREAM_CLIENT_ID,
      UPSTREAM_CLIENT_SECRET
    });

    const port = 23000 + Math.floor(Math.random() * 800);
    const origin = `http://127.0.0.1:${port}`;
    let seenUpstreamAuth: string | null = null;

    const mockApiFetch: typeof fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
      expect(url.origin).toBe("https://api.provider.example");
      seenUpstreamAuth = new Headers(init?.headers).get("authorization");
      return new Response(JSON.stringify({ id: "REC_9", title: "OAuth2 Acquired Record" }), {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });
    };

    const mockTokenFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          access_token: INITIAL_ACCESS_TOKEN,
          refresh_token: INITIAL_REFRESH_TOKEN,
          token_type: "Bearer",
          expires_in: 600,
          scope: "records:read"
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );

    // Pre-wire a shared SQLite store via startNodeXenoHost + UpstreamOAuth2Manager
    const tempDriver = new NodeSqliteDriver(":memory:");
    const sharedStore = new SqlAtomicStateStore(tempDriver);
    const upstreamManager = new UpstreamOAuth2Manager({
      config: { ...BASE_UPSTREAM_CONFIG, allowedScopes: ["records:read"] },
      store: sharedStore,
      secrets,
      crypto,
      clock,
      fetchImpl: mockTokenFetch,
      logger: new RedactingLogger(() => {})
    });

    // Acquire upstream OAuth 2.0 token separately from downstream MCP OAuth
    const started = await upstreamManager.startAuthorization(["records:read"]);
    await upstreamManager.completeAuthorization({
      code: "up_code_1",
      state: started.state,
      cookieBinding: started.cookieBinding,
      iss: BASE_UPSTREAM_CONFIG.issuer
    });

    const adapter = new CompiledApiServiceAdapter(ir, { upstreamOAuth2: upstreamManager });
    const host = await startNodeXenoHost({
      publicOrigin: origin,
      dbPath: ":memory:",
      host: "127.0.0.1",
      port,
      clock,
      serviceAdapter: adapter,
      secrets,
      http: createCompiledEgressTransport(ir, { fetchImpl: mockApiFetch }),
      logger: new RedactingLogger(() => {})
    });
    hosts.push(host);

    // Issue downstream MCP token (completely separate from upstream OAuth token!)
    const now = clock.nowMs();
    await host.store.bindOperatorOwner({
      service: "zenodo_mock",
      accountId: "primary",
      displayName: "operator",
      resourceScopeId: "service/zenodo_mock",
      nowMs: now,
      sessionIdHash: await crypto.sha256Hex("s1"),
      sessionExpiresAtMs: now + 60_000
    });
    const mcpCode = crypto.randomToken("xeno_ac_", 24);
    const ch = await crypto.sha256Base64Url("v".repeat(50));
    await host.store.saveAuthorizationCode({
      codeHash: await crypto.sha256Hex(mcpCode),
      ownerPrincipal: "operator:zenodo_mock:primary",
      zoteroUserId: "primary",
      libraryId: "service/zenodo_mock",
      clientId: "cli_1",
      redirectUri: "https://client.example/cb",
      resource: `${origin}/mcp`,
      scopes: ["zenodo_mock:read"],
      codeChallenge: ch,
      codeChallengeMethod: "S256",
      revocationGeneration: 1,
      createdAtMs: now,
      expiresAtMs: now + 120_000,
      spent: false
    });
    const mcpToken = crypto.randomToken("xeno_at_", 24);
    await host.store.consumeCodeAndMintTokens({
      codeHash: await crypto.sha256Hex(mcpCode),
      clientId: "cli_1",
      redirectUri: "https://client.example/cb",
      resource: `${origin}/mcp`,
      presentedChallenge: ch,
      nowMs: now,
      familyId: "fam_1",
      newAccessToken: { tokenHash: await crypto.sha256Hex(mcpToken), createdAtMs: now, expiresAtMs: now + 900_000 },
      newRefreshToken: { tokenHash: await crypto.sha256Hex("rt_1"), createdAtMs: now, expiresAtMs: now + 3_600_000 }
    });

    const client = new Client({ name: "oauth2-upstream-mcp-client", version: "1.0.0" });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`${origin}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${mcpToken}` } }
      })
    );
    const res = await client.callTool({
      name: "zenodo_mock_get_record",
      arguments: { path: { recordId: "REC_9" } }
    });
    expect(res.isError).toBeFalsy();
    // Upstream received the acquired upstream bearer token, NOT the downstream MCP token!
    expect(seenUpstreamAuth).toBe(`Bearer ${INITIAL_ACCESS_TOKEN}`);
    const bodyText = (res.content as Array<{ text: string }>)[0]!.text;
    expect(bodyText).not.toContain(INITIAL_ACCESS_TOKEN);
    expect(bodyText).not.toContain(mcpToken);
    await client.close();
    tempDriver.close();
  });

  it("extracts reusable provider-neutral OAuth 1.0a token pairs distinctly from Zotero mapping", async () => {
    const crypto = new WebCryptoProvider();
    const clock = new StepClock();
    const http = new PinnedEgressTransport({
      rules: [
        {
          origin: "https://oauth1.provider.example",
          exactPaths: ["/oauth/request", "/oauth/access"]
        }
      ],
      fetchImpl: async (input) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (url.endsWith("/oauth/request")) {
          return new Response(
            "oauth_token=TMP_TOK&oauth_token_secret=TMP_SEC&oauth_callback_confirmed=true",
            { status: 200 }
          );
        }
        return new Response(
          "oauth_token=PERM_TOKEN_ID&oauth_token_secret=PERM_TOKEN_SECRET",
          { status: 200 }
        );
      }
    });

    const client = new UpstreamOAuth1Client(http, crypto, clock, {
      providerId: "generic_oauth1",
      requestTokenUrl: "https://oauth1.provider.example/oauth/request",
      authorizeUrl: "https://oauth1.provider.example/oauth/authorize",
      accessTokenUrl: "https://oauth1.provider.example/oauth/access",
      extractCredential: extractStandardOAuth1TokenPair
    });

    const req = await client.requestTemporaryCredentials({
      consumerKey: "ck",
      consumerSecret: "cs",
      callbackUrl: "https://xeno.example/cb"
    });
    expect(req.oauthToken).toBe("TMP_TOK");
    const acc = await client.exchangeAccessToken({
      consumerKey: "ck",
      consumerSecret: "cs",
      oauthToken: req.oauthToken,
      oauthTokenSecret: req.oauthTokenSecret,
      oauthVerifier: "ver_1"
    });
    expect(acc).toEqual({
      oauthToken: "PERM_TOKEN_ID",
      oauthTokenSecret: "PERM_TOKEN_SECRET"
    });
  });
});
