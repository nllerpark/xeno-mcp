/**
 * XENO — Phase 3 independent audit regression tests:
 *   - Cross-isolate refresh race (stale 400 does not clobber newer committed version; adopts fresh lease)
 *   - Per-flow upstream scope non-escalation (initial grant bounded by requestedScopes; refresh by grantedScopes)
 *   - Upstream redirectUri validation
 *   - Acyclic $ref DAG amplification bomb blocked by MAX_SCHEMA_NODES budget + adjacent wildcard ReDoS
 *   - Single-label & localdomain SSRF hostnames blocked
 *   - Operator session recovery for host_secret_ref providers without silent owner rebinding
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { describe, expect, it } from "vitest";
import {
  CompiledApiServiceAdapter,
  compileOpenApiToIR,
  CompilerError,
  validateSafeRegexPattern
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
  type UpstreamOAuth2Config,
  UpstreamOAuth2Manager
} from "../src/core/upstream-oauth2.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createXenoApp } from "../src/server/app.js";

const STORAGE_KEY_HEX = "3333333333333333333333333333333333333333333333333333333333333333";

class ManualClock implements Clock {
  now = 1_900_000_000_000;
  nowMs(): number {
    return this.now;
  }
  advanceMs(ms: number): void {
    this.now += ms;
  }
}

const BASE_CFG: UpstreamOAuth2Config = {
  providerId: "audit_prov",
  issuer: "https://auth.audit.example",
  authorizationEndpoint: "https://auth.audit.example/authorize",
  tokenEndpoint: "https://auth.audit.example/token",
  redirectUri: "https://xeno.audit.example/admin/upstream/callback",
  clientIdSecretRef: "UP_CID",
  clientSecretRef: "UP_CSEC",
  allowedScopes: ["records:read", "records:write"],
  requireIssParam: true,
  expirySkewSeconds: 30
};

describe("Phase 3 Independent Security Audit Regressions", () => {
  it("handles cross-isolate refresh race cleanly without clobbering newer rotated credentials", async () => {
    const driver = new NodeSqliteDriver(":memory:");
    const store = new SqlAtomicStateStore(driver);
    const crypto = new WebCryptoProvider();
    const clock = new ManualClock();
    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: STORAGE_KEY_HEX,
      UP_CID: "cid",
      UP_CSEC: "csec"
    });

    // Two separate manager instances (simulating two isolates sharing durable SQLite store)
    const mgrA = new UpstreamOAuth2Manager({
      config: BASE_CFG,
      store,
      secrets,
      crypto,
      clock,
      fetchImpl: async (_u, init) => {
        const form = new URLSearchParams(String(init?.body ?? ""));
        if (form.get("grant_type") === "authorization_code") {
          return new Response(
            JSON.stringify({
              access_token: "AT_V1",
              refresh_token: "RT_V1",
              token_type: "Bearer",
              expires_in: 60,
              scope: "records:read"
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            access_token: "AT_V2_WINNER",
            refresh_token: "RT_V2_WINNER",
            token_type: "Bearer",
            expires_in: 600,
            scope: "records:read"
          }),
          { status: 200 }
        );
      },
      logger: new RedactingLogger(() => {})
    });

    // Isolate B reads stale version 1, yields while Isolate A rotates to version 2, then gets 400 from upstream
    const mgrB = new UpstreamOAuth2Manager({
      config: BASE_CFG,
      store,
      secrets,
      crypto,
      clock,
      fetchImpl: async () => {
        // Trigger Isolate A to finish rotating version 1 -> 2 before Isolate B's stale HTTP call fails with 400
        await mgrA.getValidAccessToken(["records:read"]);
        return new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 });
      },
      logger: new RedactingLogger(() => {})
    });

    const started = await mgrA.startAuthorization(["records:read"]);
    await mgrA.completeAuthorization({
      code: "c1",
      state: started.state,
      cookieBinding: started.cookieBinding,
      iss: BASE_CFG.issuer
    });

    // Expire v1; Isolate B enters refresh on v1, Isolate A rotates to v2, Isolate B gets 400
    clock.advanceMs(70_000);
    const adopted = await mgrB.getValidAccessToken(["records:read"]);
    expect(adopted.accessToken).toBe("AT_V2_WINNER");
    expect(adopted.version).toBe(2);

    // Durable vault MUST remain active at version 2 (NOT clobbered/invalidated by Isolate B!)
    const stored = await store.getUpstreamCredential(BASE_CFG.providerId);
    expect(stored?.active).toBe(true);
    expect(stored?.version).toBe(2);
    driver.close();
  });

  it("blocks per-flow scope escalation (initial grant & refresh) and invalid upstream redirectUri", async () => {
    const driver = new NodeSqliteDriver(":memory:");
    const store = new SqlAtomicStateStore(driver);
    const crypto = new WebCryptoProvider();
    const clock = new ManualClock();
    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: STORAGE_KEY_HEX,
      UP_CID: "cid",
      UP_CSEC: "csec"
    });

    // Invalid redirectUri rejected at construction time
    expect(
      () =>
        new UpstreamOAuth2Manager({
          config: { ...BASE_CFG, redirectUri: "https://xeno.example/cb#frag" },
          store,
          secrets,
          crypto,
          clock,
          logger: new RedactingLogger(() => {})
        })
    ).toThrow(/fragment|redirect_uri/i);

    let mode: "initial_escalate" | "initial_ok" | "refresh_escalate" = "initial_escalate";
    const mgr = new UpstreamOAuth2Manager({
      config: BASE_CFG,
      store,
      secrets,
      crypto,
      clock,
      fetchImpl: async () => {
        if (mode === "initial_escalate") {
          // Flow requested ONLY records:read, but provider returns records:read records:write (even though write is in allowedScopes!)
          return new Response(
            JSON.stringify({
              access_token: "AT1",
              refresh_token: "RT1",
              token_type: "Bearer",
              expires_in: 60,
              scope: "records:read records:write"
            }),
            { status: 200 }
          );
        }
        if (mode === "initial_ok") {
          return new Response(
            JSON.stringify({
              access_token: "AT1",
              refresh_token: "RT1",
              token_type: "Bearer",
              expires_in: 60,
              scope: "records:read"
            }),
            { status: 200 }
          );
        }
        // Refresh attempts to escalate from records:read to records:read records:write!
        return new Response(
          JSON.stringify({
            access_token: "AT2",
            refresh_token: "RT2",
            token_type: "Bearer",
            expires_in: 600,
            scope: "records:read records:write"
          }),
          { status: 200 }
        );
      },
      logger: new RedactingLogger(() => {})
    });

    // 1. Initial read-only flow rejects silent write escalation
    const s1 = await mgr.startAuthorization(["records:read"]);
    await expect(
      mgr.completeAuthorization({
        code: "c1",
        state: s1.state,
        cookieBinding: s1.cookieBinding,
        iss: BASE_CFG.issuer
      })
    ).rejects.toThrow(/scope_escalation|allowedScopes/i);

    // 2. Valid read-only grant succeeds, then refresh escalation fails closed & invalidates credential
    mode = "initial_ok";
    const s2 = await mgr.startAuthorization(["records:read"]);
    await mgr.completeAuthorization({
      code: "c2",
      state: s2.state,
      cookieBinding: s2.cookieBinding,
      iss: BASE_CFG.issuer
    });

    clock.advanceMs(70_000);
    mode = "refresh_escalate";
    await expect(mgr.getValidAccessToken(["records:read"])).rejects.toThrow(
      /scope_escalation|allowedScopes/i
    );
    expect((await store.getUpstreamCredential(BASE_CFG.providerId))?.active).toBe(false);
    driver.close();
  });

  it("blocks acyclic $ref DAG schema node amplification bombs, adjacent-wildcard ReDoS, and single-label/localdomain SSRF hosts", () => {
    // Acyclic 3-level DAG with 12 properties per level => 12^3 = 1,728 nodes (> MAX_SCHEMA_NODES 1024)
    // while staying strictly within MAX_SCHEMA_DEPTH (depth 6 <= 8) and without any cycle!
    const schemas: Record<string, unknown> = {
      Leaf: { type: "string", maxLength: 10 }
    };
    const mkFanout = (child: string) => {
      const properties: Record<string, unknown> = {};
      for (let i = 1; i <= 12; i++) {
        properties[`p${i}`] = { $ref: `#/components/schemas/${child}` };
      }
      return { type: "object", additionalProperties: false, properties };
    };
    schemas.L1 = mkFanout("Leaf");
    schemas.L2 = mkFanout("L1");
    schemas.L3 = mkFanout("L2");

    const dagSpec = {
      openapi: "3.1.0",
      info: { title: "DAG Bomb", version: "1.0" },
      servers: [{ url: "https://api.dag.example/v1" }],
      components: { schemas },
      paths: {
        "/bomb": {
          post: {
            operationId: "bomb",
            requestBody: {
              required: true,
              content: { "application/json": { schema: { $ref: "#/components/schemas/L3" } } }
            },
            responses: { "200": { description: "ok" } }
          }
        }
      }
    };

    expect(() =>
      compileOpenApiToIR(dagSpec, {
        serviceId: "dag",
        baseOrigin: "https://api.dag.example",
        allowWrite: true,
        auth: { type: "none" },
        operations: [{ operationKey: "bomb", effect: "write", explicitWriteApproval: true }]
      })
    ).toThrowError(/schema_node_budget_exceeded|node budget/i);

    // Adjacent unbounded wildcard ReDoS rejected
    expect(() => validateSafeRegexPattern(".*.*foo", "test")).toThrowError(CompilerError);

    // Single-label internal hostnames, trailing-dot, localdomain, home.arpa rejected
    for (const badOrigin of [
      "https://metadata",
      "https://redis",
      "https://api.example.com.",
      "https://svc.localdomain",
      "https://router.home.arpa"
    ]) {
      expect(() =>
        compileOpenApiToIR(
          {
            openapi: "3.1.0",
            info: { title: "S", version: "1" },
            servers: [{ url: `${badOrigin}/v1` }],
            paths: { "/p": { get: { operationId: "p", responses: { "200": { description: "ok" } } } } }
          },
          {
            serviceId: "ssrf",
            baseOrigin: badOrigin,
            auth: { type: "none" },
            operations: [{ operationKey: "p", effect: "read" }]
          }
        )
      ).toThrowError(CompilerError);
    }
  });

  it("supports host_secret_ref operator session recovery via XENO_ADMIN_TOKEN_HASH after revoke-all without rebinding owner", async () => {
    const crypto = new WebCryptoProvider();
    const clock = new ManualClock();
    const driver = new NodeSqliteDriver(":memory:");
    const store = new SqlAtomicStateStore(driver);
    const bootPlain = crypto.randomToken("xeno_boot_", 24);
    const adminPlain = crypto.randomToken("xeno_adm_", 24);
    const [bootHash, adminHash] = await Promise.all([
      crypto.sha256Hex(bootPlain),
      crypto.sha256Hex(adminPlain)
    ]);

    const ir = compileOpenApiToIR(
      {
        openapi: "3.1.0",
        info: { title: "Svc", version: "1" },
        servers: [{ url: "https://api.svc.example/v1" }],
        paths: { "/ping": { get: { operationId: "ping", responses: { "200": { description: "ok" } } } } }
      },
      {
        serviceId: "svc",
        baseOrigin: "https://api.svc.example",
        auth: { type: "none" },
        operations: [{ operationKey: "ping", effect: "read" }]
      }
    );

    const origin = "https://xeno.svc.example";
    const app = createXenoApp({
      hostName: "audit-test",
      publicOrigin: origin,
      store,
      secrets: new RecordSecretStore({
        XENO_BOOTSTRAP_TOKEN_HASH: bootHash,
        XENO_ADMIN_TOKEN_HASH: adminHash
      }),
      clock,
      crypto,
      http: new PinnedEgressTransport({ rules: ir.egressRules }),
      logger: new RedactingLogger(() => {}),
      serviceAdapter: new CompiledApiServiceAdapter(ir)
    });

    // Before enrollment, recovery fails with 409 (cannot enroll via recovery token!)
    const preEnroll = await app.fetch(
      new Request(`${origin}/admin/login`, {
        method: "POST",
        headers: { "X-Xeno-Admin-Token": adminPlain }
      })
    );
    expect(preEnroll.status).toBe(409);

    // Enroll once via bootstrap token
    const enroll = await app.fetch(
      new Request(`${origin}/admin/enroll`, {
        method: "POST",
        headers: { "X-Xeno-Bootstrap-Token": bootPlain, Accept: "application/json" }
      })
    );
    expect(enroll.status).toBe(200);
    const ownerBefore = await store.getOwner();

    // Revoke all (generation 1 -> 2; invalidates initial session)
    await store.revokeAllForOwner(clock.nowMs());

    // Wrong admin token -> 403
    const badAdmin = await app.fetch(
      new Request(`${origin}/admin/login`, {
        method: "POST",
        headers: { "X-Xeno-Admin-Token": "xeno_adm_wrong_token_123456" }
      })
    );
    expect(badAdmin.status).toBe(403);

    // Valid admin recovery token -> issues fresh session at generation 2 without rebinding owner!
    const okRecover = await app.fetch(
      new Request(`${origin}/admin/login`, {
        method: "POST",
        headers: { "X-Xeno-Admin-Token": adminPlain }
      })
    );
    expect(okRecover.status).toBe(200);
    const body = (await okRecover.json()) as {
      recovered: boolean;
      principal: string;
      revocation_generation: number;
    };
    expect(body.recovered).toBe(true);
    expect(body.principal).toBe(ownerBefore?.principal);
    expect(body.revocation_generation).toBe(2);
    driver.close();
  });
});
