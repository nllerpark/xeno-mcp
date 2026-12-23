/**
 * XENO / XENOMORPH — Phase 5 Proof-Integrity, Safe-Integer Domain, One-Use Effect Capability,
 * Installer Policy, and Dual-Host Node/workerd Runtime Adversarial Verification Suite.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Log, LogLevel, Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import { compileOpenApiToIR } from "../src/compiler/compile.js";
import {
  CompiledApiServiceAdapter,
  createCompiledEgressTransport
} from "../src/compiler/runtime-adapter.js";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { RecordSecretStore, RedactingLogger, SystemClock } from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createXenoApp } from "../src/server/app.js";
import {
  DispatchCapabilityMachine,
  EffectCapabilityViolationError
} from "../src/verified/effect-runtime.js";
import {
  VERIFIED_MAX_SAFE_INT,
  verifyBindOwner,
  verifyConsumeConsent,
  verifyConsumeFormCsrf,
  verifyConsumeOAuth1Pending,
  verifyMcpRequestGate,
  verifyPendingCapacity,
  verifyRevocationGenAdvance,
  verifySchemaBounds,
  verifySetupPolicy,
  verifyTokenFreshWithSkew,
  verifyWizardBundlePolicy
} from "../src/verified/proved-core.js";

const REPO_ROOT = resolve(import.meta.dirname, "..");

describe("Phase 5 — Proved Syntax Emitter, Safe-Int Guards, One-Use Effects & Node/workerd Runtime", () => {
  it("matches fresh Lean 4 proved-syntax emitter output byte-for-byte (build-integrity check)", () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-phase5-emit-"));
    const freshOut = join(tmp, "proved-core.ts");
    try {
      execFileSync("lean", ["--run", join(REPO_ROOT, "formal", "VerifiedSyntax.lean"), freshOut], {
        cwd: REPO_ROOT,
        stdio: ["ignore", "pipe", "pipe"],
        encoding: "utf8"
      });
      const emitted = readFileSync(freshOut, "utf8");
      const checkedIn = readFileSync(join(REPO_ROOT, "src", "verified", "proved-core.ts"), "utf8");
      expect(emitted).toBe(checkedIn);
      // Confirm proved-syntax guard prefixes (vb_/vn_) and safeAdd helper are present
      expect(checkedIn).toContain("export const VERIFIED_MAX_SAFE_INT = 9007199254740991;");
      expect(checkedIn).toContain("function safeAdd(a: number, b: number): number");
      expect(checkedIn).toContain("const vb_ownerExists = assertSafeBool(");
      expect(checkedIn).toContain("const vn_nowMs = assertSafeNat(");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces IEEE-754 safe-integer domain & strict bool/nat guards across migrated Phase 5 kernels", () => {
    expect(VERIFIED_MAX_SAFE_INT).toBe(Number.MAX_SAFE_INTEGER);

    // 1. Revocation generation advance: exact at MAX_SAFE_INT - 1, fail-closed at MAX_SAFE_INT and 0
    expect(verifyRevocationGenAdvance({ currentGen: 1 })).toEqual({ allow: true, nextGen: 2 });
    expect(verifyRevocationGenAdvance({ currentGen: VERIFIED_MAX_SAFE_INT - 1 })).toEqual({
      allow: true,
      nextGen: VERIFIED_MAX_SAFE_INT
    });
    expect(verifyRevocationGenAdvance({ currentGen: VERIFIED_MAX_SAFE_INT })).toEqual({
      allow: false,
      nextGen: VERIFIED_MAX_SAFE_INT
    });
    expect(verifyRevocationGenAdvance({ currentGen: 0 })).toEqual({ allow: false, nextGen: 0 });
    expect(() =>
      verifyRevocationGenAdvance({ currentGen: VERIFIED_MAX_SAFE_INT + 1 })
    ).toThrow(/safe non-negative integer/);
    expect(() => verifyRevocationGenAdvance({ currentGen: -1 })).toThrow(/safe non-negative integer/);
    expect(() => verifyRevocationGenAdvance({ currentGen: Number.NaN })).toThrow(/safe non-negative integer/);

    // 2. Token freshness with safe saturating addition (no IEEE-754 float64 rounding overflow!)
    expect(
      verifyTokenFreshWithSkew({ nowMs: 1000, skewMs: 30_000, expiresAtMs: 31_001 })
    ).toEqual({ fresh: true, effectiveCheckMs: 31_000 });
    expect(
      verifyTokenFreshWithSkew({ nowMs: 1000, skewMs: 30_000, expiresAtMs: 31_000 })
    ).toEqual({ fresh: false, effectiveCheckMs: 31_000 });
    expect(
      verifyTokenFreshWithSkew({
        nowMs: VERIFIED_MAX_SAFE_INT - 5,
        skewMs: 100,
        expiresAtMs: VERIFIED_MAX_SAFE_INT
      })
    ).toEqual({ fresh: false, effectiveCheckMs: VERIFIED_MAX_SAFE_INT });

    // 3. Pending capacity guard
    expect(verifyPendingCapacity({ activeCount: 511, maxAllowed: 512 })).toEqual({ allow: true });
    expect(verifyPendingCapacity({ activeCount: 512, maxAllowed: 512 })).toEqual({ allow: false });

    // 4. Consent / OAuth1 / CSRF / BindOwner direct string-tag outputs
    expect(
      verifyConsumeConsent({
        ownerExists: true,
        sessionExists: true,
        sessionRevoked: false,
        nowMs: 100,
        sessionExpiresAtMs: 500,
        sessionOwnerMatch: true,
        sessionGenMatch: true,
        txExists: true,
        txSpent: false,
        txExpiresAtMs: 400,
        txGenMatch: false,
        csrfMatch: true,
        txSessionMatch: true,
        txOwnerMatch: true
      })
    ).toEqual({ reason: "generation_revoked", accept: false, markSpent: false });

    expect(
      verifyConsumeOAuth1Pending({
        pendingExists: true,
        spent: false,
        nowMs: 100,
        expiresAtMs: 200,
        cookieMatch: false
      })
    ).toEqual({ reason: "cookie_mismatch", accept: false, markSpent: false });

    expect(
      verifyConsumeFormCsrf({
        csrfExists: true,
        spent: false,
        nowMs: 100,
        expiresAtMs: 200,
        purposeMatch: false,
        cookieMatch: true
      })
    ).toEqual({ reason: "purpose_mismatch", accept: false, markSpent: false });

    expect(
      verifyBindOwner({ isEnroll: true, ownerExists: true, ownerMatch: true, genMatch: true })
    ).toEqual({ reason: "already_enrolled", accept: false });
    expect(
      verifyBindOwner({ isEnroll: false, ownerExists: true, ownerMatch: false, genMatch: true })
    ).toEqual({ reason: "owner_mismatch", accept: false });

    // 5. MCP ingress gate, schema bounds, setup & wizard installer policies
    expect(
      verifyMcpRequestGate({
        hasForbiddenQuerySecret: false,
        originPresent: true,
        originIsNull: true,
        originAllowed: false,
        isPostMethod: true,
        hasAuthHeader: true,
        bearerFormatValid: true
      })
    ).toEqual({ reason: "forbidden_origin", accept: false });

    expect(
      verifySchemaBounds({
        depth: 9,
        nodeCount: 10,
        hasUnsupportedCombinator: false,
        hasRemoteRef: false,
        hasCycle: false,
        propCount: 1,
        maxItems: 10,
        patternLen: 5,
        patternSafe: true
      })
    ).toEqual({ reason: "schema_depth_exceeded", accept: false });

    expect(
      verifySetupPolicy({
        originIsHttps: false,
        originIsLoopbackHttp: false,
        originCanonicalBare: true,
        listenHostLoopback: true,
        listenPort: 8787,
        dbPathSafe: true,
        rotateBootstrapOnly: false,
        envFileExists: false,
        storageKeyBytes: 32
      })
    ).toEqual({ reason: "invalid_origin_scheme", accept: false, preserveExistingSecrets: false });

    expect(
      verifyWizardBundlePolicy({
        opCount: 2,
        hasKvBinding: true,
        usesSqliteDo: true,
        hasEmbeddedPlaintextSecret: false,
        hasWriteOp: false,
        allowWritePolicy: false
      })
    ).toEqual({ reason: "kv_binding_forbidden", accept: false });

    // 6. Strict bool rejection (no truthy coercion!)
    expect(() =>
      verifyBindOwner({
        isEnroll: 1 as unknown as boolean,
        ownerExists: false,
        ownerMatch: false,
        genMatch: false
      })
    ).toThrow(/must be boolean/);
  });

  it("enforces one-use dispatch and complete mediation in DispatchCapabilityMachine", async () => {
    const validPre = {
      compiledAdmissible: true,
      downstreamAuthorized: true,
      inputSchemaValid: true,
      backoffActive: false,
      upstreamCredActive: true,
      upstreamIssuerMatch: true,
      upstreamNowMs: 100,
      upstreamExpiresAtMs: 500,
      upstreamScopeOk: true,
      isWrite: true
    };

    // 1. Unmediated dispatch before authorize -> rejected with 0 transport calls
    const unauthCap = new DispatchCapabilityMachine();
    let calls = 0;
    await expect(
      unauthCap.dispatchOnce(async () => {
        calls += 1;
        return "should_never_run";
      })
    ).rejects.toThrow(EffectCapabilityViolationError);
    expect(calls).toBe(0);
    expect(unauthCap.dispatchCount).toBe(0);

    // 2. Rejected authorize -> terminal; dispatchOnce never runs transport
    const rejectedCap = new DispatchCapabilityMachine();
    expect(rejectedCap.authorize({ ...validPre, backoffActive: true })).toBe(false);
    expect(rejectedCap.phase).toBe("rejected");
    expect(rejectedCap.outcome).toBe("rejected_before_dispatch");
    await expect(
      rejectedCap.dispatchOnce(async () => {
        calls += 1;
        return "should_never_run";
      })
    ).rejects.toThrow(/one_use_dispatch_violation|Refused unmediated/);
    expect(calls).toBe(0);

    // 3. Authorized -> exactly ONE dispatch; second attempt ALWAYS throws (no auto-replay!)
    const cap = new DispatchCapabilityMachine();
    expect(cap.authorize(validPre)).toBe(true);
    expect(() => cap.authorize(validPre)).toThrow(/Cannot re-authorize/);
    expect(() =>
      cap.finalize({ transportTimedOut: false, httpStatus: 200, responseSchemaValid: true })
    ).toThrow(/Cannot finalize/);

    const first = await cap.dispatchOnce(async () => {
      calls += 1;
      return { status: 201 };
    });
    expect(first).toEqual({ status: 201 });
    expect(calls).toBe(1);
    expect(cap.dispatchCount).toBe(1);

    await expect(
      cap.dispatchOnce(async () => {
        calls += 1;
        return { status: 201 };
      })
    ).rejects.toThrow(EffectCapabilityViolationError);
    expect(calls).toBe(1);

    expect(
      cap.finalize({ transportTimedOut: false, httpStatus: 201, responseSchemaValid: true })
    ).toBe("ok_normalized");
    expect(cap.phase).toBe("completed");

    // 4. Write timeout after dispatch still consumes the one-use token (blocks retry!) and classifies unknown
    const timeoutCap = new DispatchCapabilityMachine();
    expect(timeoutCap.authorize(validPre)).toBe(true);
    let timeoutCalls = 0;
    await expect(
      timeoutCap.dispatchOnce(async () => {
        timeoutCalls += 1;
        throw new Error("socket reset");
      })
    ).rejects.toThrow("socket reset");
    expect(timeoutCalls).toBe(1);
    expect(timeoutCap.dispatchCount).toBe(1);
    await expect(
      timeoutCap.dispatchOnce(async () => {
        timeoutCalls += 1;
        return "retry";
      })
    ).rejects.toThrow(EffectCapabilityViolationError);
    expect(timeoutCalls).toBe(1);
    expect(
      timeoutCap.finalize({ transportTimedOut: true, httpStatus: 0, responseSchemaValid: false })
    ).toBe("write_outcome_unknown");
  });

  it("enforces proved MCP ingress gate, setup/wizard installer policies, and dual-host Node vs real workerd parity", async () => {
    // Part A: Verify setup-local.mjs executes Lean-proved verifySetupPolicy end-to-end
    const cliTmp = mkdtempSync(join(tmpdir(), "xeno-phase5-cli-"));
    try {
      const envOut = join(cliTmp, ".env.local");
      execFileSync(
        "node",
        [
          join(REPO_ROOT, "scripts/setup-local.mjs"),
          "--origin",
          "https://phase5.example.com",
          "--out",
          envOut
        ],
        { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] }
      );
      const envContent = readFileSync(envOut, "utf8");
      expect(envContent).toContain("XENO_HOST=127.0.0.1");
      expect(envContent).toContain("XENO_PUBLIC_ORIGIN=https://phase5.example.com");

      // Rotate-bootstrap preserves XENO_STORAGE_KEY via verifySetupPolicy
      const origKey = /XENO_STORAGE_KEY=([0-9a-f]+)/.exec(envContent)?.[1];
      execFileSync(
        "node",
        [join(REPO_ROOT, "scripts/setup-local.mjs"), "--rotate-bootstrap", "--out", envOut],
        { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] }
      );
      const rotatedContent = readFileSync(envOut, "utf8");
      expect(/XENO_STORAGE_KEY=([0-9a-f]+)/.exec(rotatedContent)?.[1]).toBe(origKey);

      // Part B: Verify compile-wizard.mjs executes Lean-proved verifyWizardBundlePolicy
      const specPath = join(cliTmp, "spec.json");
      const policyPath = join(cliTmp, "policy.json");
      const bundleOut = join(cliTmp, "bundle");
      writeFileSync(
        specPath,
        JSON.stringify({
          openapi: "3.1.0",
          info: { title: "Phase5 Wizard Spec", version: "1.0.0" },
          servers: [{ url: "https://api.phase5-wizard.example/v1" }],
          components: {
            securitySchemes: { bearerAuth: { type: "http", scheme: "bearer" } }
          },
          paths: {
            "/items": {
              get: {
                operationId: "listItems",
                security: [{ bearerAuth: [] }],
                responses: { "200": { description: "OK" } }
              }
            }
          }
        })
      );
      writeFileSync(
        policyPath,
        JSON.stringify({
          serviceId: "p5wiz",
          baseOrigin: "https://api.phase5-wizard.example",
          basePath: "/v1",
          allowWrite: false,
          auth: { type: "bearer", schemeName: "bearerAuth", secretRef: "P5WIZ_TOKEN" },
          operations: [{ operationKey: "listItems", effect: "read" }]
        })
      );
      execFileSync(
        "node",
        [
          join(REPO_ROOT, "scripts/compile-wizard.mjs"),
          "--spec",
          specPath,
          "--policy",
          policyPath,
          "--out",
          bundleOut
        ],
        { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] }
      );
      const wranglerOut = JSON.parse(readFileSync(join(bundleOut, "wrangler.compiled.jsonc"), "utf8"));
      expect(wranglerOut.kv_namespaces).toBeUndefined();
      expect(wranglerOut.migrations[0].new_sqlite_classes).toEqual(["XenoLedgerDO"]);
    } finally {
      rmSync(cliTmp, { recursive: true, force: true });
    }

    // Part C: Dual-host adversarial MCP ingress & generation-overflow check (Node SQLite vs real workerd DO SQLite)
    const PUBLIC_ORIGIN = "https://phase5-dual.test";
    const BOOTSTRAP_PLAIN = "xeno_boot_PHASE5_DUAL_SECRET_999";
    const BOOTSTRAP_HASH = createHash("sha256").update(BOOTSTRAP_PLAIN, "utf8").digest("hex");
    const IR = compileOpenApiToIR(
      JSON.stringify({
        openapi: "3.1.0",
        info: { title: "Phase5 Dual API", version: "1.0.0" },
        servers: [{ url: "https://api.phase5-dual.example/v1" }],
        components: { securitySchemes: { bearerAuth: { type: "http", scheme: "bearer" } } },
        paths: {
          "/ping": {
            get: {
              operationId: "ping",
              security: [{ bearerAuth: [] }],
              responses: { "200": { description: "OK" } }
            }
          }
        }
      }),
      {
        serviceId: "p5dual",
        baseOrigin: "https://api.phase5-dual.example",
        basePath: "/v1",
        allowWrite: false,
        auth: { type: "bearer", schemeName: "bearerAuth", secretRef: "P5_API_TOKEN" },
        operations: [{ operationKey: "ping", effect: "read" }]
      },
      "json"
    );

    async function runIngressMatrix(dispatch: (req: Request) => Promise<Response>) {
      const qSecret = await dispatch(new Request(`${PUBLIC_ORIGIN}/mcp?access_token=leak`, { method: "POST" }));
      const nullOrigin = await dispatch(
        new Request(`${PUBLIC_ORIGIN}/mcp`, { method: "POST", headers: { Origin: "null" } })
      );
      const evilOrigin = await dispatch(
        new Request(`${PUBLIC_ORIGIN}/mcp`, {
          method: "POST",
          headers: { Origin: "https://evil.example" }
        })
      );
      const getMethod = await dispatch(new Request(`${PUBLIC_ORIGIN}/mcp`, { method: "GET" }));
      const noAuth = await dispatch(new Request(`${PUBLIC_ORIGIN}/mcp`, { method: "POST" }));
      const badBearer = await dispatch(
        new Request(`${PUBLIC_ORIGIN}/mcp`, {
          method: "POST",
          headers: { Authorization: "Basic abc" }
        })
      );
      return {
        qSecret: qSecret.status,
        nullOrigin: nullOrigin.status,
        evilOrigin: evilOrigin.status,
        getMethod: getMethod.status,
        noAuth: noAuth.status,
        badBearer: badBearer.status
      };
    }

    // Node SQLite run
    const nodeTmp = mkdtempSync(join(tmpdir(), "xeno-phase5-node-"));
    const nodeDriver = new NodeSqliteDriver(join(nodeTmp, "db.sqlite"));
    let nodeMatrix: Record<string, number>;
    try {
      const app = createXenoApp({
        publicOrigin: PUBLIC_ORIGIN,
        store: new SqlAtomicStateStore(nodeDriver),
        secrets: new RecordSecretStore({
          XENO_BOOTSTRAP_TOKEN_HASH: BOOTSTRAP_HASH,
          P5_API_TOKEN: "SECRET_P5"
        }),
        crypto: new WebCryptoProvider(),
        clock: new SystemClock(),
        http: createCompiledEgressTransport(IR),
        logger: new RedactingLogger(() => {}),
        serviceAdapter: new CompiledApiServiceAdapter(IR)
      });
      nodeMatrix = await runIngressMatrix((req) => app.fetch(req));
    } finally {
      nodeDriver.close();
      rmSync(nodeTmp, { recursive: true, force: true });
    }

    // Real local workerd DO SQLite run
    const wdTmp = mkdtempSync(join(tmpdir(), "xeno-phase5-wd-"));
    const workerSrc = `
import { CompiledApiServiceAdapter, createCompiledEgressTransport } from "./src/compiler/runtime-adapter.ts";
import { WebCryptoProvider } from "./src/core/crypto.ts";
import { RecordSecretStore, RedactingLogger, SystemClock } from "./src/core/runtime.ts";
import { SqlAtomicStateStore } from "./src/core/sql-store.ts";
import { DurableObjectSqlDriver } from "./src/hosts/cloudflare/do-sql-driver.ts";
import { createXenoApp } from "./src/server/app.ts";
const IR = ${JSON.stringify(IR)};
export class P5DualDO {
  constructor(state, env) {
    this.app = createXenoApp({
      publicOrigin: env.XENO_PUBLIC_ORIGIN,
      store: new SqlAtomicStateStore(new DurableObjectSqlDriver(state.storage)),
      secrets: new RecordSecretStore({
        XENO_BOOTSTRAP_TOKEN_HASH: env.XENO_BOOTSTRAP_TOKEN_HASH,
        P5_API_TOKEN: env.P5_API_TOKEN
      }),
      crypto: new WebCryptoProvider(),
      clock: new SystemClock(),
      http: createCompiledEgressTransport(IR),
      logger: new RedactingLogger(() => {}),
      serviceAdapter: new CompiledApiServiceAdapter(IR)
    });
  }
  fetch(req) {
    const headers = new Headers(req.headers);
    headers.set("host", new URL(req.url).host);
    return this.app.fetch(new Request(req, { headers }));
  }
}
export default {
  fetch(req, env) { return env.P5_DO.get(env.P5_DO.idFromName("singleton")).fetch(req); }
};
`;
    let mf: Miniflare | null = null;
    let workerdMatrix: Record<string, number>;
    try {
      const bundled = await build({
        stdin: { contents: workerSrc, resolveDir: REPO_ROOT, loader: "ts" },
        bundle: true,
        write: false,
        format: "esm",
        platform: "browser",
        target: "es2022",
        conditions: ["workerd", "worker", "browser"],
        external: ["node:*", "cloudflare:*"]
      });
      const script = bundled.outputFiles[0]!.text;
      // Verify Phase 5 proved-syntax core + one-use capability machine are genuinely bundled in workerd!
      expect(script).toContain("function safeAdd");
      expect(script).toContain("verifyMcpRequestGate");
      expect(script).toContain("verifyConsumeConsent");
      expect(script).toContain("DispatchCapabilityMachine");

      const opts = convertV4MiniflareOptions({
        host: "127.0.0.1",
        port: 0,
        cf: false,
        telemetry: { enabled: false },
        log: new Log(LogLevel.NONE),
        resourcePersistencePath: join(wdTmp, "persist"),
        resourceTmpPath: join(wdTmp, "tmp"),
        workers: [
          {
            name: "xeno-phase5-dual",
            modules: true,
            script,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: { P5_DO: { className: "P5DualDO", useSQLite: true } },
            bindings: {
              XENO_PUBLIC_ORIGIN: PUBLIC_ORIGIN,
              XENO_BOOTSTRAP_TOKEN_HASH: BOOTSTRAP_HASH,
              P5_API_TOKEN: "SECRET_P5"
            },
            outboundService: () => {
              throw new Error("Unexpected real network egress in Phase 5 local workerd test");
            }
          }
        ]
      });
      opts.enableDevRegistry = false;
      mf = new Miniflare(opts);
      await mf.ready;

      workerdMatrix = await runIngressMatrix(async (req) => {
        const res = await mf!.dispatchFetch(req.url, {
          method: req.method,
          headers: req.headers,
          redirect: "manual"
        });
        return res as unknown as Response;
      });
    } finally {
      if (mf) await mf.dispose();
      rmSync(wdTmp, { recursive: true, force: true });
    }

    expect(nodeMatrix).toEqual({
      qSecret: 400,
      nullOrigin: 403,
      evilOrigin: 403,
      getMethod: 405,
      noAuth: 401,
      badBearer: 401
    });
    expect(workerdMatrix).toEqual(nodeMatrix);
  });
});
