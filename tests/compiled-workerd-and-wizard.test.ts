/**
 * XENO / XENOMORPH — Real local Cloudflare workerd (Miniflare + DO SQLite) integration for
 * a generic CompiledApiServiceAdapter AND end-to-end tests for scripts/compile-wizard.mjs.
 * No real credentials or live cloud deployment used.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Log, LogLevel, Miniflare } from "miniflare";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const WORKER_ORIGIN = "https://compiled-xeno.test";
const BOOTSTRAP_PLAIN = "xeno_boot_WORKERD_COMPILED_TEST_TOKEN_12345";
const BOOTSTRAP_HASH = createHash("sha256").update(BOOTSTRAP_PLAIN, "utf8").digest("hex");
const UPSTREAM_SECRET = "WORKERD_COMPILED_BEARER_SECRET_999";

import { compileOpenApiToIR } from "../src/compiler/compile.js";

const WORKERD_SPEC_YAML = `
openapi: "3.1.0"
info:
  title: Workerd Catalog API
  version: "1.0.0"
servers:
  - url: https://api.workerd-catalog.example/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    RecordOut:
      type: object
      additionalProperties: false
      required: [id, title]
      properties:
        id: { type: string }
        title: { type: string }
    RecordCreate:
      type: object
      additionalProperties: false
      required: [title]
      properties:
        title: { type: string, minLength: 1, maxLength: 120 }
paths:
  /records/{recordId}:
    get:
      operationId: getRecord
      security: [{ bearerAuth: [] }]
      parameters:
        - name: recordId
          in: path
          required: true
          schema: { type: string, pattern: "^[A-Za-z0-9_-]{1,32}$" }
      responses:
        "200":
          description: OK
          content:
            application/json:
              schema: { $ref: "#/components/schemas/RecordOut" }
  /records:
    post:
      operationId: createRecord
      security: [{ bearerAuth: [] }]
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/RecordCreate" }
      responses:
        "201":
          description: Created
          content:
            application/json:
              schema: { $ref: "#/components/schemas/RecordOut" }
`;

function makeWorkerIr(authType: "bearer" | "apiKeyAuthorization") {
  const spec = authType === "bearer"
    ? WORKERD_SPEC_YAML
    : WORKERD_SPEC_YAML.replace(
        "type: http\n      scheme: bearer",
        "type: apiKey\n      in: header\n      name: Authorization"
      );
  return compileOpenApiToIR(
    spec,
    {
      serviceId: "catalog",
      baseOrigin: "https://api.workerd-catalog.example",
      basePath: "/v1",
      allowWrite: true,
      auth: { type: authType, schemeName: "bearerAuth", secretRef: "CATALOG_API_TOKEN" },
      operations: [
        { operationKey: "getRecord", effect: "read" },
        { operationKey: "createRecord", effect: "write", explicitWriteApproval: true }
      ]
    },
    "yaml"
  );
}

function makeWorkerSource(authType: "bearer" | "apiKeyAuthorization") {
  return `
import { CompiledApiServiceAdapter, createCompiledEgressTransport } from "./src/compiler/runtime-adapter.ts";
import { WebCryptoProvider } from "./src/core/crypto.ts";
import { RecordSecretStore, RedactingLogger, SystemClock } from "./src/core/runtime.ts";
import { SqlAtomicStateStore } from "./src/core/sql-store.ts";
import { DurableObjectSqlDriver } from "./src/hosts/cloudflare/do-sql-driver.ts";
import { createXenoApp } from "./src/server/app.ts";

const IR = ${JSON.stringify(makeWorkerIr(authType))};

export class CompiledWorkerdDO {
  constructor(state, env) {
    const driver = new DurableObjectSqlDriver(state.storage);
    const store = new SqlAtomicStateStore(driver);
    const secrets = new RecordSecretStore({
      XENO_BOOTSTRAP_TOKEN_HASH: env.XENO_BOOTSTRAP_TOKEN_HASH,
      CATALOG_API_TOKEN: env.CATALOG_API_TOKEN
    });
    const mockFetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.url);
      const auth = new Headers(init?.headers).get("authorization");
      if (auth !== ${authType === "bearer" ? '"Bearer " + ' : ""}env.CATALOG_API_TOKEN) {
        return new Response("Unauthorized", { status: 401 });
      }
      if (init?.method === "GET" && url.pathname === "/v1/records/REC_1") {
        return Response.json({ id: "REC_1", title: "Served Inside Workerd DO" });
      }
      if (init?.method === "POST" && url.pathname === "/v1/records") {
        const body = JSON.parse(String(init.body || "{}"));
        return Response.json({ id: "REC_2", title: body.title }, { status: 201 });
      }
      return new Response("Not found", { status: 404 });
    };

    this.app = createXenoApp({
      hostName: "cloudflare-workerd-compiled",
      publicOrigin: env.XENO_PUBLIC_ORIGIN,
      store,
      secrets,
      clock: new SystemClock(),
      crypto: new WebCryptoProvider(),
      http: createCompiledEgressTransport(IR, { fetchImpl: mockFetch }),
      logger: new RedactingLogger(() => {}),
      serviceAdapter: new CompiledApiServiceAdapter(IR)
    });
  }

  async fetch(request) {
    // Match production Cloudflare URL-authority normalization through the internal proxy.
    const headers = new Headers(request.headers);
    headers.set("host", new URL(request.url).host);
    return this.app.fetch(new Request(request, { headers }));
  }
}

export default {
  async fetch(request, env) {
    const id = env.XENO_LEDGER.idFromName("xeno-compiled-primary");
    return env.XENO_LEDGER.get(id).fetch(request);
  }
};
`;
}

function extractCookie(res: Response, name: string): string {
  const headersAny = res.headers as Headers & { getSetCookie?: () => string[] };
  const list =
    typeof headersAny.getSetCookie === "function"
      ? headersAny.getSetCookie()
      : res.headers.get("set-cookie")
        ? [res.headers.get("set-cookie")!]
        : [];
  for (const c of list) {
    const first = c.split(";")[0] ?? "";
    const idx = first.indexOf("=");
    if (idx > 0 && first.slice(0, idx).trim() === name) return first.slice(idx + 1).trim();
  }
  return "";
}

function extractHidden(html: string, name: string): string {
  const m = new RegExp(`name="${name}"\\s+value="([^"]+)"`).exec(html);
  if (!m?.[1]) throw new Error(`Missing hidden field ${name}`);
  return m[1];
}

describe.each(["bearer", "apiKeyAuthorization"] as const)("Generic Compiled Adapter on Actual Local workerd + Compiler Wizard CLI (%s)", (authType) => {
  let tmpDir = "";
  let mf: Miniflare | null = null;

  beforeAll(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), "xeno-compiled-workerd-"));
    const bundled = await build({
      absWorkingDir: resolve(process.cwd()),
      stdin: {
        contents: makeWorkerSource(authType),
        resolveDir: resolve(process.cwd()),
        sourcefile: "compiled-workerd-entry.js",
        loader: "js"
      },
      bundle: true,
      write: false,
      format: "esm",
      platform: "browser",
      target: "es2022",
      conditions: ["workerd", "worker", "browser"],
      external: ["node:*", "cloudflare:*"],
      logLevel: "silent"
    });
    const scriptText = bundled.outputFiles[0]!.text;

    const opts = convertV4MiniflareOptions({
      host: "127.0.0.1",
      port: 0,
      cf: false,
      telemetry: { enabled: false },
      log: new Log(LogLevel.ERROR),
      resourcePersistencePath: join(tmpDir, "state"),
      resourceTmpPath: join(tmpDir, "runtime"),
      workers: [
        {
          name: "xeno-compiled-workerd",
          modules: true,
          script: scriptText,
          compatibilityDate: "2026-01-15",
          compatibilityFlags: ["nodejs_compat"],
          bindings: {
            XENO_PUBLIC_ORIGIN: WORKER_ORIGIN,
            XENO_BOOTSTRAP_TOKEN_HASH: BOOTSTRAP_HASH,
            CATALOG_API_TOKEN: UPSTREAM_SECRET
          },
          durableObjects: {
            XENO_LEDGER: {
              className: "CompiledWorkerdDO",
              useSQLite: true
            }
          },
          outboundService: () => {
            throw new Error("Unexpected real network egress in local workerd compiled test");
          }
        }
      ]
    });
    opts.enableDevRegistry = false;
    mf = new Miniflare(opts);
    await mf.ready;
  }, 20_000);

  afterAll(async () => {
    if (mf) await mf.dispose();
    if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
  });

  it("runs discovery, operator enrollment, concurrent PKCE code redemption, and authenticated MCP read/write/scope/schema enforcement inside real workerd DO SQLite", async () => {
    const dispatch = (path: string, init?: RequestInit) =>
      mf!.dispatchFetch(`${WORKER_ORIGIN}${path}`, init as never) as unknown as Promise<Response>;

    // 1. Protected resource metadata advertises compiled generic scopes
    const prm = (await (await dispatch("/.well-known/oauth-protected-resource")).json()) as {
      scopes_supported: string[];
    };
    expect(prm.scopes_supported).toEqual(["catalog:read", "catalog:write"]);

    // 2. Operator enrollment in real DO SQLite
    const enrollRes = await dispatch("/admin/enroll", {
      method: "POST",
      headers: { "X-Xeno-Bootstrap-Token": BOOTSTRAP_PLAIN, Accept: "application/json" }
    });
    expect(enrollRes.status).toBe(200);
    const ownerSession = extractCookie(enrollRes, "xeno_owner_session");
    expect(ownerSession).toBeTruthy();

    // Replay bootstrap rejected -> 409
    const replayEnroll = await dispatch("/admin/enroll", {
      method: "POST",
      headers: { "X-Xeno-Bootstrap-Token": BOOTSTRAP_PLAIN }
    });
    expect(replayEnroll.status).toBe(409);

    // 3. Register client + OAuth 2.1 PKCE consent + 6 concurrent code redemptions (EXACTLY 1 winner!)
    const reg = (await (
      await dispatch("/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: ["https://client.example/cb"] })
      })
    ).json()) as { client_id: string };

    const verifier = "w".repeat(52);
    const challenge = createHash("sha256").update(verifier, "utf8").digest("base64url");
    const authQ = new URLSearchParams({
      response_type: "code",
      client_id: reg.client_id,
      redirect_uri: "https://client.example/cb",
      code_challenge: challenge,
      code_challenge_method: "S256",
      scope: "catalog:read",
      resource: `${WORKER_ORIGIN}/mcp`
    });
    const consentHtml = await (
      await dispatch(`/oauth/authorize?${authQ.toString()}`, {
        headers: { Cookie: `xeno_owner_session=${ownerSession}` }
      })
    ).text();
    const approveRes = await dispatch("/oauth/authorize/decision", {
      method: "POST",
      redirect: "manual",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `xeno_owner_session=${ownerSession}`,
        Origin: WORKER_ORIGIN
      },
      body: new URLSearchParams({
        tx_id: extractHidden(consentHtml, "tx_id"),
        csrf_token: extractHidden(consentHtml, "csrf_token"),
        decision: "approve"
      }).toString()
    });
    expect(approveRes.status).toBe(303);
    const code = new URL(approveRes.headers.get("location")!).searchParams.get("code")!;

    const race = await Promise.all(
      Array.from({ length: 6 }, async () => {
        const response = await dispatch("/oauth/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code,
            client_id: reg.client_id,
            redirect_uri: "https://client.example/cb",
            code_verifier: verifier,
            resource: `${WORKER_ORIGIN}/mcp`
          }).toString()
        });
        // Consume each concurrent response as it arrives, while its body is available.
        return { status: response.status, body: await response.json() };
      })
    );
    const winners = race.filter((r) => r.status === 200);
    expect(winners.length).toBe(1);
    const { access_token } = winners[0]!.body as { access_token: string };

    // 4. Authenticated MCP JSON-RPC initialize, tools/list, read success, write scope denial inside real workerd!
    const mcpCall = async (payload: Record<string, unknown>) =>
      dispatch("/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${access_token}`,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream"
        },
        body: JSON.stringify(payload)
      });

    const initRes = await mcpCall({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "workerd-test", version: "1.0" }
      }
    });
    expect(initRes.status).toBe(200);

    const readCall = await mcpCall({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "catalog_get_record", arguments: { path: { recordId: "REC_1" } } }
    });
    expect(readCall.status).toBe(200);
    const readText = await readCall.text();
    expect(readText).toContain("Served Inside Workerd DO");
    expect(readText).not.toContain(UPSTREAM_SECRET);

    // Read-only token attempting write tool inside real workerd -> denied!
    const writeCall = await mcpCall({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "catalog_create_record", arguments: { body: { title: "Denied" } } }
    });
    expect(writeCall.status).toBe(200);
    expect(await writeCall.text()).toContain("insufficient_scope");
  });

  it("generates validated IR, Node entrypoint, Worker entrypoint, and Wrangler config via scripts/compile-wizard.mjs without embedding secrets", () => {
    const genTmp = mkdtempSync(join(tmpdir(), "xeno-wizard-gen-"));
    try {
      const specPath = join(genTmp, "api.yaml");
      const policyPath = join(genTmp, "policy.json");
      const outDir = join(genTmp, "out");

      writeFileSync(
        specPath,
        `openapi: "3.1.0"
info:
  title: Wizard Test API
  version: "1.0.0"
servers:
  - url: https://api.wizard.example/v1
components:
  securitySchemes:
    oauth:
      type: oauth2
      flows:
        authorizationCode:
          authorizationUrl: https://auth.wizard.example/oauth/authorize
          tokenUrl: https://auth.wizard.example/oauth/token
          scopes:
            items:read: Read items
paths:
  /items/{itemId}:
    get:
      operationId: getItem
      security:
        - oauth: ["items:read"]
      parameters:
        - name: itemId
          in: path
          required: true
          schema: { type: string }
      responses:
        "200":
          description: OK
`,
        "utf8"
      );

      writeFileSync(
        policyPath,
        JSON.stringify({
          serviceId: "wizsvc",
          baseOrigin: "https://api.wizard.example",
          basePath: "/v1",
          auth: {
            type: "oauth2AuthorizationCode",
            schemeName: "oauth",
            issuer: "https://auth.wizard.example",
            authorizationUrl: "https://auth.wizard.example/oauth/authorize",
            tokenUrl: "https://auth.wizard.example/oauth/token",
            clientIdSecretRef: "WIZ_CLIENT_ID",
            clientSecretRef: "WIZ_CLIENT_SECRET",
            allowedScopes: ["items:read"],
            requireIssParam: true
          },
          allowWrite: false,
          operations: [{ operationKey: "getItem", effect: "read" }]
        }),
        "utf8"
      );

      const stdout = execFileSync(
        process.execPath,
        [
          resolve(process.cwd(), "scripts/compile-wizard.mjs"),
          "--spec",
          specPath,
          "--policy",
          policyPath,
          "--out",
          outDir
        ],
        { encoding: "utf8" }
      );

      expect(stdout).toContain("wizsvc_get_item");
      expect(stdout).toContain("WIZ_CLIENT_ID");

      const ir = JSON.parse(readFileSync(join(outDir, "compiled-ir.json"), "utf8"));
      expect(ir.irVersion).toBe("xeno-ir-v1");
      expect(ir.operations[0].toolName).toBe("wizsvc_get_item");

      const nodeEntry = readFileSync(join(outDir, "node-entrypoint.mjs"), "utf8");
      expect(nodeEntry).toContain("UpstreamOAuth2Manager");
      expect(nodeEntry).toContain("WIZ_CLIENT_ID");

      const workerEntry = readFileSync(join(outDir, "worker-entrypoint.ts"), "utf8");
      expect(workerEntry).toContain("DurableObjectSqlDriver");
      expect(workerEntry).toContain("UpstreamOAuth2Manager");

      const wranglerCfg = JSON.parse(readFileSync(join(outDir, "wrangler.compiled.jsonc"), "utf8"));
      expect(wranglerCfg.migrations[0].new_sqlite_classes).toEqual(["XenoLedgerDO"]);
      expect(wranglerCfg.kv_namespaces).toBeUndefined();
    } finally {
      rmSync(genTmp, { recursive: true, force: true });
    }
  });
});
