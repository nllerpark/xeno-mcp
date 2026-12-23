/**
 * Phase 10 — Mechanized HTTP/URL/Form Parsing, Swagger 2.0 Traversal, CLI Template Guard,
 * DNS Private/Metadata IP Blocking & Monotonic Storage Rollback Detection.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  checkMonotonicRevocationGenProved,
  compileOpenApiToIR,
  CompilerError,
  isPrivateOrLinkLocalIpProved,
  isSafeHttpTargetUrlProved,
  NodeSqliteDriver,
  parseFormUrlEncodedProved,
  PinnedEgressTransport,
  SqlAtomicStateStore,
  traverseSwagger2TreeProved,
  validateCliEntrypointTemplateProved,
  WebCryptoProvider,
  XenoError
} from "../src/index.js";

const ROOT = resolve(process.cwd());

describe("Phase 10 — Mechanized Runtime Parsers, DNS Defense & Storage Rollback Guard", () => {
  it("matches fresh Lean 4 output byte-for-byte for proved-phase10-runtime.ts and proved-phase10-ext.ts", () => {
    const scratch = mkdtempSync(join(tmpdir(), "xeno-p10-emit-"));
    try {
      for (const [lean, target] of [
        ["VerifiedPhase10Runtime.lean", "proved-phase10-runtime.ts"],
        ["VerifiedPhase10Extensions.lean", "proved-phase10-ext.ts"]
      ] as const) {
        const out = join(scratch, target);
        execFileSync("lean", ["--run", join(ROOT, "formal", lean), out], {
          cwd: ROOT,
          stdio: ["ignore", "pipe", "inherit"]
        });
        expect(readFileSync(join(ROOT, "src", "verified", target), "utf8")).toBe(
          readFileSync(out, "utf8")
        );
      }
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  });

  it("enforces bounded URL precheck, form parsing (blocking prototype pollution), Swagger 2.0 traversal, and CLI template checks", () => {
    // 1. HTTP URL precheck
    expect(isSafeHttpTargetUrlProved("https://graph.microsoft.com/v1.0/me/todo/lists")).toBe(true);
    expect(isSafeHttpTargetUrlProved("http://127.0.0.1:8787/mcp")).toBe(true);
    expect(isSafeHttpTargetUrlProved("http://evil.example/mcp")).toBe(false);
    expect(isSafeHttpTargetUrlProved("https://user:pass@api.example/v1")).toBe(false);
    expect(isSafeHttpTargetUrlProved("https://api.example/v1#frag")).toBe(false);

    // 2. Bounded form parser (blocks __proto__, controls, excess pairs, malformed %)
    const parsed = parseFormUrlEncodedProved("grant_type=authorization_code&code=abc+123");
    expect(parsed).toEqual({
      ok: true,
      pairs: { grant_type: "authorization_code", code: "abc 123" }
    });
    expect(parseFormUrlEncodedProved("__proto__=polluted")).toEqual({
      ok: false,
      reason: "forbidden_form_key"
    });
    expect(parseFormUrlEncodedProved("a=1\r\nb=2")).toEqual({
      ok: false,
      reason: "form_control_char"
    });
    expect(parseFormUrlEncodedProved("k=1&".repeat(70))).toEqual({
      ok: false,
      reason: "too_many_form_pairs"
    });

    // 3. Swagger 2.0 tree traversal rejects formData, file, and remote $ref inside compileOpenApiToIR
    expect(traverseSwagger2TreeProved({ paths: { "/u": { post: { parameters: [{ in: "formData" }] } } } })).toEqual({
      ok: false,
      reason: "swagger2_unsupported_formdata"
    });
    expect(() =>
      compileOpenApiToIR(
        {
          swagger: "2.0",
          info: { title: "BadSw2", version: "1.0" },
          host: "api.example.com",
          schemes: ["https"],
          paths: {
            "/v1/upload": {
              post: {
                operationId: "upload",
                parameters: [{ name: "f", in: "formData", type: "file" }],
                responses: { "200": { description: "ok" } }
              }
            }
          }
        },
        {
          serviceId: "badsw",
          baseOrigin: "https://api.example.com",
          allowWrite: true,
          auth: { type: "none" },
          operations: [{ operationKey: "upload", effect: "write", explicitWriteApproval: true }]
        }
      )
    ).toThrow(CompilerError);

    // 4. CLI entrypoint template validator blocks eval(), new Function(), and kv_namespaces
    expect(
      validateCliEntrypointTemplateProved(
        "import { CompiledApiServiceAdapter, createCompiledEgressTransport } from 'xeno';"
      )
    ).toEqual({ accept: true, reason: "ok" });
    expect(
      validateCliEntrypointTemplateProved(
        "import { CompiledApiServiceAdapter, createCompiledEgressTransport } from 'xeno'; eval('1');"
      )
    ).toEqual({ accept: false, reason: "dynamic_eval_forbidden" });
    expect(
      validateCliEntrypointTemplateProved(
        "import { CompiledApiServiceAdapter, createCompiledEgressTransport } from 'xeno'; const kv_namespaces = [];"
      )
    ).toEqual({ accept: false, reason: "kv_binding_forbidden" });
  });

  it("blocks private, loopback, link-local, metadata, and IPv4-mapped IPv6 DNS responses in PinnedEgressTransport", async () => {
    for (const badIp of [
      "169.254.169.254",
      "127.0.0.1",
      "10.0.0.5",
      "172.16.10.1",
      "192.168.1.20",
      "100.64.0.1",
      "0.0.0.0",
      "::1",
      "fe80::1",
      "fc00::1",
      "::ffff:169.254.169.254",
      "::ffff:7f00:1"
    ]) {
      expect(isPrivateOrLinkLocalIpProved(badIp)).toBe(true);
    }
    expect(isPrivateOrLinkLocalIpProved("104.18.32.7")).toBe(false);

    let fetchCalls = 0;
    const mockFetch: typeof fetch = async () => {
      fetchCalls++;
      return new Response('{"ok":true}', { status: 200 });
    };

    // DNS rebinding to cloud metadata IP 169.254.169.254 is blocked BEFORE fetch!
    const blockedTransport = new PinnedEgressTransport({
      rules: [{ origin: "https://api.example.com", pathPrefixes: ["/v1"] }],
      fetchImpl: mockFetch,
      dnsLookup: async () => ["169.254.169.254"]
    });
    await expect(
      blockedTransport.send({ url: "https://api.example.com/v1/items", method: "GET" })
    ).rejects.toThrow(/private\/link-local/i);
    expect(fetchCalls).toBe(0);

    // IPv4-mapped IPv6 loopback is blocked BEFORE fetch!
    const mappedTransport = new PinnedEgressTransport({
      rules: [{ origin: "https://api.example.com", pathPrefixes: ["/v1"] }],
      fetchImpl: mockFetch,
      dnsLookup: async () => ["::ffff:127.0.0.1"]
    });
    await expect(
      mappedTransport.send({ url: "https://api.example.com/v1/items", method: "GET" })
    ).rejects.toThrow(XenoError);
    expect(fetchCalls).toBe(0);

    // Public IP passes cleanly
    const publicTransport = new PinnedEgressTransport({
      rules: [{ origin: "https://api.example.com", pathPrefixes: ["/v1"] }],
      fetchImpl: mockFetch,
      dnsLookup: async () => ["104.18.32.7"]
    });
    const okRes = await publicTransport.send({ url: "https://api.example.com/v1/items", method: "GET" });
    expect(okRes.status).toBe(200);
    expect(fetchCalls).toBe(1);
  });

  it("detects live in-isolate revocation_generation storage rollback fail-closed in SqlAtomicStateStore", async () => {
    expect(checkMonotonicRevocationGenProved(2, 2)).toBe(true);
    expect(checkMonotonicRevocationGenProved(2, 3)).toBe(true);
    expect(checkMonotonicRevocationGenProved(2, 1)).toBe(false);

    const tmp = mkdtempSync(join(tmpdir(), "xeno-p10-rollback-"));
    try {
      const driver = new NodeSqliteDriver(join(tmp, "rb.sqlite"));
      const store = new SqlAtomicStateStore(driver);
      const crypto = new WebCryptoProvider();
      const now = 1_770_300_000_000;

      await store.bindOperatorOwner({
        service: "ms-todo",
        accountId: "op1",
        displayName: "Op",
        resourceScopeId: "ms-todo:default",
        sessionIdHash: await crypto.sha256Hex("s1"),
        nowMs: now,
        sessionExpiresAtMs: now + 3_600_000
      });
      const gen2 = await store.revokeAllForOwner(now + 100);
      expect(gen2).toBe(2);

      // Simulate storage rollback reverting owner_binding.revocation_generation from 2 -> 1
      driver.run("UPDATE owner_binding SET revocation_generation = 1 WHERE singleton = 1");

      await expect(store.getOwner()).rejects.toThrow(/rollback/i);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
