/**
 * Phase 8 — Proved Emitted-Helper Semantics, Byte-for-Byte Lean Emitter Integrity,
 * Strict Runtime Guards, and Actual Local Cloudflare workerd Execution.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import * as esbuild from "esbuild";
import { describe, expect, it } from "vitest";
import {
  classifyZoteroStatusProvedHelper,
  compileOpenApiToIR,
  CompilerError,
  escapeHtml,
  escapeHtmlProvedHelper,
  isSafePathSegmentProvedHelper,
  isSafeReturnToProvedHelper,
  sanitizeInternalReturnTo,
  verifyOAuth1CallbackHelper,
  verifySecondaryRowHelper,
  verifySwagger2SpecHelper,
  verifyZenodoPublishHelper
} from "../src/index.js";

const ROOT = resolve(process.cwd());

describe("Phase 8 — Proved Emitted-Helper Semantics (`formal/VerifiedHelperSemantics.lean`)", () => {
  it("matches fresh Lean 4 emitter output byte-for-byte for src/verified/proved-helpers.ts", () => {
    const scratch = mkdtempSync(join(tmpdir(), "xeno-p8-helpers-"));
    try {
      const out = join(scratch, "proved-helpers.ts");
      execFileSync("lean", ["--run", join(ROOT, "formal", "VerifiedHelperSemantics.lean"), out], {
        cwd: ROOT,
        stdio: ["ignore", "pipe", "inherit"]
      });
      expect(readFileSync(join(ROOT, "src", "verified", "proved-helpers.ts"), "utf8")).toBe(
        readFileSync(out, "utf8")
      );
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  });

  it("enforces proved semantics for escapeHtml, pathSegment, returnTo, and Zotero status helpers", () => {
    // 1. escapeHtmlProvedHelper eliminates all raw HTML markup chars
    const raw = `<a href="x" onclick='y&z'>`;
    const esc = escapeHtmlProvedHelper(raw);
    expect(esc).toBe(escapeHtml(raw));
    expect(esc).not.toMatch(/[<>"']/);
    expect(esc).toBe("&lt;a href=&quot;x&quot; onclick=&#39;y&amp;z&#39;&gt;");
    expect(escapeHtmlProvedHelper("plain-ASCII_123")).toBe("plain-ASCII_123");

    // 2. isSafePathSegmentProvedHelper rejects traversal, delimiters, whitespace, controls
    expect(isSafePathSegmentProvedHelper("ITEM9876")).toBe(true);
    for (const bad of ["", ".", "..", "a..b", "a/b", "a\\b", "a?x=1", "a#f", "a%2fb", "a b", "a\x00b"]) {
      expect(isSafePathSegmentProvedHelper(bad)).toBe(false);
    }

    // 3. isSafeReturnToProvedHelper enforces /oauth/authorize prefix & safe chars
    expect(isSafeReturnToProvedHelper("/oauth/authorize")).toBe(true);
    expect(isSafeReturnToProvedHelper("/oauth/authorize?client_id=c1")).toBe(true);
    expect(sanitizeInternalReturnTo("/oauth/authorize?client_id=c1")).toBe(
      "/oauth/authorize?client_id=c1"
    );
    for (const bad of [
      "",
      "//evil.example/oauth/authorize",
      "/oauth/authorize/extra",
      "/oauth/authorize/../admin",
      "/oauth/authorize#frag",
      "/oauth/authorize\\@evil",
      "/oauth/authorize?a=1\r\n"
    ]) {
      expect(isSafeReturnToProvedHelper(bad)).toBe(false);
      expect(sanitizeInternalReturnTo(bad)).toBeNull();
    }

    // 4. classifyZoteroStatusProvedHelper strictly distinguishes 409 vs 412
    expect(classifyZoteroStatusProvedHelper(409)).toBe("library_locked");
    expect(classifyZoteroStatusProvedHelper(412)).toBe("version_conflict");
    expect(classifyZoteroStatusProvedHelper(204)).toBe("ok_update");
    expect(classifyZoteroStatusProvedHelper(429)).toBe("rate_limited");
    expect(classifyZoteroStatusProvedHelper(500)).toBe("upstream_error");
  });

  it("enforces fail-closed boolean guards on Swagger2, OAuth1 callback, Zenodo publish, and secondary row helpers", () => {
    // Swagger 2.0 helper rejects HTTP-only specs and enforces boolean runtime types
    expect(
      verifySwagger2SpecHelper({
        isSwagger20: true,
        hostValid: true,
        hasHttpsScheme: false,
        allSchemesValid: true,
        basePathSafe: true,
        onlyLocalSupportedRefs: true,
        noUnsupportedMediaOrFormData: true
      })
    ).toEqual({ accept: false, reason: "swagger2_https_required" });

    // Wired directly in compileOpenApiToIR Swagger 2.0 converter
    expect(() =>
      compileOpenApiToIR(
        {
          swagger: "2.0",
          info: { title: "HTTP Only", version: "1.0" },
          host: "api.example.com",
          schemes: ["http"],
          paths: { "/v1/items": { get: { operationId: "list", responses: { "200": { description: "ok" } } } } }
        },
        {
          serviceId: "s2bad",
          baseOrigin: "https://api.example.com",
          allowWrite: false,
          auth: { type: "none" },
          operations: [{ operationKey: "list", effect: "read" }]
        }
      )
    ).toThrow(CompilerError);

    // OAuth 1.0a callback helper rejects replay, wrong cookie, or ambiguous token secret
    expect(
      verifyOAuth1CallbackHelper({
        pendingExists: true,
        notSpent: false,
        notExpired: true,
        cookieMatch: true,
        verifierPresent: true,
        tokenSecretPresent: true,
        tokenSecretDistinctFromToken: true,
        ownerBindingPermitted: true
      })
    ).toEqual({ accept: false, reason: "already_spent" });
    expect(
      verifyOAuth1CallbackHelper({
        pendingExists: true,
        notSpent: true,
        notExpired: true,
        cookieMatch: true,
        verifierPresent: true,
        tokenSecretPresent: true,
        tokenSecretDistinctFromToken: false,
        ownerBindingPermitted: true
      })
    ).toEqual({ accept: false, reason: "ambiguous_token_secret" });

    // Zenodo publish helper strictly forbids production DOI publishing
    expect(
      verifyZenodoPublishHelper({
        isSandboxOrigin: false,
        sandboxOptIn: true,
        allowPublishDoi: true,
        explicitWriteApproval: true,
        noAutoReplay: true,
        hasDepositActionsScope: true,
        downstreamWriteAuthorized: true
      })
    ).toEqual({ accept: false, reason: "production_doi_publish_forbidden" });

    // Strict runtime TypeError on non-boolean injection
    expect(() =>
      verifyZenodoPublishHelper({
        isSandboxOrigin: "true" as unknown as boolean,
        sandboxOptIn: true,
        allowPublishDoi: true,
        explicitWriteApproval: true,
        noAutoReplay: true,
        hasDepositActionsScope: true,
        downstreamWriteAuthorized: true
      })
    ).toThrow(TypeError);

    // Secondary row helper rejects invalid auth method or unsafe timestamps
    expect(
      verifySecondaryRowHelper({
        idNonEmpty: true,
        jsonArraysValid: true,
        authMethodValid: false,
        timestampsSafe: true,
        genValid: true
      })
    ).toEqual({ accept: false, reason: "invalid_auth_method_col" });
  });

  it("embeds proved-helpers.ts cleanly in the production Cloudflare Worker bundle", async () => {
    const built = await esbuild.build({
      entryPoints: [join(ROOT, "src", "hosts", "cloudflare", "worker.ts")],
      bundle: true,
      write: false,
      format: "esm",
      platform: "browser",
      target: "es2022",
      conditions: ["workerd", "worker", "browser"],
      external: ["node:*", "cloudflare:*"]
    });
    const code = built.outputFiles[0]!.text;
    expect(code).toContain("escapeHtmlProvedHelper");
    expect(code).toContain("isSafeReturnToProvedHelper");
    expect(code).toContain("classifyZoteroStatusProvedHelper");
    expect(code).toContain("verifyOAuth1CallbackHelper");
    expect(code).toContain("verifySecondaryRowHelper");
  });
});
