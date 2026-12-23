import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { describe, expect, it, vi } from "vitest";
import { startNodeXenoHost } from "../src/hosts/node/server.js";
import { startLocalZeroCliInstallerServer } from "../src/installer/local-installer-server.js";
import { mcpBrandIcons } from "../src/server/branding.js";
import { brandIconRevision } from "../src/server/brand-assets.generated.js";

const icons = [
  ["favicon.svg", "image/svg+xml"],
  ["favicon.ico", "image/vnd.microsoft.icon"],
  ["apple-touch-icon.png", "image/png"]
] as const;
const readPublic = (name: string) => readFile(new URL(`../public/${name}`, import.meta.url));

describe("XENO server default icons", () => {
  it("keeps the static markup and deployed SVG consistent with the source mark", async () => {
    const svg = await readPublic("xeno.svg");
    expect(await readPublic("favicon.svg")).toEqual(svg);
    for (const page of ["index.html", "compiler.html"]) {
      const html = (await readPublic(page)).toString();
      for (const [name] of icons) expect(html).toContain(`href="./${name}"`);
    }
  });

  it("advertises revisioned HTTPS icons on the MCP resource origin", () => {
    expect(brandIconRevision).toMatch(/^[0-9a-f]{20}$/);
    expect(mcpBrandIcons("https://mcp.example.test/mcp/c/conn_0123456789abcdef")).toEqual([
      { src: `https://mcp.example.test/apple-touch-icon.png?v=${brandIconRevision}`, mimeType: "image/png", sizes: ["180x180"] },
      { src: `https://mcp.example.test/favicon.svg?v=${brandIconRevision}`, mimeType: "image/svg+xml", sizes: ["any"] }
    ]);
  });

  it("uses the bundled PNG for HTTP loopback MCP clients", async () => {
    const [png] = mcpBrandIcons("http://127.0.0.1:8787/mcp");
    expect(png).toMatchObject({ mimeType: "image/png", sizes: ["180x180"] });
    expect(png!.src).toBe(`data:image/png;base64,${(await readPublic("apple-touch-icon.png")).toString("base64")}`);
  });

  it("serves the same public icon bytes over Node HTTP on both canonical hosts", async () => {
    const adminHost = "127.0.0.1:8787";
    const mcpHost = "localhost:8787";
    const xeno = await startNodeXenoHost({
      publicOrigin: `http://${adminHost}`,
      mcpOrigin: `http://${mcpHost}`,
      port: 0, dbPath: ":memory:", ownerAuthMode: "independent",
      secrets: { get: async () => undefined }
    });
    // Use raw HTTP so each virtual host reaches the real Node Host-header gate.
    const request = (host: string, path: string, method = "GET", headers = {}, body?: string) => new Promise<Response>((resolve, reject) => {
      const req = httpRequest(`${xeno.listenUrl}${path}`, { method, headers: { Host: host, ...headers } }, async (res) => {
        try {
          const chunks: Buffer[] = [];
          for await (const chunk of res) chunks.push(chunk);
          const headers = new Headers();
          for (let i = 0; i < res.rawHeaders.length; i += 2) {
            headers.append(res.rawHeaders[i]!, res.rawHeaders[i + 1]!);
          }
          resolve(new Response(Buffer.concat(chunks), { status: res.statusCode, headers }));
        } catch (error) {
          reject(error);
        }
      });
      req.once("error", reject);
      req.end(body);
    });
    try {
      for (const host of [adminHost, mcpHost]) {
        for (const [name, type] of icons) {
        const get = await request(host, `/${name}?v=${brandIconRevision}`);
          expect(get.status).toBe(200);
          expect(get.headers.get("content-type")).toBe(type);
        expect(get.headers.get("cache-control")).toBe("public, no-cache");
          expect(get.headers.get("x-content-type-options")).toBe("nosniff");
          expect(get.headers.get("content-security-policy")).toContain("default-src 'none'");
          expect(get.headers.has("set-cookie")).toBe(false);
          expect(get.headers.has("access-control-allow-origin")).toBe(false);
          expect(Buffer.from(await get.arrayBuffer())).toEqual(await readPublic(name));
          const head = await request(host, `/${name}`, "HEAD");
          expect(head.status).toBe(200);
          expect(head.headers.get("content-type")).toBe(type);
          expect(await head.text()).toBe("");
        }
      }
      const admin = await request(adminHost, "/admin/enroll");
      expect(admin.status).toBe(200);
      expect(admin.headers.get("content-security-policy")).toContain("img-src 'self'");
      const html = await admin.text();
      for (const [name] of icons) expect(html).toContain(`href="/${name}"`);
      expect((await request(mcpHost, "/admin/enroll")).status).toBe(421);
      expect((await request(adminHost, "/mcp", "POST")).status).toBe(421);
      expect((await request(mcpHost, "/mcp", "POST")).status).toBe(401);
      expect((await request("unconfigured.test", "/favicon.svg")).status).toBe(403);
      const post = await request(mcpHost, "/favicon.svg", "POST");
      expect(post.status).toBe(405);
      expect(post.headers.get("allow")).toBe("GET, HEAD");
      expect((await request(adminHost, "/admin/favicon.svg")).status).toBe(404);

      const bearer = "xeno_at_NODE_BRANDING_TEST_ONLY";
      const tokenHash = createHash("sha256").update(bearer).digest("hex");
      const resource = `http://${mcpHost}/mcp`;
      const owner = {
        principal: "zotero:user:42", service: "zotero", zoteroUserId: "42",
        zoteroUsername: "test-owner", libraryId: "users/42", encryptedApiKey: "test-ciphertext",
        revocationGeneration: 1, enrolledAtMs: 0, updatedAtMs: 0
      };
      vi.spyOn(xeno.store, "getOwner").mockResolvedValue(owner);
      vi.spyOn(xeno.store, "authenticateAccessToken").mockImplementation(async (hash, target) => {
        if (hash !== tokenHash || target !== resource) return null;
        return {
          tokenHash, resource, familyId: "branding-test-family", clientId: "branding-test-client",
          ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId, libraryId: owner.libraryId,
          scopes: ["zotero:read"], revocationGeneration: 1, expiresAtMs: Date.now() + 60_000
        };
      });
      const initialized = await request(mcpHost, "/mcp", "POST", {
        Authorization: `Bearer ${bearer}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25"
      }, JSON.stringify({
        jsonrpc: "2.0", id: 1, method: "initialize",
        params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "branding-test", version: "1" } }
      }));
      expect(initialized.status).toBe(200);
      const png = await readPublic("apple-touch-icon.png");
      expect(await initialized.json()).toMatchObject({
        result: { serverInfo: {
          name: "xeno-mcp", icons: [{ src: `data:image/png;base64,${png.toString("base64")}`, mimeType: "image/png", sizes: ["180x180"] }]
        } }
      });
    } finally {
      await xeno.close();
    }
  });

  it("serves the linked icons and accessible recovery errors over the local installer's loopback HTTP host", async () => {
    const installer = await startLocalZeroCliInstallerServer();
    try {
      const html = await (await fetch(installer.listenUrl)).text();
      for (const [name, type] of icons) {
        expect(html).toContain(`href="/${name}"`);
        const icon = await fetch(`${installer.listenUrl}/${name}`);
        expect(icon.status).toBe(200);
        expect(icon.headers.get("content-type")).toBe(type);
        expect(Buffer.from(await icon.arrayBuffer())).toEqual(await readPublic(name));
      }

      const recoveryError = await fetch(`${installer.listenUrl}/prepare-recovery`, {
        method: "POST",
        body: new URLSearchParams({ worker_origin: "" })
      });
      expect(recoveryError.status).toBe(400);
      const errorHtml = await recoveryError.text();
      expect(errorHtml).toContain('<p class="err" role="alert">Error: publicOrigin must be a non-empty origin string</p>');
      expect(errorHtml).toMatch(/name="confirm_target"[^>]*\/><span>[^<]+<code>XENO_INSTALL_HANDOFF_HASH<\/code>[^<]+<\/span><\/label>/);
    } finally {
      await installer.close();
    }
  });
});
