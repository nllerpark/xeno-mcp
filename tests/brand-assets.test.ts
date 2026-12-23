import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
import { buildSync } from "esbuild";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { generateBrandAssets } from "../scripts/embed-brand-assets.mjs";

const files = [
  "public/favicon.svg",
  "public/apple-touch-icon.png",
  "public/favicon.ico",
  "src/server/brand-assets.generated.ts"
] as const;
const source = (body: string, viewBox = "0 0 64 32") =>
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="' + viewBox + '">' + body + '</svg>';
const rectangle = '<rect width="64" height="32" fill="#306aca"/>';
const alternate = '<?xml version="1.0" encoding="UTF-8"?>\n' + source(rectangle);

function pngDimensions(bytes: Buffer): number[] {
  expect(bytes.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
  expect(bytes.toString("ascii", 12, 16)).toBe("IHDR");
  return [bytes.readUInt32BE(16), bytes.readUInt32BE(20)];
}

function loadFixtureBranding(root: string): typeof import("../src/server/branding.js") {
  const { outputFiles } = buildSync({
    stdin: {
      contents: readFileSync(new URL("../src/server/branding.ts", import.meta.url), "utf8"),
      loader: "ts", resolveDir: join(root, "src/server")
    },
    bundle: true, format: "cjs", write: false
  });
  const module = { exports: {} };
  runInNewContext(outputFiles[0]!.text, { module, URL });
  return module.exports as typeof import("../src/server/branding.js");
}

describe("server branding generator", () => {
  let root: string;
  const snapshot = () => files.map(path => readFileSync(join(root, path)));
  const writeSvg = (svg: string) => writeFileSync(join(root, "public/xeno.svg"), svg);

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "xeno-branding-"));
    mkdirSync(join(root, "public"));
    mkdirSync(join(root, "src/server"), { recursive: true });
    writeSvg(readFileSync(new URL("../public/xeno.svg", import.meta.url), "utf8"));
    generateBrandAssets(root);
  });

  afterEach(() => rmSync(root, { recursive: true, force: true }));

  it("regenerates every format and the embedded MCP PNG from a different source", () => {
    const original = snapshot();
    const httpsResource = "https://mcp.example.test/mcp";
    const previousIcons = loadFixtureBranding(root).mcpBrandIcons(httpsResource);
    writeSvg(alternate);
    generateBrandAssets(root);
    const updated = snapshot();
    for (const [index, bytes] of updated.entries()) expect(bytes).not.toEqual(original[index]);
    const [svg, png, ico] = updated;
    expect(svg!.toString()).toBe(alternate);
    expect(pngDimensions(png!)).toEqual([180, 180]);
    const branding = loadFixtureBranding(root);
    const loopback = branding.mcpBrandIcons("http://127.0.0.1:8787/mcp");
    expect(loopback[0]!.src).toBe("data:image/png;base64," + png!.toString("base64"));
    const updatedIcons = branding.mcpBrandIcons(httpsResource);
    expect(updatedIcons[0]!.src).not.toBe(previousIcons[0]!.src);
    expect(updatedIcons[1]!.src).not.toBe(previousIcons[1]!.src);

    expect(ico!.readUInt16LE(2)).toBe(1);
    expect(ico!.readUInt16LE(4)).toBe(3);
    let offset = 6 + 3 * 16;
    for (const [index, size] of [16, 32, 48].entries()) {
      const entry = 6 + index * 16;
      expect([ico![entry], ico![entry + 1]]).toEqual([size, size]);
      expect(ico!.readUInt32LE(entry + 12)).toBe(offset);
      const end = offset + ico!.readUInt32LE(entry + 8);
      expect(pngDimensions(ico!.subarray(offset, end))).toEqual([size, size]);
      offset = end;
    }
    expect(offset).toBe(ico!.length);
    for (const path of files) rmSync(join(root, path));
    generateBrandAssets(root);
    expect(snapshot()).toEqual(updated);
    expect(() => generateBrandAssets(root, true)).not.toThrow();
  });

  it("detects stale output without writing and regenerates it on request", () => {
    const path = join(root, "public/apple-touch-icon.png");
    const original = readFileSync(path);
    writeFileSync(path, "stale");
    expect(() => generateBrandAssets(root, true)).toThrow(/drift[\s\S]*apple-touch-icon\.png/);
    expect(readFileSync(path, "utf8")).toBe("stale");
    generateBrandAssets(root);
    expect(readFileSync(path)).toEqual(original);
  });

  it.each([
    ["malformed XML", source("<g>")],
    ["DOCTYPE", '<!DOCTYPE svg SYSTEM "file:///tmp/icon.dtd">' + alternate],
    ["stylesheet instruction", '<?xml-stylesheet href="https://example.test/icon.css"?>' + source(rectangle)],
    ["script", source(rectangle + "<script/>")],
    ["event attribute", source('<rect width="64" height="32" onload="test()"/>')],
    ["CSS", source(rectangle + '<style>@import "https://example.test/icon.css";</style>')],
    ["external image", source(rectangle + '<image href="https://example.test/icon.png"/>')],
    ["local file", source(rectangle + '<image href="./icon.png"/>')],
    ["external paint", source('<rect width="64" height="32" fill="&#117;rl(https://example.test/a.svg#g)"/>')],
    ["missing paint reference", source('<rect width="64" height="32" fill="url(#unknown)"/>')],
    ["oversized dimensions", source(rectangle, "0 0 8192 32")],
    ["oversized file", source(rectangle + "<!--" + "x".repeat(64 * 1024) + "-->")]
  ])("rejects %s and preserves every prior output", (_name, invalid) => {
    const original = snapshot();
    writeSvg(invalid);
    expect(() => generateBrandAssets(root)).toThrow();
    expect(snapshot()).toEqual(original);
  });
});
