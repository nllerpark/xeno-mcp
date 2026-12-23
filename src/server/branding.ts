import type { Icon } from "@modelcontextprotocol/sdk/types.js";
import { appleTouchIconBase64, brandIconRevision, faviconIcoBase64, faviconSvgBase64 } from "./brand-assets.generated.js";

const SVG_PATH = "/favicon.svg";
const ICO_PATH = "/favicon.ico";
const PNG_PATH = "/apple-touch-icon.png";

export const BRAND_ICON_LINKS = `<link rel="icon" href="${ICO_PATH}" sizes="16x16 32x32 48x48" />
<link rel="icon" href="${SVG_PATH}" type="image/svg+xml" sizes="any" />
<link rel="apple-touch-icon" href="${PNG_PATH}" sizes="180x180" />`;

const assets = new Map([
  [SVG_PATH, { mimeType: "image/svg+xml", base64: faviconSvgBase64 }],
  [ICO_PATH, { mimeType: "image/vnd.microsoft.icon", base64: faviconIcoBase64 }],
  [PNG_PATH, { mimeType: "image/png", base64: appleTouchIconBase64 }]
]);

export function isBrandIconPath(path: string): boolean {
  return assets.has(path);
}

export function brandIconResponse(path: string, method: string): Response | null {
  const asset = assets.get(path);
  if (!asset) return null;
  if (method !== "GET" && method !== "HEAD") {
    return new Response(null, { status: 405, headers: { Allow: "GET, HEAD", "Cache-Control": "no-store" } });
  }
  const body = method === "HEAD" ? null : Uint8Array.from(atob(asset.base64), (byte) => byte.charCodeAt(0));
  return new Response(body, {
    headers: {
      "Content-Type": asset.mimeType,
      "Cache-Control": "public, no-cache",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer"
    }
  });
}

export function mcpBrandIcons(canonicalResource: string): Icon[] {
  const { origin, protocol } = new URL(canonicalResource);
  const https = protocol === "https:";
  const revision = `?v=${brandIconRevision}`;
  const png: Icon = {
    src: https ? `${origin}${PNG_PATH}${revision}` : `data:image/png;base64,${appleTouchIconBase64}`,
    mimeType: "image/png",
    sizes: ["180x180"]
  };
  // MCP icon clients can require HTTPS. Use inline PNG for the HTTP loopback host.
  return https
    ? [png, { src: `${origin}${SVG_PATH}${revision}`, mimeType: "image/svg+xml", sizes: ["any"] }]
    : [png];
}
