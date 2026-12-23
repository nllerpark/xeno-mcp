import type { ControlPlaneStore, ServiceConnectionRecord } from "./control-plane-store.js";
import { XenoError } from "./types.js";
import { CONNECTION_ICON_SIZE } from "../verified/proved-connection-icons.js";

export { CONNECTION_ICON_SIZE };
const PIXEL_BYTES = CONNECTION_ICON_SIZE ** 2 * 4;
export const MAX_ICON_JSON_BYTES = 4 * Math.ceil(PIXEL_BYTES / 3) + 1024;

export interface IconAuthority {
  ownerPrincipal: string;
  expectedOwnerGeneration: number;
  expectedOwnerSessionHash: string;
  connectionId: string;
  connectionGeneration: number;
  status: ServiceConnectionRecord["status"];
  now: () => number;
}

export interface IconMetadata {
  revision: number;
  hasIcon: boolean;
}

export interface ConnectionIconStore extends ControlPlaneStore {
  listConnectionIcons(owner: string): Promise<ReadonlyMap<string, IconMetadata>>;
  readConnectionIcon(authority: IconAuthority): { revision: number; png: string | null };
  writeConnectionIcon(authority: IconAuthority, revision: number, rgba: Uint8Array | null): IconMetadata;
}

export function supportsConnectionIcons(store: ControlPlaneStore): store is ConnectionIconStore {
  const candidate: Partial<ConnectionIconStore> = store;
  return typeof candidate.listConnectionIcons === "function" && typeof candidate.readConnectionIcon === "function" &&
    typeof candidate.writeConnectionIcon === "function";
}

export function parseIconChange(body: Record<string, unknown>) {
  const { revision, action, width, height, pixels } = body;
  if (typeof revision !== "number" || !Number.isSafeInteger(revision) || revision < 0 || revision >= Number.MAX_SAFE_INTEGER) {
    throw new XenoError("invalid_icon_revision", "Reload the icon settings and try again.", 400);
  }
  const fields = Object.keys(body).length;
  if (action === "delete" && fields === 2) return { revision, rgba: null };
  if (action !== "replace" || fields !== 5 || width !== CONNECTION_ICON_SIZE || height !== CONNECTION_ICON_SIZE ||
      typeof pixels !== "string" || pixels.length !== PIXEL_BYTES / 3 * 4 || /[^A-Za-z0-9+/]/.test(pixels)) {
    throw new XenoError("invalid_icon_pixels", "Choose a PNG, JPEG or WebP image and preview it before saving.", 400);
  }
  return { revision, rgba: Uint8Array.from(atob(pixels), (byte) => byte.charCodeAt(0)) };
}

function pngChunk(name: string, data: Uint8Array): Uint8Array {
  const chunk = new Uint8Array(data.length + 12);
  const view = new DataView(chunk.buffer);
  view.setUint32(0, data.length);
  chunk.set(new TextEncoder().encode(name), 4);
  chunk.set(data, 8);
  let crc = 0xffffffff;
  for (const byte of chunk.subarray(4, -4)) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  view.setUint32(chunk.length - 4, ~crc);
  return chunk;
}

/** Encode a fixed RGBA raster as PNG using one uncompressed DEFLATE block. */
export function encodeConnectionIcon(rgba: Uint8Array): string {
  if (rgba.byteLength !== PIXEL_BYTES) throw new Error("Invalid icon raster");
  const header = new Uint8Array(13);
  const headerView = new DataView(header.buffer);
  headerView.setUint32(0, CONNECTION_ICON_SIZE);
  headerView.setUint32(4, CONNECTION_ICON_SIZE);
  header.set([8, 6], 8);

  const rowBytes = CONNECTION_ICON_SIZE * 4;
  const scanlineBytes = (rowBytes + 1) * CONNECTION_ICON_SIZE;
  const zlib = new Uint8Array(7 + scanlineBytes + 4);
  const zlibView = new DataView(zlib.buffer);
  zlib.set([0x78, 0x01, 0x01]);
  zlibView.setUint16(3, scanlineBytes, true);
  zlibView.setUint16(5, ~scanlineBytes, true);
  for (let row = 0; row < CONNECTION_ICON_SIZE; row++) {
    zlib.set(rgba.subarray(row * rowBytes, (row + 1) * rowBytes), 8 + row * (rowBytes + 1));
  }
  let a = 1;
  let b = 0;
  for (const byte of zlib.subarray(7, -4)) {
    a = (a + byte) % 65521;
    b = (b + a) % 65521;
  }
  zlibView.setUint32(zlib.length - 4, (b << 16) | a);
  const chunks = [[137, 80, 78, 71, 13, 10, 26, 10], pngChunk("IHDR", header), pngChunk("IDAT", zlib), pngChunk("IEND", new Uint8Array())];
  return btoa(chunks.map((chunk) => Array.from(chunk, (byte) => String.fromCharCode(byte)).join("")).join(""));
}
