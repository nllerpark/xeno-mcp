/**
 * XENO / XENOMORPH — Genuine Bounded Multi-Call Staged Upload Session Helpers & Web ReadableStream Builders.
 * Portable across Node.js and Cloudflare Workers (`workerd`) with zero `node:*` imports.
 *
 * Explicit honesty note:
 *   - Local MCP staging is multi-call (`start` -> `chunk` x N -> `finalize` | `abort`).
 *   - Remote provider transmission on `finalize` is a SINGLE atomic streaming request
 *     (Zenodo Sandbox `PUT /api/files/{bucketId}/{filename}` or OneNote `POST .../pages`),
 *     with `unknown_outcome` on timeout and ZERO automatic replay. Remote HTTP range
 *     resumability is NOT claimed.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { XenoError } from "./types.js";
import { bindProvedSql, type ProvedSqlParamValue, type ProvedSqlSpec } from "../verified/proved-sql.js";
import { escapeHtmlProvedHelper } from "../verified/proved-helpers.js";
import { isSafeUploadFilenameProved } from "../verified/proved-bounded-ext.js";
import { ALLOWED_ONENOTE_ATTACHMENT_MIMES } from "../verified/proved-phase10-ext.js";
import {
  MAX_ONENOTE_STAGED_ATT_BYTES,
  MAX_ONENOTE_STAGED_TOTAL_BYTES,
  type StagedSessionState,
  type StagedTargetKind
} from "../verified/proved-staged-streaming.js";

export interface StagedUploadSessionRecord {
  sessionId: string;
  ownerPrincipal: string;
  serviceId: string;
  targetKind: StagedTargetKind;
  targetOrigin: string;
  targetParams: Record<string, unknown>;
  filename: string;
  contentType: string;
  expectedChunks: number;
  maxTotalBytes: number;
  receivedChunks: number;
  receivedBytes: number;
  revocationGeneration: number;
  state: StagedSessionState;
  createdAtMs: number;
  expiresAtMs: number;
  finalizedAtMs: number | null;
}

export interface StagedUploadChunkRecord {
  chunkIndex: number;
  chunkSha256: string;
  byteLength: number;
  dataBase64: string;
}

export interface StagedUploadStore {
  startStagedUploadSession(input: {
    sessionId: string;
    ownerPrincipal: string;
    serviceId: string;
    targetKind: StagedTargetKind;
    targetOrigin: string;
    sandboxOptIn: boolean;
    targetParams: Record<string, unknown>;
    filename: string;
    contentType: string;
    expectedChunks: number;
    maxTotalBytes: number;
    revocationGeneration: number;
    nowMs: number;
    ttlMs: number;
  }): Promise<StagedUploadSessionRecord>;

  appendStagedUploadChunk(input: {
    sessionId: string;
    ownerPrincipal: string;
    revocationGeneration: number;
    nowMs: number;
    chunkIndex: number;
    chunkSha256: string;
    computedSha256: string;
    byteLength: number;
    dataBase64: string;
  }): Promise<StagedUploadSessionRecord>;

  beginStagedUploadFinalize(input: {
    sessionId: string;
    ownerPrincipal: string;
    revocationGeneration: number;
    nowMs: number;
  }): Promise<{
    session: StagedUploadSessionRecord;
    chunks: StagedUploadChunkRecord[];
  }>;

  completeStagedUploadFinalize(input: {
    sessionId: string;
    terminalState: "finalized" | "unknown_outcome" | "aborted";
    nowMs: number;
  }): Promise<void>;

  abortStagedUploadSession(input: {
    sessionId: string;
    ownerPrincipal: string;
    nowMs: number;
  }): Promise<boolean>;

  getStagedUploadSession(sessionId: string): Promise<StagedUploadSessionRecord | null>;
  reconcileExpiredStagedUploads?(nowMs: number): Promise<void>;
}

export function isStagedUploadStore(store: unknown): store is StagedUploadStore {
  return (
    store !== null &&
    typeof store === "object" &&
    typeof (store as Record<string, unknown>).startStagedUploadSession === "function" &&
    typeof (store as Record<string, unknown>).appendStagedUploadChunk === "function" &&
    typeof (store as Record<string, unknown>).beginStagedUploadFinalize === "function"
  );
}

/** Portable strict base64 decoder (works identically in Node 26 and Cloudflare workerd). */
export function decodeBase64Strict(b64: string): Uint8Array {
  if (typeof b64 !== "string" || b64.length === 0 || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    throw new XenoError("invalid_base64_chunk", "Chunk data_base64 is malformed", 400);
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/** Portable SHA-256 hex digest over raw bytes using Web Crypto. */
export async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  const arr = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Genuine pull-based Web ReadableStream<Uint8Array> streaming ordered staged chunks
 * one chunk at a time without concatenating the full upload into a single JS string.
 */
export function createStagedByteStream(
  chunks: readonly StagedUploadChunkRecord[]
): { stream: ReadableStream<Uint8Array>; totalBytes: number } {
  let totalBytes = 0;
  for (let i = 0; i < chunks.length; i++) {
    const ch = chunks[i]!;
    if (ch.chunkIndex !== i) {
      throw new XenoError("staged_chunk_order_corrupted", "Staged chunks are out of order", 500);
    }
    totalBytes += ch.byteLength;
  }
  let idx = 0;
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (idx >= chunks.length) {
        controller.close();
        return;
      }
      const ch = chunks[idx++]!;
      const bytes = decodeBase64Strict(ch.dataBase64);
      const actualSha = await sha256HexBytes(bytes);
      if (bytes.byteLength !== ch.byteLength || actualSha !== ch.chunkSha256.toLowerCase()) {
        controller.error(
          new XenoError(
            "staged_chunk_integrity_mismatch",
            `Staged chunk ${ch.chunkIndex} failed SHA-256 or byte-length verification during stream pull`,
            500
          )
        );
        return;
      }
      controller.enqueue(bytes);
    }
  });
  return { stream, totalBytes };
}

/**
 * Genuine pull-based Web ReadableStream<Uint8Array> for larger OneNote multipart pages
 * (up to 1 MiB per attachment / 3 MiB total, safely within Graph's 4 MiB page limit).
 * Streams the escaped HTML Presentation part, then streams the staged attachment's binary
 * chunks directly without materializing the full multipart body as one string.
 */
export function createStagedOneNoteMultipartStream(params: {
  title: string;
  paragraphs: readonly string[];
  filename: string;
  contentType: string;
  chunks: readonly StagedUploadChunkRecord[];
  boundaryHex: string;
}): { contentTypeHeader: string; stream: ReadableStream<Uint8Array>; totalBytes: number } {
  if (!/^[0-9a-f]{16,64}$/.test(params.boundaryHex)) {
    throw new XenoError("invalid_boundary", "Multipart boundary must be hex", 500);
  }
  if (!isSafeUploadFilenameProved(params.filename)) {
    throw new XenoError("invalid_upload_filename", `Unsafe attachment filename '${params.filename}'`, 400);
  }
  const allowedMimes = new Set<string>(ALLOWED_ONENOTE_ATTACHMENT_MIMES);
  if (!allowedMimes.has(params.contentType)) {
    throw new XenoError("disallowed_attachment_mime", `Disallowed OneNote MIME '${params.contentType}'`, 400);
  }

  let attBytes = 0;
  for (let i = 0; i < params.chunks.length; i++) {
    if (params.chunks[i]!.chunkIndex !== i) {
      throw new XenoError("staged_chunk_order_corrupted", "Staged chunks are out of order", 500);
    }
    attBytes += params.chunks[i]!.byteLength;
  }
  if (attBytes < 1 || attBytes > MAX_ONENOTE_STAGED_ATT_BYTES) {
    throw new XenoError("attachment_size_out_of_bounds", "OneNote staged attachment exceeds 1 MiB limit", 400);
  }

  const boundary = `xeno_mp_${params.boundaryHex}`;
  const safeTitle = escapeHtmlProvedHelper(params.title);
  const safeParas = params.paragraphs.map((p) => `<p>${escapeHtmlProvedHelper(p)}</p>`).join("\n");
  const safeFname = escapeHtmlProvedHelper(params.filename);
  const attTag = params.contentType.startsWith("image/")
    ? `<img src="name:att_0" alt="${safeFname}" />`
    : `<object data="name:att_0" data-attachment="${safeFname}" type="${params.contentType}" />`;

  const presentationHtml = `<!DOCTYPE html>\n<html>\n<head><title>${safeTitle}</title></head>\n<body>\n${safeParas}\n${attTag}\n</body>\n</html>`;
  const encoder = new TextEncoder();
  const preamble = encoder.encode(
    `--${boundary}\r\n` +
      `Content-Disposition: form-data; name="Presentation"\r\n` +
      `Content-Type: text/html; charset=utf-8\r\n\r\n` +
      `${presentationHtml}\r\n` +
      `--${boundary}\r\n` +
      `Content-Disposition: form-data; name="att_0"; filename="${params.filename}"\r\n` +
      `Content-Type: ${params.contentType}\r\n\r\n`
  );
  const epilogue = encoder.encode(`\r\n--${boundary}--\r\n`);
  const totalBytes = preamble.byteLength + attBytes + epilogue.byteLength;
  if (totalBytes > MAX_ONENOTE_STAGED_TOTAL_BYTES) {
    throw new XenoError(
      "onenote_multipart_too_large",
      "Staged OneNote multipart payload exceeds 3 MiB provider-safe budget",
      400
    );
  }

  // Stage 0 = preamble, 1..chunks.length = raw binary chunks, chunks.length+1 = epilogue
  let stage = 0;
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (stage === 0) {
        stage++;
        controller.enqueue(preamble);
        return;
      }
      const chunkIdx = stage - 1;
      if (chunkIdx < params.chunks.length) {
        stage++;
        const ch = params.chunks[chunkIdx]!;
        const bytes = decodeBase64Strict(ch.dataBase64);
        const actualSha = await sha256HexBytes(bytes);
        if (bytes.byteLength !== ch.byteLength || actualSha !== ch.chunkSha256.toLowerCase()) {
          controller.error(
            new XenoError(
              "staged_chunk_integrity_mismatch",
              `Staged OneNote chunk ${ch.chunkIndex} failed SHA-256 or byte-length verification during stream pull`,
              500
            )
          );
          return;
        }
        controller.enqueue(bytes);
        return;
      }
      if (chunkIdx === params.chunks.length) {
        stage++;
        controller.enqueue(epilogue);
        return;
      }
      controller.close();
    }
  });

  return {
    contentTypeHeader: `multipart/form-data; boundary=${boundary}`,
    stream,
    totalBytes
  };
}

export function queryProvedRows<T extends Record<string, unknown>>(
  driver: { all<R extends Record<string, unknown>>(sql: string, params?: readonly (string | number | null)[]): R[] },
  spec: ProvedSqlSpec,
  params: readonly ProvedSqlParamValue[]
): T[] {
  const bound = bindProvedSql(spec, params);
  return driver.all<T>(bound.sql, bound.params);
}

/** Read a ReadableStream<Uint8Array> into a single Uint8Array (for mock transports / verification). */
export async function readReadableStreamBytes(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      parts.push(next.value);
      total += next.value.byteLength;
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    merged.set(p, off);
    off += p.byteLength;
  }
  return merged;
}
