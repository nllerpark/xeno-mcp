/**
 * XENO — Zotero Web API v3 client with strict origin pinning, optimistic concurrency,
 * sanitized errors, and untrusted-content framing.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { CryptoProvider } from "../../core/crypto.js";
import type { Clock, HttpTransport } from "../../core/runtime.js";
import { XenoError } from "../../core/types.js";
import { DispatchCapabilityMachine } from "../../verified/effect-runtime.js";
import {
  buildZoteroCreateItemWireProved,
  buildZoteroCreateNoteWireProved
} from "../../verified/proved-impl.js";
import { classifyZoteroStatusProvedHelper } from "../../verified/proved-helpers.js";
import { ZOTERO_API_ORIGIN } from "./oauth1.js";

const ZOTERO_USER_ID_RE = /^[0-9]{1,20}$/;
const ZOTERO_KEY_RE = /^[A-Za-z0-9]{4,32}$/;
const MAX_COOLDOWN_SECONDS = 3600;

export class ZoteroBackoffState {
  private cooldownUntilMs = 0;

  getRemainingSeconds(nowMs: number): number {
    if (nowMs >= this.cooldownUntilMs) return 0;
    return Math.ceil((this.cooldownUntilMs - nowMs) / 1000);
  }

  recordDelaySeconds(nowMs: number, rawSeconds: number): void {
    if (!Number.isFinite(rawSeconds) || rawSeconds <= 0) return;
    const boundedSeconds = Math.min(MAX_COOLDOWN_SECONDS, Math.ceil(rawSeconds));
    const until = nowMs + boundedSeconds * 1000;
    if (until > this.cooldownUntilMs) {
      this.cooldownUntilMs = until;
    }
  }
}

export function parseRetrySeconds(raw: string | null, nowMs: number): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    return Number(trimmed);
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs) && dateMs > nowMs) {
    return (dateMs - nowMs) / 1000;
  }
  return null;
}

export class ZoteroRateLimitError extends XenoError {
  readonly retryAfterSeconds: number;

  constructor(code: string, message: string, retryAfterSeconds: number, httpStatus = 429) {
    super(code, message, httpStatus);
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

function assertValidUserId(userId: string): string {
  if (!ZOTERO_USER_ID_RE.test(userId)) {
    throw new XenoError("invalid_zotero_user", "Invalid bound Zotero user identity", 500);
  }
  return userId;
}

export function assertValidZoteroKey(key: string, label = "key"): string {
  if (!ZOTERO_KEY_RE.test(key)) {
    throw new XenoError("invalid_zotero_key", `Invalid Zotero ${label} format`, 400);
  }
  return key;
}

function pageMetadata(headers: Headers, requestUrl: URL): { totalResults: number | null; nextStart?: number } {
  const total = headers.get("total-results");
  const count = total && /^\d+$/.test(total) ? Number(total) : NaN;
  const totalResults = Number.isSafeInteger(count) ? count : null;
  const link = headers.get("link")?.match(/<([^>]+)>\s*;\s*rel="next"/i)?.[1];
  if (link && link.length <= 4096) {
    try {
      const next = new URL(link, requestUrl);
      const start = next.searchParams.get("start");
      const nextStart = start && /^\d+$/.test(start) ? Number(start) : NaN;
      const filters = (url: URL) => JSON.stringify([...url.searchParams.entries()]
        .filter(([name]) => name !== "start").sort(([a], [b]) => a.localeCompare(b)));
      if (next.origin === requestUrl.origin && next.pathname === requestUrl.pathname &&
          !next.username && !next.password && !next.hash && filters(next) === filters(requestUrl) &&
          Number.isSafeInteger(nextStart) && nextStart <= 10000 &&
          nextStart > Number(requestUrl.searchParams.get("start"))) return { totalResults, nextStart };
    } catch {
      // A malformed pagination link does not become an outbound URL.
    }
  }
  return { totalResults };
}

export interface ZoteroSearchParams {
  q?: string;
  qmode?: "titleCreatorYear" | "everything";
  itemType?: string;
  tag?: string;
  collectionKey?: string;
  limit?: number;
  start?: number;
}

export interface ZoteroListCollectionsParams {
  parentCollectionKey?: string;
  limit?: number;
  start?: number;
}

export interface ZoteroCreatorInput {
  creatorType: string;
  firstName?: string;
  lastName?: string;
  name?: string;
}

export interface ZoteroCreateItemInput {
  itemType: string;
  title: string;
  creators?: ZoteroCreatorInput[];
  abstractNote?: string;
  date?: string;
  url?: string;
  tags?: string[];
  collections?: string[];
  extra?: string;
}

export interface ZoteroUpdateItemInput {
  itemKey: string;
  expectedVersion: number;
  title?: string;
  creators?: ZoteroCreatorInput[];
  abstractNote?: string;
  date?: string;
  url?: string;
  tags?: string[];
  collections?: string[];
  extra?: string;
}

export interface ZoteroCreateNoteInput {
  note: string;
  parentItemKey?: string;
  tags?: string[];
  collections?: string[];
}

export interface ZoteroUpdateNoteInput {
  itemKey: string;
  expectedVersion: number;
  note: string;
  tags?: string[];
}

function mapUpstreamStatusToError(
  status: number,
  operation: string,
  retryAfterSeconds?: number | null
): XenoError {
  const cls = classifyZoteroStatusProvedHelper(status);
  if (cls === "bad_request") {
    return new XenoError("zotero_bad_request", `Zotero rejected ${operation} payload (HTTP 400)`, 400);
  }
  if (cls === "upstream_unauthorized") {
    return new XenoError(
      "zotero_upstream_unauthorized",
      `Zotero denied ${operation} (HTTP ${status})`,
      502
    );
  }
  if (cls === "not_found") {
    return new XenoError("zotero_not_found", `Zotero resource not found during ${operation}`, 404);
  }
  if (cls === "library_locked") {
    return new XenoError(
      "zotero_library_locked",
      `Zotero library is temporarily locked during ${operation} (HTTP 409); retry later`,
      409
    );
  }
  if (cls === "version_conflict") {
    return new XenoError(
      "zotero_version_conflict",
      `Optimistic concurrency conflict during ${operation} (HTTP 412); refetch item version and retry`,
      412
    );
  }
  if (cls === "rate_limited") {
    const secs = retryAfterSeconds && retryAfterSeconds > 0 ? Math.ceil(retryAfterSeconds) : 10;
    return new ZoteroRateLimitError(
      "zotero_rate_limited",
      `Zotero requested backoff during ${operation} (HTTP ${status}); retry after ${secs}s`,
      secs,
      status === 429 ? 429 : 503
    );
  }
  return new XenoError(
    "zotero_upstream_error",
    `Zotero API failed during ${operation} (HTTP ${status})`,
    502
  );
}

function parseJsonSafe(bodyText: string, operation: string): unknown {
  if (!bodyText.trim()) return null;
  try {
    return JSON.parse(bodyText);
  } catch {
    throw new XenoError(
      "zotero_invalid_json",
      `Zotero returned malformed JSON during ${operation}`,
      502
    );
  }
}

function makeWriteToken(crypto: CryptoProvider): string {
  const bytes = crypto.randomBytes(16);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export class ZoteroApiClient {
  private readonly http: HttpTransport;
  private readonly crypto: CryptoProvider;
  private readonly clock: Clock;
  private readonly backoff: ZoteroBackoffState;

  constructor(
    http: HttpTransport,
    crypto: CryptoProvider,
    clock: Clock = { nowMs: () => Date.now() },
    backoff: ZoteroBackoffState = new ZoteroBackoffState()
  ) {
    this.http = http;
    this.crypto = crypto;
    this.clock = clock;
    this.backoff = backoff;
  }

  private baseHeaders(apiKey: string): Record<string, string> {
    return {
      "Zotero-API-Version": "3",
      "Zotero-API-Key": apiKey,
      Accept: "application/json"
    };
  }

  private async sendWithBackoff(
    request: Parameters<HttpTransport["send"]>[0],
    operation: string
  ) {
    const nowBefore = this.clock.nowMs();
    const remaining = this.backoff.getRemainingSeconds(nowBefore);
    const isWrite = request.method !== "GET" && request.method !== "HEAD";
    const cap = new DispatchCapabilityMachine();
    const permitted = cap.authorize({
      compiledAdmissible: true,
      downstreamAuthorized: true,
      inputSchemaValid: true,
      backoffActive: remaining > 0,
      upstreamCredActive: true,
      upstreamIssuerMatch: true,
      upstreamNowMs: nowBefore,
      upstreamExpiresAtMs: nowBefore + 1,
      upstreamScopeOk: true,
      isWrite
    });
    if (!permitted) {
      throw new ZoteroRateLimitError(
        "zotero_backoff_active",
        `Zotero backoff cooldown is active; retry after ${remaining}s`,
        remaining,
        429
      );
    }

    const res = await cap.dispatchOnce(() => this.http.send(request));
    cap.finalize({
      transportTimedOut: false,
      httpStatus: res.status,
      responseSchemaValid: true
    });
    const nowAfter = this.clock.nowMs();

    // Respect Zotero Backoff header on ANY response (including 200 OK)
    const backoffSecs = parseRetrySeconds(res.headers.get("backoff"), nowAfter);
    if (backoffSecs !== null) {
      this.backoff.recordDelaySeconds(nowAfter, backoffSecs);
    }

    // Respect Retry-After on 429 / 503 responses (never automatically replay writes)
    let retrySecs: number | null = backoffSecs;
    if (res.status === 429 || res.status === 503) {
      const ra = parseRetrySeconds(res.headers.get("retry-after"), nowAfter);
      if (ra !== null) {
        this.backoff.recordDelaySeconds(nowAfter, ra);
        retrySecs = retrySecs !== null ? Math.max(retrySecs, ra) : ra;
      }
      throw mapUpstreamStatusToError(res.status, operation, retrySecs);
    }

    return res;
  }

  async searchItems(
    boundUserId: string,
    apiKey: string,
    params: ZoteroSearchParams
  ): Promise<{
    untrustedContent: true;
    source: "zotero_api_v3";
    library: string;
    totalResults: number | null;
    nextStart?: number;
    items: unknown[];
  }> {
    const uid = assertValidUserId(boundUserId);
    const path = params.collectionKey
      ? `/users/${uid}/collections/${assertValidZoteroKey(params.collectionKey, "collectionKey")}/items`
      : `/users/${uid}/items`;

    const url = new URL(`${ZOTERO_API_ORIGIN}${path}`);
    if (params.q) url.searchParams.set("q", params.q);
    if (params.qmode) url.searchParams.set("qmode", params.qmode);
    if (params.itemType) url.searchParams.set("itemType", params.itemType);
    if (params.tag) url.searchParams.set("tag", params.tag);
    const limit = Math.max(1, Math.min(100, Math.floor(params.limit ?? 25)));
    const start = Math.max(0, Math.floor(params.start ?? 0));
    url.searchParams.set("limit", String(limit));
    url.searchParams.set("start", String(start));

    const res = await this.sendWithBackoff(
      {
        url: url.toString(),
        method: "GET",
        headers: this.baseHeaders(apiKey)
      },
      "searchItems"
    );
    if (res.status !== 200) {
      throw mapUpstreamStatusToError(res.status, "searchItems");
    }
    const parsed = parseJsonSafe(res.bodyText, "searchItems");
    if (!Array.isArray(parsed) || parsed.length > 100) {
      throw new XenoError(
        "zotero_invalid_shape",
        "Zotero returned unexpected non-array JSON for searchItems",
        502
      );
    }
    return {
      untrustedContent: true,
      source: "zotero_api_v3",
      library: `users/${uid}`,
      ...pageMetadata(res.headers, url),
      items: parsed
    };
  }

  async listCollections(
    boundUserId: string,
    apiKey: string,
    params: ZoteroListCollectionsParams
  ): Promise<{
    untrustedContent: true;
    source: "zotero_api_v3";
    library: string;
    totalResults: number | null;
    nextStart?: number;
    collections: unknown[];
  }> {
    const uid = assertValidUserId(boundUserId);
    const path = params.parentCollectionKey
      ? `/users/${uid}/collections/${assertValidZoteroKey(
          params.parentCollectionKey,
          "parentCollectionKey"
        )}/collections`
      : `/users/${uid}/collections`;
    const url = new URL(`${ZOTERO_API_ORIGIN}${path}`);
    url.searchParams.set("limit", String(Math.max(1, Math.min(100, Math.floor(params.limit ?? 50)))));
    url.searchParams.set("start", String(Math.max(0, Math.floor(params.start ?? 0))));

    const res = await this.sendWithBackoff(
      {
        url: url.toString(),
        method: "GET",
        headers: this.baseHeaders(apiKey)
      },
      "listCollections"
    );
    if (res.status !== 200) {
      throw mapUpstreamStatusToError(res.status, "listCollections");
    }
    const parsed = parseJsonSafe(res.bodyText, "listCollections");
    if (!Array.isArray(parsed) || parsed.length > 100) {
      throw new XenoError(
        "zotero_invalid_shape",
        "Zotero returned unexpected non-array JSON for listCollections",
        502
      );
    }
    return {
      untrustedContent: true,
      source: "zotero_api_v3",
      library: `users/${uid}`,
      ...pageMetadata(res.headers, url),
      collections: parsed
    };
  }

  async getItem(
    boundUserId: string,
    apiKey: string,
    itemKey: string
  ): Promise<{
    untrustedContent: true;
    source: "zotero_api_v3";
    library: string;
    item: unknown;
  }> {
    const uid = assertValidUserId(boundUserId);
    const safeKey = assertValidZoteroKey(itemKey, "itemKey");
    const res = await this.sendWithBackoff(
      {
        url: `${ZOTERO_API_ORIGIN}/users/${uid}/items/${safeKey}`,
        method: "GET",
        headers: this.baseHeaders(apiKey)
      },
      "getItem"
    );
    if (res.status !== 200) {
      throw mapUpstreamStatusToError(res.status, "getItem");
    }
    const parsed = parseJsonSafe(res.bodyText, "getItem");
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new XenoError(
        "zotero_invalid_shape",
        "Zotero returned unexpected non-object JSON for getItem",
        502
      );
    }
    return {
      untrustedContent: true,
      source: "zotero_api_v3",
      library: `users/${uid}`,
      item: parsed
    };
  }

  async createItem(
    boundUserId: string,
    apiKey: string,
    input: ZoteroCreateItemInput
  ): Promise<{
    library: string;
    createdKey: string;
    version: number | null;
  }> {
    const uid = assertValidUserId(boundUserId);
    const collections = (input.collections ?? []).map((c) =>
      assertValidZoteroKey(c, "collectionKey")
    );
    const wire = buildZoteroCreateItemWireProved(
      {
        itemType: input.itemType,
        title: input.title,
        ...(input.creators
          ? { creators: input.creators as unknown as ReadonlyArray<Record<string, unknown>> }
          : {}),
        ...(input.abstractNote !== undefined ? { abstractNote: input.abstractNote } : {}),
        ...(input.date !== undefined ? { date: input.date } : {}),
        ...(input.url !== undefined ? { url: input.url } : {}),
        ...(input.tags !== undefined ? { tags: input.tags } : {}),
        ...(input.extra !== undefined ? { extra: input.extra } : {})
      },
      collections,
      makeWriteToken(this.crypto)
    );

    const res = await this.sendWithBackoff(
      {
        url: `${ZOTERO_API_ORIGIN}/users/${uid}/items`,
        method: "POST",
        headers: {
          ...this.baseHeaders(apiKey),
          "Content-Type": "application/json",
          "Zotero-Write-Token": wire.writeTokenHeader
        },
        body: wire.bodyJson
      },
      "createItem"
    );
    if (res.status !== 200 && res.status !== 201) {
      throw mapUpstreamStatusToError(res.status, "createItem");
    }
    const parsed = parseJsonSafe(res.bodyText, "createItem") as Record<string, unknown> | null;
    const successful = (parsed?.successful ?? {}) as Record<string, Record<string, unknown>>;
    const first = successful["0"];
    if (!first || typeof first.key !== "string") {
      throw new XenoError("zotero_create_failed", "Zotero did not report a created item", 502);
    }
    const version =
      typeof first.version === "number"
        ? first.version
        : typeof (first.data as Record<string, unknown> | undefined)?.version === "number"
          ? Number((first.data as Record<string, unknown>).version)
          : null;
    return {
      library: `users/${uid}`,
      createdKey: first.key,
      version
    };
  }

  async updateItem(
    boundUserId: string,
    apiKey: string,
    input: ZoteroUpdateItemInput
  ): Promise<{
    library: string;
    itemKey: string;
    newVersion: number | null;
  }> {
    const uid = assertValidUserId(boundUserId);
    const safeKey = assertValidZoteroKey(input.itemKey, "itemKey");
    if (!Number.isInteger(input.expectedVersion) || input.expectedVersion < 0) {
      throw new XenoError(
        "invalid_expected_version",
        "expectedVersion must be a non-negative integer for optimistic concurrency",
        400
      );
    }

    const patch: Record<string, unknown> = {};
    if (input.title !== undefined) patch.title = input.title;
    if (input.creators !== undefined) patch.creators = input.creators;
    if (input.abstractNote !== undefined) patch.abstractNote = input.abstractNote;
    if (input.date !== undefined) patch.date = input.date;
    if (input.url !== undefined) patch.url = input.url;
    if (input.tags !== undefined) patch.tags = input.tags.map((tag) => ({ tag }));
    if (input.collections !== undefined) {
      patch.collections = input.collections.map((c) => assertValidZoteroKey(c, "collectionKey"));
    }
    if (input.extra !== undefined) patch.extra = input.extra;

    if (Object.keys(patch).length === 0) {
      throw new XenoError("empty_update", "At least one updatable field must be provided", 400);
    }

    const res = await this.sendWithBackoff(
      {
        url: `${ZOTERO_API_ORIGIN}/users/${uid}/items/${safeKey}`,
        method: "PATCH",
        headers: {
          ...this.baseHeaders(apiKey),
          "Content-Type": "application/json",
          "If-Unmodified-Since-Version": String(input.expectedVersion)
        },
        body: JSON.stringify(patch)
      },
      "updateItem"
    );
    if (res.status !== 204 && res.status !== 200) {
      throw mapUpstreamStatusToError(res.status, "updateItem");
    }
    const vHeader = res.headers.get("last-modified-version");
    const newVersion = vHeader !== null && /^\d+$/.test(vHeader) ? Number(vHeader) : null;
    return {
      library: `users/${uid}`,
      itemKey: safeKey,
      newVersion
    };
  }

  async createNote(
    boundUserId: string,
    apiKey: string,
    input: ZoteroCreateNoteInput
  ): Promise<{
    library: string;
    createdKey: string;
    version: number | null;
  }> {
    const uid = assertValidUserId(boundUserId);
    const collections = (input.collections ?? []).map((c) =>
      assertValidZoteroKey(c, "collectionKey")
    );
    const wire = buildZoteroCreateNoteWireProved(
      input.note,
      input.parentItemKey ? assertValidZoteroKey(input.parentItemKey, "parentItemKey") : undefined,
      input.tags,
      collections,
      makeWriteToken(this.crypto)
    );

    const res = await this.sendWithBackoff(
      {
        url: `${ZOTERO_API_ORIGIN}/users/${uid}/items`,
        method: "POST",
        headers: {
          ...this.baseHeaders(apiKey),
          "Content-Type": "application/json",
          "Zotero-Write-Token": wire.writeTokenHeader
        },
        body: wire.bodyJson
      },
      "createNote"
    );
    if (res.status !== 200 && res.status !== 201) {
      throw mapUpstreamStatusToError(res.status, "createNote");
    }
    const parsed = parseJsonSafe(res.bodyText, "createNote") as Record<string, unknown> | null;
    const successful = (parsed?.successful ?? {}) as Record<string, Record<string, unknown>>;
    const first = successful["0"];
    if (!first || typeof first.key !== "string") {
      throw new XenoError("zotero_create_failed", "Zotero did not report a created note", 502);
    }
    const version =
      typeof first.version === "number"
        ? first.version
        : typeof (first.data as Record<string, unknown> | undefined)?.version === "number"
          ? Number((first.data as Record<string, unknown>).version)
          : null;
    return {
      library: `users/${uid}`,
      createdKey: first.key,
      version
    };
  }

  async updateNote(
    boundUserId: string,
    apiKey: string,
    input: ZoteroUpdateNoteInput
  ): Promise<{
    library: string;
    itemKey: string;
    newVersion: number | null;
  }> {
    const uid = assertValidUserId(boundUserId);
    const safeKey = assertValidZoteroKey(input.itemKey, "itemKey");
    if (!Number.isInteger(input.expectedVersion) || input.expectedVersion < 0) {
      throw new XenoError(
        "invalid_expected_version",
        "expectedVersion must be a non-negative integer for optimistic concurrency",
        400
      );
    }

    const patch: Record<string, unknown> = {
      note: input.note,
      ...(input.tags !== undefined ? { tags: input.tags.map((tag) => ({ tag })) } : {})
    };

    const res = await this.sendWithBackoff(
      {
        url: `${ZOTERO_API_ORIGIN}/users/${uid}/items/${safeKey}`,
        method: "PATCH",
        headers: {
          ...this.baseHeaders(apiKey),
          "Content-Type": "application/json",
          "If-Unmodified-Since-Version": String(input.expectedVersion)
        },
        body: JSON.stringify(patch)
      },
      "updateNote"
    );
    if (res.status !== 204 && res.status !== 200) {
      throw mapUpstreamStatusToError(res.status, "updateNote");
    }
    const vHeader = res.headers.get("last-modified-version");
    const newVersion = vHeader !== null && /^\d+$/.test(vHeader) ? Number(vHeader) : null;
    return {
      library: `users/${uid}`,
      itemKey: safeKey,
      newVersion
    };
  }
}
