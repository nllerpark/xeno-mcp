import { XenoError } from "../../core/types.js";
import { z } from "zod";

const key = z.string().regex(/^[A-Za-z0-9]{4,32}$/);
const version = z.number().int().nonnegative();
const library = z.string().regex(/^users\/[0-9]{1,20}$/);

const writeReceipt = z.union([
  z.strictObject({ library, createdKey: key, version: version.nullable() }),
  z.strictObject({ library, itemKey: key, newVersion: z.null(), responseVersion: version.nullable() })
]);

export interface ZoteroUpdateReceipt {
  library: string;
  itemKey: string;
  /** An item version has not been independently established by a bodyless write. */
  newVersion: null;
  /** Observed Last-Modified-Version header, not a verified next item precondition. */
  responseVersion: number | null;
}

/**
 * Preserve the response header without claiming a new item version. A successful
 * no-op PATCH can report a header different from the item's subsequent JSON
 * version. Do not infer a read grant, add a hidden GET, or replay the write.
 */
export function zoteroUpdateReceipt(
  library: string, itemKey: string, headers: Headers
): ZoteroUpdateReceipt {
  const header = headers.get("last-modified-version");
  const value = header !== null && /^\d+$/.test(header) ? Number(header) : NaN;
  return {
    library,
    itemKey,
    newVersion: null,
    responseVersion: Number.isSafeInteger(value) && value >= 0 ? value : null
  };
}

export function validatedReceipt(raw: unknown, expectedLibrary: string) {
  const receipt = writeReceipt.safeParse(raw);
  if (!receipt.success || receipt.data.library !== expectedLibrary)
    throw new XenoError("upstream_response_schema_mismatch", "Invalid Zotero write receipt. Check library before retrying.", 502);
  return { untrustedContent: true, ...receipt.data };
}

// Web API v3 includes additional library, links, meta and type-specific data.
// Only project fields in the built-in contract. The closed compiled schema
// validates the projection again, including all string and array bounds.
const envelope = z.object({
  key, version,
  library: z.object({ type: z.literal("user"), id: z.number().int().positive() }).optional()
});
const item = envelope.extend({
  data: z.object({
    key, version, itemType: z.string(),
    title: z.string().optional(), abstractNote: z.string().optional(),
    note: z.string().optional(), date: z.string().optional(),
    url: z.string().optional(), extra: z.string().optional()
  })
});
const collection = envelope.extend({
  data: z.object({
    key: key.optional(), version: version.optional(), name: z.string(),
    parentCollection: z.union([key, z.literal(false)]).optional()
  })
});

export function projectZoteroRead(operation: string, raw: unknown, userId: string, itemKey?: string | number) {
  const single = operation === "getItem";
  const rows = single ? [raw] : raw;
  if (!Array.isArray(rows) || rows.length > 100) return null;
  const projected = [];
  for (const row of rows) {
    const parsed = (operation === "listCollections" ? collection : item).safeParse(row);
    if (!parsed.success) return null;
    const { key, version, library, data } = parsed.data;
    if ((library && String(library.id) !== userId) || (single && key !== itemKey) ||
        (data.key !== undefined && data.key !== key) ||
        (data.version !== undefined && data.version !== version)) return null;
    projected.push({ key, version, data: "itemType" in data ? data : {
      name: data.name, ...(data.parentCollection ? { parentCollection: data.parentCollection } : {})
    } });
  }
  return single ? projected[0] : projected;
}

// The saved compiled data contract remains unchanged. This separately versioned
// sidecar exposes bounded bibliography fields only for an exact built-in policy.
// Callers must first validate projectZoteroRead with that saved response schema;
// imported/custom contracts must never opt in based on tool or provider names.
const citationCreator = z.object({
  creatorType: z.string().min(1).max(64),
  firstName: z.string().max(256).optional(),
  lastName: z.string().max(256).optional(),
  name: z.string().max(256).optional()
}).refine(creator => {
  const singleName = creator.name !== undefined;
  const personalName = creator.firstName !== undefined || creator.lastName !== undefined;
  return singleName !== personalName;
});
const citationData = z.object({
  key, version, itemType: z.string().min(1).max(64),
  creators: z.array(citationCreator).max(50).optional(),
  DOI: z.string().max(2048).optional(),
  publicationTitle: z.string().max(2000).optional(),
  bookTitle: z.string().max(2000).optional(),
  proceedingsTitle: z.string().max(2000).optional(),
  journalAbbreviation: z.string().max(512).optional(),
  publisher: z.string().max(1000).optional(),
  place: z.string().max(512).optional(),
  volume: z.string().max(128).optional(),
  issue: z.string().max(128).optional(),
  pages: z.string().max(256).optional(),
  edition: z.string().max(128).optional(),
  series: z.string().max(1000).optional(),
  seriesTitle: z.string().max(1000).optional(),
  seriesNumber: z.string().max(128).optional(),
  ISBN: z.string().max(256).optional(),
  ISSN: z.string().max(256).optional(),
  language: z.string().max(128).optional()
});
const citationEnvelope = envelope.extend({ data: citationData });
const citationByteLimit = 256 * 1024;

/**
 * Returns complete allowlisted citation fields within fixed bounds, or null.
 * No truncation, normalization, inferred fields, arbitrary links or raw extras.
 * Search/get both return an items array keyed by the validated key and version.
 * The enclosing MCP result must continue to mark this metadata as untrusted.
 */
export function projectZoteroCitationMetadata(
  operation: string, raw: unknown, userId: string, itemKey?: string | number
) {
  if ((operation !== "searchItems" && operation !== "getItem") ||
      !/^[0-9]{1,20}$/.test(userId) ||
      projectZoteroRead(operation, raw, userId, itemKey) === null) return null;
  const rows = operation === "getItem" ? [raw] : raw;
  if (!Array.isArray(rows) || rows.length > 100) return null;
  const items: z.infer<typeof citationData>[] = [];
  for (const row of rows) {
    const parsed = citationEnvelope.safeParse(row);
    if (!parsed.success) return null;
    const { key: itemKey, version: itemVersion, library: sourceLibrary, data } = parsed.data;
    if ((sourceLibrary && String(sourceLibrary.id) !== userId) ||
        data.key !== itemKey || data.version !== itemVersion) return null;
    items.push(data);
  }
  const result = { schemaVersion: 1 as const, library: `users/${userId}`, items };
  if (new TextEncoder().encode(JSON.stringify(result)).byteLength > citationByteLimit) return null;
  return result;
}
