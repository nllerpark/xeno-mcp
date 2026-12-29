import { isRecord, parseSpecDocument } from "../../compiler/spec.js";
import { applyOutboundCredentialHeader } from "../../core/outbound-credentials.js";
import type { HostEnvironment } from "../../core/host.js";
import { XenoError } from "../../core/types.js";
import { ZOTERO_API_ORIGIN } from "./oauth1.js";

export async function verifyZoteroPersonalKey(env: HostEnvironment, key: string, beforeDispatch?: () => void): Promise<{
  userId: string; notesAccess: boolean;
}> {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(key)) {
    throw new XenoError("invalid_zotero_key", "Enter a valid Zotero personal API key", 400);
  }
  const headers = { Accept: "application/json", "Zotero-API-Version": "3" };
  applyOutboundCredentialHeader(headers, { type: "apiKeyHeader", headerName: "Zotero-API-Key", apiKey: key });
  const transport = env.connectionHttp?.([{ origin: ZOTERO_API_ORIGIN, exactPaths: ["/keys/current"] }]) ?? env.http;
  const res = await transport.send({ url: ZOTERO_API_ORIGIN + "/keys/current", method: "GET", headers, beforeDispatch });
  if (res.status !== 200) {
    throw new XenoError("zotero_key_verification_failed", "Zotero could not verify this key", res.status === 429 ? 429 : 400);
  }
  let value: unknown;
  try {
    if (res.bodyText.length < 65536) value = parseSpecDocument(res.bodyText, "json");
  } catch {
    // The key-info response may echo the API key.
  }
  if (!isRecord(value) || typeof value.userID !== "number" || !Number.isSafeInteger(value.userID) ||
      value.userID <= 0 || !isRecord(value.access) || !isRecord(value.access.user) || value.access.user.library !== true) {
    throw new XenoError("zotero_library_access_required", "The key must have personal library read access", 403);
  }
  return { userId: String(value.userID), notesAccess: value.access.user.notes === true };
}
