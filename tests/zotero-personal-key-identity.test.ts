import { describe, expect, it } from "vitest";
import type { HostEnvironment } from "../src/core/host.js";
import type { HttpFetchRequest } from "../src/core/runtime.js";
import { verifyZoteroPersonalKey } from "../src/services/zotero/personal-read.js";

const key = "synthetic_personal_key";

function fixture(bodyText: string, status = 200) {
  const sent: HttpFetchRequest[] = [];
  const transport = { async send(request: HttpFetchRequest) {
    request.beforeDispatch?.();
    sent.push(request);
    return { status, headers: new Headers(), bodyText };
  } };
  const env = {
    http: transport,
    connectionHttp: (rules: unknown) => {
      expect(rules).toEqual([{ origin: "https://api.zotero.org", exactPaths: ["/keys/current"] }]);
      return transport;
    }
  } as unknown as HostEnvironment;
  return { env, sent };
}

describe("Zotero personal key identity response validation", () => {
  it("returns only verified identity and note access through one pinned read", async () => {
    const { env, sent } = fixture(JSON.stringify({
      key, userID: 777, username: "private-name", access: { user: { library: true, notes: true } }
    }));
    let admitted = 0;
    expect(await verifyZoteroPersonalKey(env, key, () => { admitted++; }))
      .toEqual({ userId: "777", notesAccess: true });
    expect(admitted).toBe(1);
    expect(sent).toHaveLength(1);
    expect(sent[0]).toMatchObject({ method: "GET", url: "https://api.zotero.org/keys/current" });
    expect(new Headers(sent[0]!.headers).get("Zotero-API-Version")).toBe("3");
    expect(new Headers(sent[0]!.headers).get("Zotero-API-Key")).toBe(key);
  });

  it("rejects ambiguous duplicate identity or permission members without exposing the response", async () => {
    for (const body of [
      '{"userID":999,"userID":777,"access":{"user":{"library":true}}}',
      '{"userID":777,"access":{"user":{"library":false,"library":true}}}',
      '{"userID":777,"access":{"user":{"library":true,"notes":false,"notes":true}}}'
    ]) {
      const { env, sent } = fixture(body.slice(0, -1) + ',"key":"' + key + '"}');
      const err = await verifyZoteroPersonalKey(env, key).catch(error => error);
      expect(err).toMatchObject({ code: "zotero_library_access_required", httpStatus: 403 });
      expect(String(err)).not.toContain(key);
      expect(String(err)).not.toContain(body);
      expect(sent).toHaveLength(1);
    }
  });

  it("rejects invalid identity, absent library permission and oversized response while keeping errors generic", async () => {
    for (const body of [
      JSON.stringify({ key, userID: "777", access: { user: { library: true } } }),
      JSON.stringify({ key, userID: 0, access: { user: { library: true } } }),
      JSON.stringify({ key, userID: 777, access: { user: { library: false } } }),
      '{"userID":777,"access":{"user":{"library":true}},"padding":"' + "x".repeat(65536) + '"}',
      '{"key":"' + key + '"'
    ]) {
      const { env } = fixture(body);
      const err = await verifyZoteroPersonalKey(env, key).catch(error => error);
      expect(err).toMatchObject({ code: "zotero_library_access_required", httpStatus: 403 });
      expect(String(err)).not.toContain(key);
    }
  });

  it("preserves upstream failure classification without echoing the key response", async () => {
    for (const status of [401, 403, 429]) {
      const { env, sent } = fixture(JSON.stringify({ key }), status);
      const err = await verifyZoteroPersonalKey(env, key).catch(error => error);
      expect(err).toMatchObject({
        code: "zotero_key_verification_failed", httpStatus: status === 429 ? 429 : 400
      });
      expect(String(err)).not.toContain(key);
      expect(sent).toHaveLength(1);
    }
  });
});
