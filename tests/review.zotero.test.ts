/**
 * Independent regressions from the XENO Zotero implementation review.
 * Intended repository location: tests/review.zotero.test.ts.
 * Copyright (c) 2026 Park Junhu. BSD-3-Clause.
 */
import { describe, expect, it, vi } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import type {
  Clock,
  HttpFetchRequest,
  HttpFetchResponse,
  HttpTransport,
} from "../src/core/runtime.js";
import { XenoError } from "../src/core/types.js";
import { ZoteroApiClient } from "../src/services/zotero/client.js";
import {
  buildOAuth1AuthorizationHeader,
  ZoteroOAuth1Client,
} from "../src/services/zotero/oauth1.js";

const crypto = new WebCryptoProvider();
const clock: Clock = { nowMs: () => 1_700_000_000_000 };
const apiKey = "API_KEY_SENTINEL";
const userId = "1234567";
const exchangeInput = {
  consumerKey: "TEST_CONSUMER_ID",
  consumerSecret: "CONSUMER_SECRET_SENTINEL",
  oauthToken: "TEMPORARY_TOKEN_ID",
  oauthTokenSecret: "TEMPORARY_SECRET_SENTINEL",
  oauthVerifier: "TEST_VERIFIER",
};
const accessFields = {
  oauth_token: "ACCESS_ID_SENTINEL",
  oauth_token_secret: apiKey,
  userID: userId,
  username: "reader",
};

function response(bodyText: string, status = 200): HttpFetchResponse {
  return { status, headers: new Headers(), bodyText };
}

function fakeTransport(...responses: HttpFetchResponse[]) {
  let next = 0;
  const send = vi.fn(async (_request: HttpFetchRequest): Promise<HttpFetchResponse> => {
    const result = responses[next++];
    if (!result) throw new Error("Unexpected upstream request in review test");
    return result;
  });
  const http: HttpTransport = { send };
  return { http, send };
}

describe("review: Zotero OAuth 1.0a interoperability", () => {
  it("matches the independently calculated version-including HMAC fixture", async () => {
    // RFC 5849 section 3.4.1 example inputs, with XENO's explicit oauth_version=1.0.
    // Expected value was calculated separately using Python urllib.parse + hmac.
    // Do not derive the expectation with this module's encoding/signing helpers.
    // Without oauth_version, verified RFC erratum 2550 instead gives
    // r6/TJjbCOr97/+UU0NsvSne7s5g=; the RFC's original bYT5... example is erroneous.
    // https://www.rfc-editor.org/errata/rfc5849
    const header = await buildOAuth1AuthorizationHeader(crypto, {
      method: "POST",
      url: "http://example.com/request?b5=%3D%253D&a3=a&c%40=&a2=r%20b",
      consumerKey: "9djdj82h48djs9d2",
      consumerSecret: "j49sk3j29djd",
      token: "kkk9d7dh3k39sjv7",
      tokenSecret: "dh893hdasih9",
      timestamp: "137131201",
      nonce: "7d8f3e4a",
      extraParams: { c2: "", a3: "2 q" },
    });

    expect(header).toContain('oauth_version="1.0"');
    const match = header.match(/\boauth_signature="([^"]+)"/);
    expect(match).not.toBeNull();
    expect(decodeURIComponent(match![1]!)).toBe("OB33pYjWAnf+xtOHN4Gmbdil168=");
  });

  it("uses oauth_token_secret as the API key when the two returned fields differ", async () => {
    // The official example extracts oauth_token_secret, not an assumed equality.
    // https://www.zotero.org/support/dev/web_api/v3/oauth
    const { http, send } = fakeTransport(
      response(new URLSearchParams(accessFields).toString()),
      response("[]"),
    );
    const credentials = await new ZoteroOAuth1Client(http, crypto, clock)
      .exchangeAccessToken(exchangeInput);
    expect(credentials).toEqual({ apiKey, userId, username: "reader" });
    expect(JSON.stringify(credentials)).not.toContain(accessFields.oauth_token);

    await new ZoteroApiClient(http, crypto).searchItems(
      credentials.userId,
      credentials.apiKey,
      { q: "test" },
    );
    expect(send).toHaveBeenCalledTimes(2);
    const request = send.mock.calls[1]![0];
    expect(new URL(request.url).origin).toBe("https://api.zotero.org");
    expect(new URL(request.url).pathname).toBe(`/users/${userId}/items`);
    expect(request.headers?.["Zotero-API-Key"]).toBe(apiKey);
    expect(request.url).not.toContain(apiKey);
    expect(request.url).not.toContain(accessFields.oauth_token);
  });

  it.each(["oauth_token", "oauth_token_secret"] as const)(
    "rejects an access response missing %s",
    async (missingField) => {
      const fields: Record<string, string> = { ...accessFields };
      delete fields[missingField];
      const { http, send } = fakeTransport(response(new URLSearchParams(fields).toString()));
      await expect(new ZoteroOAuth1Client(http, crypto, clock).exchangeAccessToken(exchangeInput))
        .rejects.toMatchObject({ code: "zotero_oauth_invalid_access_response", httpStatus: 502 });
      expect(send).toHaveBeenCalledTimes(1);
    },
  );

  it("does not disclose an upstream OAuth error body", async () => {
    const marker = "UPSTREAM_OAUTH_ERROR_SECRET_SENTINEL";
    const { http, send } = fakeTransport(response(`oauth_problem=${marker}`, 401));
    const failure: unknown = await new ZoteroOAuth1Client(http, crypto, clock)
      .exchangeAccessToken(exchangeInput)
      .then(() => null, (error: unknown) => error);
    expect(failure).toBeInstanceOf(XenoError);
    expect(failure).toMatchObject({ code: "zotero_oauth_access_failed", httpStatus: 502 });
    expect(String(failure)).not.toContain(marker);
    expect(JSON.stringify(failure)).not.toContain(marker);
    expect(send).toHaveBeenCalledTimes(1);
  });
});

describe("review: Zotero Web API request and response contracts", () => {
  it.each(["item", "note"] as const)(
    "supplies required collection fields for minimal %s creation",
    async (kind) => {
      // https://www.zotero.org/support/dev/web_api/v3/write_requests#creating_an_item
      const { http, send } = fakeTransport(response(JSON.stringify({
        successful: { "0": { key: "ABCD2345", version: 12 } },
        unchanged: {},
        failed: {},
      })));
      const client = new ZoteroApiClient(http, crypto);
      const operation = kind === "item"
        ? client.createItem(userId, apiKey, { itemType: "book", title: "Test book" })
        : client.createNote(userId, apiKey, { note: "<p>Test note</p>" });
      await expect(operation).resolves.toMatchObject({ createdKey: "ABCD2345", version: 12 });

      expect(send).toHaveBeenCalledTimes(1);
      const request = send.mock.calls[0]![0];
      expect(request.method).toBe("POST");
      expect(request.url).toBe(`https://api.zotero.org/users/${userId}/items`);
      expect(JSON.parse(request.body ?? "null")).toMatchObject([{
        itemType: kind === "item" ? "book" : "note",
        tags: [],
        collections: [],
        relations: {},
      }]);
    },
  );

  it.each(["searchItems", "listCollections"] as const)(
    "rejects a non-array %s response instead of reporting an empty library",
    async (operation) => {
      const { http } = fakeTransport(response('{"unexpected":"not an array"}'));
      const client = new ZoteroApiClient(http, crypto);
      const result = operation === "searchItems"
        ? client.searchItems(userId, apiKey, {})
        : client.listCollections(userId, apiKey, {});
      await expect(result).rejects.toMatchObject({ httpStatus: 502 });
    },
  );

  it("reports a per-object write failure without exposing or retrying its body", async () => {
    const marker = "UPSTREAM_WRITE_ERROR_SECRET_SENTINEL";
    const { http, send } = fakeTransport(response(JSON.stringify({
      successful: {},
      unchanged: {},
      failed: { "0": { code: 400, message: marker } },
    })));
    const failure: unknown = await new ZoteroApiClient(http, crypto)
      .createItem(userId, apiKey, { itemType: "book", title: "Test book" })
      .then(() => null, (error: unknown) => error);
    expect(failure).toBeInstanceOf(XenoError);
    expect(failure).toMatchObject({ code: "zotero_create_failed", httpStatus: 502 });
    expect(String(failure)).not.toContain(marker);
    expect(JSON.stringify(failure)).not.toContain(marker);
    expect(send).toHaveBeenCalledTimes(1);
  });
});
