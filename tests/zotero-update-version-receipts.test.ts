import { describe, expect, it } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import type { HttpFetchRequest } from "../src/core/runtime.js";
import { ZoteroApiClient } from "../src/services/zotero/client.js";
import { validatedReceipt, zoteroUpdateReceipt } from "../src/services/zotero/results.js";

describe("Zotero update receipt version evidence", () => {
  it.each(["item", "note"] as const)(
    "keeps a %s PATCH response header separate from an unverified item version with one dispatch only",
    async kind => {
      const sent: HttpFetchRequest[] = [];
      const client = new ZoteroApiClient({
        async send(request) {
          sent.push(request);
          expect(request.method).toBe("PATCH");
          expect(new Headers(request.headers).get("If-Unmodified-Since-Version")).toBe("3082");
          return {
            status: 204,
            headers: new Headers({ "Last-Modified-Version": "3088" }),
            bodyText: ""
          };
        }
      }, new WebCryptoProvider());
      const receipt = kind === "item"
        ? await client.updateItem("777", "test-key", {
          itemKey: "ITEM0001", expectedVersion: 3082, title: "Existing title"
        })
        : await client.updateNote("777", "test-key", {
          itemKey: "NOTE0001", expectedVersion: 3082, note: "Existing note"
        });
      expect(receipt).toEqual({
        library: "users/777",
        itemKey: kind === "item" ? "ITEM0001" : "NOTE0001",
        newVersion: null,
        responseVersion: 3088
      });
      expect(validatedReceipt(receipt, "users/777")).toEqual({
        untrustedContent: true, ...receipt
      });
      expect(sent).toHaveLength(1);
      expect(sent.every(request => request.method === "PATCH")).toBe(true);
    }
  );

  it("keeps success receipts usable when a header is absent, malformed, or outside safe integer bounds", () => {
    for (const raw of [null, "", "invalid", "-1", "1.5", "1e3", "9007199254740993"]) {
      const headers = new Headers(raw === null ? {} : { "Last-Modified-Version": raw });
      const receipt = zoteroUpdateReceipt("users/777", "ITEM0001", headers);
      expect(receipt).toEqual({
        library: "users/777", itemKey: "ITEM0001", newVersion: null, responseVersion: null
      });
      expect(validatedReceipt(receipt, "users/777").untrustedContent).toBe(true);
    }
  });

  it("preserves a valid observed header without using either it or the request precondition as newVersion", () => {
    for (const value of [0, 3082, 3088, Number.MAX_SAFE_INTEGER]) {
      const receipt = zoteroUpdateReceipt(
        "users/777", "ITEM0001", new Headers({ "Last-Modified-Version": String(value) })
      );
      expect(receipt.newVersion).toBeNull();
      expect(receipt.responseVersion).toBe(value);
    }
  });

  it("rejects inferred item versions and malformed update receipts while leaving create versions unchanged", () => {
    const update = {
      library: "users/777", itemKey: "ITEM0001", newVersion: null, responseVersion: 3088
    };
    for (const change of [
      { newVersion: 3088 }, { responseVersion: -1 }, { responseVersion: 1.5 },
      { responseVersion: Number.MAX_SAFE_INTEGER + 1 }, { responseVersion: "3088" },
      { itemKey: "../" }, { library: "users/123" }, { extra: "unexpected" }
    ]) expect(() => validatedReceipt({ ...update, ...change }, "users/777")).toThrow("Invalid Zotero write receipt");
    expect(validatedReceipt({
      library: "users/777", createdKey: "ITEM0001", version: 3088
    }, "users/777")).toEqual({
      untrustedContent: true, library: "users/777", createdKey: "ITEM0001", version: 3088
    });
  });
});
