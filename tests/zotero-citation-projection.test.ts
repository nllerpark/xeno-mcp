import { describe, expect, it } from "vitest";
import { compileOpenApiToIR } from "../src/compiler/compile.js";
import { compiledSchemaToZod } from "../src/compiler/schema.js";
import {
  createZoteroDeclarativeOpenApiSpec,
  createZoteroDeclarativeReadPolicy
} from "../src/services/zotero/declarative-spec.js";
import {
  projectZoteroCitationMetadata,
  projectZoteroRead
} from "../src/services/zotero/results.js";

const journal = {
  key: "ABCDEFGH",
  version: 3082,
  library: { type: "user", id: 123, name: "Private library" },
  links: { self: { href: "https://invalid.example/private" } },
  meta: { creatorSummary: "Researcher et al." },
  data: {
    key: "ABCDEFGH", version: 3082, itemType: "journalArticle",
    title: "Bibliographic fixture", date: "2026-12-23",
    abstractNote: "An abstract remains in the existing contract.",
    url: "https://doi.org/10.0000/example", extra: "Existing text",
    creators: [
      { creatorType: "author", firstName: "Junhu", lastName: "Park" },
      { creatorType: "author", name: "Example Research Group" }
    ],
    DOI: "10.0000/example", publicationTitle: "Example Journal",
    journalAbbreviation: "Ex. J.", volume: "12", issue: "3",
    pages: "1–9", publisher: "Example Press", place: "Seoul",
    ISBN: "", ISSN: "1234-5678", language: "en"
  }
};

const ir = compileOpenApiToIR(
  createZoteroDeclarativeOpenApiSpec("123"),
  createZoteroDeclarativeReadPolicy("123")
);

function metadata(row: unknown = journal) {
  return projectZoteroCitationMetadata("getItem", row, "123", "ABCDEFGH");
}

describe("bounded Zotero citation metadata sidecar", () => {
  it("preserves authors, DOI and citation fields without changing the saved compiled data contract", () => {
    const before = structuredClone(journal);
    const operation = ir.operations.find(op => op.operationId === "getItem")!;
    const validator = compiledSchemaToZod(operation.responseSchema!);
    const core = projectZoteroRead("getItem", journal, "123", "ABCDEFGH");
    expect(validator.parse(core)).toEqual({
      key: journal.key, version: journal.version,
      data: {
        key: journal.key, version: journal.version, itemType: journal.data.itemType,
        title: journal.data.title, date: journal.data.date,
        abstractNote: journal.data.abstractNote, url: journal.data.url, extra: journal.data.extra
      }
    });
    const sidecar = metadata()!;
    expect(sidecar.schemaVersion).toBe(1);
    expect(sidecar.library).toBe("users/123");
    expect(sidecar.items).toEqual([{
      key: journal.key, version: journal.version, itemType: journal.data.itemType,
      creators: journal.data.creators, DOI: journal.data.DOI,
      publicationTitle: journal.data.publicationTitle,
      journalAbbreviation: journal.data.journalAbbreviation,
      volume: "12", issue: "3", pages: "1–9", publisher: "Example Press",
      place: "Seoul", ISBN: "", ISSN: "1234-5678", language: "en"
    }]);
    expect(validator.safeParse({ ...core, data: { ...(core as typeof journal).data, DOI: journal.data.DOI } }).success).toBe(false);
    expect(journal).toEqual(before);
  });

  it("keeps search records in order and joins sidecar entries by key and version", () => {
    const second = structuredClone(journal);
    second.key = second.data.key = "HGFEDCBA";
    second.version = second.data.version = 3083;
    const sidecar = projectZoteroCitationMetadata("searchItems", [journal, second], "123")!;
    expect(sidecar.items.map(row => [row.key, row.version])).toEqual([
      ["ABCDEFGH", 3082], ["HGFEDCBA", 3083]
    ]);
    expect(projectZoteroCitationMetadata("searchItems", [], "123")).toEqual({
      schemaVersion: 1, library: "users/123", items: []
    });
  });

  it("does not invent missing citation metadata or copy raw secret-bearing extras and links", () => {
    const raw = {
      ...journal, apiKey: "SECRET_MARKER", authorization: "SECRET_MARKER",
      headers: { "Zotero-API-Key": "SECRET_MARKER" },
      data: {
        key: journal.key, version: journal.version, itemType: "book", title: "Fixture",
        extra: "SECRET_MARKER", relations: { "SECRET_MARKER": true },
        secret: "SECRET_MARKER", url: "https://invalid.example/SECRET_MARKER",
        creators: [{ creatorType: "author", name: "Example", apiKey: "SECRET_MARKER" }]
      }
    };
    const sidecar = metadata(raw)!;
    expect(sidecar.items).toEqual([{
      key: journal.key, version: journal.version, itemType: "book",
      creators: [{ creatorType: "author", name: "Example" }]
    }]);
    expect(JSON.stringify(sidecar)).not.toContain("SECRET_MARKER");
    expect(JSON.stringify(sidecar)).not.toContain("invalid.example");
  });

  it("rejects malformed fields instead of silently dropping or coercing citation values", () => {
    for (const data of [
      { ...journal.data, DOI: 12 },
      { ...journal.data, publicationTitle: null },
      { ...journal.data, creators: {} },
      { ...journal.data, creators: [{ creatorType: "author", name: 12 }] },
      { ...journal.data, creators: [{ creatorType: "author" }] },
      { ...journal.data, creators: [{ creatorType: "author", name: "Group", lastName: "Person" }] },
      { ...journal.data, pages: ["1", "9"] },
      { ...journal.data, itemType: "" }
    ]) expect(metadata({ ...journal, data })).toBeNull();
  });

  it("preserves the maximum allowed creator list and rejects an extra creator without truncation", () => {
    const creator = { creatorType: "author", firstName: "A", lastName: "B" };
    const fifty = { ...journal, data: { ...journal.data, creators: Array.from({ length: 50 }, () => ({ ...creator })) } };
    expect(metadata(fifty)!.items[0]!.creators).toHaveLength(50);
    expect(metadata({ ...fifty, data: { ...fifty.data, creators: [...fifty.data.creators, creator] } })).toBeNull();
    expect(metadata({ ...journal, data: { ...journal.data, DOI: "x".repeat(2049) } })).toBeNull();
    expect(metadata({ ...journal, data: { ...journal.data, publicationTitle: "x".repeat(2001) } })).toBeNull();
    expect(metadata({ ...journal, data: { ...journal.data, creators: [{ ...creator, lastName: "x".repeat(257) }] } })).toBeNull();
  });

  it("retains library, requested item and envelope/data identity checks", () => {
    for (const raw of [
      { ...journal, key: "HGFEDCBA" },
      { ...journal, version: 3083 },
      { ...journal, data: { ...journal.data, key: "HGFEDCBA" } },
      { ...journal, data: { ...journal.data, version: 3083 } },
      { ...journal, library: { type: "user", id: 456 } },
      { ...journal, library: { type: "group", id: 123 } }
    ]) expect(metadata(raw)).toBeNull();
    expect(projectZoteroCitationMetadata("getItem", journal, "123", "HGFEDCBA")).toBeNull();
    expect(projectZoteroCitationMetadata("getItem", journal, "../123", "ABCDEFGH")).toBeNull();
  });

  it("rejects unsupported operations, malformed containers and more than 100 records", () => {
    expect(projectZoteroCitationMetadata("listCollections", [journal], "123")).toBeNull();
    expect(projectZoteroCitationMetadata("createItem", journal, "123", "ABCDEFGH")).toBeNull();
    for (const raw of [null, {}, "bad", [journal, null], Array(101).fill(journal)])
      expect(projectZoteroCitationMetadata("searchItems", raw, "123")).toBeNull();
  });

  it("enforces a UTF-8 aggregate byte budget even when every field is within its individual bound", () => {
    const rows = Array.from({ length: 60 }, (_, i) => {
      const key = "A" + String(i).padStart(7, "0");
      return { key, version: 1, data: { key, version: 1, itemType: "book",
        publicationTitle: "한".repeat(2000) } };
    });
    expect(projectZoteroCitationMetadata("searchItems", rows.slice(0, 20), "123")).not.toBeNull();
    expect(projectZoteroCitationMetadata("searchItems", rows, "123")).toBeNull();
  });
});
