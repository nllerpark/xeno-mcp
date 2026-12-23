import { expect, it } from "vitest";
import { compileOpenApiToIR } from "../src/compiler/compile.js";
import { compiledSchemaToZod } from "../src/compiler/schema.js";
import { IMPORT_VAULT_SECRET_REF } from "../src/compiler/security.js";
import type { ServiceConnectionRecord } from "../src/core/control-plane-store.js";
import { personalZoteroBatchProjection } from "../src/services/zotero/batch-response.js";
import { createZoteroDeclarativeOpenApiSpec, createZoteroDeclarativeReadPolicy } from "../src/services/zotero/declarative-spec.js";

const ir = compileOpenApiToIR(createZoteroDeclarativeOpenApiSpec("123"),
  createZoteroDeclarativeReadPolicy("123", IMPORT_VAULT_SECRET_REF));
const connection: ServiceConnectionRecord = {
  connectionId: "conn_0123456789abcdef", ownerPrincipal: "fixture-owner", alias: "library",
  providerId: "zotero", displayName: "Fixture", providerSubject: "zotero:123",
  authMode: "zotero_personal_read", compiledIr: ir, approvedScopes: ["zotero:read"],
  encryptedCredentialJson: null, credentialExpiresAtMs: null, credentialVersion: 1,
  connectionGeneration: 1, contractRevision: 1, status: "active", createdAtMs: 0, updatedAtMs: 0
};
const item = {
  key: "ABCDEFGH", version: 1, library: { type: "user", id: 123 }, links: {}, meta: { numChildren: 0 },
  data: { key: "ABCDEFGH", version: 1, itemType: "book", title: "Fixture",
    creators: [{ creatorType: "author", firstName: "Test", lastName: "Author" }],
    publicationTitle: "Fixture Journal", DOI: "10.0000/example", date: "1976", collections: [], relations: {} }
};
const expected = {
  key: "ABCDEFGH", version: 1,
  data: { key: "ABCDEFGH", version: 1, itemType: "book", title: "Fixture", date: "1976" }
};

it("projects realistic Zotero envelopes to the exact saved stock batch contract without mutation", () => {
  const before = JSON.stringify({ connection, item });
  for (const operationId of ["getItem", "searchItems"]) {
    const operation = ir.operations.find(op => op.operationId === operationId)!;
    const schema = compiledSchemaToZod(operation.responseSchema!);
    const body = operationId === "getItem" ? item : [item];
    expect(schema.safeParse(body).success).toBe(false);
    const project = personalZoteroBatchProjection(connection, operation)!;
    const projected = project(body);
    expect(schema.parse(projected)).toEqual(operationId === "getItem" ? expected : [expected]);
  }
  expect(JSON.stringify({ connection, item })).toBe(before);
});

it("keeps required fields, nested types and array entries subject to strict validation", () => {
  const operation = ir.operations.find(op => op.operationId === "getItem")!;
  const schema = compiledSchemaToZod(operation.responseSchema!);
  const project = personalZoteroBatchProjection(connection, operation)!;
  for (const body of [
    null, [], { ...item, key: 1 }, { ...item, version: -1 }, { ...item, data: [] },
    { ...item, data: { ...item.data, key: undefined } }, { ...item, data: { ...item.data, version: 0.5 } },
    { ...item, data: { ...item.data, itemType: [] } }, { ...item, data: { ...item.data, title: { value: "bad" } } },
    { ...item, data: { ...item.data, note: { html: "bad" } } }
  ]) expect(schema.safeParse(project(body)).success).toBe(false);
  const list = ir.operations.find(op => op.operationId === "searchItems")!;
  const listSchema = compiledSchemaToZod(list.responseSchema!);
  const projectList = personalZoteroBatchProjection(connection, list)!;
  expect(listSchema.safeParse(projectList([item, null])).success).toBe(false);
  expect(listSchema.safeParse(projectList(Array(101).fill(item))).success).toBe(false);
});

it("normalizes only the collection no-parent false sentinel and preserves invalid parent types", () => {
  const operation = ir.operations.find(op => op.operationId === "listCollections")!;
  const schema = compiledSchemaToZod(operation.responseSchema!);
  const project = personalZoteroBatchProjection(connection, operation)!;
  const collection = { key: "BCDEFGHJ", version: 1, library: {}, links: {}, meta: { numItems: 0 },
    data: { key: "BCDEFGHJ", version: 1, name: "Fixture collection", parentCollection: false, relations: {} } };
  expect(schema.parse(project([collection]))).toEqual([
    { key: "BCDEFGHJ", version: 1, data: { name: "Fixture collection" } }
  ]);
  for (const parentCollection of [true, null, 1, {}])
    expect(schema.safeParse(project([{ ...collection, data: { ...collection.data, parentCollection } }])).success).toBe(false);
});

it("leaves imported, customized and unrelated contracts on their existing strict path", () => {
  const operation = ir.operations.find(op => op.operationId === "getItem")!;
  expect(personalZoteroBatchProjection({ ...connection, authMode: "api_key_header" }, operation)).toBeUndefined();
  expect(personalZoteroBatchProjection({ ...connection, providerSubject: "zotero:456" }, operation)).toBeUndefined();
  expect(personalZoteroBatchProjection({ ...connection, compiledIr: { ...ir, baseOrigin: "https://other.example" } }, operation)).toBeUndefined();
  expect(personalZoteroBatchProjection(connection, { ...operation, method: "POST" })).toBeUndefined();
  expect(personalZoteroBatchProjection(connection, { ...operation, operationId: "custom" })).toBeUndefined();
  expect(personalZoteroBatchProjection(connection, { ...operation, responseSchema: { kind: "string" } })).toBeUndefined();
  const original = operation.responseSchema!;
  if (original.kind !== "object") throw new Error("Expected stock envelope");
  const custom = { ...operation, responseSchema: { ...original, required: ["key", "data"] } };
  expect(personalZoteroBatchProjection(connection, custom)).toBeUndefined();
  expect(compiledSchemaToZod(custom.responseSchema).safeParse(item).success).toBe(false);
});
