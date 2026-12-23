import type { CompiledOperationIR, CompiledSchema } from "../../compiler/ir.js";
import { compileSchema } from "../../compiler/schema.js";
import { IMPORT_VAULT_SECRET_REF } from "../../compiler/security.js";
import { isRecord } from "../../compiler/spec.js";
import type { ServiceConnectionRecord } from "../../core/control-plane-store.js";
import { createZoteroDeclarativeOpenApiSpec } from "./declarative-spec.js";

const document = createZoteroDeclarativeOpenApiSpec("1");
const itemSchema = { $ref: "#/components/schemas/ZoteroItemEnvelope" };
const collectionSchema = { $ref: "#/components/schemas/ZoteroCollectionEnvelope" };

function signature(schema: CompiledSchema | null): string {
  return JSON.stringify(schema, (_key, value: unknown) =>
    isRecord(value) ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) : value
  );
}

const stock = [
  { id: "searchItems", path: "/items", array: true, collection: false,
    schema: compileSchema(document, { type: "array", maxItems: 100, items: itemSchema }, "Zotero items") },
  { id: "listCollections", path: "/collections", array: true, collection: true,
    schema: compileSchema(document, { type: "array", maxItems: 100, items: collectionSchema }, "Zotero collections") },
  { id: "getItem", path: "/items/{itemKey}", array: false, collection: false,
    schema: compileSchema(document, itemSchema, "Zotero item") }
].map(entry => ({ ...entry, signature: signature(entry.schema) }));

function declaredObject(value: unknown, schema: CompiledSchema): unknown {
  if (!isRecord(value) || schema.kind !== "object") return value;
  return Object.fromEntries(Object.keys(schema.properties).filter(key => Object.hasOwn(value, key))
    .map(key => [key, value[key]]));
}

/**
 * Zotero's provider envelope is larger than the stock batch result contract.
 * Project only that exact personal-read contract, then let its original strict
 * validator check every retained value. Imported/custom contracts stay strict.
 */
export function personalZoteroBatchProjection(
  connection: ServiceConnectionRecord, operation: CompiledOperationIR
): ((body: unknown) => unknown) | undefined {
  const ir = connection.compiledIr;
  if (connection.authMode !== "zotero_personal_read" || connection.providerId !== "zotero" ||
      ir.sourceSpecVersion !== "openapi-3.1" || ir.baseOrigin !== "https://api.zotero.org" ||
      !/^zotero:[1-9][0-9]{0,19}$/.test(connection.providerSubject) ||
      ir.basePath !== "/users/" + connection.providerSubject.slice(7) ||
      ir.auth.type !== "apiKeyHeader" || ir.auth.schemeName !== "zoteroApiKey" ||
      ir.auth.headerName.toLowerCase() !== "zotero-api-key" || ir.auth.secretRef !== IMPORT_VAULT_SECRET_REF ||
      operation.method !== "GET" || operation.effect !== "read" || operation.requestBody !== null ||
      operation.trustedExtension !== null || operation.requiredScope !== "zotero:read") return;
  const entry = stock.find(candidate => operation.operationId === candidate.id &&
    operation.pathTemplate === ir.basePath + candidate.path &&
    signature(operation.responseSchema) === candidate.signature);
  if (!entry) return;
  const envelopeSchema = entry.schema.kind === "array" ? entry.schema.items : entry.schema;
  if (envelopeSchema.kind !== "object") return;
  const dataSchema = envelopeSchema.properties.data!;
  const project = (value: unknown) => {
    const envelope = declaredObject(value, envelopeSchema);
    if (!isRecord(envelope) || !Object.hasOwn(envelope, "data")) return envelope;
    const data = declaredObject(envelope.data, dataSchema);
    // The API's false no-parent sentinel maps to the contract's absent optional field.
    if (entry.collection && isRecord(data) && data.parentCollection === false) delete data.parentCollection;
    return { ...envelope, data };
  };
  return body => entry.array && Array.isArray(body) ? body.map(project) : entry.array ? body : project(body);
}
