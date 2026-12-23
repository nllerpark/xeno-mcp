/** Portable, declarative subset of a reviewed connection. Never deserialize runtime IR. */
import { batchEffectSchema } from "../compiler/batch-effect.js";
import { z } from "zod";
import { compileOpenApiToIR, IMPORT_VAULT_SECRET_REF, parseSpecDocument } from "../compiler/compile.js";
import type { CompiledOperationIR, CompiledParamIR, CompiledSchema, CompiledServiceIR, CompilerPolicy } from "../compiler/ir.js";
import type { ConnectionAuthMode, ServiceConnectionRecord } from "../core/control-plane-store.js";
import { XenoError } from "../core/types.js";
import { validateOpenApiTreeProved } from "../verified/proved-impl.js";
import { clearOfPortableCredentialsProved, encodePortableOperationIdProved,
  matchingPortableContractProved } from "../verified/proved-connection-portability.js";
import { registeredClickUpResponseSchema } from "../services/clickup/response-contracts.js";
import { isGraphProfileId } from "../services/microsoft/graph-oauth.js";

export const MAX_CONFIG_BYTES = 512 * 1024;
const envelope = { format: "xeno-connection", version: 1 } as const;
const header = { format: z.literal(envelope.format), version: z.literal(envelope.version) };
const schemeName = z.string().regex(/^[a-zA-Z0-9_.-]{1,128}$/);
const nonportableText = /[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069\ud800-\udfff]/u;
const config = z.discriminatedUnion("kind", [
  z.strictObject({ ...header, kind: z.literal("managed"), profile: z.enum(["ms-todo", "ms-onenote", "zotero"]) }),
  z.strictObject({
    ...header, kind: z.literal("api"),
    serviceId: z.string().regex(/^[a-z][a-z0-9_-]{1,31}$/),
    baseOrigin: z.string().max(512), basePath: z.string().max(2048),
    respectBackoffHeaders: z.boolean(),
    auth: z.discriminatedUnion("type", [
      z.strictObject({ type: z.literal("none") }),
      z.strictObject({ type: z.literal("bearer"), schemeName }),
      z.strictObject({ type: z.literal("apiKeyAuthorization"), schemeName }),
      z.strictObject({ type: z.literal("apiKeyHeader"), schemeName, headerName: z.string().max(64) })
    ]),
    operations: z.array(z.strictObject({
      method: z.enum(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]),
      path: z.string().max(2048).startsWith("/"),
      operationId: z.string().optional(),
      toolName: z.string().max(64), requiredScope: z.string().max(128), effect: z.enum(["read", "write"]),
      parameters: z.array(z.strictObject({
        name: z.string().max(64), in: z.enum(["query", "path"]), required: z.boolean(), schema: z.json()
      })).max(128),
      batchEffect: batchEffectSchema.optional(),
      jsonDelete: z.boolean(),
      body: z.strictObject({ required: z.boolean(), schema: z.json() }).nullable(),
      response: z.json()
    })).min(1).max(64)
  })
]);
type ApiConfig = Extract<z.infer<typeof config>, { kind: "api" }>;

export function configurationNotPortable(): never {
  throw new XenoError("configuration_not_portable", "This connection needs a new provider setup or a fresh specification.", 409);
}

// Omit descriptions, defaults, examples and all unspecified fields, including in nested schemas.
function schema(s: CompiledSchema): Record<string, unknown> {
  const type = "nullable" in s && s.nullable ? [s.kind, "null"] : s.kind;
  switch (s.kind) {
    case "object": return { type, additionalProperties: false, required: s.required,
      properties: Object.fromEntries(Object.entries(s.properties).map(([key, value]) => [key, schema(value)])) };
    case "array": return { type, items: schema(s.items), minItems: s.minItems, maxItems: s.maxItems };
    case "string": return { type, minLength: s.minLength, maxLength: s.maxLength, pattern: s.pattern, enum: s.enum };
    case "integer":
    case "number": return { type, minimum: s.minimum, maximum: s.maximum, enum: s.enum };
    case "boolean": return { type };
  }
}

function projectApi(ir: CompiledServiceIR) {
  const { auth, baseOrigin, basePath, serviceId, respectBackoffHeaders } = ir;
  if (Object.keys(ir.staticHeaders).length || auth.type === "oauth2AuthorizationCode") return configurationNotPortable();
  return {
    ...envelope, kind: "api", serviceId, baseOrigin, basePath, respectBackoffHeaders,
    auth: auth.type === "none" ? { type: "none" } : { type: auth.type, schemeName: auth.schemeName,
      ...(auth.type === "apiKeyHeader" ? { headerName: auth.headerName } : {}) },
    operations: ir.operations.map(op => {
      if (op.trustedExtension || (op.requestBody && op.requestBody.contentType !== "application/json")) return configurationNotPortable();
      if (!op.pathTemplate.startsWith(basePath)) return configurationNotPortable();
      const path = op.pathTemplate.slice(basePath.length) || "/";
      return {
        method: op.method, path, operationId: encodePortableOperationIdProved(`${op.method} ${path}`, op.operationId),
        batchEffect: op.batchEffect, effect: op.effect, toolName: op.toolName, requiredScope: op.requiredScope,
        parameters: [...op.pathParams, ...op.queryParams].map(p => ({
          in: p.location, name: p.name, required: p.required, schema: schema(p.schema)
        })),
        body: op.requestBody && { required: op.requestBody.required, schema: schema(op.requestBody.schema) },
        jsonDelete: Boolean(op.fixedDeleteJsonContentType),
        response: op.responseSchema && schema(op.responseSchema)
      };
    })
  };
}

function compileConfig(input: ApiConfig) {
  const { auth, serviceId, baseOrigin, basePath, respectBackoffHeaders } = input;
  const paths: Record<string, Record<string, unknown>> = Object.create(null);
  const content = (schema: unknown) => ({ "application/json": { schema } });
  for (const op of input.operations) {
    const item = paths[op.path] ??= {};
    item[op.method.toLowerCase()] = {
      operationId: op.operationId,
      parameters: op.jsonDelete ? [...op.parameters, { in: "header", name: "Content-Type", required: true,
        schema: { type: "string", const: "application/json" } }] : op.parameters,
      requestBody: op.body ? { required: op.body.required, content: content(op.body.schema) } : undefined,
      responses: op.batchEffect?.success === 204 ? { "204": {} } :
        op.response === null ? undefined : { [op.batchEffect?.success ?? 200]: { content: content(op.response) } }
    };
  }
  const scheme = auth.type === "bearer" ? { type: "http", scheme: "bearer" }
    : { type: "apiKey", in: "header", name: auth.type === "apiKeyHeader" ? auth.headerName : "Authorization" };
  const specInput = {
    openapi: "3.1.0", servers: [{ url: baseOrigin + basePath }], paths,
    ...(auth.type === "none" ? {} : {
      components: { securitySchemes: { [auth.schemeName]: scheme } }, security: [{ [auth.schemeName]: [] }]
    })
  };
  // These flags allow a validation-only compile. HTTP admission requires a separate
  // review of this exact file and fresh approvals before registration.
  const policy: CompilerPolicy = {
    serviceId, baseOrigin, basePath, respectBackoffHeaders,
    auth: auth.type === "none" ? auth : { ...auth, secretRef: IMPORT_VAULT_SECRET_REF },
    allowWrite: input.operations.some(op => op.effect === "write"),
    allowDestructive: input.operations.some(op => op.method === "DELETE" || op.batchEffect?.kind === "custom"),
    operations: input.operations.map(op => ({
      operationKey: op.method + " " + op.path, effect: op.effect, toolName: op.toolName, requiredScope: op.requiredScope,
      batchEffect: op.batchEffect, explicitWriteApproval: op.effect === "write", explicitDestructiveApproval: op.method === "DELETE" || op.batchEffect?.kind === "custom"
    }))
  };
  const ir = compileOpenApiToIR(specInput, policy);
  // Also close the schema subtree: the OpenAPI compiler may ignore annotations,
  // but nothing outside the exact portable grammar may survive file admission.
  if (!matchingPortableContractProved(canonical(projectApi(ir)), canonical(input))) throw new Error();
  return { specInput, policy, ir };
}

function canonical(value: unknown) {
  return JSON.stringify(value, (_, v) => v && typeof v === "object" && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v);
}

export function readConfiguration(raw: string) {
  if (new TextEncoder().encode(raw).length > MAX_CONFIG_BYTES) {
    throw new XenoError("configuration_too_large", "Configuration exceeds 512 KiB", 413);
  }
  try {
    // Bound depth before recursive parsing. The spec reader also rejects duplicate JSON keys.
    if (!validateOpenApiTreeProved(JSON.parse(raw)).ok) throw new Error();
    const parsed = parseSpecDocument(raw, "json");
    JSON.stringify(parsed, (key, value) => {
      if (["__proto__", "constructor", "prototype", "$ref"].includes(key) ||
          nonportableText.test(key) ||
          (typeof value === "number" && !Number.isFinite(value)) ||
          (typeof value === "string" && nonportableText.test(value))) throw new Error();
      return value;
    });
    const input = config.parse(parsed);
    return input.kind === "managed" ? { kind: input.kind, profile: input.profile }
      : { kind: input.kind, ...compileConfig(input) };
  } catch {
    throw new XenoError("invalid_configuration", "Invalid or unsupported XENO configuration. Use a version 1 export.", 400);
  }
}

/** Include wire JSON, decoded keys/strings and one pass of UTF-8 percent decoding. */
export function configurationIsClear(rawDocuments: readonly string[], values: readonly string[]): boolean {
  if (values.some(value => /[\ud800-\udfff]/u.test(value))) return false;
  const texts: string[] = [];
  const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
  const add = (text: string) => {
    texts.push(text);
    if (text.includes("%")) {
      texts.push(text.replace(/(?:%[0-9a-f]{2})+/gi, run => {
        const bytes = new Uint8Array(run.length / 3);
        for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
        return decoder.decode(bytes);
      }));
    }
  };
  for (const raw of rawDocuments) {
    add(raw);
    JSON.parse(raw, (key, value) => {
      if (key) add(key);
      if (typeof value === "string") add(value);
      return value;
    });
  }
  return clearOfPortableCredentialsProved(texts, values);
}

// Compare compiled runtime data as well as the declarative file. The latter cannot
// detect drift in derived egress, scopes, or runtime response-schema selection.
export function portableOperationExecution(ir: CompiledServiceIR, op: CompiledOperationIR) {
  const parameter = ({ description, schema: compiled, ...fields }: CompiledParamIR) => ({ ...fields, schema: schema(compiled) });
  const { description, pathParams, queryParams, requestBody, responseSchema, ...fields } = op;
  const effectiveResponse = registeredClickUpResponseSchema(ir, op);
  return {
    ...fields, pathParams: pathParams.map(parameter), queryParams: queryParams.map(parameter),
    requestBody: requestBody && { ...requestBody, schema: schema(requestBody.schema) },
    responseSchema: responseSchema && schema(responseSchema),
    effectiveResponse: effectiveResponse && schema(effectiveResponse)
  };
}

function executionContract(ir: CompiledServiceIR) {
  const { sourceSpecVersion, auth, operations, ...service } = ir;
  return canonical({
    ...service,
    auth: "secretRef" in auth ? { ...auth, secretRef: IMPORT_VAULT_SECRET_REF } : auth,
    operations: operations.map(op => portableOperationExecution(ir, op))
  });
}

export function preparePortableApiConfiguration(ir: CompiledServiceIR) {
  const configuration = JSON.stringify(projectApi(ir));
  const parsed = readConfiguration(configuration);
  if (parsed.kind !== "api" ||
      !matchingPortableContractProved(executionContract(ir), executionContract(parsed.ir))) return configurationNotPortable();
  return { configuration, parsed };
}

const portableAuthMode = {
  none: "none", bearer: "bearer_secret", apiKeyAuthorization: "api_key_authorization", apiKeyHeader: "api_key_header"
} as const satisfies Record<Exclude<CompiledServiceIR["auth"]["type"], "oauth2AuthorizationCode">, ConnectionAuthMode>;

export function prepareConfiguration(conn: ServiceConnectionRecord) {
  if (conn.authMode === "academic_search") return configurationNotPortable();
  const managed = conn.authMode === "oauth2_graph_managed" && isGraphProfileId(conn.providerId) ? conn.providerId
    : conn.authMode === "zotero_personal_read" ? "zotero" : null;
  if (conn.status === "deleted") return configurationNotPortable();
  if (managed) {
    // Managed profiles rebuild account-specific paths only after the provider callback.
    const configuration = JSON.stringify({ ...envelope, kind: "managed", profile: managed });
    return { configuration, parsed: readConfiguration(configuration) };
  }
  const ir = conn.compiledIr;
  if (ir.auth.type === "oauth2AuthorizationCode" || portableAuthMode[ir.auth.type] !== conn.authMode) {
    return configurationNotPortable();
  }
  const { approvedScopes } = conn;
  if (conn.contractRevision === 1 ? canonical(approvedScopes) !== canonical(ir.supportedScopes)
    : !ir.supportedScopes.every(scope => approvedScopes.includes(scope))) return configurationNotPortable();
  return preparePortableApiConfiguration(ir);
}
