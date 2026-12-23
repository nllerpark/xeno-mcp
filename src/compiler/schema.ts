/**
 * XENO / XENOMORPH — Strict local $ref resolver, JSON Schema subset compiler, and Zod builder.
 * Rejects remote/relative $ref, circular refs, combinators (oneOf/anyOf/allOf/not),
 * open objects (additionalProperties != false), binary formats, and excessive depth.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { z } from "zod";
import { type CompiledOperationIR, type CompiledSchema, CompilerError } from "./ir.js";
import { decideSchemaBounds } from "../verified/bridge.js";

const MAX_SCHEMA_DEPTH = 8;
const MAX_SCHEMA_NODES = 1024;
const MAX_OBJECT_PROPERTIES = 64;
const MAX_ARRAY_ITEMS_CAP = 200;
const MAX_ENUM_VALUES = 64;
const MAX_REGEX_LENGTH = 128;
const MAX_QUANTIFIER_BOUND = 1000;

interface SchemaCompileContext {
  nodes: number;
  allowNullableResponseTypes: boolean;
  sawNullableType?: true;
  unsupportedNullableResponseKeyword?: { path: string; keyword: string };
}

/**
 * Static screening against common ReDoS (catastrophic backtracking) regex patterns.
 * Rejects backreferences, lookarounds, nested quantifiers, quantified alternation groups,
 * excessive repetition bounds, and overly long patterns.
 *
 * NOTE: Static pattern screening rejects common catastrophic backtracking classes; it is
 * NOT a complete mathematical proof of linear-time evaluation across all JS engines.
 */
export function validateSafeRegexPattern(pattern: string, pathLabel: string): string {
  if (typeof pattern !== "string" || pattern.length === 0 || pattern.length > MAX_REGEX_LENGTH) {
    throw new CompilerError(
      "unsafe_regex_pattern",
      `Regex pattern at '${pathLabel}' must be 1..${MAX_REGEX_LENGTH} characters`
    );
  }
  if (/[\x00-\x1f\x7f]/.test(pattern)) {
    throw new CompilerError("unsafe_regex_pattern", `Control characters in regex at '${pathLabel}'`);
  }
  // Reject backreferences (\1..\9) and lookarounds ((?=...), (?!...), (?<=...), (?<!...))
  if (/\\[1-9]/.test(pattern) || /\(\?[=!<]/.test(pattern)) {
    throw new CompilerError(
      "unsafe_regex_pattern",
      `Backreferences and lookarounds in regex at '${pathLabel}' are forbidden (ReDoS risk)`
    );
  }
  // Reject consecutive quantifiers such as ++, *+, +*, **
  if (/[+*]\s*[+*?]/.test(pattern)) {
    throw new CompilerError(
      "unsafe_regex_pattern",
      `Stacked quantifiers in regex at '${pathLabel}' are forbidden (ReDoS risk)`
    );
  }
  // Reject groups containing internal quantifiers or alternation that are themselves quantified
  // e.g. (a+)+, ([a-z]+)*, (a|aa)+, (?:a|ab){2,10}
  if (/\((?:[^()\\]|\\.)*(?:[+*]|\{\d*,?\d*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d*,?\d*\})/.test(pattern)) {
    throw new CompilerError(
      "unsafe_regex_pattern",
      `Nested quantified group in regex at '${pathLabel}' is forbidden (ReDoS risk)`
    );
  }
  if (/\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d*,?\d*\})/.test(pattern)) {
    throw new CompilerError(
      "unsafe_regex_pattern",
      `Quantified alternation group in regex at '${pathLabel}' is forbidden (ReDoS risk)`
    );
  }
  // Reject adjacent unbounded wildcard/class repetitions (e.g., .*.*, .+.+, \s*\s*)
  if (/(\.\*\.\*|\.\+\.\+|\\s\*\\s\*|\\w\+\\w\+|\\d\+\\d\+)/.test(pattern)) {
    throw new CompilerError(
      "unsafe_regex_pattern",
      `Adjacent unbounded repetition in regex at '${pathLabel}' is forbidden (ReDoS risk)`
    );
  }
  // Bound explicit repetition counts {m,n}
  const braceMatches = pattern.matchAll(/\{(\d+)(?:,(\d*))?\}/g);
  for (const m of braceMatches) {
    const low = Number(m[1]);
    const high = m[2] !== undefined && m[2] !== "" ? Number(m[2]) : low;
    if (low > MAX_QUANTIFIER_BOUND || high > MAX_QUANTIFIER_BOUND) {
      throw new CompilerError(
        "unsafe_regex_pattern",
        `Repetition quantifier in regex at '${pathLabel}' exceeds max bound ${MAX_QUANTIFIER_BOUND}`
      );
    }
  }
  try {
    new RegExp(pattern);
  } catch {
    throw new CompilerError("invalid_schema", `Malformed regex pattern at '${pathLabel}'`);
  }
  return pattern;
}

const ALLOWED_LOCAL_REF_RE = /^#\/components\/(schemas|parameters|requestBodies)\/([A-Za-z0-9._-]+)$/;

const FORBIDDEN_SCHEMA_KEYS = [
  "oneOf",
  "anyOf",
  "allOf",
  "not",
  "discriminator",
  "patternProperties",
  "if",
  "then",
  "else",
  "dependentSchemas",
  "dependentRequired",
  "unevaluatedProperties",
  "xml",
  "externalDocs"
] as const;

const SCHEMA_ANNOTATIONS = new Set([
  "$comment", "title", "description", "default", "example", "examples",
  "deprecated", "readOnly", "writeOnly"
]);

const SUPPORTED_TYPE_KEYWORDS = new Map<string, readonly string[]>([
  ["string", ["minLength", "maxLength", "pattern"]],
  ["integer", ["minimum", "maximum"]],
  ["number", ["minimum", "maximum"]],
  ["boolean", []],
  ["array", ["items", "minItems", "maxItems"]],
  ["object", ["properties", "required", "additionalProperties"]]
]);

function checkNullableResponseKeywords(
  context: SchemaCompileContext,
  schema: Record<string, unknown>,
  path: string,
  supportedKeywords: readonly string[]
): void {
  if (!context.allowNullableResponseTypes || context.unsupportedNullableResponseKeyword) return;
  const keyword = Object.keys(schema).find(key => !SCHEMA_ANNOTATIONS.has(key) && !supportedKeywords.includes(key));
  if (keyword !== undefined) context.unsupportedNullableResponseKeyword = { path, keyword };
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/**
 * Resolve ONLY strictly local `#/components/{schemas,parameters,requestBodies}/<name>` JSON pointers.
 * Rejects any remote URL, relative file path, traversal, or unallowlisted section.
 */
export function resolveLocalComponentRef(
  doc: Record<string, unknown>,
  ref: string,
  expectedSection: "schemas" | "parameters" | "requestBodies"
): Record<string, unknown> {
  const match = ALLOWED_LOCAL_REF_RE.exec(ref);
  if (!match) {
    throw new CompilerError(
      "unsupported_ref",
      `Disallowed $ref '${ref}': only local #/components/${expectedSection}/<name> references are permitted`
    );
  }
  const [, section, name] = match;
  if (section !== expectedSection) {
    throw new CompilerError(
      "mismatched_ref_section",
      `$ref '${ref}' does not target #/components/${expectedSection}/`
    );
  }
  const components = doc.components;
  if (!isRecord(components)) {
    throw new CompilerError("unresolved_ref", `Missing components section for $ref '${ref}'`);
  }
  const bucket = components[section];
  if (!isRecord(bucket) || !Object.prototype.hasOwnProperty.call(bucket, name!)) {
    throw new CompilerError("unresolved_ref", `Unresolved local $ref '${ref}'`);
  }
  const target = bucket[name!];
  if (!isRecord(target)) {
    throw new CompilerError("invalid_ref_target", `Target of $ref '${ref}' must be an object`);
  }
  return target;
}

export function compileSchema(
  doc: Record<string, unknown>,
  rawSchema: unknown,
  pathLabel: string,
  allowNullableResponseTypes = false
): CompiledSchema {
  const context: SchemaCompileContext = { nodes: 0, allowNullableResponseTypes };
  const schema = compileSchemaNode(doc, rawSchema, pathLabel, 0, new Set(), context);
  // Preserve the existing subset for responses that don't use a nullable type array.
  const unsupported = context.unsupportedNullableResponseKeyword;
  if (context.sawNullableType && unsupported) {
    throw new CompilerError(
      "unsupported_schema_construct",
      `Schema at '${unsupported.path}' uses unsupported keyword '${unsupported.keyword}' in a response schema with nullable types`
    );
  }
  return schema;
}

function compileSchemaNode(
  doc: Record<string, unknown>,
  rawSchema: unknown,
  pathLabel: string,
  depth: number,
  visitedRefs: ReadonlySet<string>,
  context: SchemaCompileContext
): CompiledSchema {
  context.nodes += 1;
  // Authoritative Lean-proved schema resource-bound gate (`verifySchemaBounds`)
  const earlyBounds = decideSchemaBounds({
    depth,
    nodeCount: context.nodes,
    hasUnsupportedCombinator: false,
    hasRemoteRef: false,
    hasCycle: false,
    propCount: 0,
    maxItems: 0,
    patternLen: 0,
    patternSafe: true
  });
  if (!earlyBounds.accept) {
    if (earlyBounds.reason === "schema_depth_exceeded") {
      throw new CompilerError(
        "schema_too_deep",
        `Schema at '${pathLabel}' exceeds maximum nesting depth (${MAX_SCHEMA_DEPTH})`
      );
    }
    throw new CompilerError(
      "schema_node_budget_exceeded",
      `Schema compilation at '${pathLabel}' exceeded total expanded node budget (${MAX_SCHEMA_NODES}; guards against acyclic $ref DAG amplification)`
    );
  }
  if (depth > MAX_SCHEMA_DEPTH) {
    throw new CompilerError(
      "schema_depth_exceeded",
      `Schema at '${pathLabel}' exceeds maximum supported nesting depth (${MAX_SCHEMA_DEPTH})`
    );
  }
  if (!isRecord(rawSchema)) {
    throw new CompilerError("invalid_schema", `Schema at '${pathLabel}' must be an object`);
  }

  if (rawSchema.$ref !== undefined) {
    if (typeof rawSchema.$ref !== "string") {
      throw new CompilerError("invalid_ref", `Non-string $ref at '${pathLabel}'`);
    }
    const ref = rawSchema.$ref;
    if (visitedRefs.has(ref)) {
      throw new CompilerError("circular_ref", `Circular $ref detected at '${ref}'`);
    }
    const resolved = resolveLocalComponentRef(doc, ref, "schemas");
    const nextVisited = new Set(visitedRefs);
    nextVisited.add(ref);
    if (Array.isArray(rawSchema.type) && rawSchema.type.includes("null")) context.sawNullableType = true;
    checkNullableResponseKeywords(context, rawSchema, pathLabel, ["$ref"]);
    return compileSchemaNode(doc, resolved, pathLabel, depth + 1, nextVisited, context);
  }

  for (const forbidden of FORBIDDEN_SCHEMA_KEYS) {
    if (rawSchema[forbidden] !== undefined) {
      throw new CompilerError(
        "unsupported_schema_construct",
        `Schema at '${pathLabel}' uses unsupported construct '${forbidden}'`
      );
    }
  }

  if (rawSchema.nullable === true) {
    throw new CompilerError(
      "unsupported_schema_construct",
      `Schema at '${pathLabel}' uses unsupported 'nullable: true'; use explicit non-null types`
    );
  }

  let rawType = rawSchema.type;
  let nullable = false;
  if (Array.isArray(rawType)) {
    const nonNullType = rawType.find(type => type !== "null");
    if (context.allowNullableResponseTypes && rawType.length === 2 && rawType.includes("null") &&
        ["string", "integer", "number", "boolean", "object"].includes(nonNullType)) {
      nullable = true;
      context.sawNullableType = true;
      rawType = nonNullType;
    } else {
      throw new CompilerError(
        "unsupported_schema_construct",
        `Schema at '${pathLabel}' uses an unsupported OpenAPI 3.1 multi-type array`
      );
    }
  }
  if (typeof rawType !== "string") {
    throw new CompilerError(
      "missing_schema_type",
      `Schema at '${pathLabel}' must declare an explicit primitive, array, or object 'type'`
    );
  }

  const typeKeywords = SUPPORTED_TYPE_KEYWORDS.get(rawType) ?? [];
  // String enums use a separate validator that does not apply the other string constraints.
  const allowsEnum = !nullable && (rawType === "integer" || rawType === "number" ||
    (rawType === "string" && !typeKeywords.some(key => Object.hasOwn(rawSchema, key))));
  checkNullableResponseKeywords(context, rawSchema, pathLabel,
    ["type", ...typeKeywords, ...(allowsEnum ? ["enum"] : [])]);

  const description = typeof rawSchema.description === "string" ? rawSchema.description.slice(0, 512) : undefined;

  if (rawType === "string") {
    if (rawSchema.format === "binary" || rawSchema.format === "byte") {
      throw new CompilerError(
        "unsupported_schema_format",
        `Binary/byte string format at '${pathLabel}' is not supported`
      );
    }
    let minLength: number | undefined;
    let maxLength: number | undefined;
    if (rawSchema.minLength !== undefined) {
      if (typeof rawSchema.minLength !== "number" || !Number.isInteger(rawSchema.minLength) || rawSchema.minLength < 0) {
        throw new CompilerError("invalid_schema", `Invalid minLength at '${pathLabel}'`);
      }
      minLength = rawSchema.minLength;
    }
    if (rawSchema.maxLength !== undefined) {
      if (typeof rawSchema.maxLength !== "number" || !Number.isInteger(rawSchema.maxLength) || rawSchema.maxLength < 0) {
        throw new CompilerError("invalid_schema", `Invalid maxLength at '${pathLabel}'`);
      }
      maxLength = rawSchema.maxLength;
    }
    if (minLength !== undefined && maxLength !== undefined && minLength > maxLength) {
      throw new CompilerError("invalid_schema", `minLength > maxLength at '${pathLabel}'`);
    }
    let pattern: string | undefined;
    if (rawSchema.pattern !== undefined) {
      if (typeof rawSchema.pattern !== "string") {
        throw new CompilerError("invalid_schema", `Non-string regex pattern at '${pathLabel}'`);
      }
      pattern = validateSafeRegexPattern(rawSchema.pattern, pathLabel);
    }
    let enumVals: string[] | undefined;
    if (rawSchema.enum !== undefined) {
      if (
        !Array.isArray(rawSchema.enum) ||
        rawSchema.enum.length === 0 ||
        rawSchema.enum.length > MAX_ENUM_VALUES ||
        rawSchema.enum.some((v) => typeof v !== "string")
      ) {
        throw new CompilerError("invalid_schema", `Invalid string enum at '${pathLabel}'`);
      }
      enumVals = [...(rawSchema.enum as string[])];
    }
    return {
      kind: "string",
      ...(nullable ? { nullable: true } : {}),
      ...(minLength !== undefined ? { minLength } : {}),
      ...(maxLength !== undefined ? { maxLength } : {}),
      ...(pattern !== undefined ? { pattern } : {}),
      ...(enumVals !== undefined ? { enum: enumVals } : {}),
      ...(description !== undefined ? { description } : {})
    };
  }

  if (rawType === "integer" || rawType === "number") {
    let minimum: number | undefined;
    let maximum: number | undefined;
    if (rawSchema.minimum !== undefined) {
      if (typeof rawSchema.minimum !== "number" || !Number.isFinite(rawSchema.minimum)) {
        throw new CompilerError("invalid_schema", `Invalid minimum at '${pathLabel}'`);
      }
      minimum = rawSchema.minimum;
    }
    if (rawSchema.maximum !== undefined) {
      if (typeof rawSchema.maximum !== "number" || !Number.isFinite(rawSchema.maximum)) {
        throw new CompilerError("invalid_schema", `Invalid maximum at '${pathLabel}'`);
      }
      maximum = rawSchema.maximum;
    }
    if (minimum !== undefined && maximum !== undefined && minimum > maximum) {
      throw new CompilerError("invalid_schema", `minimum > maximum at '${pathLabel}'`);
    }
    let enumVals: number[] | undefined;
    if (rawSchema.enum !== undefined) {
      if (
        !Array.isArray(rawSchema.enum) ||
        rawSchema.enum.length === 0 ||
        rawSchema.enum.length > MAX_ENUM_VALUES ||
        rawSchema.enum.some((v) => typeof v !== "number" || !Number.isFinite(v))
      ) {
        throw new CompilerError("invalid_schema", `Invalid numeric enum at '${pathLabel}'`);
      }
      enumVals = [...(rawSchema.enum as number[])];
    }
    return {
      kind: rawType,
      ...(nullable ? { nullable: true } : {}),
      ...(minimum !== undefined ? { minimum } : {}),
      ...(maximum !== undefined ? { maximum } : {}),
      ...(enumVals !== undefined ? { enum: enumVals } : {}),
      ...(description !== undefined ? { description } : {})
    };
  }

  if (rawType === "boolean") {
    return {
      kind: "boolean",
      ...(nullable ? { nullable: true } : {}),
      ...(description !== undefined ? { description } : {})
    };
  }

  if (rawType === "array") {
    if (rawSchema.items === undefined) {
      throw new CompilerError("invalid_schema", `Array schema at '${pathLabel}' must define 'items'`);
    }
    const items = compileSchemaNode(doc, rawSchema.items, `${pathLabel}[]`, depth + 1, visitedRefs, context);
    let minItems: number | undefined;
    let maxItems: number | undefined;
    if (rawSchema.minItems !== undefined) {
      if (typeof rawSchema.minItems !== "number" || !Number.isInteger(rawSchema.minItems) || rawSchema.minItems < 0) {
        throw new CompilerError("invalid_schema", `Invalid minItems at '${pathLabel}'`);
      }
      minItems = rawSchema.minItems;
    }
    if (rawSchema.maxItems !== undefined) {
      if (
        typeof rawSchema.maxItems !== "number" ||
        !Number.isInteger(rawSchema.maxItems) ||
        rawSchema.maxItems < 0 ||
        rawSchema.maxItems > MAX_ARRAY_ITEMS_CAP
      ) {
        throw new CompilerError(
          "invalid_schema",
          `Invalid or unbounded maxItems at '${pathLabel}' (max ${MAX_ARRAY_ITEMS_CAP})`
        );
      }
      maxItems = rawSchema.maxItems;
    }
    return {
      kind: "array",
      items,
      ...(minItems !== undefined ? { minItems } : {}),
      maxItems: maxItems ?? MAX_ARRAY_ITEMS_CAP,
      ...(description !== undefined ? { description } : {})
    };
  }

  if (rawType === "object") {
    // Reject open/freeform objects rather than weakening strict schema enforcement
    if (rawSchema.additionalProperties !== undefined && rawSchema.additionalProperties !== false) {
      throw new CompilerError(
        "unsupported_open_object",
        `Object schema at '${pathLabel}' must not allow arbitrary additionalProperties`
      );
    }
    if (!isRecord(rawSchema.properties) || Object.keys(rawSchema.properties).length === 0) {
      throw new CompilerError(
        "unsupported_empty_object",
        `Object schema at '${pathLabel}' must declare explicit non-empty 'properties'`
      );
    }
    const propEntries = Object.entries(rawSchema.properties);
    if (propEntries.length > MAX_OBJECT_PROPERTIES) {
      throw new CompilerError(
        "schema_too_many_properties",
        `Object schema at '${pathLabel}' exceeds ${MAX_OBJECT_PROPERTIES} properties`
      );
    }

    const properties: Record<string, CompiledSchema> = {};
    for (const [propName, propSchema] of propEntries) {
      if (propName === "__proto__" || propName === "constructor" || propName === "prototype") {
        throw new CompilerError("unsafe_property_name", `Disallowed property name '${propName}' at '${pathLabel}'`);
      }
      properties[propName] = compileSchemaNode(
        doc,
        propSchema,
        `${pathLabel}.${propName}`,
        depth + 1,
        visitedRefs,
        context
      );
    }

    const required: string[] = [];
    if (rawSchema.required !== undefined) {
      if (!Array.isArray(rawSchema.required) || rawSchema.required.some((r) => typeof r !== "string")) {
        throw new CompilerError("invalid_schema", `Invalid 'required' array at '${pathLabel}'`);
      }
      for (const r of rawSchema.required as string[]) {
        if (!Object.prototype.hasOwnProperty.call(properties, r)) {
          throw new CompilerError(
            "invalid_schema",
            `Required property '${r}' is not defined in properties at '${pathLabel}'`
          );
        }
        if (!required.includes(r)) required.push(r);
      }
    }

    return {
      kind: "object",
      ...(nullable ? { nullable: true } : {}),
      properties,
      required,
      additionalProperties: false,
      ...(description !== undefined ? { description } : {})
    };
  }

  throw new CompilerError(
    "unsupported_schema_type",
    `Unsupported schema type '${rawType}' at '${pathLabel}'`
  );
}

/**
 * Convert a compiled strict schema into a strict Zod schema for MCP tool validation.
 */
export function compiledSchemaToZod(schema: CompiledSchema): z.ZodTypeAny {
  if (schema.kind === "string") {
    if (schema.enum && schema.enum.length > 0) {
      return z.enum(schema.enum as [string, ...string[]]);
    }
    let s = z.string();
    if (schema.minLength !== undefined) s = s.min(schema.minLength);
    s = s.max(schema.maxLength ?? 10_000);
    if (schema.pattern !== undefined) s = s.regex(new RegExp(schema.pattern));
    return schema.nullable ? s.nullable() : s;
  }

  if (schema.kind === "integer" || schema.kind === "number") {
    let n = schema.kind === "integer" ? z.number().int() : z.number().finite();
    if (schema.minimum !== undefined) n = n.min(schema.minimum);
    if (schema.maximum !== undefined) n = n.max(schema.maximum);
    if (schema.enum && schema.enum.length > 0) {
      const allowed = new Set(schema.enum);
      return n.refine((val) => allowed.has(val), "Value not in allowed enum");
    }
    return schema.nullable ? n.nullable() : n;
  }

  if (schema.kind === "boolean") {
    return schema.nullable ? z.boolean().nullable() : z.boolean();
  }

  if (schema.kind === "array") {
    let a = z.array(compiledSchemaToZod(schema.items));
    if (schema.minItems !== undefined) a = a.min(schema.minItems);
    a = a.max(schema.maxItems ?? MAX_ARRAY_ITEMS_CAP);
    return a;
  }

  if (schema.kind === "object") {
    // Strict closed object: unknown keys are ALWAYS rejected
    const shape: Record<string, z.ZodTypeAny> = {};
    const requiredSet = new Set(schema.required);
    for (const [key, prop] of Object.entries(schema.properties)) {
      const fieldZod = compiledSchemaToZod(prop);
      shape[key] = requiredSet.has(key) ? fieldZod : fieldZod.optional();
    }
    const object = z.object(shape).strict();
    return schema.nullable ? object.nullable() : object;
  }

  throw new CompilerError("unsupported_schema_type", "Exhaustive compiled schema check failed");
}

export function buildOperationInputShape(op: CompiledOperationIR): Record<string, z.ZodTypeAny> {
  const shape: Record<string, z.ZodTypeAny> = {};

  if (op.pathParams.length > 0) {
    const pathShape: Record<string, z.ZodTypeAny> = {};
    for (const p of op.pathParams) {
      pathShape[p.name] = compiledSchemaToZod(p.schema);
    }
    shape.path = z.object(pathShape).strict();
  }

  if (op.queryParams.length > 0) {
    const queryShape: Record<string, z.ZodTypeAny> = {};
    let hasRequiredQuery = false;
    for (const q of op.queryParams) {
      const zField = compiledSchemaToZod(q.schema);
      if (q.required) {
        hasRequiredQuery = true;
        queryShape[q.name] = zField;
      } else {
        queryShape[q.name] = zField.optional();
      }
    }
    const queryObj = z.object(queryShape).strict();
    shape.query = hasRequiredQuery ? queryObj : queryObj.optional();
  }

  if (op.requestBody !== null) {
    const bodyZod = compiledSchemaToZod(op.requestBody.schema);
    shape.body = op.requestBody.required ? bodyZod : bodyZod.optional();
  }

  return shape;
}
