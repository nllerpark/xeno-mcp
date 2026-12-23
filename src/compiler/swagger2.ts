/**
 * XENO / XENOMORPH — Validated Swagger 2.0 to OpenAPI 3.0.3 subset converter.
 * Rejects unsupported Swagger 2.0 constructs (HTTP-only, oauth2, basic, query/cookie apiKey,
 * formData/file uploads, remote $ref, invalid host/basePath) instead of weakening.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { CompilerError } from "./ir.js";
import { verifySwagger2SpecHelper } from "../verified/proved-helpers.js";
import { rewriteSwagger2RefProved } from "../verified/proved-phase9-codecs.js";
import { traverseSwagger2TreeProved } from "../verified/proved-phase10-runtime.js";

const RAW_CONTROL_RE = /[\x00-\x1f\x7f]/;

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function rewriteSwaggerRefs(value: unknown, depth = 0): unknown {
  if (depth > 32) {
    throw new CompilerError("swagger2_nesting_too_deep", "Swagger 2.0 document exceeds nesting depth");
  }
  if (Array.isArray(value)) {
    return value.map((item) => rewriteSwaggerRefs(item, depth + 1));
  }
  if (!isRecord(value)) {
    return value;
  }

  const out: Record<string, unknown> = Object.create(null);
  for (const [k, v] of Object.entries(value)) {
    if (k === "$ref") {
      if (typeof v !== "string") {
        throw new CompilerError("invalid_ref", "Swagger 2.0 $ref must be a string");
      }
      const rewritten = rewriteSwagger2RefProved(v);
      if (rewritten === null) {
        throw new CompilerError(
          "unsupported_ref",
          `Swagger 2.0 $ref '${v}' is outside supported local #/definitions/ or #/parameters/`
        );
      }
      out[k] = rewritten;
    } else {
      out[k] = rewriteSwaggerRefs(v, depth + 1);
    }
  }
  return out;
}

export function convertSwagger2ToOpenApi3(doc: Record<string, unknown>): Record<string, unknown> {
  const host = doc.host;
  const hostValid =
    typeof host === "string" &&
    host.length > 0 &&
    !RAW_CONTROL_RE.test(host) &&
    !/[\s/?#\\@{}]/.test(host);
  const schemes = doc.schemes;
  const hasHttpsScheme = Array.isArray(schemes) && schemes.includes("https");
  const allSchemesValid =
    Array.isArray(schemes) &&
    schemes.every((s) => typeof s === "string" && (s === "https" || s === "http"));
  const basePathSafe =
    doc.basePath === undefined ||
    (typeof doc.basePath === "string" &&
      !RAW_CONTROL_RE.test(doc.basePath) &&
      !doc.basePath.includes("..") &&
      !doc.basePath.includes("\\") &&
      !/%2f|%2e/i.test(doc.basePath) &&
      (doc.basePath === "/" || doc.basePath === "" || doc.basePath.startsWith("/")));

  // Authoritative Lean-proved Swagger 2.0 bounded tree traversal (rejects formData, file, remote $ref, depth bombs)
  const sw2Tree = traverseSwagger2TreeProved(doc, 32, 25000);
  if (!sw2Tree.ok) {
    throw new CompilerError(
      sw2Tree.reason,
      `Swagger 2.0 structural traversal rejected document (${sw2Tree.reason})`
    );
  }

  // Authoritative Lean-proved emitted helper gate (`verifySwagger2SpecHelper`)
  const swaggerGate = verifySwagger2SpecHelper({
    isSwagger20: doc.swagger === "2.0",
    hostValid,
    hasHttpsScheme,
    allSchemesValid,
    basePathSafe,
    onlyLocalSupportedRefs: true,
    noUnsupportedMediaOrFormData: true
  });
  if (!swaggerGate.accept) {
    throw new CompilerError(
      swaggerGate.reason,
      `Swagger 2.0 specification rejected by proved helper gate (${swaggerGate.reason})`
    );
  }

  let basePath = "";
  if (typeof doc.basePath === "string") {
    basePath = doc.basePath === "/" ? "" : doc.basePath.replace(/\/+$/, "");
  }

  // Validate server URL formation
  let serverUrl: string;
  try {
    const parsed = new URL(`https://${String(host)}${basePath}`);
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      throw new Error("extra components");
    }
    serverUrl = `${parsed.origin}${basePath}`;
  } catch {
    throw new CompilerError("swagger2_invalid_server", "Swagger 2.0 host/basePath cannot form a valid HTTPS URL");
  }

  // Convert securityDefinitions strictly: only apiKey in header is supported in Swagger 2.0
  const securitySchemes: Record<string, unknown> = Object.create(null);
  if (doc.securityDefinitions !== undefined) {
    if (!isRecord(doc.securityDefinitions)) {
      throw new CompilerError("swagger2_invalid_security", "securityDefinitions must be an object");
    }
    for (const [name, def] of Object.entries(doc.securityDefinitions)) {
      if (!isRecord(def)) {
        throw new CompilerError("swagger2_invalid_security", `Invalid securityDefinition '${name}'`);
      }
      if (def.type === "apiKey") {
        if (def.in !== "header" || typeof def.name !== "string" || !def.name.trim()) {
          throw new CompilerError(
            "unsupported_security_scheme",
            `Swagger 2.0 securityDefinition '${name}' must use in: 'header' with a non-empty name`
          );
        }
        securitySchemes[name] = {
          type: "apiKey",
          in: "header",
          name: def.name
        };
      } else {
        throw new CompilerError(
          "unsupported_security_scheme",
          `Swagger 2.0 securityDefinition '${name}' of type '${String(def.type)}' is not supported`
        );
      }
    }
  }

  // Convert definitions and top-level parameters
  const schemas = isRecord(doc.definitions) ? (rewriteSwaggerRefs(doc.definitions) as Record<string, unknown>) : {};
  const topParams: Record<string, unknown> = Object.create(null);
  if (doc.parameters !== undefined) {
    if (!isRecord(doc.parameters)) {
      throw new CompilerError("swagger2_invalid_parameters", "Top-level parameters must be an object");
    }
    for (const [name, p] of Object.entries(doc.parameters)) {
      topParams[name] = convertSwaggerParamToOpenApi3(rewriteSwaggerRefs(p));
    }
  }

  if (!isRecord(doc.paths)) {
    throw new CompilerError("swagger2_missing_paths", "Swagger 2.0 document must include a `paths` object");
  }

  const convertedPaths: Record<string, unknown> = Object.create(null);
  const topConsumes = Array.isArray(doc.consumes) ? doc.consumes : undefined;

  for (const [pathKey, rawPathItem] of Object.entries(doc.paths)) {
    if (!isRecord(rawPathItem)) {
      throw new CompilerError("swagger2_invalid_path_item", `Invalid path item for '${pathKey}'`);
    }
    if (rawPathItem.$ref !== undefined || rawPathItem.servers !== undefined) {
      throw new CompilerError("unsupported_ref", "Swagger path references or server overrides are unsupported");
    }
    const newPathItem: Record<string, unknown> = {};
    if (Array.isArray(rawPathItem.parameters)) {
      newPathItem.parameters = rawPathItem.parameters.map((p) =>
        isRecord(p) && typeof p.$ref === "string"
          ? rewriteSwaggerRefs(p)
          : convertSwaggerParamToOpenApi3(rewriteSwaggerRefs(p))
      );
    }

    for (const [methodKey, rawOp] of Object.entries(rawPathItem)) {
      if (methodKey === "parameters") continue;
      const lower = methodKey.toLowerCase();
      if (!["get", "head", "post", "put", "patch", "delete", "options"].includes(lower)) {
        continue;
      }
      if (!isRecord(rawOp)) {
        throw new CompilerError("swagger2_invalid_operation", `Invalid operation ${methodKey} ${pathKey}`);
      }

      if (Object.hasOwn(newPathItem, lower) || rawOp.schemes !== undefined) {
        throw new CompilerError("unsupported_server_override", "Duplicate method or Swagger operation scheme override");
      }
      const opConsumes = Array.isArray(rawOp.consumes) ? rawOp.consumes : topConsumes;
      const opParams = Array.isArray(rawOp.parameters) ? rawOp.parameters : [];
      const convertedOpParams: unknown[] = [];
      let requestBody: Record<string, unknown> | undefined;

      for (const rawP of opParams) {
        const rewritten = rewriteSwaggerRefs(rawP);
        if (!isRecord(rewritten)) {
          throw new CompilerError("swagger2_invalid_param", "Parameter must be an object");
        }
        if (typeof rewritten.$ref === "string") {
          convertedOpParams.push(rewritten);
          continue;
        }
        if (rewritten.in === "body") {
          if (requestBody) {
            throw new CompilerError("swagger2_multiple_body_params", "Multiple body parameters are invalid");
          }
          if (opConsumes && !opConsumes.includes("application/json")) {
            throw new CompilerError(
              "unsupported_content_type",
              "Swagger 2.0 body parameter requires application/json in consumes"
            );
          }
          if (!isRecord(rewritten.schema)) {
            throw new CompilerError("swagger2_missing_body_schema", "Body parameter requires a schema");
          }
          requestBody = {
            required: rewritten.required === true,
            content: {
              "application/json": {
                schema: rewritten.schema
              }
            }
          };
          continue;
        }
        convertedOpParams.push(convertSwaggerParamToOpenApi3(rewritten));
      }

      const newOp: Record<string, unknown> = {
        ...rawOp,
        parameters: convertedOpParams,
        ...(requestBody ? { requestBody } : {})
      };
      if (isRecord(rawOp.responses)) {
        const convertedResponses: Record<string, unknown> = Object.create(null);
        const produces = rawOp.produces ?? doc.produces;
        for (const [status, response] of Object.entries(rawOp.responses)) {
          if (!isRecord(response) || response.$ref !== undefined) {
            throw new CompilerError("unsupported_ref", "Swagger response references are unsupported");
          }
          if (response.schema !== undefined && (status === "200" || status === "201")) {
            if (produces !== undefined && (!Array.isArray(produces) || !produces.includes("application/json"))) {
              throw new CompilerError("unsupported_content_type", "Swagger response schema requires JSON media type");
            }
            convertedResponses[status] = {
              description: response.description,
              content: { "application/json": { schema: rewriteSwaggerRefs(response.schema) } }
            };
          } else {
            convertedResponses[status] = response;
          }
        }
        newOp.responses = convertedResponses;
      }
      delete newOp.consumes;
      delete newOp.produces;
      newPathItem[lower] = newOp;
    }

    convertedPaths[pathKey] = newPathItem;
  }

  return {
    openapi: "3.0.3",
    info: isRecord(doc.info) ? doc.info : { title: "Converted Swagger 2.0", version: "0.0.0" },
    servers: [{ url: serverUrl }],
    ...(doc.security !== undefined ? { security: doc.security } : {}),
    paths: convertedPaths,
    components: {
      schemas,
      parameters: topParams,
      securitySchemes
    }
  };
}

function convertSwaggerParamToOpenApi3(param: unknown): Record<string, unknown> {
  if (!isRecord(param)) {
    throw new CompilerError("swagger2_invalid_param", "Swagger 2.0 parameter must be an object");
  }
  const location = param.in;
  if (location === "formData" || param.type === "file") {
    throw new CompilerError(
      "unsupported_parameter",
      "Swagger 2.0 formData and file parameters are not supported"
    );
  }
  if (location !== "path" && location !== "query") {
    throw new CompilerError(
      "unsupported_parameter_location",
      `Swagger 2.0 parameter location '${String(location)}' is not supported (only path and query)`
    );
  }
  const schema: Record<string, unknown> = {};
  for (const key of [
    "type",
    "format",
    "enum",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
    "items",
    "minItems",
    "maxItems"
  ]) {
    if (param[key] !== undefined) {
      schema[key] = param[key];
    }
  }
  return {
    name: param.name,
    in: location,
    required: param.required === true,
    ...(typeof param.description === "string" ? { description: param.description } : {}),
    schema
  };
}
