/**
 * XENO — OpenAPI security requirements and import authentication discovery.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { isScopeSubset } from "../core/validation.js";
import { genericApiKeyHeaderAllowedProved, matchesRawAuthorizationSchemeProved } from "../verified/proved-phase9-codecs.js";
import { CompilerError, type CompiledAuthStrategy } from "./ir.js";
import { isRecord, type SpecOpEntry } from "./spec.js";

const HEADER_NAME_RE = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;
const FORBIDDEN_API_KEY_HEADERS = new Set([
  "host",
  "content-length",
  "content-type",
  "transfer-encoding",
  "connection",
  "cookie",
  "set-cookie",
  "upgrade",
  "te",
  "trailer",
  "proxy-authorization",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto"
]);

export function isAllowedApiKeyHeader(name: unknown): name is string {
  return typeof name === "string" && HEADER_NAME_RE.test(name) &&
    !FORBIDDEN_API_KEY_HEADERS.has(name.toLowerCase()) && genericApiKeyHeaderAllowedProved(name);
}

function effectiveSecurity(doc: Record<string, unknown>, op: Record<string, unknown>): unknown {
  return op.security !== undefined ? op.security : doc.security !== undefined ? doc.security : [];
}

function isUnauthenticatedSecurity(security: unknown[]): boolean {
  return security.length === 0 ||
    (security.length === 1 && isRecord(security[0]) && Object.keys(security[0]).length === 0);
}

function getSecurityScheme(doc: Record<string, unknown>, name: string): Record<string, unknown> | undefined {
  const components = isRecord(doc.components) ? doc.components : {};
  const schemes = isRecord(components.securitySchemes) ? components.securitySchemes : {};
  const scheme = Object.hasOwn(schemes, name) ? schemes[name] : undefined;
  return isRecord(scheme) && scheme.$ref === undefined ? scheme : undefined;
}

export function validateSecuritySchemesAndRequirement(
  doc: Record<string, unknown>,
  op: Record<string, unknown>,
  auth: CompiledAuthStrategy,
  opLabel: string
): string[] {
  const security = effectiveSecurity(doc, op);

  if (!Array.isArray(security)) {
    throw new CompilerError("invalid_security", `Invalid security field on operation '${opLabel}'`);
  }

  if (auth.type === "none") {
    if (isUnauthenticatedSecurity(security)) return [];
    throw new CompilerError(
      "security_policy_mismatch",
      `Operation '${opLabel}' requires security, but policy auth is 'none'`
    );
  }

  // Must have a single unambiguous security requirement (no OR fallback to {} and no multi-scheme AND)
  if (security.length !== 1 || !isRecord(security[0])) {
    throw new CompilerError(
      "unsupported_security_combination",
      `Operation '${opLabel}' must declare a single unambiguous security requirement matching policy`
    );
  }
  const reqObj = security[0];
  const reqKeys = Object.keys(reqObj);
  if (reqKeys.length !== 1) {
    throw new CompilerError(
      "unsupported_security_combination",
      `Operation '${opLabel}' uses empty or multi-scheme AND security, which is rejected`
    );
  }
  const schemeName = reqKeys[0]!;
  if (schemeName !== auth.schemeName) {
    throw new CompilerError(
      "security_policy_mismatch",
      `Operation '${opLabel}' requires scheme '${schemeName}', not policy scheme '${auth.schemeName}'`
    );
  }

  const schemeDef = getSecurityScheme(doc, schemeName);
  if (!schemeDef) {
    throw new CompilerError(
      "missing_security_scheme",
      `Security scheme '${schemeName}' referenced by '${opLabel}' is not defined in components.securitySchemes`
    );
  }

  if (auth.type === "bearer" || auth.type === "apiKeyHeader") {
    const requirement = reqObj[schemeName];
    if (!Array.isArray(requirement) || requirement.length !== 0) {
      throw new CompilerError("invalid_security", "Non-OAuth security requirements must use an empty array");
    }
  }

  if (auth.type === "bearer") {
    if (
      schemeDef.type !== "http" ||
      typeof schemeDef.scheme !== "string" ||
      schemeDef.scheme.toLowerCase() !== "bearer"
    ) {
      throw new CompilerError(
        "unsupported_security_scheme",
        `Security scheme '${schemeName}' must be { type: 'http', scheme: 'bearer' }`
      );
    }
    return [];
  }

  if (auth.type === "apiKeyHeader") {
    if (
      schemeDef.type !== "apiKey" ||
      schemeDef.in !== "header" ||
      schemeDef.name !== auth.headerName
    ) {
      throw new CompilerError(
        "unsupported_security_scheme",
        `Security scheme '${schemeName}' must be { type: 'apiKey', in: 'header', name: '${auth.headerName}' }`
      );
    }
    return [];
  }

  if (auth.type === "apiKeyAuthorization") {
    if (!matchesRawAuthorizationSchemeProved(schemeDef.type, schemeDef.in, schemeDef.name, reqObj[schemeName])) {
      throw new CompilerError(
        "unsupported_security_scheme",
        "Raw Authorization API key requires an apiKey header named Authorization and an empty security requirement array"
      );
    }
    return [];
  }

  // Explicit operator-approved OpenAPI 3.0/3.1 oauth2 authorizationCode flow ONLY
  if (auth.type === "oauth2AuthorizationCode") {
    if (schemeDef.type !== "oauth2" || !isRecord(schemeDef.flows)) {
      throw new CompilerError(
        "unsupported_security_scheme",
        `Security scheme '${schemeName}' must be { type: 'oauth2', flows: { authorizationCode: ... } }`
      );
    }
    const flowKeys = Object.keys(schemeDef.flows);
    // Reject unsupported flows (implicit, password, clientCredentials, deviceAuthorization, etc.)
    if (flowKeys.length !== 1 || flowKeys[0] !== "authorizationCode") {
      throw new CompilerError(
        "unsupported_oauth2_flow",
        `Security scheme '${schemeName}' must declare ONLY the 'authorizationCode' OAuth 2.0 flow; unsupported flows [${flowKeys.join(", ")}] are rejected`
      );
    }
    const flow = schemeDef.flows.authorizationCode;
    if (!isRecord(flow)) {
      throw new CompilerError("invalid_oauth2_flow", `Invalid authorizationCode flow on '${schemeName}'`);
    }
    if (
      typeof flow.authorizationUrl !== "string" ||
      typeof flow.tokenUrl !== "string" ||
      flow.authorizationUrl !== auth.authorizationUrl ||
      flow.tokenUrl !== auth.tokenUrl
    ) {
      throw new CompilerError(
        "oauth2_endpoint_mismatch",
        `OpenAPI oauth2 authorizationUrl/tokenUrl for '${schemeName}' must exactly match operator-pinned policy URLs`
      );
    }
    if (!isRecord(flow.scopes)) {
      throw new CompilerError("missing_oauth2_scopes", `OpenAPI oauth2 flow '${schemeName}' must declare scopes map`);
    }
    const rawOpScopes = reqObj[schemeName];
    if (!Array.isArray(rawOpScopes) || rawOpScopes.some((s) => typeof s !== "string" || !s)) {
      throw new CompilerError(
        "invalid_oauth2_operation_scopes",
        `Operation '${opLabel}' oauth2 security requirement must list concrete string scopes`
      );
    }
    const opScopes = [...new Set(rawOpScopes as string[])];
    for (const s of opScopes) {
      if (!Object.prototype.hasOwnProperty.call(flow.scopes, s)) {
        throw new CompilerError(
          "undeclared_oauth2_scope",
          `Operation '${opLabel}' references undeclared oauth2 scope '${s}'`
        );
      }
    }
    if (!isScopeSubset(opScopes, auth.allowedScopes)) {
      throw new CompilerError(
        "oauth2_scope_not_approved",
        `Operation '${opLabel}' requires oauth2 scopes [${opScopes.join(", ")}] outside operator-approved allowedScopes`
      );
    }
    return opScopes.sort();
  }

  return [];
}

/** Reserved reference for browser-imported connection-vault credentials. */
export const IMPORT_VAULT_SECRET_REF = "XENO_CONNECTION_VAULT_ONLY";

export function discoverOperationAuth(doc: Record<string, unknown>, entry: SpecOpEntry): CompiledAuthStrategy {
  const security = effectiveSecurity(doc, entry.op);
  if (!Array.isArray(security)) throw new CompilerError("invalid_security", "Invalid security requirement");
  let auth: CompiledAuthStrategy;
  if (isUnauthenticatedSecurity(security)) {
    auth = { type: "none" };
  } else {
    if (security.length !== 1 || !isRecord(security[0]) || Object.keys(security[0]).length !== 1) {
      throw new CompilerError("unsupported_security_combination", "Ambiguous or combined security requirements");
    }
    const schemeName = Object.keys(security[0])[0]!;
    const scheme = getSecurityScheme(doc, schemeName);
    if (!scheme) {
      throw new CompilerError("unsupported_security_scheme", "Missing or referenced security scheme");
    }
    const requirement = security[0][schemeName];
    if (scheme.type === "oauth2") {
      const flow = isRecord(scheme.flows) ? scheme.flows.authorizationCode : undefined;
      const authorize = isRecord(flow) && typeof flow.authorizationUrl === "string" ? flow.authorizationUrl : "";
      const authority = /^https:\/\/login\.microsoftonline\.com\/(common|consumers|organizations|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\/oauth2\/v2\.0\/authorize$/.exec(authorize);
      const server = Array.isArray(doc.servers) ? doc.servers[0] : undefined;
      if (authority && isRecord(flow) &&
          flow.tokenUrl === `https://login.microsoftonline.com/${authority[1]}/oauth2/v2.0/token` &&
          isRecord(server) && server.url === "https://graph.microsoft.com/v1.0" &&
          entry.method === "GET" && Array.isArray(requirement) && requirement.length === 1) {
        if (/^\/me\/todo\/lists(?:\/|$)/.test(entry.path) && requirement[0] === "Tasks.Read") {
          throw new CompilerError("microsoft_todo_managed_profile", "Connect Microsoft To Do through the server-configured provider flow");
        }
        if (entry.path.startsWith("/me/onenote/") && requirement[0] === "Notes.Read") {
          throw new CompilerError("microsoft_onenote_managed_profile", "Connect Microsoft OneNote through the server-configured provider flow");
        }
      }
      throw new CompilerError("oauth2_browser_import_unsupported", "OAuth 2.0 requires separately configured credential acquisition");
    }
    if (!Array.isArray(requirement) || requirement.length !== 0) {
      throw new CompilerError("invalid_security", "Non-OAuth security requirement must have an empty scope array");
    }
    const secretRef = IMPORT_VAULT_SECRET_REF;
    if (scheme.type === "http" && typeof scheme.scheme === "string" && scheme.scheme.toLowerCase() === "bearer") {
      auth = { type: "bearer", schemeName, secretRef };
    } else if (matchesRawAuthorizationSchemeProved(scheme.type, scheme.in, scheme.name, requirement)) {
      auth = { type: "apiKeyAuthorization", schemeName, secretRef };
    } else if (scheme.type === "apiKey" && scheme.in === "header" && isAllowedApiKeyHeader(scheme.name)) {
      auth = { type: "apiKeyHeader", schemeName, headerName: scheme.name, secretRef };
    } else {
      throw new CompilerError("unsupported_security_scheme", "Unsupported authentication scheme for browser import");
    }
  }
  validateSecuritySchemesAndRequirement(doc, entry.op, auth, `${entry.method} ${entry.path}`);
  return auth;
}
