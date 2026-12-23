/** Provider-independent starter documents. All example destinations and secret refs are placeholders. */
import type { CompiledAuthStrategy, CompilerPolicy } from "./ir.js";

export const TEMPLATE_DIALECTS = ["openapi-3.0", "openapi-3.1", "swagger-2.0"] as const;
export const TEMPLATE_AUTH = {
  none: "No authentication",
  "api-key-header": "API key in custom header",
  "raw-authorization": "Raw Authorization API key",
  bearer: "HTTP bearer token",
  "oauth2-code-pkce": "OAuth 2.0 authorization code + PKCE (compiled host only)"
} as const;
export type TemplateDialect = typeof TEMPLATE_DIALECTS[number];
export type TemplateAuth = keyof typeof TEMPLATE_AUTH;

export const API_TEMPLATE_CATALOG = TEMPLATE_DIALECTS.flatMap(dialect =>
  (Object.keys(TEMPLATE_AUTH) as TemplateAuth[])
    .filter(auth => dialect !== "swagger-2.0" || (auth !== "bearer" && auth !== "oauth2-code-pkce"))
    .map(auth => ({ dialect, auth, label: TEMPLATE_AUTH[auth], browserImport: auth !== "oauth2-code-pkce" }))
);

export function createApiTemplate(dialect: TemplateDialect, kind: TemplateAuth): {
  spec: Record<string, unknown>;
  policy: CompilerPolicy;
} {
  if (!API_TEMPLATE_CATALOG.some(template => template.dialect === dialect && template.auth === kind)) {
    throw new Error("Unsupported authentication and specification dialect combination");
  }
  const baseOrigin = "https://api.example.com";
  const basePath = "/v1";
  const schemeName = "ApiAuth";
  const secretRef = "EXAMPLE_API_CREDENTIAL";
  let scheme: Record<string, unknown> | undefined;
  let auth: CompiledAuthStrategy = { type: "none" };
  switch (kind) {
    case "api-key-header":
      scheme = { type: "apiKey", in: "header", name: "X-API-Key" };
      auth = { type: "apiKeyHeader", schemeName, headerName: "X-API-Key", secretRef };
      break;
    case "raw-authorization":
      scheme = { type: "apiKey", in: "header", name: "Authorization" };
      auth = { type: "apiKeyAuthorization", schemeName, secretRef };
      break;
    case "bearer":
      scheme = { type: "http", scheme: "bearer" };
      auth = { type: "bearer", schemeName, secretRef };
      break;
    case "oauth2-code-pkce": {
      const issuer = "https://auth.example.com";
      const authorizationUrl = `${issuer}/authorize`;
      const tokenUrl = `${issuer}/token`;
      scheme = { type: "oauth2", flows: { authorizationCode: { authorizationUrl, tokenUrl, scopes: { "records.read": "Read records" } } } };
      auth = { type: "oauth2AuthorizationCode", schemeName, issuer, authorizationUrl, tokenUrl,
        clientIdSecretRef: "EXAMPLE_OAUTH_CLIENT_ID", allowedScopes: ["records.read"], requireIssParam: true };
      break;
    }
  }
  const security = scheme ? [{ [schemeName]: auth.type === "oauth2AuthorizationCode" ? auth.allowedScopes : [] }] : [];
  const common = {
    info: { title: "Example read-only API", version: "1.0.0" },
    security,
    paths: { "/records": { get: { operationId: "listRecords", responses: { "200": { description: "Records" } } } } }
  };
  const spec = dialect === "swagger-2.0"
    ? { swagger: "2.0", host: "api.example.com", schemes: ["https"], basePath, ...common,
        ...(scheme ? { securityDefinitions: { [schemeName]: scheme } } : {}) }
    : { openapi: dialect === "openapi-3.0" ? "3.0.3" : "3.1.0", servers: [{ url: baseOrigin + basePath }], ...common,
        ...(scheme ? { components: { securitySchemes: { [schemeName]: scheme } } } : {}) };
  const policy: CompilerPolicy = {
    serviceId: "example-api", baseOrigin, basePath, auth,
    allowWrite: false, allowDestructive: false, respectBackoffHeaders: true,
    operations: [{ operationKey: "GET /records", effect: "read", explicitWriteApproval: false, explicitDestructiveApproval: false }]
  };
  return { spec, policy };
}
