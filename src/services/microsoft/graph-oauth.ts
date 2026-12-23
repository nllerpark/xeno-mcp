import { createLocalJWKSet, decodeJwt, jwtVerify, type JSONWebKeySet } from "jose";
import { isRecord } from "../../compiler/spec.js";
import { isValidPkceVerifier } from "../../core/crypto.js";
import type { HostEnvironment } from "../../core/host.js";
import type { StoredConnectionCredentialPayload } from "../../core/control-plane-store.js";
import { buildPkceAuthorizeUrl, buildUpstreamOAuth2TokenEgressRule, parseUpstreamScopeList } from "../../core/upstream-oauth2.js";
import { graphDeviceTenantAllowedProved } from "../../verified/proved-graph-device.js";
import { XenoError } from "../../core/types.js";
import {
  createMicrosoftOneNoteOpenApiSpec, createMicrosoftOneNoteReadPolicy, createMicrosoftTodoOpenApiSpec,
  createMicrosoftTodoReadPolicy, MS_GRAPH_ORIGIN
} from "../../examples/reference-examples.js";

const LOGIN = "https://login.microsoftonline.com";
export const CONSUMER_TENANT = "9188040d-6c67-4c5b-b112-36a304b66dad";
const GUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const ISSUER_TEMPLATE = `${LOGIN}/{tenantid}/v2.0`;
const SUBJECT = /^[A-Za-z0-9_-]{1,128}$/;
const issuerForTenant = (tenant: string) => `${LOGIN}/${tenant}/v2.0`;
const tenantFromIssuer = (issuer: string) => {
  const tenant = issuer.slice(LOGIN.length + 1, -"/v2.0".length);
  return GUID.test(tenant) && tenant === tenant.toLowerCase() && issuer === issuerForTenant(tenant) ? tenant : null;
};
const OIDC_SCOPES = new Set(["openid", "offline_access", "profile", "email"]);
const GRAPH_READ_SCOPES = new Set(["Tasks.Read", "Notes.Read", "User.Read"]);
export const GRAPH_CALLBACK = "/admin/connections/microsoft/callback";
export const GRAPH_PROFILES = {
  "ms-todo": { scope: "Tasks.Read", name: "Microsoft To Do", spec: createMicrosoftTodoOpenApiSpec, policy: createMicrosoftTodoReadPolicy },
  "ms-onenote": { scope: "Notes.Read", name: "Microsoft OneNote", spec: createMicrosoftOneNoteOpenApiSpec, policy: createMicrosoftOneNoteReadPolicy }
} as const;
export type GraphProfileId = keyof typeof GRAPH_PROFILES;

export function isGraphProfileId(value: string): value is GraphProfileId {
  return Object.hasOwn(GRAPH_PROFILES, value);
}

export function graphReadSpec(profileId: GraphProfileId) {
  const spec = GRAPH_PROFILES[profileId].spec();
  // Graph adds OData metadata and nullable or type-dependent fields. The transport bounds
  // the JSON body and the MCP adapter marks content as untrusted.
  const paths = spec.paths as Record<string, { get?: {
    responses: unknown; parameters?: { in: string; schema: object }[]; security: Record<string, string[]>[];
  } }>;
  for (const path of Object.values(paths)) {
    if (!path.get) continue;
    path.get.responses = { "200": { description: "Microsoft Graph JSON (untrusted)" } };
    for (const param of path.get.parameters ?? []) {
      if (param.in === "path") param.schema = { type: "string", minLength: 1, maxLength: 256, pattern: profileId === "ms-todo" ? "^[A-Za-z0-9_=-]+$" : "^[A-Za-z0-9._!-]+$" };
    }
  }
  return { spec, paths };
}

export interface GraphOAuthConfig {
  readonly clientId: string;
  readonly tenant: string;
  readonly redirectUri?: string;
  readonly clientSecret?: string;
}

export type GraphGrant = "code" | "device";
export type GraphDeviceConfig = Pick<GraphOAuthConfig, "clientId" | "tenant">;
const OFFICIAL_GRAPH_DEVICE_CLIENT_ID = "4c3680ef-ab36-461b-95e5-fe463735b115";
export function graphDeviceConfig(clientId?: string, tenant?: string): GraphDeviceConfig {
  return { clientId: clientId ?? OFFICIAL_GRAPH_DEVICE_CLIENT_ID, tenant: tenant ?? "common" };
}

export function graphCodeSignInConfigured(config: GraphOAuthConfig | undefined, adminOrigin: string): config is GraphOAuthConfig {
  return config?.redirectUri === adminOrigin + GRAPH_CALLBACK;
}

export const GRAPH_DEVICE_VERIFICATION_URL = "https://microsoft.com/devicelogin";
// Microsoft also returns login.microsoft.com/device; both published aliases redirect
// to its common device-auth page. Keep exact URLs so provider data cannot retarget users.
const VERIFICATION_URLS = new Set([
  GRAPH_DEVICE_VERIFICATION_URL, "https://www.microsoft.com/devicelogin", "https://login.microsoft.com/device"
]);
const DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";
const safeToken = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 16384 && /^[\x21-\x7e]+$/.test(value);

type GraphToken = { subject: string; payload: StoredConnectionCredentialPayload; expiresAtMs: number };
export type GraphDevicePoll =
  | { status: "pending" | "slow_down" | "timeout" | "declined" | "expired" }
  | { status: "approved"; token: GraphToken };

type GraphAuthority = { issuer: string; authorizationUrl: string; tokenUrl: string };

function invalidToken(): XenoError {
  return new XenoError("graph_invalid_token", "Microsoft returned invalid identity or token grant", 502);
}

export class GraphOAuth {
  readonly clientId: string;
  readonly scope: (typeof GRAPH_PROFILES)[GraphProfileId]["scope"];
  readonly authority: string;
  readonly tenant: string | null;
  readonly issuer: string;
  readonly redirectUri: string;
  private readonly authorizeEndpoint: string;
  private readonly tokenEndpoint: string;
  private readonly discoveryEndpoint: string;
  private readonly jwksEndpoint: string;

  constructor(
    private readonly env: HostEnvironment, private readonly adminOrigin: string, private readonly config: GraphOAuthConfig,
    readonly profileId: GraphProfileId, readonly grant: GraphGrant = "code"
  ) {
    const authority = config.tenant.toLowerCase();
    if (!GUID.test(config.clientId) || /^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(config.clientId) || (!["common", "consumers", "organizations"].includes(authority) && !GUID.test(authority)) ||
        !adminOrigin.startsWith("https://")) {
      throw new XenoError("graph_oauth_configuration", "Microsoft setup requires an app ID, a supported authority, and an HTTPS origin", 503);
    }
    this.clientId = config.clientId.toLowerCase();
    this.scope = GRAPH_PROFILES[profileId].scope;
    this.authority = authority;
    this.tenant = authority === "consumers" ? CONSUMER_TENANT : GUID.test(authority) ? authority : null;
    this.issuer = this.tenant ? issuerForTenant(this.tenant) : ISSUER_TEMPLATE;
    this.redirectUri = adminOrigin + GRAPH_CALLBACK;
    this.authorizeEndpoint = `${LOGIN}/${authority}/oauth2/v2.0/authorize`;
    this.tokenEndpoint = `${LOGIN}/${authority}/oauth2/v2.0/token`;
    this.discoveryEndpoint = `${LOGIN}/${authority}/v2.0/.well-known/openid-configuration`;
    this.jwksEndpoint = `${LOGIN}/${authority}/discovery/v2.0/keys`;
  }

  matchesAuthority(auth: GraphAuthority): boolean {
    return auth.issuer === this.issuer && auth.authorizationUrl === this.authorizeEndpoint && auth.tokenUrl === this.tokenEndpoint;
  }

  requireCodeSignIn(): void {
    if (this.grant !== "code" || !graphCodeSignInConfigured(this.config, this.adminOrigin)) {
      throw new XenoError("graph_oauth_unconfigured", "Configure the exact Microsoft browser sign-in redirect URI on the XENO host", 503);
    }
  }

  acceptsIssuer(issuer: string): boolean {
    const tenant = tenantFromIssuer(issuer);
    if (tenant === null) return false;
    const audience = this.tenant === null ? { kind: this.authority === "common" ? "common" : "organizations" } as const
      : { kind: "exact", tenant: this.tenant } as const;
    return graphDeviceTenantAllowedProved(audience, CONSUMER_TENANT, tenant);
  }

  // After sign-in, use only the verified tenant's endpoints for subsequent grants.
  // Existing consumer connections may already have used the consumer GUID authority.
  bindSubject(subject: string, storedAuth?: GraphAuthority): GraphOAuth {
    const [issuer, sub, extra] = subject.split("|");
    if (!issuer || !sub || extra !== undefined || !SUBJECT.test(sub) || !this.acceptsIssuer(issuer)) {
      throw new XenoError("graph_app_changed", "Register a new connection for the configured Microsoft account audience", 409);
    }
    if (this.tenant !== null) return this;
    const tenant = tenantFromIssuer(issuer)!;
    const authority = tenant === CONSUMER_TENANT ? "consumers" : tenant;
    const bound = new GraphOAuth(this.env, this.adminOrigin, { ...this.config, tenant: authority }, this.profileId, this.grant);
    if (storedAuth && tenant === CONSUMER_TENANT && !bound.matchesAuthority(storedAuth)) {
      return new GraphOAuth(this.env, this.adminOrigin, { ...this.config, tenant }, this.profileId, this.grant);
    }
    return bound;
  }

  profile() {
    if (this.tenant === null) throw new Error("Bind the verified Microsoft tenant before compiling a connection");
    const profile = GRAPH_PROFILES[this.profileId];
    const source = profile.policy({ clientIdSecretRef: "MS_GRAPH_CLIENT_ID", requireIssParam: false });
    const { spec } = graphReadSpec(this.profileId);
    const components = spec.components as { securitySchemes: { msGraphOAuth2: { flows: { authorizationCode: Record<string, unknown> } } } };
    Object.assign(components.securitySchemes.msGraphOAuth2.flows.authorizationCode, {
      authorizationUrl: this.authorizeEndpoint, tokenUrl: this.tokenEndpoint, scopes: { [this.scope]: profile.name + " read access" }
    });
    if (source.auth.type !== "oauth2AuthorizationCode") throw new Error("Unexpected Graph profile");
    return {
      spec,
      policy: {
        ...source,
        auth: {
          ...source.auth, allowedScopes: [this.scope],
          authorizationUrl: this.authorizeEndpoint, tokenUrl: this.tokenEndpoint, issuer: this.issuer
        }
      }
    };
  }

  async authorize(state: string, verifier: string, nonce: string): Promise<string> {
    this.requireCodeSignIn();
    if (this.grant !== "code" || !state || !nonce || !isValidPkceVerifier(verifier)) throw invalidToken();
    const url = buildPkceAuthorizeUrl({
      endpoint: this.authorizeEndpoint,
      clientId: this.clientId,
      redirectUri: this.redirectUri,
      scopes: ["openid", "offline_access", `${MS_GRAPH_ORIGIN}/${this.scope}`],
      state,
      codeChallenge: await this.env.crypto.sha256Base64Url(verifier),
      nonce
    });
    url.searchParams.set("prompt", "select_account");
    return url.toString();
  }

  private async request(endpoint: string, form?: URLSearchParams, beforeSend?: () => void, recheck?: () => void) {
    const pinned = this.env.connectionHttp?.([buildUpstreamOAuth2TokenEgressRule(endpoint)]);
    if (this.grant === "device" && !pinned) {
      throw new XenoError("graph_oauth_configuration", "Microsoft device sign-in requires a pinned host transport", 503);
    }
    const transport = pinned ?? this.env.http;
    beforeSend?.();
    recheck?.();
    let authorityError: unknown;
    const beforeDispatch = recheck && (() => {
      try { recheck(); } catch (error) { authorityError = error; throw error; }
    });
    const result = await transport.send({
      beforeDispatch,
      url: endpoint, method: form ? "POST" : "GET",
      headers: { Accept: "application/json", ...(form ? { "Content-Type": "application/x-www-form-urlencoded" } : {}) },
      ...(form ? { body: form.toString() } : {}),
      ...(this.grant === "device" ? { timeoutMs: 10_000 } : {})
    }).catch((error: unknown) => {
      if (authorityError !== undefined) throw authorityError;
      if (this.grant === "code") throw error;
      if (error instanceof XenoError && error.code === "upstream_timeout") {
        throw new XenoError("upstream_timeout", "Microsoft authorization request timed out", 504);
      }
      throw new XenoError("graph_oauth_unavailable", "Microsoft authorization service is unavailable", 502);
    });
    let data: unknown;
    try {
      if (result.bodyText.length <= 128 * 1024) data = JSON.parse(result.bodyText);
    } catch {
      // Provider responses can contain credentials and diagnostic text.
    }
    return { status: result.status, data: isRecord(data) ? data : null };
  }

  private async json(endpoint: string, form?: URLSearchParams, beforeSend?: () => void, recheck?: () => void) {
    const result = await this.request(endpoint, form, beforeSend, recheck);
    if (form && result.status === 400 && result.data?.error === "invalid_grant") {
      throw new XenoError("graph_invalid_grant", "Microsoft authorization must be renewed", 401);
    }
    if (result.status !== 200 || !result.data) {
      throw new XenoError("graph_oauth_unavailable", "Microsoft authorization service returned an unexpected response", 502);
    }
    return result.data;
  }

  private async subject(token: unknown, nonce?: string, beforeSend?: () => void, recheck?: () => void): Promise<string> {
    if (typeof token !== "string" || token.length > 16384) throw invalidToken();
    // Claims are untrusted until signature verification. They select only the
    // expected issuer and permitted keys from the configured authority's JWKS.
    let issuer: string;
    let tenant: string;
    try {
      const claims = decodeJwt(token);
      if (typeof claims.tid !== "string" || typeof claims.iss !== "string" ||
          claims.iss !== issuerForTenant(claims.tid) || !this.acceptsIssuer(claims.iss)) throw invalidToken();
      issuer = claims.iss;
      tenant = claims.tid;
    } catch {
      throw invalidToken();
    }
    const discovery = await this.json(this.discoveryEndpoint, undefined, beforeSend, recheck);
    if (discovery.issuer !== this.issuer || discovery.jwks_uri !== this.jwksEndpoint ||
        discovery.authorization_endpoint !== this.authorizeEndpoint || discovery.token_endpoint !== this.tokenEndpoint) {
      throw new XenoError("graph_discovery_mismatch", "Microsoft discovery differs from the configured authority", 502);
    }
    const jwks = await this.json(this.jwksEndpoint, undefined, beforeSend, recheck);
    if (!Array.isArray(jwks.keys) || jwks.keys.length > 64) throw invalidToken();
    // Microsoft adds an issuer to each signing key. Accept an exact tenant issuer or its
    // documented tenant template, with the token itself independently pinned below.
    const keys = jwks.keys.filter((key: unknown) => isRecord(key) &&
      (key.issuer === issuer || key.issuer === ISSUER_TEMPLATE));
    try {
      const { payload, protectedHeader } = await jwtVerify(token, createLocalJWKSet({ keys } as JSONWebKeySet), {
        issuer, audience: this.clientId, algorithms: ["RS256"],
        requiredClaims: ["exp", "iat", "sub", "tid"], maxTokenAge: "10m",
        currentDate: new Date(this.env.clock.nowMs())
      });
      if (typeof protectedHeader.kid !== "string" || !protectedHeader.kid ||
          payload.tid !== tenant || payload.aud !== this.clientId ||
          (payload.azp !== undefined && payload.azp !== this.clientId) ||
          (payload.ver !== undefined && payload.ver !== "2.0") ||
          (nonce !== undefined && payload.nonce !== nonce) ||
          typeof payload.sub !== "string" || !SUBJECT.test(payload.sub)) throw invalidToken();
      return `${issuer}|${payload.sub}`;
    } catch {
      throw invalidToken();
    }
  }

  async startDevice(admit: () => void) {
    if (this.grant !== "device") throw invalidToken();
    const startedAtMs = this.env.clock.nowMs();
    const data = await this.json(`${LOGIN}/${this.authority}/oauth2/v2.0/devicecode`, new URLSearchParams({
      client_id: this.clientId, scope: `openid offline_access ${MS_GRAPH_ORIGIN}/${this.scope}`
    }), admit);
    const { device_code, user_code, verification_uri, expires_in } = data;
    const interval = data.interval === undefined ? 5 : data.interval;
    if (!safeToken(device_code) || device_code === user_code || typeof user_code !== "string" || !/^[A-Z0-9-]{4,32}$/.test(user_code) ||
        typeof verification_uri !== "string" || !VERIFICATION_URLS.has(verification_uri) ||
        typeof expires_in !== "number" || !Number.isSafeInteger(expires_in) || expires_in <= 0 ||
        typeof interval !== "number" || !Number.isSafeInteger(interval) || interval < 1 || interval > 900) {
      throw new XenoError("graph_invalid_device_grant", "Microsoft returned invalid device sign-in instructions", 502);
    }
    const expires = startedAtMs + Math.min(900, expires_in) * 1000;
    return { deviceCode: device_code, userCode: user_code, expires, interval: interval * 1000 };
  }

  async pollDevice(deviceCode: string, beforeSend: () => void): Promise<GraphDevicePoll> {
    if (this.grant !== "device" || !safeToken(deviceCode)) throw invalidToken();
    const result = await this.request(this.tokenEndpoint, new URLSearchParams({
      grant_type: DEVICE_GRANT_TYPE, client_id: this.clientId, device_code: deviceCode
    }), beforeSend).catch((error: unknown) => {
      if (error instanceof XenoError && error.code === "upstream_timeout") return null;
      throw error;
    });
    if (result === null) return { status: "timeout" };
    if (result.status === 400) {
      switch (result.data?.error) {
        case "authorization_pending": return { status: "pending" };
        case "slow_down": return { status: "slow_down" };
        case "authorization_declined":
        case "access_denied": return { status: "declined" };
        case "expired_token": return { status: "expired" };
      }
    }
    if (result.status !== 200 || !result.data) {
      throw new XenoError("graph_oauth_unavailable", "Microsoft device sign-in could not be completed", 502);
    }
    return { status: "approved", token: await this.token(result.data, {}, beforeSend) };
  }

  async exchange(input: { code: string; verifier: string; nonce: string } |
    { refreshToken: string; expectedSubject: string }, recheck?: () => void): Promise<GraphToken> {
    const form = new URLSearchParams({ client_id: this.clientId });
    if (this.grant === "code" && this.config.clientSecret) form.set("client_secret", this.config.clientSecret);
    if ("code" in input) {
      this.requireCodeSignIn();
      if (this.grant !== "code" || !input.code || !input.nonce || !isValidPkceVerifier(input.verifier)) throw invalidToken();
      form.set("grant_type", "authorization_code");
      form.set("redirect_uri", this.redirectUri);
      form.set("code", input.code);
      form.set("code_verifier", input.verifier);
    } else {
      if (this.tenant === null) throw invalidToken();
      this.bindSubject(input.expectedSubject);
      form.set("grant_type", "refresh_token");
      form.set("refresh_token", input.refreshToken);
      form.set("scope", `${MS_GRAPH_ORIGIN}/${this.scope}`);
    }
    return this.token(await this.json(this.tokenEndpoint, form, undefined, recheck), input, undefined, recheck);
  }

  private async token(data: Record<string, unknown>, input: {
    nonce?: string; refreshToken?: string; expectedSubject?: string;
  }, beforeSend?: () => void, recheck?: () => void): Promise<GraphToken> {
    const issuedAtMs = this.env.clock.nowMs();
    const scopes = parseUpstreamScopeList(data.scope);
    if (!scopes) throw invalidToken();
    const actualGrantedScopes = [...new Set(scopes
      .map((scope) => scope.startsWith(MS_GRAPH_ORIGIN + "/") ? scope.slice(MS_GRAPH_ORIGIN.length + 1) : scope)
      .filter((scope) => !OIDC_SCOPES.has(scope)))];
    const refreshToken = data.refresh_token ?? input.refreshToken;
    if (typeof data.token_type !== "string" || data.token_type.toLowerCase() !== "bearer" ||
        !safeToken(data.access_token) || !safeToken(refreshToken) ||
        typeof data.expires_in !== "number" || !Number.isSafeInteger(data.expires_in) ||
        data.expires_in <= 0 || data.expires_in > 86400 || !actualGrantedScopes.includes(this.scope) ||
        actualGrantedScopes.some((scope) => !GRAPH_READ_SCOPES.has(scope))) throw invalidToken();

    const subject = input.expectedSubject !== undefined && data.id_token === undefined
      ? input.expectedSubject : await this.subject(data.id_token, input.nonce, beforeSend, recheck);
    if (input.expectedSubject !== undefined && input.expectedSubject !== subject) throw invalidToken();
    const expiresAtMs = issuedAtMs + data.expires_in * 1000;
    if (expiresAtMs <= this.env.clock.nowMs()) throw invalidToken();
    return {
      subject, expiresAtMs,
      payload: {
        accessToken: data.access_token,
        refreshToken,
        grantedScopes: [this.scope],
        actualGrantedScopes,
        oauthClientId: this.clientId
      }
    };
  }
}
