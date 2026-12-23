import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import type { HostEnvironment } from "../src/core/host.js";
import type { HttpFetchRequest } from "../src/core/runtime.js";
import { XenoError } from "../src/core/types.js";
import { GRAPH_CALLBACK, GraphOAuth, type GraphProfileId } from "../src/services/microsoft/graph-oauth.js";

const adminOrigin = "https://admin.fixture.example";
const graphOrigin = "https://graph.microsoft.com";
const login = "https://login.microsoftonline.com";
const tenant = "9188040d-6c67-4c5b-b112-36a304b66dad";
const orgTenant = "4ed6ecb5-9ac5-4893-a8e3-ae6d67fc555a";
const otherTenant = "f31557ce-d859-41eb-8c51-fa02c3f8686a";
const issuer = login + "/" + tenant + "/v2.0";
const issuerFor = (tid: string) => `${login}/${tid}/v2.0`;
const issuerTemplate = `${login}/{tenantid}/v2.0`;
const appId = "ac59c811-903e-416e-a141-a55384c53ef2";
const subject = "fixture-subject";
const verifiedSubject = issuer + "|" + subject;
const nonce = "fixture-nonce";
const now = Date.UTC(2026, 0, 1);
const codeGrant = { code: "fixture-code", verifier: "test-verifier-".repeat(4), nonce };
const refreshGrant = { refreshToken: "fixture-refresh", expectedSubject: verifiedSubject };

let jwk: Awaited<ReturnType<typeof exportJWK>>;
let signingKey: CryptoKey;

beforeAll(async () => {
  const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
  jwk = await exportJWK(publicKey);
  signingKey = privateKey;
});

function signIdentity(tid: string | undefined, claims: {
  iss?: string; aud?: string | string[]; nonce?: string | null; sub?: string; exp?: number;
  azp?: string; ver?: string; kid?: string | null;
} = {}) {
  return new SignJWT({ tid, nonce: claims.nonce === null ? undefined : claims.nonce ?? nonce, azp: claims.azp, ver: claims.ver ?? "2.0" })
    .setProtectedHeader({ alg: "RS256", kid: claims.kid === null ? undefined : claims.kid ?? "fixture-key" })
    .setIssuer(claims.iss ?? issuerFor(tid ?? orgTenant))
    .setAudience(claims.aud ?? appId)
    .setSubject(claims.sub ?? subject)
    .setIssuedAt(now / 1000)
    .setExpirationTime(claims.exp ?? now / 1000 + 300)
    .sign(signingKey);
}

function fixture(profile: GraphProfileId, scope: string | undefined, options: {
  authority?: string; accountTenant?: string; idToken?: string; refreshIdToken?: string; grant?: "code" | "device";
  keyIssuer?: string; discoveryIssuer?: string; discoveryKeys?: string; clientSecret?: string; redirectUri?: string | null;
  verificationUri?: string;
  afterResolve?: (url: string) => void;
} = {}) {
  const configuredAuthority = options.authority ?? "consumers";
  const accountTenant = options.accountTenant ?? tenant;
  const boundAuthority = accountTenant === tenant ? "consumers" : accountTenant;
  const tokenForms: URLSearchParams[] = [];
  const requests: string[] = [];
  const env: Pick<HostEnvironment, "clock" | "crypto" | "http" | "connectionHttp"> = {
    clock: { nowMs: () => now },
    crypto: new WebCryptoProvider(),
    http: {
      async send({ method, url, body, beforeDispatch }: HttpFetchRequest) {
        options.afterResolve?.(url);
        beforeDispatch?.();
        requests.push(url);
        const authority = new URL(url).pathname.split("/")[1]!;
        if (![configuredAuthority, boundAuthority].includes(authority) || !url.startsWith(`${login}/${authority}/`)) {
          throw new Error("Unexpected Microsoft authority in the fixture");
        }
        const base = `${login}/${authority}`;
        const authorizationEndpoint = base + "/oauth2/v2.0/authorize";
        const tokenEndpoint = base + "/oauth2/v2.0/token";
        const jwksEndpoint = base + "/discovery/v2.0/keys";
        let response: object;
        if (url === base + "/oauth2/v2.0/devicecode" && method === "POST") {
          response = {
            device_code: "fixture-device-code", user_code: "SAMPLE-00", expires_in: 900, interval: 5,
            verification_uri: options.verificationUri ?? "https://microsoft.com/devicelogin"
          };
        } else if (url === tokenEndpoint && method === "POST") {
          const form = new URLSearchParams(String(body));
          tokenForms.push(form);
          response = {
            token_type: "Bearer",
            access_token: "fixture-access",
            refresh_token: "fixture-refreshed-token",
            expires_in: 300,
            scope,
            ...(["authorization_code", "urn:ietf:params:oauth:grant-type:device_code"].includes(form.get("grant_type") ?? "")
              ? { id_token: options.idToken ?? await signIdentity(accountTenant, options.grant === "device" ? { nonce: null } : {}) }
              : options.refreshIdToken ? { id_token: options.refreshIdToken } : {})
          };
        } else if (url === base + "/v2.0/.well-known/openid-configuration" && method === "GET") {
          response = {
            issuer: options.discoveryIssuer ?? (authority === "common" || authority === "organizations" ? issuerTemplate
              : issuerFor(authority === "consumers" ? tenant : authority)),
            authorization_endpoint: authorizationEndpoint,
            token_endpoint: tokenEndpoint,
            jwks_uri: options.discoveryKeys ?? jwksEndpoint
          };
        } else if (url === jwksEndpoint && method === "GET") {
          response = { keys: [{ ...jwk, kid: "fixture-key", issuer: options.keyIssuer ?? (accountTenant === tenant ? issuer : issuerTemplate) }] };
        } else {
          throw new Error("Unexpected request to the Microsoft fixture");
        }
        return { status: 200, headers: new Headers(), bodyText: JSON.stringify(response) };
      }
    },
    connectionHttp() { return this.http; }
  };
  return {
    oauth: new GraphOAuth(env as HostEnvironment, adminOrigin, {
      clientId: appId, tenant: configuredAuthority, clientSecret: options.clientSecret,
      redirectUri: options.redirectUri === null ? undefined : options.redirectUri ?? adminOrigin + GRAPH_CALLBACK
    }, profile, options.grant),
    tokenForms, requests
  };
}

describe.each([
  { profile: "ms-todo", selected: "Tasks.Read", other: "Notes.Read" },
  { profile: "ms-onenote", selected: "Notes.Read", other: "Tasks.Read" }
] as const)("$profile managed OAuth scope contract", ({ profile, selected, other }) => {
  it.each(["code", "device"] as const)("rechecks %s refresh authority after DNS before sending", async (grant) => {
    let valid = true;
    const { oauth, requests, tokenForms } = fixture(profile, selected, {
      grant, afterResolve: () => { valid = false; }
    });
    await expect(oauth.bindSubject(verifiedSubject).exchange(refreshGrant, () => {
      if (!valid) throw new XenoError("stale_connection", "Revoked during DNS", 409);
    })).rejects.toMatchObject({ code: "stale_connection" });
    expect(requests).toEqual([]);
    expect(tokenForms).toEqual([]);
  });

  it.each([
    "https://microsoft.com/devicelogin",
    "https://www.microsoft.com/devicelogin",
    "https://login.microsoft.com/device"
  ])("accepts Microsoft's exact device verification URL %s", async verificationUri => {
    const { oauth } = fixture(profile, selected, { grant: "device", verificationUri });
    await expect(oauth.startDevice(() => {})).resolves.toEqual({
      deviceCode: "fixture-device-code", userCode: "SAMPLE-00", expires: now + 900000, interval: 5000
    });
  });

  it.each([
    "https://login.microsoft.com/device?redirect_uri=https://untrusted.example",
    "https://login.microsoft.com.untrusted.example/device"
  ])("rejects a retargeted device verification URL %s", async verificationUri => {
    const { oauth } = fixture(profile, selected, { grant: "device", verificationUri });
    await expect(oauth.startDevice(() => {})).rejects.toMatchObject({ code: "graph_invalid_device_grant" });
  });

  it.each([tenant, orgTenant])("attenuates prior read consent on device completion and refresh for tenant %s", async accountTenant => {
    const combinedScope = `openid offline_access ${graphOrigin}/Tasks.Read Notes.Read ${graphOrigin}/User.Read Tasks.Read`;
    const { oauth, tokenForms } = fixture(profile, combinedScope, { grant: "device", authority: "common", accountTenant });
    const approved = await oauth.pollDevice("fixture-device-code", () => {});
    expect(approved.status).toBe("approved");
    if (approved.status !== "approved") throw new Error("Device fixture did not approve");
    const expectedSubject = issuerFor(accountTenant) + "|" + subject;
    const bound = oauth.bindSubject(approved.token.subject);
    const refreshed = await bound.exchange({ ...refreshGrant, expectedSubject });
    for (const result of [approved.token, refreshed]) {
      expect(result.subject).toBe(expectedSubject);
      expect(result.payload.grantedScopes).toEqual([selected]);
      expect(result.payload.actualGrantedScopes).toEqual(["Tasks.Read", "Notes.Read", "User.Read"]);
    }
    const auth = bound.profile().policy.auth;
    expect(auth.type === "oauth2AuthorizationCode" && auth.allowedScopes).toEqual([selected]);
    expect(tokenForms[0]?.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:device_code");
    expect(tokenForms[0]?.get("device_code")).toBe("fixture-device-code");
    expect(tokenForms[1]?.get("grant_type")).toBe("refresh_token");
    expect(tokenForms[1]?.get("scope")).toBe(`${graphOrigin}/${selected}`);
    for (const form of tokenForms) {
      expect(form.get("client_id")).toBe(appId);
      expect(form.has("client_secret")).toBe(false);
      expect(form.has("redirect_uri")).toBe(false);
    }
  });

  it.each([
    { reason: "a missing scope response", scope: undefined },
    { reason: "only previously consented scopes", scope: `openid ${other} User.Read` },
    { reason: "an unexpected write scope", scope: `${selected} Tasks.ReadWrite` },
    { reason: "an unapproved read scope", scope: `${selected} Files.Read` }
  ])("rejects $reason on device completion and refresh", async ({ scope }) => {
    const { oauth } = fixture(profile, scope, { grant: "device" });
    await expect(oauth.pollDevice("fixture-device-code", () => {})).rejects.toMatchObject({ code: "graph_invalid_token" });
    await expect(oauth.exchange(refreshGrant)).rejects.toMatchObject({ code: "graph_invalid_token" });
  });

  it("accepts previously consented read scopes without expanding connection authority", async () => {
    const combinedScope = `openid offline_access ${graphOrigin}/Tasks.Read Notes.Read ${graphOrigin}/User.Read Tasks.Read`;
    const { oauth, tokenForms } = fixture(profile, combinedScope);
    const authorization = new URL(await oauth.authorize("fixture-state", codeGrant.verifier, nonce));
    expect(authorization.searchParams.get("scope")).toBe(`openid offline_access ${graphOrigin}/${selected}`);

    const connected = await oauth.exchange(codeGrant);
    const refreshed = await oauth.exchange(refreshGrant);
    for (const result of [connected, refreshed]) {
      expect(result.subject).toBe(verifiedSubject);
      expect(result.payload.grantedScopes).toEqual([selected]);
      expect(result.payload.actualGrantedScopes).toEqual(["Tasks.Read", "Notes.Read", "User.Read"]);
    }
    const auth = oauth.profile().policy.auth;
    expect(auth.type === "oauth2AuthorizationCode" && auth.allowedScopes).toEqual([selected]);
    expect(tokenForms[1]?.get("grant_type")).toBe("refresh_token");
    expect(tokenForms[1]?.get("scope")).toBe(`${graphOrigin}/${selected}`);
  });

  it.each([
    { reason: "a missing scope response", scope: undefined },
    { reason: "only previously consented scopes", scope: `openid ${other} User.Read` },
    { reason: "an unexpected write scope", scope: `${selected} Tasks.ReadWrite` },
    { reason: "an unapproved read scope", scope: `${selected} Files.Read` }
  ])("rejects $reason on both code exchange and refresh", async ({ scope }) => {
    const { oauth } = fixture(profile, scope);
    await expect(oauth.exchange(codeGrant)).rejects.toMatchObject({ code: "graph_invalid_token" });
    await expect(oauth.exchange(refreshGrant)).rejects.toMatchObject({ code: "graph_invalid_token" });
  });

  it.each([
    { authority: "consumers", accountTenant: tenant, pinned: "consumers" },
    { authority: "common", accountTenant: tenant, pinned: "consumers" },
    { authority: "common", accountTenant: orgTenant, pinned: orgTenant },
    { authority: "organizations", accountTenant: orgTenant, pinned: orgTenant },
    { authority: orgTenant, accountTenant: orgTenant, pinned: orgTenant }
  ])("connects $accountTenant through $authority and pins the public client's refresh to $pinned", async ({ authority, accountTenant, pinned }) => {
    const { oauth, tokenForms, requests } = fixture(profile, selected, { authority, accountTenant });
    const url = new URL(await oauth.authorize("fixture-state", codeGrant.verifier, nonce));
    expect(url.origin + url.pathname).toBe(`${login}/${authority}/oauth2/v2.0/authorize`);
    expect(url.searchParams.get("prompt")).toBe("select_account");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("code_challenge")).toBe(await new WebCryptoProvider().sha256Base64Url(codeGrant.verifier));
    expect(url.searchParams.get("nonce")).toBe(nonce);
    expect(url.searchParams.get("redirect_uri")).toBe(adminOrigin + "/admin/connections/microsoft/callback");
    expect(url.searchParams.get("scope")).toBe(`openid offline_access ${graphOrigin}/${selected}`);
    const connected = await oauth.exchange(codeGrant);
    expect(connected.subject).toBe(`${issuerFor(accountTenant)}|${subject}`);
    const bound = oauth.bindSubject(connected.subject);
    expect(bound.profile().policy.auth).toMatchObject({ issuer: issuerFor(accountTenant),
      authorizationUrl: `${login}/${pinned}/oauth2/v2.0/authorize`, tokenUrl: `${login}/${pinned}/oauth2/v2.0/token`, allowedScopes: [selected] });
    const refreshed = await bound.exchange({ ...refreshGrant, expectedSubject: connected.subject });
    expect(refreshed.subject).toBe(connected.subject);
    expect(refreshed.payload.grantedScopes).toEqual([selected]);
    expect(requests.filter(url => url.endsWith("/token"))).toEqual([`${login}/${authority}/oauth2/v2.0/token`, `${login}/${pinned}/oauth2/v2.0/token`]);
    expect(tokenForms[0]?.get("code_verifier")).toBe(codeGrant.verifier);
    expect(tokenForms[1]?.get("scope")).toBe(`${graphOrigin}/${selected}`);
    for (const form of tokenForms) expect(form.has("client_secret")).toBe(false);
  });
});

it.each([null, "https://other.fixture.example" + GRAPH_CALLBACK])(
  "requires the exact browser callback (%s) while preserving refresh of a saved code grant",
  async redirectUri => {
    const { oauth, requests, tokenForms } = fixture("ms-todo", "Tasks.Read", { redirectUri });
    await expect(oauth.authorize("state", codeGrant.verifier, nonce)).rejects.toMatchObject({ code: "graph_oauth_unconfigured" });
    await expect(oauth.exchange(codeGrant)).rejects.toMatchObject({ code: "graph_oauth_unconfigured" });
    expect(requests).toEqual([]);
    await expect(oauth.exchange(refreshGrant)).resolves.toMatchObject({ subject: verifiedSubject });
    expect(tokenForms[0]?.get("grant_type")).toBe("refresh_token");
    expect(tokenForms[0]?.has("redirect_uri")).toBe(false);
  }
);

describe("Microsoft multi-tenant identity validation", () => {
  it("rejects missing nonce and malformed PKCE verifiers before code redemption", async () => {
    const { oauth, requests } = fixture("ms-todo", "Tasks.Read");
    for (const bad of [{ nonce: "" }, { verifier: "short" }, { verifier: "x".repeat(129) }, { verifier: "!".repeat(43) }]) {
      const grant = { ...codeGrant, ...bad };
      await expect(oauth.authorize("state", grant.verifier, grant.nonce)).rejects.toMatchObject({ code: "graph_invalid_token" });
      await expect(oauth.exchange(grant)).rejects.toMatchObject({ code: "graph_invalid_token" });
    }
    expect(requests).toHaveLength(0);
  });

  it("rejects a bad signature with an otherwise valid key id and claims", async () => {
    const signed = await signIdentity(orgTenant);
    const signature = signed.lastIndexOf(".") + 1;
    const idToken = signed.slice(0, signature) + (signed[signature] === "A" ? "B" : "A") + signed.slice(signature + 1);
    const { oauth } = fixture("ms-todo", "Tasks.Read", { authority: "common", accountTenant: orgTenant, idToken });
    await expect(oauth.exchange(codeGrant)).rejects.toMatchObject({ code: "graph_invalid_token" });
  });

  it("never follows an unexpected discovery key URL", async () => {
    const { oauth, requests } = fixture("ms-todo", "Tasks.Read", {
      authority: "common", discoveryKeys: "https://other.example/keys"
    });
    await expect(oauth.exchange(codeGrant)).rejects.toMatchObject({ code: "graph_discovery_mismatch" });
    expect(requests).toEqual([login + "/common/oauth2/v2.0/token", login + "/common/v2.0/.well-known/openid-configuration"]);
  });

  it.each([
    { authority: "consumers", accountTenant: orgTenant },
    { authority: "organizations", accountTenant: tenant },
    { authority: orgTenant, accountTenant: otherTenant }
  ])("rejects a tenant outside $authority", async ({ authority, accountTenant }) => {
    const { oauth } = fixture("ms-todo", "Tasks.Read", { authority, accountTenant });
    await expect(oauth.exchange(codeGrant)).rejects.toMatchObject({ code: "graph_invalid_token" });
  });

  it.each([
    { tid: orgTenant, claims: { iss: issuerFor(otherTenant) } },
    { tid: undefined, claims: {} },
    { tid: orgTenant, claims: { kid: null } },
    { tid: orgTenant, claims: { kid: "unknown" } },
    { tid: orgTenant, claims: { sub: "other|account" } },
    { tid: orgTenant, claims: { azp: otherTenant } },
    { tid: orgTenant, claims: { ver: "1.0" } },
    { tid: orgTenant, claims: { aud: [appId, otherTenant] } },
    { tid: orgTenant, claims: { nonce: null } },
    { tid: "../common", claims: {} },
    { tid: orgTenant, claims: { iss: "https://attacker.example/v2.0" } },
    { tid: orgTenant, claims: { aud: otherTenant } },
    { tid: orgTenant, claims: { nonce: "wrong-nonce" } },
    { tid: orgTenant, claims: { exp: now / 1000 - 1 } }
  ])("rejects invalid signed claims through common ($tid, $claims)", async ({ tid, claims }) => {
    const { oauth, requests } = fixture("ms-todo", "Tasks.Read", { authority: "common", accountTenant: orgTenant,
      idToken: await signIdentity(tid, claims) });
    await expect(oauth.exchange(codeGrant)).rejects.toMatchObject({ code: "graph_invalid_token" });
    expect(requests.every(url => url.startsWith(`${login}/common/`))).toBe(true);
  });

  it("requires the metadata issuer template and a signing key valid for the signed tenant", async () => {
    const badDiscovery = fixture("ms-todo", "Tasks.Read", { authority: "common", accountTenant: orgTenant,
      discoveryIssuer: issuerFor(orgTenant) });
    await expect(badDiscovery.oauth.exchange(codeGrant)).rejects.toMatchObject({ code: "graph_discovery_mismatch" });
    for (const [accountTenant, keyIssuer] of [[orgTenant, issuer], [tenant, issuerFor(orgTenant)]] as const) {
      const { oauth } = fixture("ms-todo", "Tasks.Read", { authority: "common", accountTenant, keyIssuer });
      await expect(oauth.exchange(codeGrant)).rejects.toMatchObject({ code: "graph_invalid_token" });
    }
  });

  it("rejects cross-tenant refresh even with the same signed subject and audience", async () => {
    const { oauth, requests } = fixture("ms-todo", "Tasks.Read", { authority: "common", accountTenant: orgTenant,
      refreshIdToken: await signIdentity(otherTenant) });
    const connected = await oauth.exchange(codeGrant);
    await expect(oauth.exchange({ ...refreshGrant, expectedSubject: connected.subject })).rejects.toMatchObject({ code: "graph_invalid_token" });
    await expect(oauth.bindSubject(connected.subject).exchange({ ...refreshGrant, expectedSubject: connected.subject }))
      .rejects.toMatchObject({ code: "graph_invalid_token" });
    expect(requests.filter(url => url.endsWith("/token"))).toEqual([`${login}/common/oauth2/v2.0/token`, `${login}/${orgTenant}/oauth2/v2.0/token`]);
  });

  it("sends the operator's confidential client secret only to the token endpoints", async () => {
    const clientSecret = "fixture-confidential-secret";
    const { oauth, tokenForms } = fixture("ms-todo", "Tasks.Read", { authority: "common", clientSecret });
    const authorize = new URL(await oauth.authorize("fixture-state", codeGrant.verifier, nonce));
    expect(authorize.searchParams.has("client_secret")).toBe(false);
    const connected = await oauth.exchange(codeGrant);
    await oauth.bindSubject(connected.subject).exchange({ ...refreshGrant, expectedSubject: connected.subject });
    expect(tokenForms.map(form => form.get("client_secret"))).toEqual([clientSecret, clientSecret]);
  });

  it("preserves saved consumer GUID authority when an operator enables common", () => {
    const { oauth } = fixture("ms-todo", "Tasks.Read", { authority: "common" });
    const saved = { issuer, authorizationUrl: `${login}/${tenant}/oauth2/v2.0/authorize`, tokenUrl: `${login}/${tenant}/oauth2/v2.0/token` };
    expect(oauth.bindSubject(verifiedSubject, saved).matchesAuthority(saved)).toBe(true);
    expect(oauth.bindSubject(verifiedSubject, { ...saved, tokenUrl: `${login}/common/oauth2/v2.0/token` })
      .matchesAuthority({ ...saved, tokenUrl: `${login}/common/oauth2/v2.0/token` })).toBe(false);
  });
});
