import { formatConnectionScopeGrant } from "../../../src/core/control-plane-store.js";
import { WebCryptoProvider } from "../../../src/core/crypto.js";
import { PinnedEgressTransport, RecordSecretStore, RedactingLogger } from "../../../src/core/runtime.js";
import type { SqlAtomicStateStore } from "../../../src/core/sql-store.js";
import { ACADEMIC_SCOPE } from "../../../src/services/academic/contract.js";

export const academicOrigin = "https://academic.example.test";
export const academicSession = "xeno_owner_session=academic-fixture-owner";
const clientId = "academic-fixture-client";
const redirectUri = "https://client.example.test/callback";

export function academicFixture(store: SqlAtomicStateStore) {
  const crypto = new WebCryptoProvider();
  let now = 1_800_000_000_000;
  const logs: string[] = [];
  const requests: { url: URL; headers: Headers }[] = [];
  const options = {
    async beforeDispatch() {},
    async respond(url: URL, _headers: Headers) {
      if (url.origin === "https://zenodo.org") {
        const record = { id: 123, metadata: { title: "Public dataset" },
          files: [{ key: "data.csv", size: 10 }, { key: "../private", size: 5 }] };
        return Response.json(url.pathname === "/api/records" ? { hits: { hits: [record] } } : record);
      }
      if (url.hostname === "api.openalex.org") {
        const record = { id: "https://openalex.org/W123", title: "Numerical methods", cited_by_count: 11 };
        return Response.json(url.pathname === "/works/W123" ? record : { results: [record] });
      }
      if (url.hostname === "api.crossref.org") {
        return Response.json({ message: { items: [{ DOI: "10.1234/fixture", title: ["Finite elements"] }] } });
      }
      if (url.hostname === "export.arxiv.org") return new Response(
        '<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>https://arxiv.org/abs/1234.5678v2</id><title>Finite elements</title></entry></feed>');
      return new Response(null, { status: 429, headers: { "Retry-After": "10" } });
    }
  };
  const env = {
    hostName: "academic-test", publicOrigin: academicOrigin, ownerAuthMode: "independent" as const, store, crypto,
    clock: { nowMs: () => now }, secrets: new RecordSecretStore({ XENO_STORAGE_KEY: "ab".repeat(32) }),
    logger: new RedactingLogger((_level, message) => logs.push(message)),
    http: new PinnedEgressTransport({ rules: [] }),
    connectionHttp: (rules: ConstructorParameters<typeof PinnedEgressTransport>[0]["rules"]) =>
      new PinnedEgressTransport({
        rules,
        dnsLookup: async () => { await options.beforeDispatch(); return ["8.8.8.8"]; },
        fetchImpl: (value, init) => {
          const url = new URL(String(value));
          const headers = new Headers(init?.headers);
          requests.push({ url, headers });
          return options.respond(url, headers);
        }
      })
  };

  async function seed() {
    await store.bindOperatorOwner({
      service: "control-plane", accountId: "fixture", displayName: "Fixture", resourceScopeId: "fixture",
      sessionIdHash: await crypto.sha256Hex("academic-fixture-owner"), nowMs: now, sessionExpiresAtMs: now + 3600_000
    });
    await store.createClient({ clientId, clientName: "Academic fixture", redirectUris: [redirectUri],
      grantTypes: ["authorization_code", "refresh_token"], responseTypes: ["code"], tokenEndpointAuthMethod: "none",
      clientSecretHash: null, createdAtMs: now });
  }

  async function grant(path: string, id: string, generation: number, validScope = true, scope = ACADEMIC_SCOPE) {
    const owner = (await store.getOwner())!;
    const access = crypto.randomToken("fixture_", 24);
    const codeHash = await crypto.sha256Hex(access + "code");
    const challenge = await crypto.sha256Base64Url("a".repeat(45));
    const resource = academicOrigin + path;
    await store.saveAuthorizationCode({
      codeHash, ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId, libraryId: owner.libraryId,
      clientId, redirectUri, resource, scopes: [formatConnectionScopeGrant(id, generation, validScope ? scope : "example:read")],
      codeChallenge: challenge, codeChallengeMethod: "S256", revocationGeneration: owner.revocationGeneration,
      createdAtMs: now, expiresAtMs: now + 30_000, spent: false
    });
    const minted = await store.consumeCodeAndMintTokens({
      codeHash, clientId, redirectUri, resource, presentedChallenge: challenge, nowMs: now, familyId: access + "family",
      newAccessToken: { tokenHash: await crypto.sha256Hex(access), createdAtMs: now, expiresAtMs: now + 3600_000 },
      newRefreshToken: { tokenHash: await crypto.sha256Hex(access + "refresh"), createdAtMs: now, expiresAtMs: now + 7200_000 }
    });
    if (!minted.ok) throw new Error("Fixture grant failed.");
    return access;
  }

  return { env, options, requests, logs, seed, grant, advance: (ms: number) => { now += ms; } };
}
