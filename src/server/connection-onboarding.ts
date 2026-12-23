import { bytesToHex } from "../core/crypto.js";
import type { ControlPlaneStore, GraphDeviceKey, GraphDeviceReconnect, ServiceConnectionRecord } from "../core/control-plane-store.js";
import type { HostEnvironment } from "../core/host.js";
import { XenoError, type OwnerBinding, type OwnerSessionRecord } from "../core/types.js";
import { isValidConnectionAliasProved } from "../verified/proved-control-plane.js";
import { GRAPH_DEVICE_VERIFICATION_URL, isGraphProfileId, type GraphGrant, type GraphProfileId } from "../services/microsoft/graph-oauth.js";
import { ZoteroOAuth1Client, ZOTERO_EGRESS_RULES } from "../services/zotero/oauth1.js";
import type { MultiServiceControlPlane } from "./control-plane.js";
import { ZOTERO_PERSONAL_CALLBACK, ZoteroProviderSettings } from "./provider-settings.js";

export { ZOTERO_PERSONAL_CALLBACK };
export const CONNECTION_FLOW_SECONDS = 300;
const ZOTERO_ISSUER = "https://www.zotero.org";
const ZOTERO_PROVIDER = "zotero";
type PendingData = { alias: string; credentialVersion?: number; ownerGeneration: number; verifier: string; nonce?: string; clientId?: string;
  graphAuthority?: string; graphConfiguredAuthority?: string; graphRedirectUri?: string;
  zoteroSettingsRevision?: number; zoteroClientBinding?: string };

const DEVICE_HANDLE = /^gdf_[A-Za-z0-9_-]{43}$/;
type PendingDevice = {
  deviceCode: string; alias: string; profile: GraphProfileId; clientId: string;
  configuredAuthority: string; authority: string;
  reconnect?: { subject: string; generation: number; version: number };
};

export class ConnectionOnboarding {
  constructor(
    private readonly env: HostEnvironment,
    private readonly store: ControlPlaneStore,
    private readonly cp: MultiServiceControlPlane
  ) {}

  private async save(input: {
    state: string; data: PendingData; owner: OwnerBinding; session: OwnerSessionRecord;
    providerId: string; issuer: string; scopes: string[]; connection?: ServiceConnectionRecord;
  }): Promise<string> {
    if (!isValidConnectionAliasProved(input.data.alias)) {
      throw new XenoError("invalid_connection_alias", "Use a connection alias with 2–32 lowercase letters, digits or underscores", 400);
    }
    const connId = input.connection?.connectionId ?? `conn_${bytesToHex(this.env.crypto.randomBytes(8))}`;
    const expectedSubject = input.connection?.providerSubject ?? null;
    const bind = this.env.crypto.randomToken("cob_", 24);
    const [stateHash, cookieBindingHash, encryptedVerifier] = await Promise.all([
      this.env.crypto.sha256Hex(input.state),
      this.env.crypto.sha256Hex(`${bind}|${input.session.sessionIdHash}`),
      this.cp.sealConnectionData({
        ownerPrincipal: input.owner.principal, connectionId: connId, providerId: input.providerId,
        providerSubject: expectedSubject ?? "pending"
      }, { ...input.data, credentialVersion: input.connection?.credentialVersion })
    ]);
    const now = this.env.clock.nowMs();
    await this.store.saveConnectionOAuthPending({
      stateHash, cookieBindingHash, encryptedVerifier, connectionId: connId, ownerPrincipal: input.owner.principal,
      providerId: input.providerId, expectedSubject, issuer: input.issuer, requestedScopes: input.scopes,
      purpose: input.connection ? "reconnect" : "connect", connectionGeneration: input.connection?.connectionGeneration ?? 0,
      createdAtMs: now, expiresAtMs: now + CONNECTION_FLOW_SECONDS * 1000
    }, input.data.zoteroSettingsRevision);
    return bind;
  }

  private async consume(state: string, bind: string, issuer: string, session: OwnerSessionRecord, providerMatches: (providerId: string) => boolean) {
    if (!state || state.length > 2048 || !bind) throw new XenoError("invalid_connection_callback", "Connection authorization expired or lost browser binding", 403);
    const result = await this.store.consumeConnectionOAuthPending({
      stateHash: await this.env.crypto.sha256Hex(state), ownerPrincipal: session.ownerPrincipal, issuer,
      cookieBindingHash: await this.env.crypto.sha256Hex(`${bind}|${session.sessionIdHash}`), nowMs: this.env.clock.nowMs()
    });
    if (!result.ok || !providerMatches(result.record.providerId)) {
      throw new XenoError("connection_state_rejected", "Connection authorization is invalid, expired or already used", 403);
    }
    const record = result.record;
    const data = await this.cp.openConnectionData<PendingData>({
      ownerPrincipal: record.ownerPrincipal, connectionId: record.connectionId,
      providerId: record.providerId, providerSubject: record.expectedSubject ?? "pending"
    }, record.encryptedVerifier);
    if (data.ownerGeneration !== session.revocationGeneration) {
      throw new XenoError("owner_generation_changed", "Start authorization again from the current owner session", 403);
    }
    return { record, data };
  }

  private async graphSelection(owner: OwnerBinding, alias: string, profile: string, grant: GraphGrant,
    id?: string, expected?: ServiceConnectionRecord) {
    const connection = id ? await this.store.getConnection(id) ?? undefined : undefined;
    if (id && (!connection || connection.ownerPrincipal !== owner.principal || connection.status === "deleted" || connection.status === "disabled" ||
        connection.authMode !== "oauth2_graph_managed")) {
      throw new XenoError("connection_not_found", "Microsoft connection not found", 404);
    }
    if (expected && (connection?.connectionGeneration !== expected.connectionGeneration ||
        connection.credentialVersion !== expected.credentialVersion)) {
      throw new XenoError("stale_connection", "Connection changed before Microsoft authorization", 409);
    }
    if (!isGraphProfileId(profile) || (connection && connection.providerId !== profile)) {
      throw new XenoError("graph_profile_mismatch", "Select the Microsoft profile for this connection", 400);
    }
    const configured = this.cp.graph(profile, grant);
    const graph = connection ? this.cp.graphForConnection(connection) : configured;
    if (graph.grant !== grant) {
      throw new XenoError("graph_grant_mismatch", "Reconnect with the sign-in method used for this connection", 409);
    }
    // Keep the selection stable through consent. The store still arbitrates
    // concurrent registrations atomically when the callback completes.
    if (!connection && !alias) alias = await this.cp.chooseGraphAlias(owner.principal, profile);
    alias = connection?.alias ?? alias;
    if (!isValidConnectionAliasProved(alias)) {
      throw new XenoError("invalid_connection_alias", "Use a connection alias with 2–32 lowercase letters, digits or underscores", 400);
    }
    return { configured, graph, connection, alias };
  }

  async startGraph(owner: OwnerBinding, session: OwnerSessionRecord, alias: string, profile: string, id?: string, expected?: ServiceConnectionRecord) {
    const selection = await this.graphSelection(owner, alias, profile, "code", id, expected);
    const { configured, graph, connection } = selection;
    graph.requireCodeSignIn();
    const state = this.env.crypto.randomToken("cos_", 32);
    const verifier = this.env.crypto.randomToken("cpv_", 40);
    const nonce = this.env.crypto.randomToken("con_", 24);
    const binding = await this.save({
      state, owner, session, connection, providerId: graph.profileId, issuer: configured.issuer, scopes: [graph.scope],
      data: { alias: selection.alias, ownerGeneration: session.revocationGeneration, verifier, nonce, clientId: graph.clientId,
        graphAuthority: graph.authority, graphConfiguredAuthority: configured.authority, graphRedirectUri: graph.redirectUri }
    });
    return { binding, location: await graph.authorize(state, verifier, nonce) };
  }

  private async deviceKey(handle: string, session: OwnerSessionRecord) {
    if (!DEVICE_HANDLE.test(handle)) throw new XenoError("invalid_graph_device", "Invalid Microsoft device sign-in handle", 400);
    const flowHash = await this.env.crypto.sha256Hex(handle);
    return { flowHash, owner: session.ownerPrincipal, session: session.sessionIdHash,
      generation: session.revocationGeneration, nowMs: this.env.clock.nowMs() };
  }

  private deviceAad(key: GraphDeviceKey, connectionId: string) {
    return { ownerPrincipal: key.owner, connectionId, providerId: "graph-device-pending", providerSubject: key.flowHash };
  }

  async startGraphDevice(owner: OwnerBinding, session: OwnerSessionRecord, alias: string, profile: string,
    id?: string, expected?: ServiceConnectionRecord) {
    const selected = await this.graphSelection(owner, alias, profile, "device", id, expected);
    const { configured, graph, connection } = selected;
    const handle = this.env.crypto.randomToken("gdf_", 32);
    const connectionId = connection?.connectionId ?? `conn_${bytesToHex(this.env.crypto.randomBytes(8))}`;
    const key = await this.deviceKey(handle, session);
    const target = { connectionId, alias: selected.alias, reconnect: connection };
    let reserved = false;
    try {
      const result = await graph.startDevice(() => {
        this.store.reserveGraphDevice({ ...key, ...target, nowMs: this.env.clock.nowMs() });
        reserved = true;
      });
      const data: PendingDevice = { deviceCode: result.deviceCode, alias: selected.alias, profile: graph.profileId,
        clientId: graph.clientId, configuredAuthority: configured.authority, authority: graph.authority,
        reconnect: connection && { subject: connection.providerSubject, generation: connection.connectionGeneration,
          version: connection.credentialVersion } };
      const encrypted = await this.cp.sealConnectionData(this.deviceAad(key, connectionId), data);
      const nowMs = this.env.clock.nowMs();
      this.store.activateGraphDevice({ ...key, ...target, nowMs, encrypted, expires: result.expires, interval: result.interval });
      return { handle, userCode: result.userCode, verificationUrl: GRAPH_DEVICE_VERIFICATION_URL,
        expiresInMs: result.expires - nowMs, retryAfterMs: result.interval };
    } catch (error) {
      if (reserved) await this.store.closeGraphDevice({ ...key, nowMs: this.env.clock.nowMs() });
      throw error;
    }
  }

  async cancelGraphDevice(handle: string, session: OwnerSessionRecord) {
    return { status: await this.store.closeGraphDevice(await this.deviceKey(handle, session)) ? "canceled" : "closed" };
  }

  async pollGraphDevice(handle: string, session: OwnerSessionRecord, liveOwner: () => Promise<OwnerBinding>) {
    const key = await this.deviceKey(handle, session);
    const claim = await this.store.claimGraphDevice(key);
    if (claim.status !== "claimed") return claim;
    const ticket = { flowHash: key.flowHash, attempt: claim.attempt };
    const currentKey = () => ({ ...key, ...ticket, nowMs: this.env.clock.nowMs() });
    try {
      const data = await this.cp.openConnectionData<PendingDevice>(this.deviceAad(key, claim.connectionId), claim.encrypted);
      const configured = this.cp.graph(data.profile, "device");
      const expected = data.reconnect ? await this.store.getConnection(claim.connectionId) : null;
      if (data.reconnect && (!expected || expected.ownerPrincipal !== key.owner ||
          expected.status === "disabled" || expected.status === "deleted" ||
          expected.providerSubject !== data.reconnect.subject || expected.connectionGeneration !== data.reconnect.generation ||
          expected.credentialVersion !== data.reconnect.version)) {
        throw new XenoError("stale_connection", "Connection changed during Microsoft authorization", 409);
      }
      const graph = expected ? this.cp.graphForConnection(expected) : configured;
      if (graph.grant !== "device" || graph.profileId !== data.profile || graph.clientId !== data.clientId ||
          configured.authority !== data.configuredAuthority || graph.authority !== data.authority) {
        throw new XenoError("graph_app_changed", "Microsoft configuration changed. Start sign-in again.", 409);
      }
      const reconnect: GraphDeviceReconnect | undefined = data.reconnect && {
        providerSubject: data.reconnect.subject, connectionGeneration: data.reconnect.generation, credentialVersion: data.reconnect.version
      };
      const assertLive = () => this.store.assertGraphDevicePollLive({ ...currentKey(), reconnect });
      const result = await graph.pollDevice(data.deviceCode, assertLive);
      assertLive();
      if (result.status === "approved") {
        const connection = await this.cp.completeGraph(await liveOwner(), key.session, graph, claim.connectionId,
          data.alias, result.token, expected ?? undefined, ticket);
        return { status: "connected", connection, newConnection: !expected };
      }
      if (result.status === "declined" || result.status === "expired") {
        const closed = await this.store.closeGraphDevice(currentKey());
        return { status: closed ? result.status : "closed" };
      }
      if (result.status === "pending" || result.status === "slow_down" || result.status === "timeout") {
        const retryAfterMs = await this.store.retryGraphDevice({ ...currentKey(), retry: result.status });
        return retryAfterMs === null ? { status: "closed" } : { status: "waiting", retryAfterMs };
      }
      return { status: "closed" };
    } catch (error) {
      await this.store.closeGraphDevice(currentKey());
      throw error;
    }
  }

  async finishGraph(url: URL, bind: string, session: OwnerSessionRecord, liveOwner: () => Promise<OwnerBinding>) {
    if (["state", "code", "iss", "error"].some(name => url.searchParams.getAll(name).length > 1)) {
      throw new XenoError("invalid_graph_callback", "Microsoft authorization returned ambiguous parameters", 403);
    }
    const browser = this.cp.graph("ms-todo");
    browser.requireCodeSignIn();
    const { record, data } = await this.consume(url.searchParams.get("state") ?? "", bind, browser.issuer, session, isGraphProfileId);
    const configured = this.cp.graph(record.providerId as GraphProfileId);
    if (record.requestedScopes.length !== 1 || record.requestedScopes[0] !== configured.scope) {
      throw new XenoError("graph_profile_mismatch", "Microsoft authorization did not match the pending profile", 403);
    }
    if (url.searchParams.has("error")) {
      throw new XenoError("graph_consent_denied", "Microsoft did not grant consent. Start again to authorize access.", 403);
    }
    const code = url.searchParams.get("code");
    if (!code || code.length > 4096 || !data.nonce || data.clientId !== configured.clientId ||
        data.graphConfiguredAuthority !== configured.authority || data.graphRedirectUri !== configured.redirectUri) {
      throw new XenoError("invalid_graph_callback", "Microsoft authorization could not be completed", 403);
    }
    const expected = record.purpose === "reconnect" ? await this.store.getConnection(record.connectionId) : null;
    if (record.purpose === "reconnect" && (!expected || expected.status === "deleted" || expected.status === "disabled" ||
        expected.credentialVersion !== data.credentialVersion ||
        expected.authMode !== "oauth2_graph_managed" || expected.providerId !== configured.profileId ||
        expected.compiledIr.graphClientId !== configured.clientId || expected.ownerPrincipal !== session.ownerPrincipal ||
        expected.providerSubject !== record.expectedSubject || expected.connectionGeneration !== record.connectionGeneration)) {
      throw new XenoError("stale_connection", "Connection changed during Microsoft authorization", 409);
    }
    const graph = expected ? this.cp.graphForConnection(expected) : configured;
    if (data.graphAuthority !== graph.authority) {
      throw new XenoError("invalid_graph_callback", "Microsoft authorization could not be completed", 403);
    }
    const callbackIssuer = url.searchParams.get("iss");
    if (callbackIssuer !== null && !graph.acceptsIssuer(callbackIssuer)) {
      throw new XenoError("graph_issuer_mismatch", "Microsoft authorization returned an unexpected issuer", 403);
    }
    const result = await graph.exchange({ code, verifier: data.verifier, nonce: data.nonce });
    if (callbackIssuer !== null && !result.subject.startsWith(callbackIssuer + "|")) {
      throw new XenoError("graph_issuer_mismatch", "Microsoft authorization returned an unexpected issuer", 403);
    }
    const connection = await this.cp.completeGraph(await liveOwner(), session.sessionIdHash, graph,
      record.connectionId, data.alias, result, expected ?? undefined);
    return { connection, newConnection: !expected };
  }

  private dispatchCheck(session: OwnerSessionRecord, revision: number) {
    return () => this.store.assertZoteroDispatch?.(session.ownerPrincipal, session.revocationGeneration,
      session.sessionIdHash, revision, () => this.env.clock.nowMs());
  }

  private zoteroOAuth(session: OwnerSessionRecord, revision: number) {
    const http = this.env.connectionHttp?.(ZOTERO_EGRESS_RULES) ?? this.env.http;
    const check = this.dispatchCheck(session, revision);
    return new ZoteroOAuth1Client({ send: request => http.send({
      ...request, beforeDispatch: () => { request.beforeDispatch?.(); check(); }
    }) }, this.env.crypto, this.env.clock, true);
  }

  async startZotero(owner: OwnerBinding, session: OwnerSessionRecord, alias: string, origin: string, connection?: ServiceConnectionRecord) {
    if (connection && (connection.ownerPrincipal !== owner.principal || connection.authMode !== "zotero_personal_read" ||
        connection.status === "disabled" || connection.status === "deleted" || connection.alias !== alias)) {
      throw new XenoError("connection_inactive", "Select an enabled Zotero account", 409);
    }
    if (!origin.startsWith("https://") || !isValidConnectionAliasProved(alias)) {
      throw new XenoError("invalid_zotero_oauth_setup", "Use an HTTPS origin and a valid connection alias", 400);
    }
    const callbackUrl = origin + ZOTERO_PERSONAL_CALLBACK;
    const settings = new ZoteroProviderSettings(this.env, this.store, this.cp);
    const { pair, revision, binding: clientBinding } = await settings.resolve(owner.principal, callbackUrl);
    const pending = await this.zoteroOAuth(session, revision).requestTemporaryCredentials({ ...pair, callbackUrl });
    // The temporary token is the only provider value sent to the browser.
    if (pending.oauthToken.includes(pair.consumerKey) || pending.oauthToken.includes(pair.consumerSecret) ||
        pending.oauthToken.includes(pending.oauthTokenSecret)) {
      throw new XenoError("invalid_zotero_exchange", "Zotero returned an invalid temporary token", 502);
    }
    await settings.requireMatch(owner.principal, callbackUrl, revision, clientBinding);
    const binding = await this.save({
      state: pending.oauthToken, owner, session, connection, providerId: ZOTERO_PROVIDER, issuer: ZOTERO_ISSUER, scopes: ["zotero:read"],
      data: { alias, ownerGeneration: session.revocationGeneration, verifier: pending.oauthTokenSecret,
        zoteroSettingsRevision: revision, zoteroClientBinding: clientBinding }
    });
    return { binding, location: pending.authorizeUrl };
  }

  async finishZotero(url: URL, binding: string, session: OwnerSessionRecord, liveOwner: () => Promise<OwnerBinding>) {
    if (["oauth_token", "denied", "oauth_verifier"].some(name => url.searchParams.getAll(name).length > 1)) {
      throw new XenoError("invalid_zotero_callback", "Zotero returned ambiguous parameters", 403);
    }
    const oauthToken = url.searchParams.get("oauth_token") ?? url.searchParams.get("denied") ?? "";
    const { data, record } = await this.consume(oauthToken, binding, ZOTERO_ISSUER, session, (id) => id === ZOTERO_PROVIDER);
    const expected = record.purpose === "reconnect" ? await this.store.getConnection(record.connectionId) : null;
    if (record.purpose === "reconnect" && (!expected || expected.status === "deleted" || expected.status === "disabled" ||
        expected.authMode !== "zotero_personal_read" || expected.ownerPrincipal !== session.ownerPrincipal ||
        expected.credentialVersion !== data.credentialVersion || expected.providerSubject !== record.expectedSubject ||
        expected.connectionGeneration !== record.connectionGeneration)) {
      throw new XenoError("stale_connection", "Connection changed during Zotero authorization", 409);
    }
    const oauthVerifier = url.searchParams.get("oauth_verifier");
    if (!oauthVerifier || url.searchParams.has("denied")) {
      throw new XenoError("zotero_consent_denied", "Zotero did not grant consent", 403);
    }
    const settings = new ZoteroProviderSettings(this.env, this.store, this.cp);
    const callbackUrl = url.origin + ZOTERO_PERSONAL_CALLBACK;
    const checkSettings = () => settings.requireMatch(session.ownerPrincipal, callbackUrl, data.zoteroSettingsRevision, data.zoteroClientBinding);
    const { pair, revision } = await checkSettings();
    const credential = await this.zoteroOAuth(session, revision).exchangeAccessToken({ ...pair, oauthToken,
      oauthVerifier, oauthTokenSecret: data.verifier });
    if (credential.apiKey === oauthToken || [pair.consumerKey, pair.consumerSecret].some(value =>
        credential.apiKey.includes(value) || credential.userId.includes(value))) {
      throw new XenoError("invalid_zotero_exchange", "Zotero returned an invalid credential", 502);
    }
    const connection = await this.cp.connectZotero(await liveOwner(), session.sessionIdHash, data.alias,
      credential.apiKey, credential.userId, expected ?? undefined, { revision, check: checkSettings, beforeDispatch: this.dispatchCheck(session, revision) });
    return { connection, newConnection: !expected };
  }
}
