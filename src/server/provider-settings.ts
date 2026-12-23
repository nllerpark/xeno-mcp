import type { ControlPlaneStore } from "../core/control-plane-store.js";
import type { HostEnvironment } from "../core/host.js";
import { XenoError } from "../core/types.js";
import { providerOAuthMatchesProved, validProviderRevisionProved } from "../verified/proved-provider-settings.js";
import type { MultiServiceControlPlane } from "./control-plane.js";

export const PROVIDER_SETTINGS_PATH = "/admin/connections/provider-settings";
export const ZOTERO_PERSONAL_CALLBACK = "/admin/connections/zotero/callback";
export const ZOTERO_APP_FIELD_LIMIT = 512;

type ZoteroAppPair = { consumerKey: string; consumerSecret: string };

export function validZoteroAppField(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= ZOTERO_APP_FIELD_LIMIT &&
    !/[^!-~]/.test(value);
}

export function parseProviderRevision(value: unknown): number | undefined {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,15})$/.test(value)) return;
  const revision = Number(value);
  if (validProviderRevisionProved(revision) && revision < Number.MAX_SAFE_INTEGER) return revision;
}

export function providerSettingsGrantInput(revision: number, grant: string): string {
  return `xeno-provider-settings-grant:${revision}:${grant}`;
}

export class ZoteroProviderSettings {
  constructor(private readonly env: HostEnvironment, private readonly store: ControlPlaneStore,
    private readonly cp: MultiServiceControlPlane) {}

  private async environment() {
    const [consumerKey, consumerSecret] = await Promise.all([
      this.env.secrets.get("ZOTERO_CONSUMER_KEY", { raw: true }),
      this.env.secrets.get("ZOTERO_CONSUMER_SECRET", { raw: true })
    ]);
    const key = consumerKey?.trim(), secret = consumerSecret?.trim();
    const pair = key && secret ? { consumerKey: key, consumerSecret: secret } : null;
    return { managed: consumerKey !== undefined || consumerSecret !== undefined, pair };
  }

  private metadata(ownerPrincipal: string, revision: number) {
    return { ownerPrincipal, connectionId: "provider-settings", providerId: "zotero", providerSubject: String(revision) };
  }

  private supportsVault() {
    return typeof this.store.readZoteroProviderSettings === "function" &&
      typeof this.store.writeZoteroProviderSettings === "function" &&
      typeof this.store.assertZoteroDispatch === "function";
  }

  async status() {
    const environment = await this.environment();
    const record = this.store.readZoteroProviderSettings?.();
    return {
      revision: record?.revision ?? 0,
      stored: record?.sealedPair != null,
      environment: environment.pair ? "configured" as const : environment.managed ? "incomplete" as const : "absent" as const,
      storageSupported: record !== undefined && this.supportsVault()
    };
  }

  private hostOnly() {
    return !this.store.readZoteroProviderSettings && !this.store.writeZoteroProviderSettings && !this.store.assertZoteroDispatch;
  }

  async configured(): Promise<boolean> {
    const status = await this.status();
    return status.environment === "configured" ? this.hostOnly() || status.storageSupported :
      status.storageSupported && status.environment === "absent" && status.stored;
  }

  async write(input: {
    ownerPrincipal: string; expectedOwnerGeneration: number; expectedOwnerSessionHash: string;
    csrfTokenHash: string; cookieBindingHash: string;
    revision: number; grant: string; confirmed: boolean; pair: ZoteroAppPair | null;
  }) {
    if (!this.supportsVault() || !this.store.writeZoteroProviderSettings) {
      throw new XenoError("provider_settings_unavailable", "This host does not support provider settings", 503);
    }
    const sealedPair = input.pair === null ? null
      : await this.cp.sealConnectionData(this.metadata(input.ownerPrincipal, input.revision + 1), input.pair);
    const stepUpGrantHash = await this.env.crypto.sha256Hex(providerSettingsGrantInput(input.revision, input.grant));
    this.store.writeZoteroProviderSettings({
      ownerPrincipal: input.ownerPrincipal, expectedOwnerGeneration: input.expectedOwnerGeneration,
      expectedOwnerSessionHash: input.expectedOwnerSessionHash, expectedRevision: input.revision,
      csrfTokenHash: input.csrfTokenHash, cookieBindingHash: input.cookieBindingHash,
      stepUpGrantHash, sealedPair, confirmed: input.confirmed,
      environmentManaged: (await this.environment()).managed, now: () => this.env.clock.nowMs()
    });
  }

  async resolve(ownerPrincipal: string, callbackUrl: string) {
    const environment = await this.environment();
    const legacy = this.hostOnly() && environment.pair !== null;
    const record = legacy ? { revision: 0, sealedPair: null } : this.store.readZoteroProviderSettings?.();
    if (!record || (!legacy && !this.supportsVault()) || !callbackUrl.startsWith("https://")) {
      throw new XenoError("provider_settings_unavailable", "Zotero OAuth requires HTTPS and a provider settings store", 503);
    }
    const source = environment.managed ? "environment" : "vault";
    let pair = environment.pair;
    if (!environment.managed && record.sealedPair !== null) {
      try {
        const saved = await this.cp.openConnectionData<ZoteroAppPair>(
          this.metadata(ownerPrincipal, record.revision), record.sealedPair);
        if (!validZoteroAppField(saved.consumerKey) || !validZoteroAppField(saved.consumerSecret)) throw new Error();
        pair = saved;
      } catch {
        throw new XenoError("provider_settings_unavailable", "Zotero app credentials could not be opened", 503);
      }
    }
    if (!pair) {
      throw new XenoError("zotero_oauth_unconfigured", "Configure a Zotero OAuth app in Provider settings", 503);
    }
    // This digest is kept inside the encrypted pending state. It binds even an
    // environment-supplied pair, for which the vault revision alone cannot detect changes.
    const binding = await this.env.crypto.sha256Hex(JSON.stringify([
      "xeno-zotero-client", source, callbackUrl, pair.consumerKey, pair.consumerSecret
    ]));
    return { pair, revision: record.revision, binding };
  }

  async requireMatch(ownerPrincipal: string, callbackUrl: string, revision: unknown, binding: unknown) {
    const current = await this.resolve(ownerPrincipal, callbackUrl);
    if (!providerOAuthMatchesProved(current.revision, revision, typeof binding === "string" &&
        this.env.crypto.timingSafeEqual(current.binding, binding))) {
      throw new XenoError("stale_provider_settings", "Zotero settings changed. Start authorization again", 409);
    }
    return current;
  }
}
