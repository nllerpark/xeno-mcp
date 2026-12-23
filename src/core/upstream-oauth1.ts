/**
 * XENO — Reusable provider-neutral OAuth 1.0a (RFC 5849 HMAC-SHA1) signing and credential acquisition.
 * Separates OAuth 1.0a request/access token acquisition from provider-specific credential extraction
 * (e.g., Zotero maps oauth_token_secret to its API key; other providers may map token + tokenSecret).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { CryptoProvider } from "./crypto.js";
import type { Clock, HttpTransport } from "./runtime.js";
import { XenoError } from "./types.js";
import {
  buildOAuth1AuthHeaderProved,
  buildOAuth1BaseStringProved,
  rfc3986EncodeProved
} from "../verified/proved-phase9-codecs.js";

/** RFC 5849 Section 3.6 percent encoding (delegated to Lean-proved `rfc3986EncodeProved`) */
export function rfc3986Encode(input: string): string {
  return rfc3986EncodeProved(input);
}

export interface OAuth1SignInput {
  method: "GET" | "POST";
  url: string;
  consumerKey: string;
  consumerSecret: string;
  token?: string;
  tokenSecret?: string;
  callback?: string;
  verifier?: string;
  timestamp: string;
  nonce: string;
  extraParams?: Record<string, string>;
}

export async function buildOAuth1AuthorizationHeader(
  crypto: CryptoProvider,
  input: OAuth1SignInput
): Promise<string> {
  const parsed = new URL(input.url);
  const baseUrl = `${parsed.protocol}//${parsed.host}${parsed.pathname}`;

  const oauthParams: Record<string, string> = {
    oauth_consumer_key: input.consumerKey,
    oauth_nonce: input.nonce,
    oauth_signature_method: "HMAC-SHA1",
    oauth_timestamp: input.timestamp,
    oauth_version: "1.0"
  };
  if (input.callback !== undefined) {
    oauthParams.oauth_callback = input.callback;
  }
  if (input.token !== undefined) {
    oauthParams.oauth_token = input.token;
  }
  if (input.verifier !== undefined) {
    oauthParams.oauth_verifier = input.verifier;
  }

  const rawPairs: Array<[string, string]> = [];
  for (const [k, v] of parsed.searchParams.entries()) {
    rawPairs.push([k, v]);
  }
  if (input.extraParams) {
    for (const [k, v] of Object.entries(input.extraParams)) {
      rawPairs.push([k, v]);
    }
  }
  for (const [k, v] of Object.entries(oauthParams)) {
    rawPairs.push([k, v]);
  }

  const baseString = buildOAuth1BaseStringProved(input.method, baseUrl, rawPairs);
  const signingKey = `${rfc3986EncodeProved(input.consumerSecret)}&${rfc3986EncodeProved(
    input.tokenSecret ?? ""
  )}`;
  const signature = await crypto.hmacSha1Base64(signingKey, baseString);

  return buildOAuth1AuthHeaderProved(
    Object.entries({
      ...oauthParams,
      oauth_signature: signature
    })
  );
}

export interface UpstreamOAuth1Config<TCredential> {
  readonly providerId: string;
  readonly requestTokenUrl: string;
  readonly authorizeUrl: string;
  readonly accessTokenUrl: string;
  /** Optional provider-specific extra query params appended to the browser authorize URL */
  readonly authorizeExtraParams?: Record<string, string>;
  /** Provider-specific extraction/validation of credentials from access-token form response */
  readonly extractCredential: (parsedParams: URLSearchParams) => TCredential;
}

export interface OAuth1TemporaryCredentialsResult {
  readonly oauthToken: string;
  readonly oauthTokenSecret: string;
  readonly authorizeUrl: string;
}

function assertPinnedHttpsEndpoint(rawUrl: string, label: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new XenoError("oauth1_invalid_endpoint", `Malformed OAuth 1.0a ${label}`, 500);
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new XenoError(
      "oauth1_invalid_endpoint",
      `OAuth 1.0a ${label} must be a fixed HTTPS URL without userinfo, query, or fragment`,
      500
    );
  }
  return parsed.toString();
}

export class UpstreamOAuth1Client<TCredential> {
  private readonly http: HttpTransport;
  private readonly crypto: CryptoProvider;
  private readonly clock: Clock;
  private readonly config: UpstreamOAuth1Config<TCredential>;
  private readonly requestTokenUrl: string;
  private readonly authorizeUrl: string;
  private readonly accessTokenUrl: string;

  constructor(
    http: HttpTransport,
    crypto: CryptoProvider,
    clock: Clock,
    config: UpstreamOAuth1Config<TCredential>
  ) {
    this.http = http;
    this.crypto = crypto;
    this.clock = clock;
    this.config = config;
    this.requestTokenUrl = assertPinnedHttpsEndpoint(config.requestTokenUrl, "requestTokenUrl");
    this.authorizeUrl = assertPinnedHttpsEndpoint(config.authorizeUrl, "authorizeUrl");
    this.accessTokenUrl = assertPinnedHttpsEndpoint(config.accessTokenUrl, "accessTokenUrl");
  }

  async requestTemporaryCredentials(params: {
    consumerKey: string;
    consumerSecret: string;
    callbackUrl: string;
    extraAuthorizeParams?: Record<string, string>;
  }): Promise<OAuth1TemporaryCredentialsResult> {
    const timestamp = String(Math.floor(this.clock.nowMs() / 1000));
    const nonce = this.crypto.randomToken("n", 16);

    const authHeader = await buildOAuth1AuthorizationHeader(this.crypto, {
      method: "POST",
      url: this.requestTokenUrl,
      consumerKey: params.consumerKey,
      consumerSecret: params.consumerSecret,
      callback: params.callbackUrl,
      timestamp,
      nonce
    });

    const res = await this.http.send({
      url: this.requestTokenUrl,
      method: "POST",
      headers: {
        Authorization: authHeader,
        "Content-Type": "application/x-www-form-urlencoded"
      }
    });

    if (res.status !== 200) {
      throw new XenoError(
        `${this.config.providerId}_oauth_request_failed`,
        `OAuth 1.0a request-token exchange failed with status ${res.status}`,
        502
      );
    }

    const parsed = new URLSearchParams(res.bodyText);
    const oauthToken = parsed.get("oauth_token") ?? "";
    const oauthTokenSecret = parsed.get("oauth_token_secret") ?? "";
    const callbackConfirmed = parsed.get("oauth_callback_confirmed");

    if (!oauthToken || !oauthTokenSecret || callbackConfirmed !== "true") {
      throw new XenoError(
        `${this.config.providerId}_oauth_invalid_response`,
        "OAuth 1.0a request-token response missing required fields or oauth_callback_confirmed=true",
        502
      );
    }

    const authorizeParams = new URLSearchParams({
      oauth_token: oauthToken,
      ...(this.config.authorizeExtraParams ?? {}),
      ...(params.extraAuthorizeParams ?? {})
    });

    return {
      oauthToken,
      oauthTokenSecret,
      authorizeUrl: `${this.authorizeUrl}?${authorizeParams.toString()}`
    };
  }

  async exchangeAccessToken(params: {
    consumerKey: string;
    consumerSecret: string;
    oauthToken: string;
    oauthTokenSecret: string;
    oauthVerifier: string;
  }): Promise<TCredential> {
    const timestamp = String(Math.floor(this.clock.nowMs() / 1000));
    const nonce = this.crypto.randomToken("n", 16);

    const authHeader = await buildOAuth1AuthorizationHeader(this.crypto, {
      method: "POST",
      url: this.accessTokenUrl,
      consumerKey: params.consumerKey,
      consumerSecret: params.consumerSecret,
      token: params.oauthToken,
      tokenSecret: params.oauthTokenSecret,
      verifier: params.oauthVerifier,
      timestamp,
      nonce
    });

    const res = await this.http.send({
      url: this.accessTokenUrl,
      method: "POST",
      headers: {
        Authorization: authHeader,
        "Content-Type": "application/x-www-form-urlencoded"
      }
    });

    if (res.status !== 200) {
      throw new XenoError(
        `${this.config.providerId}_oauth_access_failed`,
        `OAuth 1.0a access-token exchange failed with status ${res.status}`,
        502
      );
    }

    const parsed = new URLSearchParams(res.bodyText);
    return this.config.extractCredential(parsed);
  }
}

/**
 * Standard RFC 5849 token-pair extractor for generic OAuth 1.0a providers.
 * Provider-specific mappings (such as Zotero using oauth_token_secret as a v3 API key)
 * supply their own `extractCredential` function instead of assuming identical semantics.
 */
export function extractStandardOAuth1TokenPair(parsed: URLSearchParams): {
  oauthToken: string;
  oauthTokenSecret: string;
} {
  const oauthToken = parsed.get("oauth_token") ?? "";
  const oauthTokenSecret = parsed.get("oauth_token_secret") ?? "";
  if (!oauthToken || !oauthTokenSecret) {
    throw new XenoError(
      "oauth1_invalid_access_response",
      "OAuth 1.0a access-token response missing oauth_token or oauth_token_secret",
      502
    );
  }
  return { oauthToken, oauthTokenSecret };
}
