/**
 * XENO — Zotero OAuth 1.0a (RFC 5849 HMAC-SHA1) wrapper over reusable UpstreamOAuth1Client.
 * Preserves Zotero's exact endpoint pinning and Zotero-specific mapping of oauth_token_secret
 * as the issued Zotero Web API v3 key.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { CryptoProvider } from "../../core/crypto.js";
import type { Clock, EgressRule, HttpTransport } from "../../core/runtime.js";
import { XenoError } from "../../core/types.js";
import {
  buildOAuth1AuthorizationHeader,
  type OAuth1SignInput,
  rfc3986Encode,
  UpstreamOAuth1Client
} from "../../core/upstream-oauth1.js";

export { buildOAuth1AuthorizationHeader, rfc3986Encode, type OAuth1SignInput };

export const ZOTERO_OAUTH_ORIGIN = "https://www.zotero.org";
export const ZOTERO_OAUTH_REQUEST_URL = "https://www.zotero.org/oauth/request";
export const ZOTERO_OAUTH_AUTHORIZE_URL = "https://www.zotero.org/oauth/authorize";
export const ZOTERO_OAUTH_ACCESS_URL = "https://www.zotero.org/oauth/access";
export const ZOTERO_API_ORIGIN = "https://api.zotero.org";

/**
 * Strict egress allowlist for the Zotero adapter.
 * OAuth signing credentials are permitted ONLY to exact OAuth endpoints;
 * API keys are permitted ONLY to https://api.zotero.org/users/...
 */
export const ZOTERO_EGRESS_RULES: readonly EgressRule[] = [
  {
    origin: ZOTERO_OAUTH_ORIGIN,
    exactPaths: ["/oauth/request", "/oauth/access"]
  },
  {
    origin: ZOTERO_API_ORIGIN,
    pathPrefixes: ["/users/"]
  }
];

export interface ZoteroRequestTokenResult {
  oauthToken: string;
  oauthTokenSecret: string;
  authorizeUrl: string;
}

export interface ZoteroAccessTokenResult {
  /** Zotero API key returned as oauth_token_secret by Zotero OAuth 1.0a */
  apiKey: string;
  userId: string;
  username: string;
}

export function extractZoteroOAuth1Credential(parsed: URLSearchParams): ZoteroAccessTokenResult {
  const accessTokenId = parsed.get("oauth_token") ?? "";
  // Per Zotero Web API v3 OAuth 1.0a specification, the issued API key is oauth_token_secret.
  const apiKey = parsed.get("oauth_token_secret") ?? "";
  const userId = parsed.get("userID") ?? "";
  const username = parsed.get("username") ?? "";

  if (!accessTokenId || !apiKey || !/^[0-9]{1,20}$/.test(userId)) {
    throw new XenoError(
      "zotero_oauth_invalid_access_response",
      "Zotero access-token response missing valid userID, oauth_token, or oauth_token_secret",
      502
    );
  }

  return {
    apiKey,
    userId,
    username: username.slice(0, 128)
  };
}

export class ZoteroOAuth1Client {
  private readonly inner: UpstreamOAuth1Client<ZoteroAccessTokenResult>;

  constructor(http: HttpTransport, crypto: CryptoProvider, clock: Clock, readOnly = false) {
    this.inner = new UpstreamOAuth1Client<ZoteroAccessTokenResult>(http, crypto, clock, {
      providerId: "zotero",
      requestTokenUrl: ZOTERO_OAUTH_REQUEST_URL,
      authorizeUrl: ZOTERO_OAUTH_AUTHORIZE_URL,
      accessTokenUrl: ZOTERO_OAUTH_ACCESS_URL,
      authorizeExtraParams: {
        library_access: "1",
        notes_access: "1",
        write_access: readOnly ? "0" : "1",
        all_groups: "none"
      },
      extractCredential: extractZoteroOAuth1Credential
    });
  }

  async requestTemporaryCredentials(params: {
    consumerKey: string;
    consumerSecret: string;
    callbackUrl: string;
    appName?: string;
  }): Promise<ZoteroRequestTokenResult> {
    return this.inner.requestTemporaryCredentials({
      consumerKey: params.consumerKey,
      consumerSecret: params.consumerSecret,
      callbackUrl: params.callbackUrl,
      ...(params.appName ? { extraAuthorizeParams: { name: params.appName } } : {})
    });
  }

  async exchangeAccessToken(params: {
    consumerKey: string;
    consumerSecret: string;
    oauthToken: string;
    oauthTokenSecret: string;
    oauthVerifier: string;
  }): Promise<ZoteroAccessTokenResult> {
    return this.inner.exchangeAccessToken(params);
  }
}
