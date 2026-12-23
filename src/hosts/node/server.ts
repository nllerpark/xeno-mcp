/**
 * XENO — Portable Node.js HTTP host adapter wrapping createXenoApp with durable SQLite state
 * and strict Host-header DNS-rebinding defense.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import http from "node:http";
import type { AddressInfo } from "node:net";
import { Readable } from "node:stream";
import { domainOrigins, effectiveDomains } from "../../core/domains.js";
import { WebCryptoProvider } from "../../core/crypto.js";
import type { HostEnvironment, ServiceAdapter, XenoApp } from "../../core/host.js";
import {
  type Clock,
  type HttpTransport,
  type Logger,
  RedactingLogger,
  type SecretStore,
  SystemClock
} from "../../core/runtime.js";
import type { MonotonicRollbackWitness } from "../../core/store.js";
import { SqlAtomicStateStore } from "../../core/sql-store.js";
import { validatePublicOrigin } from "../../core/validation.js";
import { MAX_RELEASE_ENVELOPE_BYTES } from "../../core/release-update.js";
import { MAX_IMPORT_BODY_BYTES } from "../../server/openapi-import.js";
import { createXenoApp } from "../../server/app.js";
import { verifyHttpRequestParsing } from "../../verified/proved-phase6.js";
import { ZOTERO_EGRESS_RULES } from "../../services/zotero/oauth1.js";
import { NodeDnsPinnedHttpTransport } from "./dns-pinned-fetch.js";
import { FileMonotonicRollbackWitness } from "./rollback-witness.js";
import { NodeSqliteDriver } from "./sqlite-driver.js";

export interface NodeHostOptions {
  /** Public origin, e.g. "http://127.0.0.1:8787" or "https://xeno.example.com" */
  publicOrigin: string;
  microsoftGraphDevice?: HostEnvironment["microsoftGraphDevice"];
  microsoftGraphOAuth?: HostEnvironment["microsoftGraphOAuth"];
  explicitDomainConfig?: boolean;
  domainStage?: HostEnvironment["domainStage"];
  adminOrigin?: string;
  mcpOrigin?: string;
  webAuthnRpId?: string;
  releaseUpdate?: HostEnvironment["releaseUpdate"];
  /** SQLite file path for durable single-process atomic persistence (or ":memory:" for tests) */
  dbPath: string;
  secrets: SecretStore;
  http?: HttpTransport;
  connectionHttp?: HostEnvironment["connectionHttp"];
  clock?: Clock;
  logger?: Logger;
  serviceAdapter?: ServiceAdapter;
  ownerAuthMode?: HostEnvironment["ownerAuthMode"];
  allowedMcpOrigins?: readonly string[];
  inboundBodyTimeoutMs?: number;
  /** Optional independent monotonic rollback witness (or path to a mode-0600 witness file) */
  rollbackWitness?: MonotonicRollbackWitness;
  rollbackWitnessPath?: string;
  /** Optional pre-constructed SQLite driver + store (for sharing one store with UpstreamOAuth2Manager) */
  driver?: NodeSqliteDriver;
  store?: SqlAtomicStateStore;
  host?: string;
  port?: number;
}

export interface RunningNodeHost {
  readonly server: http.Server;
  readonly app: XenoApp;
  readonly driver: NodeSqliteDriver;
  readonly store: SqlAtomicStateStore;
  readonly listenUrl: string;
  close(): Promise<void>;
}

const MAX_INCOMING_STREAM_BYTES = 512 * 1024;

function nodeHeadersToWebHeaders(rawHeaders: http.IncomingHttpHeaders): Headers {
  const headers = new Headers();
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (v === undefined) continue;
    if (Array.isArray(v)) {
      for (const item of v) headers.append(k, item);
    } else {
      headers.set(k, v);
    }
  }
  return headers;
}

interface IncomingRequestConversion {
  request: Request;
  isConnectionTainted: () => boolean;
  dispose?: () => void;
}

function incomingMessageToWebRequest(
  req: http.IncomingMessage,
  publicOrigin: string
): IncomingRequestConversion {
  const method = (req.method ?? "GET").toUpperCase();
  const path = req.url ?? "/";
  const url = `${publicOrigin}${path.startsWith("/") ? path : `/${path}`}`;
  const headers = nodeHeadersToWebHeaders(req.headers);

  if (method === "GET" || method === "HEAD") {
    return {
      request: new Request(url, { method, headers }),
      isConnectionTainted: () => false
    };
  }

  const pathname = path.split("?")[0];
  const maxIncomingBytes = method === "POST" && ["/admin/updates/check", "/admin/updates/install"].includes(pathname!)
    ? MAX_RELEASE_ENVELOPE_BYTES : method === "POST" && [
      "/admin/connections/import", "/admin/connections/import/inspect",
      "/admin/connections/config/review", "/admin/connections/config/register"
    ].includes(path)
    ? MAX_IMPORT_BODY_BYTES : MAX_INCOMING_STREAM_BYTES;
  let received = 0;
  let tainted = false;
  let detached = false;

  const detachRequest = () => {
    if (detached) return;
    detached = true;
    tainted = true;
    // Pause reading and remove listeners WITHOUT calling req.destroy() so
    // the HTTP error response (e.g., 413 or 408) can flush cleanly before closing.
    req.pause();
    req.removeListener("data", onData);
    req.removeListener("end", onEnd);
    req.removeListener("error", onError);
  };

  let streamController: ReadableStreamDefaultController<Uint8Array> | null = null;

  const onData = (chunk: Buffer | Uint8Array) => {
    received += chunk.byteLength;
    if (received > maxIncomingBytes) {
      detachRequest();
      try {
        streamController?.error(new Error("payload_too_large"));
      } catch {
        // Ignore if already errored/closed
      }
      return;
    }
    try {
      streamController?.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
    } catch {
      detachRequest();
    }
  };

  const onEnd = () => {
    try {
      streamController?.close();
    } catch {
      // Ignore if already errored/closed
    }
  };

  const onError = (err: Error) => {
    detachRequest();
    try {
      streamController?.error(err);
    } catch {
      // Ignore
    }
  };

  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      streamController = controller;
      req.on("data", onData);
      req.on("end", onEnd);
      req.on("error", onError);
    },
    cancel() {
      detachRequest();
    }
  });

  // Node fetch Request requires duplex: "half" for streaming bodies
  const cancellation = new AbortController();
  const socket = req.socket;
  const disconnect = () => cancellation.abort();
  socket.once("close", disconnect);
  // Remove the socket listener when the response finishes, including keep-alive.
  req.once("aborted", disconnect);
  const request = new Request(url, {
    method,
    signal: cancellation.signal,
    headers,
    body,
    duplex: "half"
  } as RequestInit);

  return {
    request,
    isConnectionTainted: () => tainted,
    dispose: () => { socket.off("close", disconnect); req.off("aborted", disconnect); }
  };
}

export async function startNodeXenoHost(options: NodeHostOptions): Promise<RunningNodeHost> {
  const validOrigin = validatePublicOrigin(options.adminOrigin ?? options.publicOrigin);
  const validMcpOrigin = validatePublicOrigin(options.mcpOrigin ?? validOrigin);
  if (options.domainStage && (options.store || options.driver || options.rollbackWitness || options.rollbackWitnessPath)) {
    throw new Error("Domain staging needs exclusive local SQLite without an external witness");
  }
  const origins = options.domainStage
    ? [...domainOrigins(effectiveDomains(options)), ...domainOrigins(options.domainStage.target)]
    : options.explicitDomainConfig ? domainOrigins(effectiveDomains(options)) : [validOrigin, validMcpOrigin];
  const originsByHost = new Map(origins.map(origin => [new URL(origin).host.toLowerCase(), origin]));
  const rollbackWitness =
    options.rollbackWitness ??
    (options.rollbackWitnessPath
      ? new FileMonotonicRollbackWitness(options.rollbackWitnessPath)
      : undefined);
  const driver = options.driver ?? new NodeSqliteDriver(options.dbPath, !!options.domainStage);
  const store =
    options.store ??
    new SqlAtomicStateStore(driver, rollbackWitness ? { rollbackWitness } : undefined);
  const crypto = new WebCryptoProvider();
  const clock = options.clock ?? new SystemClock();
  const logger = options.logger ?? new RedactingLogger();
  const transport =
    options.http ??
    new NodeDnsPinnedHttpTransport({
      rules: ZOTERO_EGRESS_RULES
    });

  const env: HostEnvironment = {
    hostName: "node-local",
    publicOrigin: options.publicOrigin,
    explicitDomainConfig: options.explicitDomainConfig,
    domainStage: options.domainStage,
    singleWriterMigration: !!options.domainStage,
    adminOrigin: validOrigin,
    mcpOrigin: validMcpOrigin,
    webAuthnRpId: options.webAuthnRpId,
    releaseUpdate: options.releaseUpdate,
    allowedMcpOrigins: options.allowedMcpOrigins,
    store,
    secrets: options.secrets,
    clock,
    crypto,
    http: transport,
    connectionHttp: options.connectionHttp ?? (options.http ? undefined : (rules) => new NodeDnsPinnedHttpTransport({ rules })),
    logger,
    serviceAdapter: options.serviceAdapter,
    ownerAuthMode: options.ownerAuthMode,
    microsoftGraphOAuth: options.microsoftGraphOAuth,
    microsoftGraphDevice: options.microsoftGraphDevice,
    inboundBodyTimeoutMs: options.inboundBodyTimeoutMs
  };
  let app: XenoApp;
  try { app = createXenoApp(env); }
  catch (error) { if (!options.driver) driver.close(); throw error; }

  const server = http.createServer(async (req, res) => {
    try {
      // Strict Host header validation against configured publicOrigin host (DNS rebinding defense)
      // Gated by Lean-proved `verifyHttpRequestParsing`
      const incomingHost = (req.headers.host ?? "").trim().toLowerCase();
      const hostCount = req.rawHeaders.filter((value, index) => index % 2 === 0 && value.toLowerCase() === "host").length;
      const httpGate = verifyHttpRequestParsing({
        hostAllowed: hostCount === 1 && originsByHost.has(incomingHost) && Boolean(req.url?.startsWith("/") && !req.url.startsWith("//")),
        methodAllowed: true,
        contentTypeAllowed: true,
        declaredLength: 0,
        actualBytes: 0,
        maxBodyBytes: MAX_INCOMING_STREAM_BYTES,
        hasHeaderControlChar: /[\x00-\x1f\x7f]/.test(incomingHost)
      });
      if (!httpGate.accept) {
        res.statusCode = 403;
        res.setHeader("Content-Type", "application/json");
        res.setHeader("Cache-Control", "no-store");
        res.end(
          JSON.stringify({
            error: "invalid_host",
            error_description: "Host header does not match configured public origin"
          })
        );
        return;
      }

      const { request: webRequest, isConnectionTainted, dispose } = incomingMessageToWebRequest(
        req,
        originsByHost.get(incomingHost)!
      );
      if (dispose) {
        res.once("finish", dispose);
        res.once("close", dispose);
      }
      const webResponse = await app.fetch(webRequest);

      res.statusCode = webResponse.status;
      const setCookies =
        typeof (webResponse.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie ===
        "function"
          ? (webResponse.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
          : [];

      webResponse.headers.forEach((value, key) => {
        if (key.toLowerCase() === "set-cookie") return;
        res.setHeader(key, value);
      });
      if (setCookies.length > 0) {
        res.setHeader("Set-Cookie", setCookies);
      }

      const closeAfterFlush = isConnectionTainted() || webResponse.status === 408 || webResponse.status === 413;
      if (closeAfterFlush) {
        res.setHeader("Connection", "close");
      }

      if (!webResponse.body) {
        res.end(() => {
          if (closeAfterFlush && !req.destroyed) {
            req.socket?.end();
          }
        });
        return;
      }
      const nodeStream = Readable.fromWeb(webResponse.body as never);
      nodeStream.on("error", () => {
        if (!res.destroyed) {
          res.destroy();
        }
      });
      res.on("finish", () => {
        if (closeAfterFlush && !req.destroyed) {
          req.socket?.end();
        }
      });
      nodeStream.pipe(res);
    } catch (err) {
      logger.error("node_host_request_error", {
        name: err instanceof Error ? err.name : "unknown"
      });
      if (!res.headersSent) {
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "server_error" }));
      } else {
        res.end();
      }
    }
  });

  const bindHost = options.host ?? "127.0.0.1";
  const bindPort = options.port ?? Number(new URL(validOrigin).port || 8787);

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(bindPort, bindHost, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  const listenUrl = `http://${bindHost}:${addr.port}`;

  return {
    server,
    app,
    driver,
    store,
    listenUrl,
    async close(): Promise<void> {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      driver.close();
    }
  };
}
