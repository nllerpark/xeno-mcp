/** Local conformance of the production Node HTTPS requester, with synthetic TLS credentials. */
import { execFileSync } from "node:child_process";
import { ADDRCONFIG } from "node:dns";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import type { IncomingMessage } from "node:http";
import https from "node:https";
import { getDefaultAutoSelectFamily, setDefaultAutoSelectFamily } from "node:net";
import type { AddressInfo, Socket } from "node:net";
import type { TLSSocket } from "node:tls";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { NodeDnsPinnedHttpTransport } from "../src/hosts/node/dns-pinned-fetch.js";
import type { NodeDnsPinnedTransportOptions } from "../src/hosts/node/dns-pinned-fetch.js";
import * as ipPolicy from "../src/verified/proved-phase10-runtime.js";

const hostname = "xeno-pinned.invalid";
const authorization = "synthetic-wire-credential";
const ipv4 = "127.0.0.1";
const ipv6 = "::1";

describe("Node default DNS-pinned HTTPS requester on real local sockets", () => {
  let cert: Buffer;
  let key: Buffer;
  let trustTestCert: boolean;
  const originalAutoFamily = getDefaultAutoSelectFamily();
  const servers: { server: https.Server; sockets: Set<Socket> }[] = [];
  const lookups: { host: string; all: boolean | undefined; family: number | string | undefined; hints: number | undefined; answer: unknown; answerFamily: number | undefined }[] = [];
  const peers: string[] = [];
  const errors: (string | undefined)[] = [];
  const realRequest = https.request;

  beforeAll(() => {
    const dir = mkdtempSync(join(tmpdir(), "xeno-pinned-tls-"));
    try {
      const certPath = join(dir, "cert.pem");
      const keyPath = join(dir, "key.pem");
      execFileSync("openssl", [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", `/CN=${hostname}`, "-addext", `subjectAltName=DNS:${hostname}`,
        "-keyout", keyPath, "-out", certPath
      ], { stdio: "ignore" });
      cert = readFileSync(certPath);
      key = readFileSync(keyPath);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  beforeEach(() => {
    trustTestCert = true;
    lookups.length = peers.length = errors.length = 0;
    // Only this fixture admits the two loopback addresses. All other screening
    // runs through the real emitted classifier and selector. Production rejects
    // these loopbacks, as tested separately below with the policy unmodified.
    const classify = ipPolicy.isPrivateOrLinkLocalIpProved;
    vi.spyOn(ipPolicy, "isPrivateOrLinkLocalIpProved").mockImplementation(
      (ip) => ip === ipv4 || ip === ipv6 ? false : classify(ip)
    );

    // Supply the ephemeral test trust root and record the actual lookup API
    // used by Node. Delegate to real https.request, including TCP and TLS.
    vi.spyOn(https, "request").mockImplementation(((options: https.RequestOptions, callback: (res: IncomingMessage) => void) => {
      const lookup = options.lookup!;
      expect(lookup).toBeTypeOf("function"); // No OS DNS fallback, even on regression.
      expect(options.rejectUnauthorized).toBe(true);
      const req = realRequest({
        ...options,
        ...(trustTestCert ? { ca: cert } : {}),
        lookup(host, opts, cb) {
          lookup(host, opts, (err, answer, family) => {
            lookups.push({ host, all: opts.all, family: opts.family, hints: opts.hints, answer, answerFamily: family });
            // Never permit a regression in this test to dial a non-loopback address.
            if (!err) {
              const ips = typeof answer === "string" ? [answer] : answer.map((record) => record.address);
              expect(ips.every((ip) => ip === ipv4 || ip === ipv6)).toBe(true);
            }
            cb(err, answer, family);
          });
        }
      }, callback);
      req.on("socket", (socket) => {
        socket.once("secureConnect", () => peers.push(socket.remoteAddress!));
      });
      req.on("error", (err: NodeJS.ErrnoException) => errors.push(err.code));
      return req;
    }) as typeof https.request);
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    setDefaultAutoSelectFamily(originalAutoFamily);
    for (const { server, sockets } of servers.splice(0)) {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  afterAll(() => setDefaultAutoSelectFamily(originalAutoFamily));

  async function listen(ip: string, port = 0) {
    const received: { path: string; method: string; host: string; authorization: string; body: string; sni: string; localAddress: string }[] = [];
    let connects = 0;
    const server = https.createServer({ key, cert }, (req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const socket = req.socket as TLSSocket;
        received.push({
          path: req.url!, method: req.method!, host: req.headers.host!, authorization: req.headers.authorization!,
          body: Buffer.concat(chunks).toString(), sni: socket.servername as string, localAddress: socket.localAddress!
        });
        if (req.url === "/redirect") {
          res.writeHead(307, { Location: `https://${hostname}:${(server.address() as AddressInfo).port}/sink` }).end();
        } else if (req.url === "/disconnect") {
          socket.destroy();
        } else if (req.url === "/stall") {
          res.writeHead(200).write("partial");
        } else if (req.url === "/oversized") {
          res.end("123456789");
        } else {
          res.writeHead(200, { "Content-Type": "text/plain" }).end("ok");
        }
      });
    });
    const sockets = new Set<Socket>();
    servers.push({ server, sockets });
    server.on("connection", (socket) => {
      connects++;
      sockets.add(socket);
      socket.once("close", () => sockets.delete(socket));
    });
    const listening = once(server, "listening");
    server.listen(port, ip);
    await listening;
    return { port: (server.address() as AddressInfo).port, received, get connects() { return connects; } };
  }

  function setupTransport(port: number, resolveIps: NodeDnsPinnedTransportOptions["resolveIps"], host = hostname, maxResponseBytes = 1024) {
    const origin = `https://${host}:${port}`;
    const transport = new NodeDnsPinnedHttpTransport({ rules: [{ origin, pathPrefixes: ["/"] }], resolveIps, maxResponseBytes });
    return { transport, origin };
  }

  it.each([
    { auto: true, ip: ipv4, family: 4, other: ipv6 },
    { auto: true, ip: ipv6, family: 6, other: ipv4 },
    { auto: false, ip: ipv4, family: 4, other: ipv6 },
    { auto: false, ip: ipv6, family: 6, other: ipv4 }
  ])("pins family $family with automatic family selection $auto and the real lookup callback", async ({ auto, ip, family, other }) => {
    setDefaultAutoSelectFamily(auto);
    const upstream = await listen(ip);
    const resolver = vi.fn(async () => [ip, other]);
    const { transport, origin } = setupTransport(upstream.port, resolver);
    const body = new ReadableStream<Uint8Array>({ start(controller) {
      controller.enqueue(Buffer.from("stream-"));
      controller.enqueue(Buffer.from("body"));
      controller.close();
    } });
    const response = await transport.send({ url: `${origin}/upload?q=1`, method: "PUT", headers: { Authorization: authorization }, body });
    expect(response.status).toBe(200);
    expect(response.bodyText).toBe("ok");
    expect(response.headers.get("content-type")).toBe("text/plain");
    expect(resolver.mock.calls).toEqual([[hostname]]);
    expect(lookups).toHaveLength(1);
    expect(lookups[0]).toMatchObject({ host: hostname,
      answer: auto ? [{ address: ip, family }] : ip, answerFamily: auto ? undefined : family });
    expect(lookups[0]!.all === true).toBe(auto);
    // Node versions differ in whether an unspecified family is encoded as 0 or undefined.
    expect([undefined, 0]).toContain(lookups[0]!.family);
    expect([undefined, 0, ADDRCONFIG]).toContain(lookups[0]!.hints);
    expect(peers).toEqual([ip]);
    expect(upstream.connects).toBe(1);
    expect(upstream.received).toEqual([{ path: "/upload?q=1", method: "PUT", host: `${hostname}:${upstream.port}`,
      authorization, body: "stream-body", sni: hostname, localAddress: ip }]);
  });

  it("uses a fresh socket for a changed pin on the same origin", async () => {
    setDefaultAutoSelectFamily(true);
    const v4 = await listen(ipv4);
    const v6 = await listen(ipv6, v4.port);
    const resolver = vi.fn().mockResolvedValueOnce([ipv4, ipv6]).mockResolvedValueOnce([ipv6, ipv4]);
    const { transport, origin } = setupTransport(v4.port, resolver);
    for (const body of ["first", "second"]) {
      await expect(transport.send({ url: `${origin}/write`, method: "POST", headers: { Authorization: authorization }, body })).resolves.toMatchObject({ status: 200 });
    }
    expect(resolver.mock.calls).toEqual([[hostname], [hostname]]);
    expect(lookups.map((lookup) => lookup.answer)).toEqual([[{ address: ipv4, family: 4 }], [{ address: ipv6, family: 6 }]]);
    expect(peers).toEqual([ipv4, ipv6]);
    expect(v4.received.map((r) => r.body)).toEqual(["first"]);
    expect(v6.received.map((r) => r.body)).toEqual(["second"]);
    expect([v4.connects, v6.connects]).toEqual([1, 1]);
  });

  it("does not fall back to a second screened address after a connection failure", async () => {
    setDefaultAutoSelectFamily(true);
    const fallback = await listen(ipv6);
    const resolver = vi.fn(async () => [ipv4, ipv6]);
    const { transport, origin } = setupTransport(fallback.port, resolver);
    await expect(transport.send({ url: `${origin}/write`, method: "POST", headers: { Authorization: authorization }, body: "once" })).rejects.toMatchObject({ code: "upstream_network_error" });
    expect(resolver).toHaveBeenCalledTimes(1);
    expect(lookups.map((lookup) => lookup.answer)).toEqual([[{ address: ipv4, family: 4 }]]);
    expect(errors).toEqual(["ECONNREFUSED"]);
    expect(fallback.connects).toBe(0);
    expect(fallback.received).toEqual([]);
  });

  it.each([
    { host: hostname, trusted: false, error: "DEPTH_ZERO_SELF_SIGNED_CERT" },
    { host: "wrong-host.invalid", trusted: true, error: "ERR_TLS_CERT_ALTNAME_INVALID" }
  ])("refuses TLS for $host (trusted=$trusted) before writing HTTP", async ({ host, trusted, error }) => {
    trustTestCert = trusted;
    const upstream = await listen(ipv4);
    const { transport, origin } = setupTransport(upstream.port, async () => [ipv4], host);
    await expect(transport.send({ url: `${origin}/write`, method: "POST", headers: { Authorization: authorization }, body: "secret" })).rejects.toMatchObject({ code: "upstream_network_error" });
    expect(errors).toEqual([error]);
    expect(upstream.connects).toBe(1);
    expect(upstream.received).toEqual([]);
    expect(peers).toEqual([]);
  });

  it.each([
    { path: "/redirect", error: "upstream_redirect_blocked" },
    { path: "/disconnect", error: "upstream_network_error" },
    { path: "/stall", error: "upstream_timeout" },
    { path: "/oversized", error: "upstream_response_too_large" }
  ])("fails closed on $path without replaying or forwarding credentials", async ({ path, error }) => {
    const upstream = await listen(ipv4);
    const resolver = vi.fn(async () => [ipv4]);
    const { transport, origin } = setupTransport(upstream.port, resolver, hostname, 8);
    await expect(transport.send({ url: `${origin}${path}`, method: "POST", headers: { Authorization: authorization }, body: "once", timeoutMs: 500 })).rejects.toMatchObject({ code: error });
    expect(resolver).toHaveBeenCalledTimes(1);
    expect(lookups).toHaveLength(1);
    expect(upstream.connects).toBe(1);
    expect(upstream.received).toMatchObject([{ path, method: "POST", authorization, body: "once" }]);
  });
});

describe("Node default requester rejects adversarial inputs before opening sockets", () => {
  afterEach(() => vi.restoreAllMocks());

  it("screens the entire resolver result, rejects resolver failures and keeps allowlist validation first", async () => {
    const request = vi.spyOn(https, "request").mockImplementation(() => { throw new Error("must not connect"); });
    const resolveIps = vi.fn<NonNullable<NodeDnsPinnedTransportOptions["resolveIps"]>>();
    const origin = `https://${hostname}`;
    const transport = new NodeDnsPinnedHttpTransport({ rules: [{ origin, exactPaths: ["/write"] }], resolveIps });
    for (const answers of [[], [ipv4], [ipv6], ["169.254.169.254"], ["fc00::1"], ["::ffff:7f00:1"],
      ["93.184.216.34", ipv6], [ipv4, "2001:db8::1"], ["2001:db8::1", "10.0.0.1"], ["93.184.216.34", "invalid-address"], ["invalid-address"]]) {
      resolveIps.mockResolvedValueOnce(answers);
      await expect(transport.send({ url: `${origin}/write`, method: "POST" })).rejects.toMatchObject({ code: "egress_dns_private_ip" });
    }
    resolveIps.mockRejectedValueOnce(new Error("resolver failure"));
    await expect(transport.send({ url: `${origin}/write`, method: "POST" })).rejects.toThrow("resolver failure");
    resolveIps.mockClear();
    for (const url of [`http://${hostname}/write`, `https://other.invalid/write`, `${origin}/writes`, `https://user@${hostname}/write`, `${origin}/write%2Fbad`]) {
      await expect(transport.send({ url, method: "POST" })).rejects.toThrow();
    }
    expect(resolveIps).not.toHaveBeenCalled();
    expect(request).not.toHaveBeenCalled();
  });

  it.each([ipv4, `[${ipv6}]`])("does not let IP-literal URL %s bypass a different screened pin", async (literal) => {
    const request = vi.spyOn(https, "request").mockImplementation(() => { throw new Error("must not connect"); });
    const origin = `https://${literal}`;
    const transport = new NodeDnsPinnedHttpTransport({ rules: [{ origin, exactPaths: ["/write"] }], resolveIps: async () => ["93.184.216.34"] });
    await expect(transport.send({ url: `${origin}/write`, method: "POST" })).rejects.toMatchObject({ code: "egress_dns_private_ip" });
    expect(request).not.toHaveBeenCalled();
  });
});
