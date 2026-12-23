#!/usr/bin/env node
/**
 * XENO — Localhost setup helper CLI.
 * Generates a fresh 32-byte XENO_STORAGE_KEY and one-time bootstrap token + SHA-256 hash,
 * writing a mode-0600 .env.local file without hardcoding operator accounts, origins, or secrets.
 * Supports safe `--rotate-bootstrap` recovery that preserves XENO_STORAGE_KEY and provider secrets.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SCRIPT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const { parseDomainConfig } = await import(pathToFileURL(resolve(SCRIPT_ROOT, "dist/core/domains.js")).href);
const { verifySetupPolicy } = await import(
  pathToFileURL(resolve(SCRIPT_ROOT, "dist/verified/proved-core.js")).href
);
const { verifyEnvSerializationSafe } = await import(
  pathToFileURL(resolve(SCRIPT_ROOT, "dist/verified/proved-phase6.js")).href
);
const { renderEnvLinesProved } = await import(
  pathToFileURL(resolve(SCRIPT_ROOT, "dist/verified/proved-impl.js")).href
);

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

function parseArgs(argv) {
  const opts = {
    origin: undefined,
    domains: undefined,
    listenHost: null,
    listenPort: null,
    out: ".env.local",
    dbPath: ".xeno-data/xeno.sqlite",
    rotateBootstrap: false
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--origin" && argv[i + 1]) {
      opts.origin = argv[++i];
    } else if (arg === "--domains" && argv[i + 1]) {
      opts.domains = argv[++i];
    } else if (arg === "--listen-host" && argv[i + 1]) {
      opts.listenHost = argv[++i];
    } else if (arg === "--listen-port" && argv[i + 1]) {
      opts.listenPort = argv[++i];
    } else if (arg === "--out" && argv[i + 1]) {
      opts.out = argv[++i];
    } else if (arg === "--db-path" && argv[i + 1]) {
      opts.dbPath = argv[++i];
    } else if (arg === "--rotate-bootstrap") {
      opts.rotateBootstrap = true;
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        [
          "Usage:",
          "  Initial setup:",
          "    node scripts/setup-local.mjs [--origin https://xeno.example.com | --domains xeno.domains.json] [--listen-host 127.0.0.1] [--listen-port 8787] [--db-path .xeno-data/xeno.sqlite] [--out .env.local]",
          "  Pre-enrollment bootstrap recovery (preserves XENO_STORAGE_KEY and Zotero credentials):",
          "    node scripts/setup-local.mjs --rotate-bootstrap [--out .env.local]"
        ].join("\n")
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }
  return opts;
}

function validateOrigin(raw) {
  if (CONTROL_CHAR_RE.test(raw) || /[\s#?\\]/.test(raw)) {
    throw new Error("Invalid origin: contains forbidden characters");
  }
  const parsed = new URL(raw);
  if (parsed.username || parsed.password || (parsed.pathname !== "/" && parsed.pathname !== "")) {
    throw new Error("Origin must be a bare origin without userinfo or path");
  }
  if (raw !== parsed.origin) {
    throw new Error("Origin must be in canonical form without trailing slash");
  }
  const isHttps = parsed.protocol === "https:";
  const isLoopback =
    parsed.protocol === "http:" &&
    (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]");
  if (!isHttps && !isLoopback) {
    throw new Error("Origin must use https:// or loopback http://");
  }
  return parsed;
}

function validateListenHost(raw) {
  if (CONTROL_CHAR_RE.test(raw) || /\s/.test(raw)) {
    throw new Error("Invalid listen host");
  }
  // Unwrap bracketed IPv6 literal (e.g. "[::1]" -> "::1") for Node server.listen()
  if (raw.startsWith("[") || raw.endsWith("]")) {
    if (raw === "[::1]") return "::1";
    throw new Error("Only bracketed loopback IPv6 [::1] or plain host addresses are supported");
  }
  if (raw === "127.0.0.1" || raw === "::1" || raw === "localhost") {
    return raw === "localhost" ? "127.0.0.1" : raw;
  }
  throw new Error(
    "Node local host binds to loopback (127.0.0.1 or ::1) by default; terminate public HTTPS in a reverse proxy"
  );
}

function validateListenPort(raw) {
  if (!/^\d+$/.test(String(raw))) {
    throw new Error("Listen port must be an integer between 1 and 65535");
  }
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Listen port must be an integer between 1 and 65535");
  }
  return String(port);
}

function validateDbPath(raw) {
  if (!raw || CONTROL_CHAR_RE.test(raw)) {
    throw new Error("Invalid db-path: control characters (CR/LF/NUL) are forbidden");
  }
  return raw;
}

function generateBootstrapPair() {
  const bootstrapToken = `xeno_boot_${randomBytes(32).toString("base64url")}`;
  const bootstrapHash = createHash("sha256").update(bootstrapToken, "utf8").digest("hex");
  return { bootstrapToken, bootstrapHash };
}

function rotateBootstrapOnly(outPath) {
  const rotateCheck = verifySetupPolicy({
    originIsHttps: true,
    originIsLoopbackHttp: false,
    originCanonicalBare: true,
    listenHostLoopback: true,
    listenPort: 8787,
    dbPathSafe: true,
    rotateBootstrapOnly: true,
    envFileExists: existsSync(outPath),
    storageKeyBytes: 32
  });
  if (!rotateCheck.accept || !rotateCheck.preserveExistingSecrets) {
    throw new Error(
      `Cannot rotate bootstrap token (${rotateCheck.reason}): ${outPath} does not exist. Run initial setup first.`
    );
  }
  const content = readFileSync(outPath, "utf8");
  const lines = content.split(/\r?\n/);
  const { bootstrapToken, bootstrapHash } = generateBootstrapPair();

  let foundHashLine = false;
  let publicOrigin = "<your-origin>";
  const updated = lines.map((line) => {
    if (line.startsWith("XENO_PUBLIC_ORIGIN=")) {
      publicOrigin = line.slice("XENO_PUBLIC_ORIGIN=".length).trim() || publicOrigin;
    }
    if (line.startsWith("XENO_BOOTSTRAP_TOKEN_HASH=")) {
      foundHashLine = true;
      return `XENO_BOOTSTRAP_TOKEN_HASH=${bootstrapHash}`;
    }
    return line;
  });
  const fileLine = lines.find(line => line.startsWith("XENO_DOMAIN_CONFIG_FILE="));
  if (fileLine) publicOrigin = parseDomainConfig(readFileSync(fileLine.slice("XENO_DOMAIN_CONFIG_FILE=".length), "utf8")).adminOrigin;
  if (!foundHashLine) {
    updated.push(`XENO_BOOTSTRAP_TOKEN_HASH=${bootstrapHash}`);
  }

  const tokenPath = `${outPath}.operator-tokens-${bootstrapHash.slice(0, 12)}`;
  writeFileSync(tokenPath, JSON.stringify({ bootstrapToken }) + "\n", { mode: 0o600, flag: "wx" });
  const temporary = `${outPath}.rotate-${randomBytes(12).toString("hex")}`;
  writeFileSync(temporary, updated.join("\n"), { encoding: "utf8", mode: 0o600, flag: "wx" });
  renameSync(temporary, outPath);

  console.log(`Rotated XENO_BOOTSTRAP_TOKEN_HASH in ${outPath} (preserved XENO_STORAGE_KEY and Zotero credentials).`);
  console.log("Restart the Node host to load the updated hash, then submit this ONE-TIME token");
  console.log(`ONLY via the protected POST form at ${publicOrigin}/admin/enroll (never in a URL):`);
  console.log("");
  console.log(`Private token file: ${tokenPath}`);
  console.log("");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const outPath = resolve(process.cwd(), opts.out);

  if (opts.rotateBootstrap) {
    rotateBootstrapOnly(outPath);
    return;
  }

  if (existsSync(outPath)) {
    console.error(
      `Refusing destructive overwrite of existing ${outPath} (would replace XENO_STORAGE_KEY and provider credentials).`
    );
    console.error(
      "To recover before owner enrollment, run with --rotate-bootstrap instead to preserve existing secrets."
    );
    process.exit(1);
  }

  if (opts.domains !== undefined && opts.origin !== undefined) throw new Error("Choose --domains or --origin");
  const file = opts.domains === undefined ? undefined : resolve(opts.domains);
  if (file && (CONTROL_CHAR_RE.test(file) || file.trim() !== file)) throw new Error("Invalid domain path");
  const domains = file ? parseDomainConfig(readFileSync(file, "utf8")) : undefined;
  opts.origin = domains?.publicOrigin ?? opts.origin ?? "http://127.0.0.1:8787";
  const parsedOrigin = validateOrigin(opts.origin);
  const safeDbPath = validateDbPath(opts.dbPath);

  // Separate advertised public origin from local plain-HTTP listen socket.
  // Default to loopback 127.0.0.1:8787 (never bind plain HTTP to public DNS or port 443).
  const isLoopbackHttp = parsedOrigin.protocol === "http:";
  const listenHost = opts.listenHost
    ? validateListenHost(opts.listenHost)
    : isLoopbackHttp
      ? validateListenHost(parsedOrigin.hostname)
      : "127.0.0.1";
  const listenPort = opts.listenPort
    ? validateListenPort(opts.listenPort)
    : isLoopbackHttp && parsedOrigin.port
      ? validateListenPort(parsedOrigin.port)
      : "8787";

  const storageKeyBuf = randomBytes(32);
  const setupDecision = verifySetupPolicy({
    originIsHttps: parsedOrigin.protocol === "https:",
    originIsLoopbackHttp: isLoopbackHttp,
    originCanonicalBare: opts.origin === parsedOrigin.origin && !parsedOrigin.username && !parsedOrigin.password,
    listenHostLoopback: listenHost === "127.0.0.1" || listenHost === "::1",
    listenPort: Number(listenPort),
    dbPathSafe: !CONTROL_CHAR_RE.test(safeDbPath) && safeDbPath.length > 0,
    rotateBootstrapOnly: false,
    envFileExists: false,
    storageKeyBytes: storageKeyBuf.length
  });
  if (!setupDecision.accept) {
    throw new Error(`Verified setup policy rejected configuration (${setupDecision.reason})`);
  }
  const storageKey = storageKeyBuf.toString("hex");
  const { bootstrapToken, bootstrapHash } = generateBootstrapPair();

  const resetToken = `xeno_reset_${randomBytes(32).toString("base64url")}`;
  const resetHash = createHash("sha256").update(resetToken, "utf8").digest("hex");
  const envText = renderEnvLinesProved([
    { kind: "comment", text: "# XENO local host configuration (mode 0600 — never commit this file)" },
    { kind: "kv", key: "XENO_HOST", value: listenHost },
    { kind: "kv", key: "XENO_PORT", value: listenPort },
    file ? { kind: "kv", key: "XENO_DOMAIN_CONFIG_FILE", value: file } :
      { kind: "kv", key: "XENO_PUBLIC_ORIGIN", value: parsedOrigin.origin },
    { kind: "kv", key: "XENO_DB_PATH", value: safeDbPath },
    { kind: "kv", key: "XENO_STORAGE_KEY", value: storageKey },
    { kind: "kv", key: "XENO_BOOTSTRAP_TOKEN_HASH", value: bootstrapHash },
    { kind: "kv", key: "XENO_ADMIN_RESET_TOKEN_HASH", value: resetHash },
    { kind: "kv", key: "XENO_OWNER_MODE", value: "independent" }
  ]);
  const lines = envText.split("\n");

  const serCheck = verifyEnvSerializationSafe({
    allKeysValid: lines
      .filter((l) => l.includes("=") && !l.startsWith("#"))
      .every((l) => /^[A-Z0-9_]+$/.test(l.slice(0, l.indexOf("=")))),
    hasControlCharsInValues: lines.some((l) => CONTROL_CHAR_RE.test(l)),
    fileModeOctal: 0o600,
    hasPlaintextSecretInShellHint: false
  });
  if (!serCheck.accept) {
    throw new Error(`Verified env serialization gate rejected output (${serCheck.reason})`);
  }

  writeFileSync(outPath, envText, { encoding: "utf8", mode: 0o600, flag: "wx" });
  chmodSync(outPath, 0o600);

  console.log(`Wrote local configuration to ${outPath} (permissions 0600).`);
  console.log(`Local listen bind: http://${listenHost}:${listenPort}`);
  console.log(`Advertised public origin: ${parsedOrigin.origin}`);
  console.log("");
  console.log("Next steps:");
  console.log("1. Start the local server: npm run start:node");
  console.log(`2. Open ${domains?.adminOrigin ?? parsedOrigin.origin}/admin/enroll and paste this ONE-TIME bootstrap token`);
  console.log("   ONLY into the protected POST form (NEVER place it in a URL):");
  console.log("");
  const tokenPath = `${outPath}.operator-tokens-${bootstrapHash.slice(0, 12)}`;
  writeFileSync(tokenPath, JSON.stringify({ bootstrapToken, resetToken }) + "\n", { mode: 0o600, flag: "wx" });
  console.log(`Private token file: ${tokenPath}`);
  console.log("");
  console.log(
    "Recovery note: if enrollment spends the token before an owner is bound,"
  );
  console.log(
    "run `node scripts/setup-local.mjs --rotate-bootstrap` to rotate ONLY the bootstrap hash while preserving"
  );
  console.log("XENO_STORAGE_KEY and Zotero credentials.");
}

try {
  main();
} catch (err) {
  console.error("Setup error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
}
