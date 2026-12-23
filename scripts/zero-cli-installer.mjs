#!/usr/bin/env node
/**
 * XENO — User-Owned Local Browser Handoff Installer CLI (`npm run install:local`).
 * Starts a loopback-only (127.0.0.1) browser installer UI that safely provisions ONLY
 * `XENO_INSTALL_HANDOFF_HASH` on an existing unenrolled Worker (preserving `XENO_STORAGE_KEY`
 * and Zotero consumer secrets without destructive redeploy) and hands off directly to the
 * user's real browser via POST body so Zotero OAuth 1.0a cookies remain browser-bound.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function parseArgs(argv) {
  const opts = { port: 0, origin: "", accountId: "", scriptName: "xeno-mcp" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--port" && argv[i + 1]) opts.port = Number(argv[++i]);
    else if (a === "--origin" && argv[i + 1]) opts.origin = argv[++i];
    else if (a === "--account-id" && argv[i + 1]) opts.accountId = argv[++i];
    else if (a === "--script-name" && argv[i + 1]) opts.scriptName = argv[++i];
    else if (a === "--help" || a === "-h") {
      console.log(
        "Usage: node scripts/zero-cli-installer.mjs [--origin https://<worker>] [--account-id <32-hex>] [--script-name xeno-mcp] [--port 0]"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return opts;
}

function readWranglerDefaults() {
  const path = resolve(ROOT, "wrangler.jsonc");
  if (!existsSync(path)) return { origin: "", scriptName: "xeno-mcp" };
  try {
    const raw = readFileSync(path, "utf8");
    const parsed = JSON.parse(raw);
    return {
      origin: typeof parsed?.vars?.XENO_PUBLIC_ORIGIN === "string" ? parsed.vars.XENO_PUBLIC_ORIGIN : "",
      scriptName: typeof parsed?.name === "string" ? parsed.name : "xeno-mcp"
    };
  } catch {
    return { origin: "", scriptName: "xeno-mcp" };
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const defaults = readWranglerDefaults();
  const mod = await import(pathToFileURL(resolve(ROOT, "dist/installer/local-installer-server.js")).href);
  const running = await mod.startLocalZeroCliInstallerServer({
    port: args.port,
    defaultWorkerOrigin: args.origin || defaults.origin,
    defaultAccountId: args.accountId,
    defaultScriptName: args.scriptName || defaults.scriptName
  });

  console.log(`XENO user-owned local browser installer listening at: ${running.listenUrl}`);
  console.log(`Plan Cloudflare or self-hosted domains at ${running.listenUrl}/domains`);
  console.log("Open that URL in your browser to complete non-destructive existing-worker handoff.");
  console.log("Press Ctrl+C after owner binding completes to stop and clear in-memory session state.");

  const shutdown = async () => {
    await running.close();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
}

main().catch((err) => {
  console.error("Local installer error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
