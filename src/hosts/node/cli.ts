/**
 * XENO — Node local host CLI entrypoint.
 * Loads configuration from environment variables (and optional .env.local).
 * Never embeds hardcoded operator accounts, origins, or credentials.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { resolveDomains } from "../../core/domains.js";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { RecordSecretStore, RedactingLogger, type XenoSecretName } from "../../core/runtime.js";
import { graphDeviceConfig } from "../../services/microsoft/graph-oauth.js";
import { createNodeReleaseAdapter } from "./release-adapter.js";
import { startNodeXenoHost } from "./server.js";

function loadDotEnvLocal(filePath: string): void {
  if (!existsSync(filePath)) return;
  const content = readFileSync(filePath, "utf8");
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const idx = line.indexOf("=");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    let val = line.slice(idx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

async function main(): Promise<void> {
  loadDotEnvLocal(resolve(process.cwd(), ".env.local"));

  const host = process.env.XENO_HOST ?? "127.0.0.1";
  const port = Number(process.env.XENO_PORT ?? "8787");
  const configPath = process.env.XENO_DOMAIN_CONFIG_FILE;
  if (configPath !== undefined && process.env.XENO_DOMAIN_CONFIG !== undefined) throw new Error("Choose one domain source");
  const domains = resolveDomains({
    ...process.env,
    XENO_DOMAIN_CONFIG: configPath === undefined ? process.env.XENO_DOMAIN_CONFIG : readFileSync(resolve(configPath), "utf8")
  }, `http://${host}:${port}`);
  const dbPath = resolve(process.cwd(), process.env.XENO_DB_PATH ?? ".xeno-data/xeno.sqlite");
  const rollbackWitnessPath = process.env.XENO_ROLLBACK_WITNESS_PATH
    ? resolve(process.cwd(), process.env.XENO_ROLLBACK_WITNESS_PATH)
    : undefined;
  const allowedMcpOrigins = process.env.XENO_ALLOWED_MCP_ORIGINS
    ? process.env.XENO_ALLOWED_MCP_ORIGINS.split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : undefined;

  const secretValues: Partial<Record<XenoSecretName, string>> = {
    ZOTERO_CONSUMER_KEY: process.env.ZOTERO_CONSUMER_KEY,
    ZOTERO_CONSUMER_SECRET: process.env.ZOTERO_CONSUMER_SECRET,
    XENO_STORAGE_KEY: process.env.XENO_STORAGE_KEY,
    XENO_BOOTSTRAP_TOKEN_HASH: process.env.XENO_BOOTSTRAP_TOKEN_HASH,
    XENO_ADMIN_RESET_TOKEN_HASH: process.env.XENO_ADMIN_RESET_TOKEN_HASH,
    XENO_INSTALL_HANDOFF_HASH: process.env.XENO_INSTALL_HANDOFF_HASH
  };

  const logger = new RedactingLogger(undefined, () =>
    [...Object.values(secretValues), process.env.MS_GRAPH_CLIENT_SECRET].filter((v): v is string => typeof v === "string" && v.length > 0)
  );

  const ownerAuthMode = process.env.XENO_OWNER_MODE ?? "auto";
  if (ownerAuthMode !== "auto" && ownerAuthMode !== "independent" && ownerAuthMode !== "zotero_oauth1") {
    throw new Error("Invalid XENO_OWNER_MODE");
  }
  const running = await startNodeXenoHost({
    ownerAuthMode,
    microsoftGraphDevice: graphDeviceConfig(process.env.MS_GRAPH_DEVICE_CLIENT_ID, process.env.MS_GRAPH_DEVICE_TENANT),
    microsoftGraphOAuth: process.env.MS_GRAPH_CLIENT_ID ? {
      clientId: process.env.MS_GRAPH_CLIENT_ID,
      tenant: process.env.MS_GRAPH_TENANT ?? "common",
      redirectUri: process.env.MS_GRAPH_REDIRECT_URI,
      clientSecret: process.env.MS_GRAPH_CLIENT_SECRET
    } : undefined,
    ...domains,
    releaseUpdate: createNodeReleaseAdapter({ roots: process.env.XENO_RELEASE_TRUST_ROOTS, mirror: process.env.XENO_RELEASE_MIRROR, directory: process.env.XENO_UPDATE_DIRECTORY }),
    dbPath,
    ...(rollbackWitnessPath ? { rollbackWitnessPath } : {}),
    ...(allowedMcpOrigins ? { allowedMcpOrigins } : {}),
    host,
    port,
    secrets: new RecordSecretStore(secretValues),
    logger
  });

  logger.info("xeno_node_host_started", {
    listenUrl: running.listenUrl,
    publicOrigin: domains.publicOrigin,
    dbPath,
    mcpResource: running.app.canonicalResource
  });

  const shutdown = async () => {
    logger.info("xeno_node_host_stopping");
    await running.close();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
}

main().catch((err) => {
  console.error("Failed to start XENO Node host:", err instanceof Error ? err.message : err);
  process.exit(1);
});
