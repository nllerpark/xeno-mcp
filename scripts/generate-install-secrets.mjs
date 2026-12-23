#!/usr/bin/env node
/** Create private, exclusive operator files; never print credentials. */
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const mode = process.argv[2] === "--reset-only" || process.argv[2] === "--bootstrap-only" ? process.argv[2] : "fresh";
const directory = process.argv[mode === "fresh" ? 2 : 3] ?? ".xeno-install";
mkdirSync(directory, { mode: 0o700 });
const bootstrapToken = `xeno_boot_${randomBytes(32).toString("base64url")}`;
const resetToken = `xeno_reset_${randomBytes(32).toString("base64url")}`;
const hash = value => createHash("sha256").update(value, "utf8").digest("hex");
writeFileSync(join(directory, "secrets.json"), JSON.stringify({
  ...(mode === "fresh" ? { XENO_STORAGE_KEY: randomBytes(32).toString("hex") } : {}),
  ...(mode !== "--reset-only" ? { XENO_BOOTSTRAP_TOKEN_HASH: hash(bootstrapToken) } : {}),
  ...(mode !== "--bootstrap-only" ? { XENO_ADMIN_RESET_TOKEN_HASH: hash(resetToken) } : {})
}, null, 2) + "\n", { mode: 0o600, flag: "wx" });
writeFileSync(join(directory, "operator-tokens.json"), JSON.stringify({ ...(mode !== "--reset-only" ? { bootstrapToken } : {}), ...(mode !== "--bootstrap-only" ? { resetToken } : {}) }, null, 2) + "\n", { mode: 0o600, flag: "wx" });
console.log(`Created private installation and operator token files in ${directory}. Keep the existing storage key during upgrades.`);
