#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { parseDomainConfig } from "../dist/core/domains.js";
import { applyDomainMigration, domainReview, savePrivate } from "../dist/hosts/node/domain-verifier.js";

const [mode, ...args] = process.argv.slice(2);
try {
  if (mode === "keygen" && args.length === 1) {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    savePrivate(args[0], privateKey.export({ type: "pkcs8", format: "pem" }));
    console.log("XENO_DOMAIN_VERIFIER_KEY=" + publicKey.export({ type: "spki", format: "der" }).toString("base64url"));
  } else if ((mode === "preview" && args.length === 2) || (mode === "apply" && args.length === 6)) {
    const [source, target] = args.slice(0, 2).map(path => parseDomainConfig(readFileSync(path, "utf8")));
    if (mode === "preview") {
      const { preview, digest } = domainReview(source, target);
      console.log(JSON.stringify(preview, null, 2));
      console.log("After reviewing the route, callbacks, backup and recovery plan, confirm with approve-" + digest);
    } else {
      const result = await applyDomainMigration(source, target, ...args.slice(2));
      console.log(JSON.stringify(result));
      console.log("Use the new private recovery file for one-time login. Register the replacement passkey and rotate recovery. Keep both routes until verification.");
    }
  } else {
    console.error("Usage: npm run domains -- keygen PRIVATE_KEY | preview FROM TO | apply FROM TO approve-DIGEST PRIVATE_KEY RESET_JSON NEW_RECOVERY_JSON");
    process.exitCode = 2;
  }
} catch {
  console.error(mode === "apply"
    ? "Migration not confirmed. Keep both routes and any recovery file. Check health and the active issuer before another attempt."
    : "Check the v1 files, permissions and output path. Existing private files are never overwritten.");
  process.exitCode = 1;
}
