#!/usr/bin/env node
/** Offline signing, independent verification and host activation. Private keys stay local. */
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, statSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { pathToFileURL } from "node:url";
import { MAX_RELEASE_BYTES, MAX_RELEASE_ENVELOPE_BYTES, RELEASE_SCHEMA, RELEASE_SEQUENCE, RELEASE_VERSION, releaseRoots, verifySignedRelease } from "../dist/core/release-update.js";
import { createNodeReleaseAdapter, rollbackNodeRelease, selectedNodeRelease } from "../dist/hosts/node/release-adapter.js";

const [command, ...args] = process.argv.slice(2);
const roots = process.env.XENO_RELEASE_TRUST_ROOTS;
function readBounded(path, max) {
  if (!statSync(path).isFile() || statSync(path).size > max) throw new Error("Release input exceeds size limit or is not a file");
  const bytes = readFileSync(path);
  if (bytes.length > max) throw new Error("Release input exceeds size limit");
  return bytes;
}
const writeNew = (path, value) => writeFileSync(path, value, { flag: "wx", mode: 0o600 });
const packageFile = path => JSON.parse(readBounded(path, MAX_RELEASE_ENVELOPE_BYTES).toString("utf8"));
async function main() {
  if (command === "sign" && args.length === 8) {
    const [target, kind, version, sequenceText, input, output, privateKeyPath, keyId] = args;
    if (!["node", "cloudflare", "static"].includes(target) || !["install", "update"].includes(kind)) throw new Error("Invalid release target or kind");
    const asset = readBounded(input, MAX_RELEASE_BYTES);
    const key = createPrivateKey(readBounded(privateKeyPath, 8192));
    if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new Error("Use a P-256 private signing key");
    const root = createPublicKey(key).export({ type: "spki", format: "der" }).toString("base64url");
    const manifest = JSON.stringify({ format: 1, kind, target, version, sequence: Number(sequenceText), schema: RELEASE_SCHEMA, keyId, bytes: asset.length, sha256: createHash("sha256").update(asset).digest("hex") });
    const signature = sign("sha256", Buffer.from(manifest), { key, dsaEncoding: "ieee-p1363" }).toString("base64url");
    const envelope = { manifest, signature, asset: asset.toString("base64url") };
    await verifySignedRelease(envelope, { target, kind, roots: releaseRoots(JSON.stringify({ [keyId]: root })), currentSequence: 0, currentVersion: "0.0.0" });
    writeNew(output, JSON.stringify(envelope));
    console.log("Signed package created. Pin this independently authenticated public trust root:");
    console.log(JSON.stringify({ [keyId]: root }));
    return;
  }
  if (command === "export" && args.length === 4) {
    const [target, kind, input, output] = args;
    if (!["node", "cloudflare", "static"].includes(target) || !["install", "update"].includes(kind)) throw new Error("Invalid release target or kind");
    const verified = await verifySignedRelease(packageFile(input), { target, kind, roots: releaseRoots(roots), currentSequence: kind === "install" ? 0 : RELEASE_SEQUENCE, currentVersion: kind === "install" ? "0.0.0" : RELEASE_VERSION });
    writeNew(output, verified.asset);
    console.log(`Verified ${verified.manifest.target} ${verified.manifest.version} ${verified.manifest.sha256}`);
    return;
  }
  if (command === "stage-node" && args.length === 2) {
    const [input, directory] = args;
    const adapter = createNodeReleaseAdapter({ roots, directory });
    await adapter.stage(await verifySignedRelease(packageFile(input), adapter.policy));
    console.log("Signed Node update staged. Restart the managed service to activate.");
    return;
  }
  if (command === "rollback-node" && args.length === 1) {
    await rollbackNodeRelease(args[0], roots);
    console.log("Previous signed Node release selected. Restart the managed service to activate.");
    return;
  }
  if (command === "run-node" && args.length === 1) {
    const asset = await selectedNodeRelease(args[0], roots);
    const directory = mkdtempSync(join(tmpdir(), "xeno-managed-release-"));
    try {
      const entry = join(directory, "xeno.mjs");
      writeNew(entry, asset);
      await import(pathToFileURL(entry).href);
    } finally { rmSync(directory, { recursive: true, force: true }); }
    return;
  }
  throw new Error("Usage: sign TARGET KIND VERSION SEQUENCE INPUT OUTPUT PRIVATE_KEY KEY_ID | export TARGET KIND INPUT OUTPUT | stage-node PACKAGE DIRECTORY | rollback-node DIRECTORY | run-node DIRECTORY");
}
await main().catch(error => { console.error(error instanceof Error ? error.message : "Release operation failed"); process.exitCode = 1; });
