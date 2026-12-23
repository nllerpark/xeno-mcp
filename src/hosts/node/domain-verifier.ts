import { createHash, createPrivateKey, randomBytes, sign } from "node:crypto";
import { closeSync, constants, fstatSync, fsyncSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { approvalText, DOMAIN_COMMIT, DOMAIN_PROBE, planText } from "../../core/domain-migration.js";
import { previewDomains, type DomainConfig } from "../../core/domains.js";
import type { HttpTransport } from "../../core/runtime.js";
import { NodeDnsPinnedHttpTransport } from "./dns-pinned-fetch.js";

const hash = (s: string) => createHash("sha256").update(s).digest("hex");

export function privateFile(path: string) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > 8192 || (st.mode & 0o077) !== 0) throw new Error("Private file required");
    return readFileSync(fd, "utf8");
  } finally { closeSync(fd); }
}

export function savePrivate(path: string, data: string) {
  const fd = openSync(path, "wx", 0o600);
  try {
    writeFileSync(fd, data, "utf8");
    fsyncSync(fd);
  } finally { closeSync(fd); }
  if (privateFile(path) !== data) throw new Error("Private file verification failed");
}

export function domainReview(source: DomainConfig, target: DomainConfig) {
  if (JSON.stringify(source) === JSON.stringify(target)) throw new Error("Target unchanged");
  return { preview: previewDomains(source, target), digest: hash(planText(source, target)) };
}

// No automatic retries, redirects, provider API, browser assertions or DNS writes.
// The transport override is for local conformance tests only.
export async function applyDomainMigration(source: DomainConfig, target: DomainConfig, confirmation: string,
    keyFile: string, resetFile: string, output: string, testTransport?: HttpTransport) {
  const { preview, digest } = domainReview(source, target);
  if (confirmation !== "approve-" + digest) throw new Error("Preview required");
  const key = createPrivateKey(privateFile(keyFile));
  if (key.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new Error("P-256 verifier required");
  const resetToken = JSON.parse(privateFile(resetFile)).resetToken;
  if (typeof resetToken !== "string" || !/^xeno_reset_[A-Za-z0-9_-]{43}$/.test(resetToken)) throw new Error("Invalid reset file");
  const challenge = randomBytes(32).toString("hex");
  const issued = Date.now();
  const transport = testTransport ?? new NodeDnsPinnedHttpTransport({
    maxResponseBytes: 2048, defaultTimeoutMs: 8000,
    rules: preview.origins.map(origin => ({ origin, exactPaths: origin === source.adminOrigin
      ? [DOMAIN_PROBE, DOMAIN_COMMIT] : [DOMAIN_PROBE] }))
  });
  const proofs: string[] = [];
  let epoch: number | undefined;
  for (const origin of preview.origins) {
    const response = await transport.send({ method: "GET", url: origin + DOMAIN_PROBE + "?challenge=" + challenge });
    if (response.status !== 200) throw new Error("Route check failed");
    const observed = JSON.parse(response.bodyText);
    if (observed.origin !== origin || observed.plan !== digest || observed.challenge !== challenge ||
        typeof observed.proof !== "string" || !/^[a-f0-9]{64}$/.test(observed.proof) ||
        !Number.isSafeInteger(observed.epoch) || observed.epoch <= 0 ||
        (epoch !== undefined && observed.epoch !== epoch)) throw new Error("Route evidence mismatch");
    epoch = observed.epoch;
    proofs.push(observed.proof);
  }
  if (!epoch) throw new Error("No route evidence");
  const recoveryCode = "xeno_rec_" + randomBytes(32).toString("base64url");
  const recoveryHash = hash(recoveryCode);
  savePrivate(output, JSON.stringify({ recoveryCode }) + "\n");
  const message = approvalText(digest, epoch, challenge, issued, proofs, hash(resetToken), recoveryHash);
  const signature = sign("sha256", Buffer.from(message), { key, dsaEncoding: "ieee-p1363" }).toString("base64url");
  const response = await transport.send({ method: "POST", url: source.adminOrigin + DOMAIN_COMMIT,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ challenge, issued, resetToken, recoveryHash, signature }) });
  if (response.status !== 200) throw new Error("Migration rejected");
  const result = JSON.parse(response.bodyText);
  if (!Number.isSafeInteger(result.connections) || result.connections < 0 || result.epoch !== epoch + 1 || result.adminOrigin !== target.adminOrigin ||
      result.mcpOrigin !== target.mcpOrigin || result.rpChanged !== preview.changeRp) throw new Error("Unknown result");
  return { epoch: epoch + 1, connections: result.connections, login: target.adminOrigin + "/admin/login", registerPasskey: preview.changeRp };
}
