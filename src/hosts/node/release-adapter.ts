/** Local operator-controlled activation pointer; never writes the database or host secrets. */
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { lookup } from "node:dns/promises";
import { MAX_RELEASE_ENVELOPE_BYTES, RELEASE_SEQUENCE, RELEASE_VERSION, newerVersion, releaseRoots, verifySignedRelease, type HostReleaseUpdate, type VerifiedRelease } from "../../core/release-update.js";
import { NodeDnsPinnedHttpTransport } from "./dns-pinned-fetch.js";

interface Pointer {
  active: string;
  previous: string | null;
  highestSequence: number;
  highestVersion: string;
}

function readPointer(directory: string): Pointer | null {
  const path = join(directory, "active.json");
  if (!existsSync(path)) return null;
  const value = JSON.parse(readFileSync(path, "utf8")) as Pointer;
  if (!/^[0-9a-f]{64}$/.test(value.active) || (value.previous !== null && !/^[0-9a-f]{64}$/.test(value.previous)) || !Number.isSafeInteger(value.highestSequence) || !newerVersion(value.highestVersion, "0.0.0")) throw new Error("Invalid local release pointer");
  return value;
}
function atomicWrite(path: string, data: string | Uint8Array): void {
  const temporary = `${path}.${randomUUID()}.tmp`;
  const fd = openSync(temporary, "wx", 0o600);
  try { writeFileSync(fd, data); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(temporary, path);
}
function withLock(directory: string, fn: () => void): void {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const lock = join(directory, "install.lock");
  const fd = openSync(lock, "wx", 0o600);
  try { fn(); } finally { closeSync(fd); unlinkSync(lock); }
}
function readEnvelope(directory: string, id: string): unknown {
  const path = join(directory, `${id}.json`);
  if (statSync(path).size > MAX_RELEASE_ENVELOPE_BYTES) throw new Error("Managed release package exceeds size limit");
  return JSON.parse(readFileSync(path, "utf8"));
}

export function createNodeReleaseAdapter(config: { roots?: string; mirror?: string; directory?: string }): HostReleaseUpdate {
  const roots = releaseRoots(config.roots);
  const directory = config.directory ? resolve(config.directory) : null;
  const policy = { target: "node" as const, kind: "update" as const, roots, currentSequence: RELEASE_SEQUENCE, currentVersion: RELEASE_VERSION };
  let checkMirror: HostReleaseUpdate["checkMirror"];
  if (config.mirror) {
    const url = new URL(config.mirror);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || (url.port && url.port !== "443") || url.href !== config.mirror || url.pathname === "/") throw new Error("Release mirror must be an exact HTTPS package URL without credentials, query, or fragment");
    const transport = new NodeDnsPinnedHttpTransport({ rules: [{ origin: url.origin, exactPaths: [url.pathname] }], maxResponseBytes: MAX_RELEASE_ENVELOPE_BYTES, defaultTimeoutMs: 15_000,
      resolveIps: async (hostname) => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          const addresses = await Promise.race([
            lookup(hostname, { all: true }),
            new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("Release mirror DNS timed out")), 5000); })
          ]);
          return addresses.map(address => address.address);
        } finally { clearTimeout(timer); }
      }
    });
    checkMirror = async () => {
      const result = await transport.send({ url: url.href, method: "GET", headers: { Accept: "application/json" } });
      if (result.status !== 200) throw new Error("Release mirror did not return a package");
      return JSON.parse(result.bodyText);
    };
  }
  return {
    get policy() {
      const pointer = directory ? readPointer(directory) : null;
      return { ...policy, currentSequence: Math.max(RELEASE_SEQUENCE, pointer?.highestSequence ?? 0), currentVersion: pointer && newerVersion(pointer.highestVersion, RELEASE_VERSION) ? pointer.highestVersion : RELEASE_VERSION };
    },
    mode: directory ? "local-stage" : "manual",
    checkMirror,
    ...(directory ? { stage: async (release: VerifiedRelease) => {
      // Reverify before mutating filesystem. A concurrent install is checked again under the lock.
      const checked = await verifySignedRelease(release.envelope, policy);
      withLock(directory, () => {
        const previous = readPointer(directory);
        if (previous && (checked.manifest.sequence <= previous.highestSequence || !newerVersion(checked.manifest.version, previous.highestVersion))) throw new Error("Release rollback or replay refused");
        atomicWrite(join(directory, `${checked.reviewId}.json`), JSON.stringify(checked.envelope));
        atomicWrite(join(directory, `${checked.reviewId}.mjs`), checked.asset);
        atomicWrite(join(directory, "active.json"), JSON.stringify({ active: checked.reviewId, previous: previous?.active ?? null, highestSequence: checked.manifest.sequence, highestVersion: checked.manifest.version } satisfies Pointer));
      });
    } } : {})
  };
}

/** Explicit local rollback to a previously committed release; retain the installation high-water mark. */
export async function rollbackNodeRelease(directory: string, roots: string): Promise<void> {
  const expected = readPointer(directory);
  if (!expected?.previous) throw new Error("No previously managed release to roll back to");
  const release = await verifySignedRelease(readEnvelope(directory, expected.previous), { target: "node", kind: "update", roots: releaseRoots(roots), currentSequence: 0, currentVersion: "0.0.0" });
  if (release.reviewId !== expected.previous) throw new Error("Previous release pointer did not match signed manifest");
  withLock(directory, () => {
    const current = readPointer(directory);
    if (JSON.stringify(current) !== JSON.stringify(expected)) throw new Error("Release pointer changed during rollback");
    atomicWrite(join(directory, `${release.reviewId}.mjs`), release.asset);
    atomicWrite(join(directory, "active.json"), JSON.stringify({ ...expected, active: release.reviewId, previous: null }));
  });
}

/** Verify the selected package before starting it. The runtime keeps the existing environment and database. */
export async function selectedNodeRelease(directory: string, roots: string): Promise<Uint8Array<ArrayBuffer>> {
  const pointer = readPointer(directory);
  if (!pointer) throw new Error("No managed release selected");
  const release = await verifySignedRelease(readEnvelope(directory, pointer.active), { target: "node", kind: "update", roots: releaseRoots(roots), currentSequence: 0, currentVersion: "0.0.0" });
  if (release.reviewId !== pointer.active || release.manifest.sequence > pointer.highestSequence) throw new Error("Invalid selected release");
  return release.asset;
}
