/**
 * XENO — Optional Independent Monotonic Rollback Witness for Node.js hosts.
 * Persists the high-water revocation_generation in an independent mode-0600 file
 * (written atomically via temp file + renameSync) outside the SQLite database file,
 * enabling detection of cold-restart SQLite snapshot/backup rollbacks.
 *
 * Honest irreducible boundary: if an attacker rolls back BOTH the SQLite file AND
 * this witness file simultaneously, local inspection cannot detect it without an
 * external hardware/remote monotonic authority.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { MonotonicRollbackWitness } from "../../core/store.js";

export class FileMonotonicRollbackWitness implements MonotonicRollbackWitness {
  readonly witnessPath: string;

  constructor(witnessPath: string) {
    this.witnessPath = witnessPath;
  }

  readFloor(): number {
    if (!existsSync(this.witnessPath)) return 0;
    const raw = readFileSync(this.witnessPath, "utf8").trim();
    const parsed = JSON.parse(raw) as { revocationGenerationFloor?: unknown };
    const n = Number(parsed.revocationGenerationFloor);
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new Error(`Corrupted monotonic rollback witness at ${this.witnessPath}`);
    }
    return n;
  }

  advanceFloor(nextGen: number): void {
    if (!Number.isSafeInteger(nextGen) || nextGen < 1) {
      throw new Error("Invalid monotonic witness floor value");
    }
    const current = this.readFloor();
    if (nextGen < current) {
      throw new Error(`Refusing to lower monotonic witness floor (${nextGen} < ${current})`);
    }
    if (nextGen === current) return;
    mkdirSync(dirname(this.witnessPath), { recursive: true });
    const tmpPath = `${this.witnessPath}.tmp.${process.pid}`;
    writeFileSync(
      tmpPath,
      JSON.stringify({ revocationGenerationFloor: nextGen, updatedAtIso: new Date().toISOString() }) + "\n",
      { encoding: "utf8", mode: 0o600 }
    );
    renameSync(tmpPath, this.witnessPath);
  }
}
