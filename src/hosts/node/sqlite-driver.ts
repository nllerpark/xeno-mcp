/**
 * XENO — Node.js built-in SQLite (node:sqlite) SyncSqlDriver for durable local hosting.
 * Uses WAL mode, FULL synchronous durability, and BEGIN IMMEDIATE serializable write transactions.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { SqlParam, SyncSqlDriver } from "../../core/sql-store.js";

export class NodeSqliteDriver implements SyncSqlDriver {
  readonly backendName: string;
  private readonly db: DatabaseSync;
  private txDepth = 0;

  constructor(filePath: string, exclusive = false) {
    if (filePath !== ":memory:") {
      mkdirSync(dirname(filePath), { recursive: true });
    }
    this.backendName = filePath === ":memory:" ? "node-sqlite-memory-test" : "node-sqlite";
    this.db = new DatabaseSync(filePath);
    if (exclusive) {
      try {
        this.db.exec("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT;");
      } catch {
        this.db.close();
        throw new Error("Domain staging requires exclusive access to the ledger");
      }
    }
    if (filePath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
      this.db.exec("PRAGMA synchronous = FULL;");
    }
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.db.exec("PRAGMA busy_timeout = 5000;");
  }

  exec(sql: string): void {
    this.db.exec(sql);
  }

  run(sql: string, params: readonly SqlParam[] = []): { changes: number } {
    const stmt = this.db.prepare(sql);
    const res = stmt.run(...params);
    return { changes: Number(res.changes) };
  }

  get<T extends Record<string, unknown>>(sql: string, params: readonly SqlParam[] = []): T | undefined {
    const stmt = this.db.prepare(sql);
    const row = stmt.get(...params);
    return row ? ({ ...(row as Record<string, unknown>) } as T) : undefined;
  }

  all<T extends Record<string, unknown>>(sql: string, params: readonly SqlParam[] = []): T[] {
    const stmt = this.db.prepare(sql);
    const rows = stmt.all(...params);
    return rows.map((row) => ({ ...(row as Record<string, unknown>) }) as T);
  }

  transaction<T>(fn: () => T): T {
    const checkSync = (value: T): T => {
      if (
        value !== null &&
        (typeof value === "object" || typeof value === "function") &&
        typeof (value as { then?: unknown }).then === "function"
      ) {
        throw new Error(
          "Synchronous SQLite transaction callback must not return a Promise or thenable"
        );
      }
      return value;
    };

    if (this.txDepth === 0) {
      this.db.exec("BEGIN IMMEDIATE");
      this.txDepth = 1;
      try {
        const result = checkSync(fn());
        this.db.exec("COMMIT");
        return result;
      } catch (err) {
        try {
          this.db.exec("ROLLBACK");
        } catch {
          // Ignore rollback error if transaction already aborted
        }
        throw err;
      } finally {
        this.txDepth = 0;
      }
    }

    const spName = `xeno_sp_${this.txDepth}`;
    this.txDepth += 1;
    this.db.exec(`SAVEPOINT ${spName}`);
    try {
      const result = checkSync(fn());
      this.db.exec(`RELEASE SAVEPOINT ${spName}`);
      return result;
    } catch (err) {
      try {
        this.db.exec(`ROLLBACK TO SAVEPOINT ${spName}`);
        this.db.exec(`RELEASE SAVEPOINT ${spName}`);
      } catch {
        // Ignore rollback failure
      }
      throw err;
    } finally {
      this.txDepth -= 1;
    }
  }

  close(): void {
    this.db.close();
  }
}
