/**
 * XENO — Cloudflare Durable Object SQLite SyncSqlDriver.
 * Executes every atomic store transition inside `storage.transactionSync` on
 * the Durable Object's local strongly-consistent SQLite storage (never KV).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { SqlParam, SyncSqlDriver } from "../../core/sql-store.js";

/**
 * Minimal structural subset of Cloudflare's DurableObjectStorage needed by the driver.
 * Keeping this structural allows direct testing of the DO SQLite driver contract
 * alongside Cloudflare's exact @cloudflare/workers-types definitions.
 */
export interface DurableObjectSqlStorageLike {
  sql: {
    exec<T extends Record<string, unknown>>(
      query: string,
      ...bindings: unknown[]
    ): {
      toArray(): T[];
      readonly rowsWritten: number;
    };
  };
  transactionSync<T>(closure: () => T): T;
}

function assertNotThenable(value: unknown): void {
  if (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as { then?: unknown }).then === "function"
  ) {
    throw new Error("Synchronous SQLite transaction callback must not return a Promise or thenable");
  }
}

export class DurableObjectSqlDriver implements SyncSqlDriver {
  readonly backendName = "cloudflare-do-sqlite";
  private readonly storage: DurableObjectSqlStorageLike;

  constructor(storage: DurableObjectSqlStorageLike) {
    this.storage = storage;
  }

  exec(sql: string): void {
    this.storage.sql.exec(sql).toArray();
  }

  run(sql: string, params: readonly SqlParam[] = []): { changes: number } {
    // Drain DML execution, then query SQLite's exact affected-row count via SELECT changes().
    // Do NOT use cursor.rowsWritten, which counts index/billing writes rather than SQL DML rows changed.
    this.storage.sql.exec(sql, ...params).toArray();
    const row = this.storage.sql
      .exec<{ changes: number }>("SELECT changes() AS changes")
      .toArray()[0];
    return { changes: Number(row?.changes ?? 0) };
  }

  get<T extends Record<string, unknown>>(sql: string, params: readonly SqlParam[] = []): T | undefined {
    const rows = this.storage.sql.exec<T>(sql, ...params).toArray();
    return rows[0];
  }

  all<T extends Record<string, unknown>>(sql: string, params: readonly SqlParam[] = []): T[] {
    return this.storage.sql.exec<T>(sql, ...params).toArray();
  }

  transaction<T>(fn: () => T): T {
    return this.storage.transactionSync(() => {
      const result = fn();
      assertNotThenable(result);
      return result;
    });
  }
}
