import type { AcademicProvider } from "../services/academic/contract.js";
import type { SyncSqlDriver } from "./sql-store.js";

// One row per provider and ledger, shared across connections and credentials.
// The lease outlasts the outbound deadline and allows recovery after process loss.
export const ACADEMIC_RATE_SCHEMA = `CREATE TABLE IF NOT EXISTS academic_provider_rate (
  provider TEXT PRIMARY KEY, lease TEXT NOT NULL, lease_until INTEGER NOT NULL, next_at INTEGER NOT NULL
)`;

type RateProvider = AcademicProvider | "zenodo";

export class SqlAcademicRateStore {
  constructor(private readonly db: SyncSqlDriver) {}

  acquire(provider: RateProvider, lease: string, now: number): number {
    return this.db.transaction(() => {
      const row = this.db.get<{ lease_until: number; next_at: number }>(
        "SELECT lease_until, next_at FROM academic_provider_rate WHERE provider = ?", [provider]);
      if (row?.lease_until && row.lease_until > now) return 1;
      if (row && row.next_at > now) return Math.ceil((row.next_at - now) / 1000);
      const interval = provider === "arxiv" ? 3000 : provider === "zenodo" ? 2100 : 1000;
      this.db.run(`INSERT INTO academic_provider_rate (provider, lease, lease_until, next_at) VALUES (?, ?, ?, ?)
        ON CONFLICT(provider) DO UPDATE SET lease = excluded.lease, lease_until = excluded.lease_until,
          next_at = excluded.next_at`, [provider, lease, now + 60000, now + interval]);
      return 0;
    });
  }

  release(provider: RateProvider, lease: string, retryAt: number): void {
    this.db.run(`UPDATE academic_provider_rate SET lease_until = 0, next_at = MAX(next_at, ?)
      WHERE provider = ? AND lease = ?`, [retryAt, provider, lease]);
  }
}
