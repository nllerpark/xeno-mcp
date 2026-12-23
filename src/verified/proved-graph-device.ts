// Generated from formal/VerifiedGraphDevice.lean. Do not edit.
import type { ProvedSqlSpec } from "./proved-sql.js";

export const PROVED_GRAPH_DEVICE_SCHEMA_STATEMENTS: readonly string[] = [
  "CREATE TABLE IF NOT EXISTS graph_device_pending (flow_hash TEXT PRIMARY KEY, owner TEXT NOT NULL, session_hash TEXT NOT NULL, generation INTEGER NOT NULL, connection_id TEXT NOT NULL, encrypted TEXT NOT NULL, expires INTEGER NOT NULL, due INTEGER NOT NULL, interval_ms INTEGER NOT NULL, attempt INTEGER NOT NULL DEFAULT 0, polling INTEGER NOT NULL DEFAULT 0)"
];

export const PROVED_GRAPH_DEVICE_SQL = {
  SELECT_BY_FLOW: {
    sql: "SELECT flow_hash, owner, session_hash, generation, connection_id, encrypted, expires, due, interval_ms, attempt, polling FROM graph_device_pending WHERE flow_hash = ?",
    paramTypes: ["text"]
  },
  LIST_PENDING: {
    sql: "SELECT flow_hash, owner, session_hash, generation, connection_id, encrypted, expires, due, interval_ms, attempt, polling FROM graph_device_pending",
    paramTypes: []
  },
  DELETE_STALE: {
    sql: "DELETE FROM graph_device_pending WHERE expires <= ? OR owner <> ? OR generation <> ?",
    paramTypes: ["int", "text", "int"]
  },
  COUNT_PENDING: {
    sql: "SELECT COUNT(*) AS count FROM graph_device_pending",
    paramTypes: []
  },
  INSERT_RESERVATION: {
    sql: "INSERT INTO graph_device_pending (flow_hash, owner, session_hash, generation, connection_id, encrypted, expires, due, interval_ms, polling) VALUES (?, ?, ?, ?, ?, '', ?, 0, 0, 1)",
    paramTypes: ["text", "text", "text", "int", "text", "int"]
  },
  ACTIVATE: {
    sql: "UPDATE graph_device_pending SET encrypted = ?, expires = ?, due = ?, interval_ms = ?, polling = 0 WHERE flow_hash = ?",
    paramTypes: ["text", "int", "int", "int", "text"]
  },
  CLAIM_POLL: {
    sql: "UPDATE graph_device_pending SET polling = 1, attempt = attempt + 1 WHERE flow_hash = ?",
    paramTypes: ["text"]
  },
  SCHEDULE_RETRY: {
    sql: "UPDATE graph_device_pending SET polling = 0, due = ?, interval_ms = ? WHERE flow_hash = ?",
    paramTypes: ["int", "int", "text"]
  },
  DELETE_BY_FLOW: {
    sql: "DELETE FROM graph_device_pending WHERE flow_hash = ?",
    paramTypes: ["text"]
  },
  DELETE_BY_CONNECTION: {
    sql: "DELETE FROM graph_device_pending WHERE connection_id = ?",
    paramTypes: ["text"]
  }
} as const satisfies Record<string, ProvedSqlSpec>;

export const GRAPH_DEVICE_MAX_POLLS = 180;
export const GRAPH_DEVICE_MAX_PENDING = 32;
export const GRAPH_DEVICE_RESERVATION_MS = 30000;
export type DeviceBinding = { owner: string; session: string; generation: number };
export type DevicePoll = {
  phase: 'starting' | 'waiting' | 'polling' | 'closed';
  expires: number;
  due: number;
  interval: number;
  attempt: number;
};
export type DeviceRetry = 'pending' | 'slow_down' | 'timeout';

function requireDeviceText(row: Record<string, unknown>, column: string): string {
  const value = row[column];
  if (typeof value !== "string") throw new Error(`Graph device row: '${column}' must be string`);
  return value;
}

function requireDeviceNat(row: Record<string, unknown> | undefined, column: string): number {
  const value = row?.[column];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Graph device row: '${column}' must be a safe non-negative integer`);
  }
  return value;
}

export function decodeGraphDeviceCountProved(row: Record<string, unknown> | undefined): number {
  return requireDeviceNat(row, "count");
}

export function decodeGraphDeviceRowProved(row: Record<string, unknown>): {
  binding: DeviceBinding;
  poll: DevicePoll;
  connectionId: string;
  encrypted: string;
} {
  const generation = requireDeviceNat(row, "generation");
  if (generation === 0) throw new Error("Graph device row: 'generation' must be positive");
  const polling = requireDeviceNat(row, "polling");
  if (polling !== 0 && polling !== 1) throw new Error("Graph device row: 'polling' must be 0 or 1");
  const attempt = requireDeviceNat(row, "attempt");
  // Attempt 0 with polling set is a reservation while /devicecode is in flight.
  return {
    binding: { owner: requireDeviceText(row, "owner"), session: requireDeviceText(row, "session_hash"), generation },
    poll: {
      phase: polling === 0 ? "waiting" : attempt === 0 ? "starting" : "polling",
      expires: requireDeviceNat(row, "expires"),
      due: requireDeviceNat(row, "due"),
      interval: requireDeviceNat(row, "interval_ms"),
      attempt
    },
    connectionId: requireDeviceText(row, "connection_id"),
    encrypted: requireDeviceText(row, "encrypted")
  };
}

export function graphDeviceBindingProved(saved: DeviceBinding, current: DeviceBinding, live: boolean): boolean {
  return live && saved.owner === current.owner && saved.session === current.session &&
    saved.generation === current.generation;
}

export function graphDeviceMayReserveProved(live: boolean, pending: number): boolean {
  return live && pending < GRAPH_DEVICE_MAX_PENDING;
}

export function graphDeviceMayActivateProved(s: DevicePoll, now: number, expires: number, interval: number, bound: boolean): boolean {
  return bound && s.phase === 'starting' && now < s.expires && interval > 0 && now + interval < expires;
}

export type GraphDeviceAudience = { kind: 'common' | 'organizations' } | { kind: 'exact'; tenant: string };

export function graphDeviceTenantAllowedProved(audience: GraphDeviceAudience, consumer: string, current: string): boolean {
  switch (audience.kind) {
    case 'common': return true;
    case 'organizations': return current !== consumer;
    case 'exact': return current === audience.tenant;
  }
}

export function graphDeviceMayPollProved(s: DevicePoll, now: number, bound: boolean): boolean {
  return bound && s.phase === 'waiting' && now < s.expires && now >= s.due &&
    s.attempt < GRAPH_DEVICE_MAX_POLLS;
}

export function graphDeviceMaySettleProved(s: DevicePoll, now: number, ticket: number, bound: boolean): boolean {
  return bound && s.phase === 'polling' && now < s.expires && s.attempt === ticket;
}

export function graphDeviceMayCommitProved(s: DevicePoll, now: number, ticket: number, credentialExpires: number, bound: boolean): boolean {
  return graphDeviceMaySettleProved(s, now, ticket, bound) && now < credentialExpires;
}

export function graphDeviceIntervalProved(interval: number, retry: DeviceRetry): number {
  switch (retry) {
    case 'pending': return interval;
    case 'slow_down': return interval + 5000;
    case 'timeout': return interval * 2;
  }
}
