/**
 * XENO / XENOMORPH — Explicit One-Use Effect Capability State Machine (`DispatchCapabilityMachine`).
 *
 * Mirrors `formal/VerifiedEffects.lean` (`EffectPhase`, `DispatchCapState`, `stepDispatchCap`):
 *   init -> authorized (only via Lean-proved `verifyMediatedDispatch` permit)
 *        -> dispatched (one-use capability: flips consumed BEFORE calling transport;
 *                       any second attempt throws fail-closed!)
 *        -> completed  (outcome classified strictly by Lean-proved `verifyMediatedDispatch`)
 *   init -> rejected   (terminal; any subsequent dispatch attempt throws fail-closed!)
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import {
  verifyMediatedDispatch,
  type verifyMediatedDispatchInput
} from "./proved-core.js";
import type { MediatedDispatchOutcome } from "./bridge.js";

export type EffectPhase = "init" | "authorized" | "dispatched" | "rejected" | "completed";

export class EffectCapabilityViolationError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "EffectCapabilityViolationError";
    this.code = code;
  }
}

export interface PreDispatchContext {
  readonly compiledAdmissible: boolean;
  readonly downstreamAuthorized: boolean;
  readonly inputSchemaValid: boolean;
  readonly backoffActive: boolean;
  readonly upstreamCredActive: boolean;
  readonly upstreamIssuerMatch: boolean;
  readonly upstreamNowMs: number;
  readonly upstreamExpiresAtMs: number;
  readonly upstreamScopeOk: boolean;
  readonly isWrite: boolean;
}

const VALID_OUTCOMES = new Set<string>([
  "rejected_before_dispatch",
  "ok_normalized",
  "write_outcome_unknown",
  "upstream_conflict_412",
  "upstream_locked_409",
  "response_schema_mismatch",
  "upstream_error"
]);

function assertOutcomeTag(tag: string): MediatedDispatchOutcome {
  if (!VALID_OUTCOMES.has(tag)) {
    throw new EffectCapabilityViolationError(
      "unexpected_verified_outcome",
      `Fail-closed: unexpected verified dispatch outcome tag '${tag}'`
    );
  }
  return tag as MediatedDispatchOutcome;
}

/**
 * Runtime enforcement of the one-use dispatch & complete-mediation capability state machine.
 * Prevents unmediated dispatch, post-rejection dispatch, and double-dispatch / auto-replay.
 */
export class DispatchCapabilityMachine {
  private _phase: EffectPhase = "init";
  private _permitVerified = false;
  private _dispatchCount = 0;
  private _preInput: PreDispatchContext | null = null;
  private _outcome: MediatedDispatchOutcome | null = null;

  get phase(): EffectPhase {
    return this._phase;
  }

  get permitVerified(): boolean {
    return this._permitVerified;
  }

  get dispatchCount(): number {
    return this._dispatchCount;
  }

  get outcome(): MediatedDispatchOutcome | null {
    return this._outcome;
  }

  /**
   * Step 1: Consult Lean-proved `verifyMediatedDispatch` pre-dispatch gate.
   * Transitions `init -> authorized` iff `preDispatchPermit === true && dispatchCount === 1`,
   * otherwise transitions `init -> rejected` (terminal).
   */
  authorize(preInput: PreDispatchContext): boolean {
    if (this._phase !== "init") {
      throw new EffectCapabilityViolationError(
        "capability_already_initialized",
        `Cannot re-authorize capability in phase '${this._phase}'`
      );
    }
    const decision = verifyMediatedDispatch({
      ...preInput,
      transportTimedOut: false,
      httpStatus: 200,
      responseSchemaValid: true
    });
    if (decision.dispatchCount !== 0 && decision.dispatchCount !== 1) {
      throw new EffectCapabilityViolationError(
        "invalid_dispatch_count",
        `Verified core returned invalid dispatchCount=${decision.dispatchCount}`
      );
    }
    if (decision.preDispatchPermit && decision.dispatchCount === 1) {
      this._phase = "authorized";
      this._permitVerified = true;
      this._preInput = preInput;
      return true;
    }
    this._phase = "rejected";
    this._permitVerified = false;
    this._outcome = "rejected_before_dispatch";
    return false;
  }

  /**
   * Step 2: Execute a single provider transport call using the one-use capability.
   * Atomically transitions `authorized -> dispatched` and increments `dispatchCount` to 1
   * BEFORE invoking `effectFn`, guaranteeing at-most-once dispatch even if `effectFn` throws.
   */
  async dispatchOnce<T>(effectFn: () => Promise<T>): Promise<T> {
    if (this._phase !== "authorized" || !this._permitVerified || this._dispatchCount !== 0) {
      throw new EffectCapabilityViolationError(
        "one_use_dispatch_violation",
        `Refused unmediated or duplicate dispatch (phase=${this._phase}, permit=${this._permitVerified}, count=${this._dispatchCount})`
      );
    }
    // Consume one-use capability BEFORE invoking external I/O (fail-closed against retry/reentrancy)
    this._phase = "dispatched";
    this._dispatchCount = 1;
    return await effectFn();
  }

  /**
   * Step 3: Classify post-dispatch transport outcome via Lean-proved `verifyMediatedDispatch`
   * and transition `dispatched -> completed`.
   */
  finalize(result: {
    readonly transportTimedOut: boolean;
    readonly httpStatus: number;
    readonly responseSchemaValid: boolean;
  }): MediatedDispatchOutcome {
    if (this._phase !== "dispatched" || !this._preInput) {
      throw new EffectCapabilityViolationError(
        "invalid_finalize_phase",
        `Cannot finalize dispatch capability from phase '${this._phase}'`
      );
    }
    const fullInput: verifyMediatedDispatchInput = {
      ...this._preInput,
      transportTimedOut: result.transportTimedOut,
      httpStatus: result.httpStatus,
      responseSchemaValid: result.responseSchemaValid
    };
    const decision = verifyMediatedDispatch(fullInput);
    const outcome = assertOutcomeTag(decision.outcome);
    this._phase = "completed";
    this._outcome = outcome;
    return outcome;
  }
}
