/** Typed fail-closed errors matching the JSON-RPC error codes of the Sagad gateway. */

export interface SagadErrorOptions {
  code?: number | undefined;
  data?: unknown;
  cause?: unknown;
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function field(data: unknown, key: string): string {
  const value = isObject(data) ? data[key] : undefined;
  return typeof value === "string" ? value : "";
}

function stepSeqOf(data: unknown): number {
  return isObject(data) && typeof data.step_seq === "number" ? data.step_seq : 0;
}

/** Base class of all Sagad SDK errors. */
export class SagadError extends Error {
  static { this.prototype.name = "SagadError"; }

  /** JSON-RPC code, or the HTTP status without a JSON-RPC body, or undefined without a usable answer. */
  readonly code: number | undefined;
  /** `error.data` as the gateway sent it. */
  readonly data: unknown;
  /** Run of the failed tool call, also if the client made the id. Empty for other calls. */
  runId = "";
  /** Key of the failed tool call. A repeat with the same run id and key is never executed twice. */
  idempotencyKey = "";

  constructor(message: string, { code, data, cause }: SagadErrorOptions = {}) {
    super(message, cause === undefined ? undefined : { cause });
    this.code = code;
    this.data = data;
  }
}

/** -32001 LEDGER_UNAVAILABLE. */
export class LedgerUnavailableError extends SagadError {
  static { this.prototype.name = "LedgerUnavailableError"; }
}

/** -32002 POLICY_DENIED: the policy engine refused the call. */
export class PolicyDeniedError extends SagadError {
  static { this.prototype.name = "PolicyDeniedError"; }

  readonly ruleId: string;
  readonly reason: string;

  constructor(message: string, options: SagadErrorOptions = {}) {
    super(message, options);
    const { data } = options;
    const text = typeof data === "string" ? data : "";
    // The gateway sends "POLICY_DENIED: <rule id> (<reason>)", and the reason can have brackets and line breaks.
    const parts = /^POLICY_DENIED: (.+?) \((.*)\)$/s.exec(text);
    this.ruleId = parts?.[1] ?? field(data, "rule_id");
    this.reason = parts?.[2] ?? (field(data, "reason") || text || message);
  }
}

/** -32003 AWAITING_GATE: an operator has to approve the step first. */
export class AwaitingGateError extends SagadError {
  static { this.prototype.name = "AwaitingGateError"; }

  readonly stepSeq: number;
  readonly toolName: string;
  readonly reason: string;
  /** End of the approval window as an RFC 3339 time. */
  readonly expiresAt: string;

  constructor(message: string, options: SagadErrorOptions = {}) {
    super(message, options);
    this.stepSeq = stepSeqOf(options.data);
    this.toolName = field(options.data, "tool_name");
    this.reason = field(options.data, "reason") || message;
    this.expiresAt = field(options.data, "expires_at");
  }
}

/** -32004 RUN_FENCED: the run is rolling back or finished. */
export class RunFencedError extends SagadError {
  static { this.prototype.name = "RunFencedError"; }
}

/** -32005 RUN_OWNER_MISMATCH: the run belongs to another agent. */
export class RunOwnerMismatchError extends SagadError {
  static { this.prototype.name = "RunOwnerMismatchError"; }
}

/** -32006 DRIVER_MISCONFIGURED. */
export class DriverMisconfiguredError extends SagadError {
  static { this.prototype.name = "DriverMisconfiguredError"; }
}

/** -32007 EXECUTION_FAILED, or a tool result with `isError`. */
export class ExecutionFailedError extends SagadError {
  static { this.prototype.name = "ExecutionFailedError"; }
}

/** -32008 OUTCOME_UNKNOWN: the step exists, but the gateway cannot say (yet) how it ended. */
export class OutcomeUnknownError extends SagadError {
  static { this.prototype.name = "OutcomeUnknownError"; }

  readonly stepSeq: number;
  /** State of the step in the run-ledger, for example EXECUTING, UNKNOWN or FAILED. */
  readonly state: string;
  readonly detail: string;

  constructor(message: string, options: SagadErrorOptions = {}) {
    super(message, options);
    const { data } = options;
    this.stepSeq = stepSeqOf(data);
    this.state = field(data, "state");
    this.detail = typeof data === "string" ? data : field(data, "detail");
  }
}

/** -32020 HEADER_MISMATCH. */
export class HeaderMismatchError extends SagadError {
  static { this.prototype.name = "HeaderMismatchError"; }
}

/** HTTP 401 or 403 without a JSON-RPC error body. */
export class AuthenticationError extends SagadError {
  static { this.prototype.name = "AuthenticationError"; }
}

const errorClasses = new Map<unknown, typeof SagadError>([
  [-32001, LedgerUnavailableError],
  [-32002, PolicyDeniedError],
  [-32003, AwaitingGateError],
  [-32004, RunFencedError],
  [-32005, RunOwnerMismatchError],
  [-32006, DriverMisconfiguredError],
  [-32007, ExecutionFailedError],
  [-32008, OutcomeUnknownError],
  [-32020, HeaderMismatchError],
]);

/** Maps a JSON-RPC error object to its class. Unknown codes become a plain SagadError. */
export function fromRpcError(error: Record<string, unknown>): SagadError {
  const code = typeof error.code === "number" ? error.code : undefined;
  const message = typeof error.message === "string" ? error.message : "unknown error";
  return new (errorClasses.get(code) ?? SagadError)(message, { code, data: error.data });
}
