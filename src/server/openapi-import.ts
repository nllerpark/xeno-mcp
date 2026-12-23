/** Owner-only direct import. The compiler remains the authority for admission. */
import { batchEffectSchema } from "../compiler/batch-effect.js";
import { z } from "zod";
import { inspectOpenApiForImport, type OpenApiImportPreview } from "../compiler/import-preview.js";
import type { CompilerPolicy } from "../compiler/ir.js";
import type { StoredConnectionCredentialPayload } from "../core/control-plane-store.js";
import { freshCredential } from "./connection-credentials.js";
import { XenoError } from "../core/types.js";
import { isValidConnectionAliasProved } from "../verified/proved-control-plane.js";

// JSON escaping can expand the compiler's 512 KiB raw specification by up to six times.
export const MAX_IMPORT_BODY_BYTES = 4 * 1024 * 1024;

const inspectInput = z.strictObject({ spec: z.string() });
const registrationInput = z.strictObject({
  spec: z.string(),
  alias: z.string().refine(isValidConnectionAliasProved),
  serviceId: z.string().regex(/^[a-z][a-z0-9_-]{1,31}$/),
  providerSubject: z.string().min(1).max(256).refine(value => value.trim().length > 0 && !/[\x00-\x1f\x7f]/.test(value)),
  baseOrigin: z.string(),
  basePath: z.string(),
  confirmDestination: z.literal(true),
  allowWrite: z.boolean(),
  allowDestructive: z.boolean(),
  operations: z.array(z.strictObject({
    operationKey: z.string(),
    effect: z.enum(["read", "write"]),
    batchEffect: batchEffectSchema.optional(),
    explicitWriteApproval: z.boolean(),
    explicitDestructiveApproval: z.boolean()
  })).min(1).max(64),
  credential: z.string().max(4096).optional()
});

// Never serialize Zod issues directly: input, unrecognized keys and messages can
// contain operator-supplied secrets. Only known field paths and fixed guidance leave this boundary.
const fieldGuidance: Readonly<Record<string, string>> = {
  spec: "Provide the JSON or YAML specification text.",
  alias: "Use 2–32 lowercase letters, digits or underscores, starting with a letter, without double underscores.",
  serviceId: "Use 2–32 lowercase letters, digits, underscores or hyphens, starting with a letter.",
  providerSubject: "Enter a nonempty account identifier of up to 256 characters without control characters.",
  baseOrigin: "Inspect the specification and approve its HTTPS origin.",
  basePath: "Inspect the specification and approve its base path.",
  confirmDestination: "Explicitly approve the HTTPS destination.",
  allowWrite: "Provide an explicit write approval flag.",
  allowDestructive: "Provide an explicit destructive approval flag.",
  operations: "Select between 1 and 64 operations.",
  operationKey: "Provide the exact inspected method and path.",
  effect: "Classify the operation as read or write.",
  explicitWriteApproval: "Provide an explicit per-operation write approval flag.",
  explicitDestructiveApproval: "Provide an explicit per-operation destructive approval flag.",
  credential: "Enter a separate opaque credential of up to 4096 characters."
};

export class ImportValidationError extends XenoError {
  readonly issues: { path: string; code: string; message: string }[];

  constructor(error: z.ZodError) {
    const issues = error.issues.slice(0, 16).map(issue => {
      const [field, index, member] = issue.path;
      const known = typeof field === "string" && Object.hasOwn(fieldGuidance, field);
      const operationMember = field === "operations" && typeof index === "number" && Number.isInteger(index) && index >= 0 && index < 64 &&
        typeof member === "string" && ["operationKey", "effect", "explicitWriteApproval", "explicitDestructiveApproval"].includes(member);
      const path = operationMember ? `operations[${index}].${member}` : known ? field : "body";
      const message = issue.code === "unrecognized_keys" ? "Remove unexpected fields." :
        operationMember ? fieldGuidance[member]! : known ? fieldGuidance[field]! : "Provide the expected import object.";
      return { path, code: issue.code, message };
    });
    super("invalid_import", issues.map(issue => `${issue.path}: ${issue.message}`).join(" "), 400);
    this.issues = issues;
  }
}

export function inspectImport(body: unknown): OpenApiImportPreview {
  const input = inspectInput.safeParse(body);
  if (!input.success) throw new ImportValidationError(input.error);
  return inspectOpenApiForImport(input.data.spec);
}

export function prepareImport(body: unknown): {
  alias: string;
  providerSubject: string;
  specInput: string;
  policy: CompilerPolicy;
  initialCredential?: StoredConnectionCredentialPayload;
} {
  const parsed = registrationInput.safeParse(body);
  if (!parsed.success) throw new ImportValidationError(parsed.error);
  const input = parsed.data;
  const credential = input.credential;
  const metadata = [input.spec, input.alias, input.serviceId, input.providerSubject, input.baseOrigin, input.basePath,
    ...input.operations.flatMap(op => [op.operationKey, op.batchEffect?.targetParam ?? "", op.batchEffect?.transferField ?? ""])];
  if (credential && metadata.some((value) => value.includes(credential))) {
    throw new XenoError("credential_in_import_metadata", "Keep credentials only in the separate credential field", 400);
  }
  const preview = inspectOpenApiForImport(input.spec);
  if (input.baseOrigin !== preview.baseOrigin || input.basePath !== preview.basePath) {
    throw new XenoError("import_destination_mismatch", "Approved destination does not match the specification", 400);
  }
  const candidates = new Map(preview.operations.map((op) => [op.operationKey, op]));
  const selected = input.operations.map((op) => candidates.get(op.operationKey));
  if (selected.some((op) => op?.unsupportedReason === "microsoft_todo_managed_profile" || op?.unsupportedReason === "microsoft_onenote_managed_profile")) {
    throw new XenoError("verified_onboarding_required", "Connect Microsoft To Do or OneNote from Provider accounts", 400);
  }
  const auth = selected[0]?.auth;
  const authKey = JSON.stringify(auth);
  if (!auth || selected.some((op) => !op?.auth || JSON.stringify(op.auth) !== authKey)) {
    throw new XenoError("import_auth_mismatch", "Selected operations must share one supported authentication scheme", 400);
  }
  const policy: CompilerPolicy = {
    serviceId: input.serviceId,
    baseOrigin: input.baseOrigin,
    basePath: input.basePath,
    auth,
    allowWrite: input.allowWrite,
    allowDestructive: input.allowDestructive,
    respectBackoffHeaders: true,
    operations: input.operations
  };
  const grantedScopes = [...new Set(input.operations.map((op) => `${input.serviceId}:${op.effect}`))];
  const initialCredential = freshCredential(auth, credential, grantedScopes);
  return {
    alias: input.alias,
    providerSubject: input.providerSubject,
    specInput: input.spec,
    policy,
    initialCredential
  };
}
