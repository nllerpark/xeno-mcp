import { z } from "zod";
import { batchMethodAllowedProved } from "../verified/proved-batch.js";
import { CompilerError, type CompiledOperationIR, type CompiledServiceIR } from "./ir.js";
import { isRecord, type SpecOpEntry } from "./spec.js";

const methodOverride = /^(?:_?method|x-http-method(?:-override)?|x-method-override)$/i;
const field = z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,63}$/)
  .refine(name => !Object.hasOwn(Object.prototype, name) && name !== "prototype");

// Only owner policy can opt in. No variant supplies a retry capability.
export const batchEffectSchema = z.strictObject({
  kind: z.enum(["create", "update", "delete", "custom"]),
  replay: z.literal("never"),
  success: z.union([z.literal(200), z.literal(201), z.literal(204)]),
  targetParam: field.optional(),
  transferField: field.optional()
});
export type BatchEffect = z.infer<typeof batchEffectSchema>;

function invalid(): never {
  throw new CompilerError("invalid_batch_effect", "Review the batch effect, method, scopes, target and synchronous response contract");
}

// Recheck stored contracts at selection too. The compiler has only one JSON success schema.
export function eligibleEffect(ir: CompiledServiceIR, op: CompiledOperationIR): BatchEffect | undefined {
  const parsed = batchEffectSchema.safeParse(op.batchEffect);
  if (!parsed.success || op.effect !== "write" || op.noAutoReplay !== true || op.trustedExtension !== null ||
      !ir.writeScopes.includes(op.requiredScope) || ir.readScopes.includes(op.requiredScope) ||
      ir.auth.type === "none" || ir.auth.type === "oauth2AuthorizationCode" || op.upstreamRequiredScopes.length ||
      op.pathTemplate.length > 2048 || op.pathParams.length + op.queryParams.length > 128 ||
      op.queryParams.some(p => methodOverride.test(p.name)) ||
      (ir.auth.type === "apiKeyHeader" && (methodOverride.test(ir.auth.headerName) || /^accept$/i.test(ir.auth.headerName))) ||
      Object.keys(ir.staticHeaders).length || ["graph.microsoft.com", "api.zotero.org", "api.clickup.com"]
        .includes(new URL(ir.baseOrigin).hostname.replace(/\.$/, ""))) return;
  const effect = parsed.data;
  if (!batchMethodAllowedProved(effect.kind, op.method)) return;
  const targeted = effect.kind === "update" || effect.kind === "delete";
  if (targeted !== !!effect.targetParam || (effect.targetParam &&
      !op.pathParams.some(p => p.name === effect.targetParam && ["string", "integer"].includes(p.schema.kind)))) return;
  const body = op.requestBody;
  if (body && (body.contentType !== "application/json" || body.schema.kind !== "object" || body.schema.nullable ||
      Object.keys(body.schema.properties).some(key => methodOverride.test(key)))) return;
  if (effect.transferField && (!body || body.schema.kind !== "object" ||
      !["create", "update"].includes(effect.kind) || body.schema.properties[effect.transferField]?.kind !== "string")) return;
  const response = op.responseSchema;
  if (effect.success === 204) {
    if (!targeted || response !== null) return;
  } else if (response?.kind !== "object" || response.nullable || !response.required.includes("id") ||
      response.properties.id?.kind !== "string" || response.properties.id.nullable) return;
  return effect;
}

// Check even routes outside the allowlist. A parameter wildcard can match a
// literal path owned by a different operation. Reject ambiguous encodings too.
export function checkEffectRoute(entry: SpecOpEntry, operations: Iterable<SpecOpEntry>) {
  const segments = (path: string) => path.toLowerCase().split("/").filter(Boolean);
  const route = segments(entry.path);
  for (const other of operations) {
    if (other.method !== entry.method) continue;
    if (/[^A-Za-z0-9_~.{}$!/-]/.test(other.path) || /(?:^|\/)\.{1,2}(?:\/|$)/.test(other.path)) invalid();
    if (other === entry) continue;
    const candidate = segments(other.path);
    if (route.length === candidate.length && route.every((part, i) =>
        part.includes("{") || candidate[i]!.includes("{") || part === candidate[i])) invalid();
  }
}

export function compileBatchEffect(raw: unknown, responses: unknown, destructive: boolean): BatchEffect {
  const parsed = batchEffectSchema.safeParse(raw);
  if (!parsed.success || !isRecord(responses)) return invalid();
  const effect = parsed.data;
  if ((effect.kind === "custom" || effect.kind === "delete") && !destructive) return invalid();
  const response = responses[String(effect.success)];
  if (!isRecord(response) || response.$ref !== undefined ||
      Object.keys(responses).filter(status => /^2/.test(status)).length !== 1 ||
      (effect.success === 204 ? response.content !== undefined :
        !isRecord(response.content) || !isRecord(response.content["application/json"]))) return invalid();
  return effect;
}

export function verifyBatchEffects(ir: CompiledServiceIR): void {
  for (const op of ir.operations) {
    if (op.batchEffect && !eligibleEffect(ir, op)) invalid();
  }
}
