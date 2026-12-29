import { z } from "zod";
import { isRecord } from "../../compiler/spec.js";
import { XenoError } from "../../core/types.js";
import { referenceWriteAllowedProved } from "../../verified/proved-reference.js";

export const referenceSchema = z.strictObject({
  kind: z.literal("existing_locator"),
  url: z.string().min(1).max(512),
  to: z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,63}$/),
  allowMetadataDisclosure: z.literal(true)
});

type ReferenceNode = {
  reference?: unknown;
  transfer?: unknown;
  target?: unknown;
  body?: unknown;
};
type ReferenceOperation = { method: string; provider: string; referenceField?: string };
type ReferenceWire = { method: string; body?: unknown };

// This is a locator syntax allowlist, not an assertion about source permissions.
// Match the original bytes before using URL: no decoding, trimming or repair.
export function isCanonicalExistingLocator(raw: unknown): raw is string {
  if (typeof raw !== "string" || raw.length > 512 ||
      !/^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)?app\.box\.com\/file\/[1-9][0-9]{0,19}$/.test(raw)) return false;
  try {
    const url = new URL(raw);
    return url.href === raw && url.protocol === "https:" && url.port === "" &&
      url.username === "" && url.password === "" && url.search === "" && url.hash === "";
  } catch {
    return false;
  }
}

export function invalidReference(): never {
  throw new XenoError("invalid_batch_reference", "The reference does not match the reviewed locator write", 400);
}

export function assertReferenceWrite(node: ReferenceNode, operation: ReferenceOperation): void {
  if (node.reference === undefined) return;
  const parsed = referenceSchema.safeParse(node.reference);
  // The catalog must explicitly classify this as a supported create operation.
  // Neither imported effects nor replacement writes acquire locator authority.
  if (!parsed.success || operation.method !== "POST" || operation.provider === "compiled" ||
      typeof node.target !== "string") return invalidReference();
  const reference = parsed.data;
  if (!referenceWriteAllowedProved(
    isCanonicalExistingLocator(reference.url),
    operation.referenceField !== undefined && operation.referenceField === reference.to,
    isRecord(node.body) && Object.hasOwn(node.body, reference.to) && node.body[reference.to] === reference.url,
    reference.allowMetadataDisclosure === true,
    node.transfer === undefined
  )) return invalidReference();
}

// Capture the reviewed node before any asynchronous execution. Recheck the actual
// outbound body at the transport boundary, before admitting a durable write claim.
export function referenceDispatchGuard(node: ReferenceNode, operation: ReferenceOperation) {
  if (node.reference === undefined) return undefined;
  assertReferenceWrite(node, operation);
  const snapshot = JSON.stringify(node);
  const body = JSON.stringify(node.body);
  const method = operation.method;
  return (wire: ReferenceWire): void => {
    assertReferenceWrite(node, operation);
    if (JSON.stringify(node) !== snapshot || wire.method !== method ||
        typeof wire.body !== "string" || wire.body !== body) return invalidReference();
  };
}

// Report zero source calls only for a plan made entirely of locator writes.
// A mixed DAG may contain source reads; merely having one reference is insufficient.
export function referenceOnlyReview(nodes: readonly ReferenceNode[]) {
  if (!nodes.length || nodes.some(node => node.reference === undefined)) return undefined;
  return {
    mode: "reference_only" as const,
    copiedData: ["existing_locator", "reviewed_destination_fields"],
    sourceApiCalls: 0,
    sourceResource: "not_queried" as const,
    sourceAcl: "not_inspected" as const,
    recipientAccess: "not_verified" as const,
    destinationVisibility: "not_verified" as const,
    accountPlan: "not_queried" as const,
    paidNativeIntegrationRequired: false,
    sourcePermissionMutationRequested: false,
    publicLinkCreationRequested: false,
    sourceContentReadRequested: false
  };
}
