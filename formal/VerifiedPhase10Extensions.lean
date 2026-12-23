/-
  XENO / XENOMORPH — Phase 10 Formal Security Models & Codegen for:
    1. Explicit Destructive Delete Approval Gate (Microsoft To Do list/task/checklist DELETE)
    2. OneNote Safe Structured Multipart Attachment Builder (allowlisted MIME, bounded budget,
       server-generated boundary, escaped HTML presentation; raw unextended multipart rejected)
    3. Zenodo Sandbox Bounded Streaming Large Upload (multi-chunk assembly up to 512 KiB,
       strictly sandbox-only, zero automatic replay)

  BSD-3-Clause, Copyright (c) 2026 Park Junhu.
  Emits `src/verified/proved-phase10-ext.ts` directly via:
    `lean --run formal/VerifiedPhase10Extensions.lean src/verified/proved-phase10-ext.ts`
-/

namespace Xeno.VerifiedPhase10Extensions

def MAX_ONENOTE_ATTACHMENTS : Nat := 4
def MAX_ONENOTE_ATTACHMENT_BYTES : Nat := 16384
def MAX_ONENOTE_MULTIPART_TOTAL_BYTES : Nat := 65536
def MAX_ZENODO_STREAM_CHUNKS : Nat := 16
def MAX_ZENODO_STREAM_CHUNK_BYTES : Nat := 65536
def MAX_ZENODO_STREAM_TOTAL_BYTES : Nat := 524288

/-! ## 1. Explicit Destructive DELETE Gate -/

structure DestructiveDeleteInput where
  isDeleteMethod : Bool
  allowWrite : Bool
  explicitWriteApproval : Bool
  allowDestructive : Bool
  explicitDestructiveApproval : Bool
  noAutoReplay : Bool
  deriving DecidableEq, Repr

def verifyDestructiveDelete (i : DestructiveDeleteInput) : Bool :=
  if !i.isDeleteMethod then true
  else
    i.allowWrite &&
    i.explicitWriteApproval &&
    i.allowDestructive &&
    i.explicitDestructiveApproval &&
    i.noAutoReplay

theorem destructive_delete_requires_explicit_destructive_approval (i : DestructiveDeleteInput)
    (hdel : i.isDeleteMethod = true) (hacc : verifyDestructiveDelete i = true) :
    i.allowWrite = true ∧ i.explicitWriteApproval = true ∧
    i.allowDestructive = true ∧ i.explicitDestructiveApproval = true ∧
    i.noAutoReplay = true := by
  unfold verifyDestructiveDelete at hacc
  rw [hdel] at hacc
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true] at hacc
  rcases hacc with ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩
  exact ⟨h1, h2, h3, h4, h5⟩

theorem destructive_delete_rejected_without_destructive_flag (i : DestructiveDeleteInput)
    (hdel : i.isDeleteMethod = true)
    (hno : i.allowDestructive = false ∨ i.explicitDestructiveApproval = false) :
    verifyDestructiveDelete i = false := by
  unfold verifyDestructiveDelete
  rw [hdel]
  rcases hno with h | h <;> simp [h]

/-! ## 2. OneNote Safe Structured Multipart Attachment Gate -/

def allowedOneNoteAttachmentMimes : List String := [
  "text/plain",
  "application/pdf",
  "image/png",
  "image/jpeg"
]

def isAllowedOneNoteMime (mime : String) : Bool :=
  allowedOneNoteAttachmentMimes.contains mime

structure OneNoteMultipartCheck where
  hasTrustedExtension : Bool
  allowWrite : Bool
  explicitWriteApproval : Bool
  noAutoReplay : Bool
  hasNotesCreateScope : Bool
  attachmentCount : Nat
  maxAttachmentBytes : Nat
  totalMultipartBytes : Nat
  allMimesAllowed : Bool
  allFilenamesSafe : Bool
  deriving DecidableEq, Repr

def verifyOneNoteMultipart (c : OneNoteMultipartCheck) : Bool :=
  c.hasTrustedExtension &&
  c.allowWrite &&
  c.explicitWriteApproval &&
  c.noAutoReplay &&
  c.hasNotesCreateScope &&
  1 ≤ c.attachmentCount &&
  c.attachmentCount ≤ MAX_ONENOTE_ATTACHMENTS &&
  c.maxAttachmentBytes ≤ MAX_ONENOTE_ATTACHMENT_BYTES &&
  c.totalMultipartBytes ≤ MAX_ONENOTE_MULTIPART_TOTAL_BYTES &&
  c.allMimesAllowed &&
  c.allFilenamesSafe

theorem onenote_multipart_rejects_raw_unextended (c : OneNoteMultipartCheck)
    (hraw : c.hasTrustedExtension = false) :
    verifyOneNoteMultipart c = false := by
  simp [verifyOneNoteMultipart, hraw]

theorem onenote_multipart_rejects_script_and_html_mime :
    isAllowedOneNoteMime "application/javascript" = false ∧
    isAllowedOneNoteMime "text/html" = false ∧
    isAllowedOneNoteMime "image/svg+xml" = false ∧
    isAllowedOneNoteMime "text/plain" = true ∧
    isAllowedOneNoteMime "image/png" = true := by
  decide

theorem onenote_multipart_enforces_budgets (c : OneNoteMultipartCheck)
    (hacc : verifyOneNoteMultipart c = true) :
    1 ≤ c.attachmentCount ∧ c.attachmentCount ≤ MAX_ONENOTE_ATTACHMENTS ∧
    c.maxAttachmentBytes ≤ MAX_ONENOTE_ATTACHMENT_BYTES ∧
    c.totalMultipartBytes ≤ MAX_ONENOTE_MULTIPART_TOTAL_BYTES ∧
    c.allMimesAllowed = true ∧ c.allFilenamesSafe = true := by
  unfold verifyOneNoteMultipart at hacc
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hacc
  rcases hacc with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨_, _⟩, _⟩, _⟩, _⟩, hmin⟩, hcnt⟩, hmax⟩, htot⟩, hm⟩, hf⟩
  exact ⟨hmin, hcnt, hmax, htot, hm, hf⟩

/-! ## 3. Zenodo Sandbox Bounded Streaming Large Upload Gate -/

structure ZenodoStreamingCheck where
  isSandboxOrigin : Bool
  sandboxOptIn : Bool
  allowWrite : Bool
  explicitWriteApproval : Bool
  noAutoReplay : Bool
  hasDepositWriteScope : Bool
  bucketIdValid : Bool
  filenameSafe : Bool
  chunkCount : Nat
  maxChunkBytes : Nat
  totalBytes : Nat
  deriving DecidableEq, Repr

def verifyZenodoStreaming (c : ZenodoStreamingCheck) : Bool :=
  c.isSandboxOrigin &&
  c.sandboxOptIn &&
  c.allowWrite &&
  c.explicitWriteApproval &&
  c.noAutoReplay &&
  c.hasDepositWriteScope &&
  c.bucketIdValid &&
  c.filenameSafe &&
  1 ≤ c.chunkCount &&
  c.chunkCount ≤ MAX_ZENODO_STREAM_CHUNKS &&
  c.maxChunkBytes ≤ MAX_ZENODO_STREAM_CHUNK_BYTES &&
  1 ≤ c.totalBytes &&
  c.totalBytes ≤ MAX_ZENODO_STREAM_TOTAL_BYTES

theorem zenodo_streaming_forbids_production (c : ZenodoStreamingCheck)
    (hprod : c.isSandboxOrigin = false) :
    verifyZenodoStreaming c = false := by
  simp [verifyZenodoStreaming, hprod]

theorem zenodo_streaming_enforces_budgets (c : ZenodoStreamingCheck)
    (hacc : verifyZenodoStreaming c = true) :
    c.isSandboxOrigin = true ∧ c.sandboxOptIn = true ∧ c.noAutoReplay = true ∧
    1 ≤ c.chunkCount ∧ c.chunkCount ≤ MAX_ZENODO_STREAM_CHUNKS ∧
    c.maxChunkBytes ≤ MAX_ZENODO_STREAM_CHUNK_BYTES ∧
    1 ≤ c.totalBytes ∧ c.totalBytes ≤ MAX_ZENODO_STREAM_TOTAL_BYTES := by
  unfold verifyZenodoStreaming at hacc
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hacc
  rcases hacc with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hsb, hopt⟩, _⟩, _⟩, hnr⟩, _⟩, _⟩, _⟩, hcmin⟩, hcmax⟩, hcm⟩, htmin⟩, htmax⟩
  exact ⟨hsb, hopt, hnr, hcmin, hcmax, hcm, htmin, htmax⟩

#print axioms destructive_delete_requires_explicit_destructive_approval
#print axioms destructive_delete_rejected_without_destructive_flag
#print axioms onenote_multipart_rejects_raw_unextended
#print axioms onenote_multipart_rejects_script_and_html_mime
#print axioms onenote_multipart_enforces_budgets
#print axioms zenodo_streaming_forbids_production
#print axioms zenodo_streaming_enforces_budgets

/-! ## 4. TypeScript Emitter (`src/verified/proved-phase10-ext.ts`) -/

def renderPhase10ExtModule : String :=
  "/**\n" ++
  " * AUTO-GENERATED BY LEAN 4 (`lean --run formal/VerifiedPhase10Extensions.lean`). DO NOT EDIT BY HAND.\n" ++
  " * Original XENO / XENOMORPH Phase 10 verified extensions:\n" ++
  " *   - Destructive DELETE approval gate (`verifyDestructiveDeleteProved`)\n" ++
  " *   - OneNote safe structured multipart attachment builder (`buildSafeOneNoteMultipartProved`)\n" ++
  " *   - Zenodo Sandbox bounded streaming large upload gate (`verifyZenodoStreamingUploadProved`)\n" ++
  " * BSD-3-Clause, Copyright (c) 2026 Park Junhu.\n" ++
  " */\n\n" ++
  "import { escapeHtmlProvedHelper } from \"./proved-helpers.js\";\n" ++
  "import { isSafeUploadFilenameProved } from \"./proved-bounded-ext.js\";\n\n" ++
  "export const MAX_ONENOTE_ATTACHMENTS = 4;\n" ++
  "export const MAX_ONENOTE_ATTACHMENT_BYTES = 16384;\n" ++
  "export const MAX_ONENOTE_MULTIPART_TOTAL_BYTES = 65536;\n" ++
  "export const MAX_ZENODO_STREAM_CHUNKS = 16;\n" ++
  "export const MAX_ZENODO_STREAM_CHUNK_BYTES = 65536;\n" ++
  "export const MAX_ZENODO_STREAM_TOTAL_BYTES = 524288;\n\n" ++
  "export const ALLOWED_ONENOTE_ATTACHMENT_MIMES = [\n" ++
  "  \"text/plain\",\n" ++
  "  \"application/pdf\",\n" ++
  "  \"image/png\",\n" ++
  "  \"image/jpeg\"\n" ++
  "] as const;\n\n" ++
  "export function verifyDestructiveDeleteProved(input: {\n" ++
  "  isDeleteMethod: boolean;\n" ++
  "  allowWrite: boolean;\n" ++
  "  explicitWriteApproval: boolean;\n" ++
  "  allowDestructive: boolean;\n" ++
  "  explicitDestructiveApproval: boolean;\n" ++
  "  noAutoReplay: boolean;\n" ++
  "}): { accept: boolean; reason: string } {\n" ++
  "  if (!input.isDeleteMethod) return { accept: true, reason: \"ok\" };\n" ++
  "  if (!input.allowWrite || !input.explicitWriteApproval) {\n" ++
  "    return { accept: false, reason: \"write_not_approved\" };\n" ++
  "  }\n" ++
  "  if (!input.allowDestructive || !input.explicitDestructiveApproval) {\n" ++
  "    return { accept: false, reason: \"destructive_delete_not_approved\" };\n" ++
  "  }\n" ++
  "  if (!input.noAutoReplay) {\n" ++
  "    return { accept: false, reason: \"auto_replay_forbidden\" };\n" ++
  "  }\n" ++
  "  return { accept: true, reason: \"ok\" };\n" ++
  "}\n\n" ++
  "export interface OneNoteAttachmentInput {\n" ++
  "  filename: string;\n" ++
  "  contentType: string;\n" ++
  "  contentBase64: string;\n" ++
  "}\n\n" ++
  "export function buildSafeOneNoteMultipartProved(input: {\n" ++
  "  title: string;\n" ++
  "  paragraphs: readonly string[];\n" ++
  "  attachments: readonly OneNoteAttachmentInput[];\n" ++
  "  boundaryHex: string;\n" ++
  "}): { contentTypeHeader: string; bodyText: string; totalBytes: number } {\n" ++
  "  if (!/^[0-9a-f]{16,64}$/.test(input.boundaryHex)) {\n" ++
  "    throw new Error(\"OneNote multipart: boundary must be 16..64 lowercase hex chars\");\n" ++
  "  }\n" ++
  "  if (input.title.length < 1 || input.title.length > 256) {\n" ++
  "    throw new Error(\"OneNote multipart: title must be 1..256 chars\");\n" ++
  "  }\n" ++
  "  if (input.paragraphs.length < 1 || input.paragraphs.length > 50) {\n" ++
  "    throw new Error(\"OneNote multipart: paragraphs must be 1..50 entries\");\n" ++
  "  }\n" ++
  "  if (input.attachments.length < 1 || input.attachments.length > MAX_ONENOTE_ATTACHMENTS) {\n" ++
  "    throw new Error(\"OneNote multipart: attachments must be 1..4 entries\");\n" ++
  "  }\n" ++
  "  const allowedSet = new Set<string>(ALLOWED_ONENOTE_ATTACHMENT_MIMES);\n" ++
  "  const boundary = `xeno_mp_${input.boundaryHex}`;\n" ++
  "  const attTags: string[] = [];\n" ++
  "  const attParts: string[] = [];\n" ++
  "  for (let i = 0; i < input.attachments.length; i++) {\n" ++
  "    const att = input.attachments[i]!;\n" ++
  "    if (!isSafeUploadFilenameProved(att.filename)) {\n" ++
  "      throw new Error(`OneNote multipart: unsafe attachment filename '${att.filename}'`);\n" ++
  "    }\n" ++
  "    if (!allowedSet.has(att.contentType)) {\n" ++
  "      throw new Error(`OneNote multipart: disallowed attachment MIME '${att.contentType}'`);\n" ++
  "    }\n" ++
  "    if (!/^[A-Za-z0-9+/=]{1,22000}$/.test(att.contentBase64)) {\n" ++
  "      throw new Error(\"OneNote multipart: invalid or oversized base64 attachment\");\n" ++
  "    }\n" ++
  "    const decodedBytes = Math.floor((att.contentBase64.replace(/=+$/, \"\").length * 3) / 4);\n" ++
  "    if (decodedBytes < 1 || decodedBytes > MAX_ONENOTE_ATTACHMENT_BYTES) {\n" ++
  "      throw new Error(\"OneNote multipart: attachment exceeds 16384 byte budget\");\n" ++
  "    }\n" ++
  "    const partName = `att_${i}`;\n" ++
  "    const safeFname = escapeHtmlProvedHelper(att.filename);\n" ++
  "    if (att.contentType.startsWith(\"image/\")) {\n" ++
  "      attTags.push(`<img src=\"name:${partName}\" alt=\"${safeFname}\" />`);\n" ++
  "    } else {\n" ++
  "      attTags.push(`<object data=\"name:${partName}\" data-attachment=\"${safeFname}\" type=\"${att.contentType}\" />`);\n" ++
  "    }\n" ++
  "    attParts.push(\n" ++
  "      `--${boundary}\\r\\n` +\n" ++
  "      `Content-Disposition: form-data; name=\"${partName}\"; filename=\"${att.filename}\"\\r\\n` +\n" ++
  "      `Content-Type: ${att.contentType}\\r\\n` +\n" ++
  "      `Content-Transfer-Encoding: base64\\r\\n\\r\\n` +\n" ++
  "      `${att.contentBase64}\\r\\n`\n" ++
  "    );\n" ++
  "  }\n" ++
  "  const safeTitle = escapeHtmlProvedHelper(input.title);\n" ++
  "  const safeParas = input.paragraphs.map((p) => `<p>${escapeHtmlProvedHelper(p)}</p>`).join(\"\\n\");\n" ++
  "  const presentation = `<!DOCTYPE html>\\n<html>\\n<head><title>${safeTitle}</title></head>\\n<body>\\n${safeParas}\\n${attTags.join(\"\\n\")}\\n</body>\\n</html>`;\n" ++
  "  const bodyText =\n" ++
  "    `--${boundary}\\r\\n` +\n" ++
  "    `Content-Disposition: form-data; name=\"Presentation\"\\r\\n` +\n" ++
  "    `Content-Type: text/html; charset=utf-8\\r\\n\\r\\n` +\n" ++
  "    `${presentation}\\r\\n` +\n" ++
  "    attParts.join(\"\") +\n" ++
  "    `--${boundary}--\\r\\n`;\n" ++
  "  const totalBytes = new TextEncoder().encode(bodyText).byteLength;\n" ++
  "  if (totalBytes > MAX_ONENOTE_MULTIPART_TOTAL_BYTES) {\n" ++
  "    throw new Error(\"OneNote multipart: total payload exceeds 65536 byte budget\");\n" ++
  "  }\n" ++
  "  return {\n" ++
  "    contentTypeHeader: `multipart/form-data; boundary=${boundary}`,\n" ++
  "    bodyText,\n" ++
  "    totalBytes\n" ++
  "  };\n" ++
  "}\n\n" ++
  "export function verifyZenodoStreamingUploadProved(input: {\n" ++
  "  isSandboxOrigin: boolean;\n" ++
  "  sandboxOptIn: boolean;\n" ++
  "  allowWrite: boolean;\n" ++
  "  explicitWriteApproval: boolean;\n" ++
  "  noAutoReplay: boolean;\n" ++
  "  hasDepositWriteScope: boolean;\n" ++
  "  bucketIdValid: boolean;\n" ++
  "  filenameSafe: boolean;\n" ++
  "  chunkCount: number;\n" ++
  "  maxChunkBytes: number;\n" ++
  "  totalBytes: number;\n" ++
  "}): { accept: boolean; reason: string } {\n" ++
  "  if (!input.isSandboxOrigin) return { accept: false, reason: \"production_upload_forbidden\" };\n" ++
  "  if (!input.sandboxOptIn) return { accept: false, reason: \"sandbox_opt_in_required\" };\n" ++
  "  if (!input.allowWrite || !input.explicitWriteApproval) return { accept: false, reason: \"write_not_approved\" };\n" ++
  "  if (!input.noAutoReplay) return { accept: false, reason: \"auto_replay_forbidden\" };\n" ++
  "  if (!input.hasDepositWriteScope) return { accept: false, reason: \"missing_deposit_write_scope\" };\n" ++
  "  if (!input.bucketIdValid) return { accept: false, reason: \"invalid_bucket_id\" };\n" ++
  "  if (!input.filenameSafe) return { accept: false, reason: \"invalid_upload_filename\" };\n" ++
  "  if (!Number.isSafeInteger(input.chunkCount) || input.chunkCount < 1 || input.chunkCount > MAX_ZENODO_STREAM_CHUNKS) {\n" ++
  "    return { accept: false, reason: \"stream_chunk_count_out_of_bounds\" };\n" ++
  "  }\n" ++
  "  if (!Number.isSafeInteger(input.maxChunkBytes) || input.maxChunkBytes < 1 || input.maxChunkBytes > MAX_ZENODO_STREAM_CHUNK_BYTES) {\n" ++
  "    return { accept: false, reason: \"stream_chunk_size_out_of_bounds\" };\n" ++
  "  }\n" ++
  "  if (!Number.isSafeInteger(input.totalBytes) || input.totalBytes < 1 || input.totalBytes > MAX_ZENODO_STREAM_TOTAL_BYTES) {\n" ++
  "    return { accept: false, reason: \"stream_total_size_out_of_bounds\" };\n" ++
  "  }\n" ++
  "  return { accept: true, reason: \"ok\" };\n" ++
  "}\n"

end Xeno.VerifiedPhase10Extensions

def main (args : List String) : IO Unit := do
  match args with
  | [outPath] => IO.FS.writeFile outPath Xeno.VerifiedPhase10Extensions.renderPhase10ExtModule
  | _ => IO.print Xeno.VerifiedPhase10Extensions.renderPhase10ExtModule
