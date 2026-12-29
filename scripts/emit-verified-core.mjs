#!/usr/bin/env node
/**
 * Mechanically emit (or verify zero-drift of) Lean 4 generated TypeScript cores:
 *   1. `src/verified/proved-core.ts` from `formal/VerifiedSyntax.lean` (Phase 5 proved-syntax core)
 *   2. `src/verified/proved-sql.ts` from `formal/VerifiedRelationalSql.lean` (Phase 6 typed SQL catalog)
 *   3. `src/verified/proved-phase6.ts` from `formal/VerifiedPhase6Core.lean` (Phase 6 store/HTTP/OpenAPI/installer core)
 *   4. `src/verified/proved-sql-complete.ts` from `formal/VerifiedSqlComplete.lean` (Phase 7 complete SQL catalog + row decoders)
 *   5. `src/verified/proved-impl.ts` from `formal/VerifiedImplRefinement.lean` (Phase 7 executable impl refinement)
 *   6. `src/verified/proved-helpers.ts` from `formal/VerifiedHelperSemantics.lean` (Phase 8 proved emitted-helper semantics)
 *   7. `src/verified/proved-phase9-codecs.ts` from `formal/VerifiedPhase9Codecs.lean` (Phase 9 DDL/JSON/OAuth1/HTML/Swagger/CLI codecs)
 *   8. `src/verified/proved-bounded-ext.ts` from `formal/VerifiedBoundedExtensions.lean` (Phase 9 bounded OneNote HTML & Zenodo bucket extensions)
 *   9. `src/verified/proved-phase10-runtime.ts` from `formal/VerifiedPhase10Runtime.lean` (Phase 10 URL/form/Swagger2/CLI/IP/rollback guards)
 *  10. `src/verified/proved-phase10-ext.ts` from `formal/VerifiedPhase10Extensions.lean` (Phase 10 DELETE, OneNote multipart & Zenodo streaming)
 *  11. `src/verified/proved-staged-streaming.ts` from `formal/VerifiedStagedStreaming.lean` (Phase 11 staged streaming sessions & SQL catalog)
 *  12. `src/verified/proved-phase11-host.ts` from `formal/VerifiedPhase11HostContracts.lean` (Phase 11 DNS-to-connect & rollback witness contracts)
 *  13. `src/verified/proved-phase12-audit.ts` from `formal/VerifiedPhase12ReleaseAudit.lean` (Phase 12 release audit cleanup SQL, finalize integrity & form guards)
 *  14. `src/verified/proved-zero-cli-install.ts` from `formal/VerifiedZeroCliInstall.lean` (Phase 13 zero-CLI install plan, one-use handoff & same-origin form headers)
 *  15. `src/verified/proved-control-plane.ts` from `formal/VerifiedMultiServiceControlPlane.lean` (Phase 14 multi-service control plane guards, SQL catalog & DDL)
 *  16. `src/verified/proved-phase16-access.ts` from `formal/VerifiedPhase16AccessAndMobile.lean` (Phase 16 Cloudflare Access JWT/path policy & iPhone HTTPS installer guards)
 *  17. `src/verified/proved-phase17-passkey.ts` from `formal/VerifiedPhase17NoAccessAndPasskey.lean` (Phase 17 default Access-free mobile policy & optional WebAuthn passkey SQL/guards)
 *  18. `src/verified/proved-phase18-oauth-pinning.ts` from `formal/VerifiedPhase18OAuthAndPinning.lean` (Phase 18 current Cloudflare OAuth scope/callback & server-side target pinning guards)
 *  19. `src/verified/proved-phase20-independent.ts` from `formal/VerifiedPhase20IndependentOwner.lean` (Phase 20 provider-independent ownership, empty dashboard, recovery SQL & portable discovery pinning)
 *  20. `src/verified/proved-phase21-admin-auth.ts` from `formal/VerifiedPhase21AdminAuthAndReset.lean` (Phase 21 two-factor Cloudflare OAuth + passkey login, step-up, last-key protection & infra reset isolation)
 *  21. `src/verified/proved-graph-device.ts` from `formal/VerifiedGraphDevice.lean` (Graph device grant guards, pending SQL and DDL)
 *  22. `src/verified/proved-graph-access-token.ts` from `formal/VerifiedGraphAccessToken.lean` (Graph manual access token guards)
 *  23. `src/verified/generated-core.ts` from `formal/VerifiedCore.lean` (Phase 4 preserved artifact)
 *
 * Usage:
 *   node scripts/emit-verified-core.mjs          # regenerate all artifacts from Lean 4
 *   node scripts/emit-verified-core.mjs --check  # fail closed if any artifact drifts from Lean output
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const targets = [
  {
    label: "Phase 5 proved-syntax production core",
    leanFile: join(rootDir, "formal", "VerifiedSyntax.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-core.ts")
  },
  {
    label: "Phase 6 typed parameterized SQL catalog",
    leanFile: join(rootDir, "formal", "VerifiedRelationalSql.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-sql.ts")
  },
  {
    label: "Phase 6 store/HTTP/OpenAPI/installer core",
    leanFile: join(rootDir, "formal", "VerifiedPhase6Core.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase6.ts")
  },
  {
    label: "Phase 7 complete SQL catalog and fail-closed row decoders",
    leanFile: join(rootDir, "formal", "VerifiedSqlComplete.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-sql-complete.ts")
  },
  {
    label: "Phase 7 executable implementation refinement module",
    leanFile: join(rootDir, "formal", "VerifiedImplRefinement.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-impl.ts")
  },
  {
    label: "Phase 8 proved emitted-helper semantics module",
    leanFile: join(rootDir, "formal", "VerifiedHelperSemantics.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-helpers.ts")
  },
  {
    label: "Phase 9 DDL/JSON/OAuth1/HTML/Swagger/CLI codecs module",
    leanFile: join(rootDir, "formal", "VerifiedPhase9Codecs.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase9-codecs.ts")
  },
  {
    label: "Phase 9 bounded OneNote HTML & Zenodo bucket extensions module",
    leanFile: join(rootDir, "formal", "VerifiedBoundedExtensions.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-bounded-ext.ts")
  },
  {
    label: "Phase 10 URL/form/Swagger2/CLI/IP/rollback runtime guards",
    leanFile: join(rootDir, "formal", "VerifiedPhase10Runtime.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase10-runtime.ts")
  },
  {
    label: "Phase 10 DELETE, OneNote multipart & Zenodo streaming extensions",
    leanFile: join(rootDir, "formal", "VerifiedPhase10Extensions.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase10-ext.ts")
  },
  {
    label: "Phase 11 staged streaming upload sessions & SQL catalog",
    leanFile: join(rootDir, "formal", "VerifiedStagedStreaming.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-staged-streaming.ts")
  },
  {
    label: "Phase 11 DNS-to-connect & rollback witness host contracts",
    leanFile: join(rootDir, "formal", "VerifiedPhase11HostContracts.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase11-host.ts")
  },
  {
    label: "Phase 12 release audit cleanup SQL, finalize integrity & form guards",
    leanFile: join(rootDir, "formal", "VerifiedPhase12ReleaseAudit.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase12-audit.ts")
  },
  {
    label: "Phase 13 zero-CLI install plan, one-use handoff & same-origin form headers",
    leanFile: join(rootDir, "formal", "VerifiedZeroCliInstall.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-zero-cli-install.ts")
  },
  {
    label: "Phase 14 multi-service control plane guards, SQL catalog & DDL",
    leanFile: join(rootDir, "formal", "VerifiedMultiServiceControlPlane.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-control-plane.ts")
  },
  {
    label: "Connection v1 operation identity, compatibility & credential release guards",
    leanFile: join(rootDir, "formal", "VerifiedConnectionPortability.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-connection-portability.ts")
  },
  {
    label: "Phase 16 Cloudflare Access JWT/path policy & iPhone HTTPS installer guards",
    leanFile: join(rootDir, "formal", "VerifiedPhase16AccessAndMobile.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase16-access.ts")
  },
  {
    label: "Phase 17 default Access-free mobile policy & optional WebAuthn passkey SQL/guards",
    leanFile: join(rootDir, "formal", "VerifiedPhase17NoAccessAndPasskey.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase17-passkey.ts")
  },
  {
    label: "Phase 18 current Cloudflare OAuth scope/callback & server-side target pinning guards",
    leanFile: join(rootDir, "formal", "VerifiedPhase18OAuthAndPinning.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase18-oauth-pinning.ts")
  },
  {
    label: "Phase 20 provider-independent ownership, empty dashboard, recovery SQL & portable discovery pinning",
    leanFile: join(rootDir, "formal", "VerifiedPhase20IndependentOwner.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase20-independent.ts")
  },
  {
    label: "Phase 21 two-factor Cloudflare OAuth + passkey login, step-up, last-key protection & infra reset isolation",
    leanFile: join(rootDir, "formal", "VerifiedPhase21AdminAuthAndReset.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-phase21-admin-auth.ts")
  },
  {
    label: "Microsoft Graph device grant guards, pending SQL catalog, DDL and row decoders",
    leanFile: join(rootDir, "formal", "VerifiedGraphDevice.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-graph-device.ts")
  },
  {
    label: "Microsoft Graph manual access token admission, read and replacement guards",
    leanFile: join(rootDir, "formal", "VerifiedGraphAccessToken.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-graph-access-token.ts")
  },
  {
    label: "Bounded batch authority, limits and durable receipt SQL",
    leanFile: join(rootDir, "formal", "VerifiedBatch.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-batch.ts")
  },
  {
    label: "Reviewed existing reference write guard",
    leanFile: join(rootDir, "formal", "ServiceEnsemble.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-reference.ts")
  },
  {
    label: "Connection icon presentation model, SQL catalog and decoders",
    leanFile: join(rootDir, "formal", "VerifiedConnectionIcons.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-connection-icons.ts")
  },
  {
    label: "Zotero provider settings revision, OAuth binding and SQL",
    leanFile: join(rootDir, "formal", "VerifiedProviderSettings.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-provider-settings.ts")
  },
  {
    label: "Canonical domain pinning and migration admission",
    leanFile: join(rootDir, "formal", "VerifiedDomains.lean"),
    targetFile: join(rootDir, "src", "verified", "proved-domains.ts")
  },
  {
    label: "Phase 4 preserved core artifact",
    leanFile: join(rootDir, "formal", "VerifiedCore.lean"),
    targetFile: join(rootDir, "src", "verified", "generated-core.ts")
  }
];
const checkOnly = process.argv.includes("--check");

if (checkOnly) {
  const scratchDir = mkdtempSync(join(tmpdir(), "xeno-verified-core-"));
  try {
    for (let i = 0; i < targets.length; i++) {
      const t = targets[i];
      const candidate = join(scratchDir, `out-${i}.ts`);
      execFileSync("lean", ["--run", t.leanFile, candidate], {
        cwd: rootDir,
        stdio: ["ignore", "pipe", "inherit"],
        encoding: "utf8"
      });
      const expected = readFileSync(candidate, "utf8");
      const actual = readFileSync(t.targetFile, "utf8");
      if (expected !== actual) {
        console.error(
          `DRIFT DETECTED (${t.label}): ${t.targetFile} does not match Lean 4 output from ${t.leanFile}. Run 'npm run emit:verified'.`
        );
        process.exit(1);
      }
      console.log(`OK (${t.label}): ${t.targetFile} matches Lean 4 output byte-for-byte.`);
    }
  } finally {
    rmSync(scratchDir, { recursive: true, force: true });
  }
} else {
  for (const t of targets) {
    execFileSync("lean", ["--run", t.leanFile, t.targetFile], {
      cwd: rootDir,
      stdio: ["ignore", "pipe", "inherit"],
      encoding: "utf8"
    });
    console.log(`Emitted ${t.targetFile} from ${t.leanFile} (${t.label}).`);
  }
}
