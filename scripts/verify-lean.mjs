#!/usr/bin/env node
/**
 * Check every formal module and audit every local theorem's dependencies.
 * Repository sources and generated artifacts are never rewritten by this gate.
 * BSD-3-Clause, Copyright (c) 2026 Park Junhu.
 */
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const permittedAxioms = new Set(["propext", "Classical.choice", "Quot.sound"]);
const forbiddenSource = /\b(?:sorry|admit|axiom|sorryAx)\b/;

// Added only to an in-memory audit copy, after the original file compiles.
// foldStage2 selects declarations created in this module, including private
// theorems and anonymous examples. collectAxioms follows their dependencies.
const auditCommand = String.raw`
set_option maxHeartbeats 0 in
open Lean Elab Command in
run_cmd do
  let env := (← getEnv).setExporting false
  let declarations : Array (Name × ConstantInfo) :=
    env.checked.get.constants.foldStage2 (fun entries name info => entries.push (name, info)) #[]
  let allowed : Array Name := #[\`propext, \`Classical.choice, \`Quot.sound]
  let mut checked : Nat := 0
  for (name, info) in declarations do
    match info with
    | .axiomInfo _ => throwError "XENO_REJECT_LOCAL_AXIOM {name}"
    | .thmInfo _ =>
      let dependencies ← Lean.collectAxioms name
      for dependency in dependencies do
        unless allowed.contains dependency do
          throwError "XENO_REJECT_AXIOM_DEPENDENCY {name}: {dependency}"
      checked := checked + 1
    | _ => pure ()
  logInfo m!"XENO_AXIOM_AUDIT_PASS theorems={checked}"
`.replaceAll("\\`", "`");

function lean(args, input) {
  const run = spawnSync("lean", args, {
    cwd: root, input, encoding: "utf8", timeout: 180_000,
    maxBuffer: 16 * 1024 * 1024,
    stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"]
  });
  const output = (run.stdout ?? "") + (run.stderr ?? "");
  return { ok: run.status === 0 && run.error === undefined, output, status: run.status };
}

function requireSuccess(run, label) {
  if (!run.ok) throw new Error(`${label} failed (exit ${run.status ?? "unavailable"}).\n${run.output}`);
}

function scanSource(source, label) {
  // Intentionally conservative: a new comment mentioning a forbidden token
  // needs review too. The kernel dependency audit is independent of this scan.
  if (forbiddenSource.test(source)) throw new Error(`${label}: unfinished proof or custom declaration token`);
}

function checkPrintedAxioms(output, label) {
  for (const match of output.matchAll(/depends on axioms:\s*\[([^\]]*)\]/g)) {
    for (const name of match[1].split(",").map(value => value.trim()).filter(Boolean)) {
      if (!permittedAxioms.has(name)) throw new Error(`${label}: unexpected printed dependency ${name}`);
    }
  }
}

function auditSource(source, label) {
  const run = lean(["-DwarningAsError=true", "--stdin"], "import Lean\n" + source + "\n" + auditCommand);
  requireSuccess(run, label + " dependency audit");
  checkPrintedAxioms(run.output, label);
  const receipts = [...run.output.matchAll(/^XENO_AXIOM_AUDIT_PASS theorems=(\d+)\s*$/gm)];
  if (receipts.length !== 1) throw new Error(`${label}: missing or ambiguous audit receipt`);
  return Number(receipts[0][1]);
}

function modules(directory) {
  const result = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isSymbolicLink()) throw new Error("Symlinks are not accepted in formal/");
    if (entry.isDirectory()) result.push(...modules(path));
    else if (entry.isFile() && entry.name.endsWith(".lean")) result.push(path);
  }
  return result.sort();
}

function requirePinnedToolchain() {
  const pin = readFileSync(join(root, "lean-toolchain"), "utf8").trim();
  const expected = /^leanprover\/lean4:v([0-9]+\.[0-9]+\.[0-9]+)$/.exec(pin)?.[1];
  if (!expected) throw new Error("Unrecognized Lean toolchain pin");
  const run = lean(["--version"]);
  requireSuccess(run, "Lean version query");
  if (!run.output.includes(`version ${expected},`)) throw new Error("Lean executable does not match lean-toolchain");
  console.log(run.output.trim());
}

function expectFailure(run, marker, label) {
  if (run.ok || !run.output.includes(marker)) throw new Error(`Negative gate test did not reject ${label} at the intended boundary.\n${run.output}`);
}

function selfTest() {
  const positive = "theorem xenoGatePositive : (1 : Nat) + 1 = 2 := by rfl\n";
  if (auditSource(positive, "positive fixture") < 1) throw new Error("Positive theorem was not audited");
  for (const source of ["theorem incomplete : False := by sorry", "axiom unproved : False"]) {
    let rejected = false;
    try { scanSource(source, "negative fixture"); } catch { rejected = true; }
    if (!rejected) throw new Error("Source scan did not reject an unfinished proof");
  }
  // These deliberately bypass the text scan to test the elaborated environment.
  expectFailure(lean(["-DwarningAsError=true", "--stdin"],
    "import Lean\naxiom xenoUnapproved : False\n" + auditCommand),
    "XENO_REJECT_LOCAL_AXIOM", "a local custom declaration");
  expectFailure(lean(["-DwarningAsError=true", "--stdin"],
    "import Lean\ntheorem xenoCompilerTrust : (1 : Nat) + 1 = 2 := by native_decide\n" + auditCommand),
    "XENO_REJECT_AXIOM_DEPENDENCY", "a compiler-trusting proof");
  let printedRejected = false;
  try { checkPrintedAxioms("'fixture' depends on axioms: [propext, Unexpected.fixture]", "fixture"); }
  catch { printedRejected = true; }
  if (!printedRejected) throw new Error("Printed dependency allowlist did not reject an unexpected name");
  console.log("Lean gate self-test passed: positive proof, unfinished proof, custom declaration, compiler trust, printed dependency.");
}

function main() {
  requirePinnedToolchain();
  if (process.argv.includes("--self-test")) { selfTest(); return; }
  if (process.argv.length > 2) throw new Error("Only --self-test is accepted");
  const files = modules(join(root, "formal"));
  if (files.length === 0) throw new Error("No Lean source modules found");
  let theoremCount = 0;
  for (const path of files) {
    const label = relative(root, path);
    const source = readFileSync(path, "utf8");
    scanSource(source, label);
    const compiled = lean(["-DwarningAsError=true", path]);
    requireSuccess(compiled, label);
    checkPrintedAxioms(compiled.output, label);
    const count = auditSource(source, label);
    theoremCount += count;
    console.log(`OK ${label}: original compiled; ${count} local theorem declarations audited.`);
  }
  console.log(`All ${files.length} Lean modules compiled; ${theoremCount} local theorem declarations passed the dependency allowlist.`);
  console.log("Allowed foundations: propext, Classical.choice, Quot.sound. This does not prove handwritten TypeScript, external APIs, or the Lean toolchain itself.");
}

try { main(); }
catch (error) { console.error(error instanceof Error ? error.message : "Lean verification failed"); process.exitCode = 1; }
