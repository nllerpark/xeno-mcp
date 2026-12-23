import { expect, it } from "vitest";
import { compileOpenApiToIR } from "../src/compiler/compile.js";
import type { CompilerPolicy } from "../src/compiler/ir.js";
import { CompiledApiServiceAdapter } from "../src/compiler/runtime-adapter.js";
import { preparePortableApiConfiguration, readConfiguration } from "../src/server/connection-config.js";
import { archive } from "./fixtures/integrations/effect-contract.js";

it("round-trips reviewed effects and prevents standalone dispatch", () => {
  const ir = compileOpenApiToIR(archive.specInput, archive.policy);
  expect(() => new CompiledApiServiceAdapter(ir)).toThrow(/unified/);
  const { configuration } = preparePortableApiConfiguration(ir);
  const parsed = readConfiguration(configuration);
  if (parsed.kind !== "api") throw new Error();
  expect(parsed.ir.operations.map(o => o.batchEffect)).toEqual(ir.operations.map(o => o.batchEffect));
  expect(parsed.ir.operations.find(o => o.method === "PUT")?.batchEffect).toBeUndefined();
});

it("requires explicit exact owner policy and unambiguous synchronous evidence", () => {
  const [create, , remove, custom] = archive.policy.operations;
  const compile = (operation: object, spec: object = archive.specInput) => compileOpenApiToIR(spec, {
    ...archive.policy, operations: [operation] as CompilerPolicy["operations"]
  });
  for (const override of [
    { replay: "idempotent" }, { kind: "unknown" }, { method: "GET" }, { success: 200 }, { success: 202 },
    { kind: "delete" }, { kind: "custom" }, { transferField: "missing" }, { targetParam: "id" }
  ]) expect(() => compile({ ...create, batchEffect: { ...create!.batchEffect, ...override } })).toThrow();
  for (const op of [remove, custom]) expect(() => compile({ ...op, explicitDestructiveApproval: false })).toThrow();
  expect(() => compile({ ...create, explicitWriteApproval: false })).toThrow();
  expect(() => compile({ ...create, effect: "other" })).toThrow();
  const spec = structuredClone(archive.specInput);
  Object.assign(spec.paths["/records"].post.responses, { "200": { description: "ambiguous" } });
  expect(() => compile(create!, spec)).toThrow();
  const missing = structuredClone(archive.specInput);
  missing.paths["/records"].post.responses["201"].content["application/json"].schema.required = [];
  expect(() => compile(create!, missing)).toThrow();
  const override = structuredClone(archive.specInput);
  Object.assign(override.paths["/records"].post.requestBody.content["application/json"].schema.properties,
    { _method: { type: "string" } });
  expect(() => compile(create!, override)).toThrow(/batch effect/);
  const vendor = structuredClone(archive.specInput);
  Object.assign(vendor.paths["/records"].post, { "x-batch-effect": create!.batchEffect });
  expect(compile({ ...create, batchEffect: undefined }, vendor).operations[0]!.batchEffect).toBeUndefined();
});

it.each(["/records/archive", "/records/{alias}", "/Records/%61rchive"])(
  "rejects shadowing by an unselected route %s", path => {
    const spec = structuredClone(archive.specInput);
    Object.assign(spec.paths, { [path]: { patch: { operationId: "Other" } } });
    expect(() => compileOpenApiToIR(spec, archive.policy)).toThrow(/batch effect/);
  });
