import assert from "node:assert/strict";
import test from "node:test";
import { compareLockToResult, createLock, validateLock } from "../src/lock.js";
import { sha256 } from "../src/util.js";

function result(capability = "filesystem.write", resource = "project/output.txt") {
  return {
    artifacts: [{ path: "SKILL.md", sha256: sha256(capability), size: 1 }],
    capabilities: [{ name: capability, severity: "medium", findings: 1, resources: [resource], files: ["SKILL.md"] }],
    findings: [{
      fingerprint: sha256(capability),
      ruleId: capability === "network.outbound" ? "AP007" : "AP010",
      severity: "medium",
      capability,
      file: "SKILL.md",
      line: 1,
      resource,
    }],
  };
}

test("lock comparison is clean for the same result", () => {
  const current = result();
  const drift = compareLockToResult(createLock(current), current);
  assert.equal(drift.hasCapabilityDrift, false);
  assert.deepEqual(drift.newFindings, []);
  assert.deepEqual(drift.changedFiles, []);
});

test("lock comparison reports added capabilities", () => {
  const baseline = createLock(result());
  const current = result("network.outbound", "api.example.test");
  const drift = compareLockToResult(baseline, current);
  assert.equal(drift.hasCapabilityDrift, true);
  assert.deepEqual(drift.addedCapabilities, ["network.outbound"]);
  assert.equal(drift.newFindings.length, 1);
});

test("lock validation rejects malformed digests and traversal paths", () => {
  const lock = createLock(result());
  assert.throws(() => validateLock({ ...lock, artifacts: [{ ...lock.artifacts[0], sha256: "short" }] }), /SHA-256/);
  assert.throws(() => validateLock({ ...lock, artifacts: [{ ...lock.artifacts[0], path: "../outside" }] }), /repository-relative/);
});

test("lock validation rejects unknown and duplicate fields", () => {
  const lock = createLock(result());
  assert.throws(() => validateLock({ ...lock, unexpected: true }), /unknown field unexpected/);
  assert.throws(() => validateLock({ ...lock, capabilities: [lock.capabilities[0], lock.capabilities[0]] }), /duplicate name/);
});

test("repeated fingerprints are counted instead of collapsed", () => {
  const current = result();
  const baseline = createLock(current);
  const repeated = { ...current.findings[0], line: 2 };
  const drift = compareLockToResult(baseline, { ...current, findings: [...current.findings, repeated] });
  assert.equal(drift.newFindings.length, 1);
  assert.doesNotThrow(() => validateLock(createLock({ ...current, findings: [...current.findings, repeated] })));
});

test("lock integrity detects direct approval-data edits", () => {
  const lock = createLock(result());
  const edited = structuredClone(lock);
  edited.artifacts[0].size += 1;
  assert.throws(() => validateLock(edited), /integrity mismatch/);
});
