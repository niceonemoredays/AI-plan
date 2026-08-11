import assert from "node:assert/strict";
import test from "node:test";
import { compareLockToResult, createLock } from "../src/lock.js";

function result(capability = "filesystem.write", resource = "project/output.txt") {
  return {
    artifacts: [{ path: "SKILL.md", sha256: capability, size: 1 }],
    capabilities: [{ name: capability, severity: "medium", findings: 1, resources: [resource], files: ["SKILL.md"] }],
    findings: [{
      fingerprint: capability,
      ruleId: "TEST",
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
