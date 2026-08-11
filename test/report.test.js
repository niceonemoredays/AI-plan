import assert from "node:assert/strict";
import test from "node:test";
import { formatSarif } from "../src/report.js";

test("SARIF output contains stable fingerprints and locations", () => {
  const sarif = formatSarif({
    generator: { version: "0.1.0" },
    findings: [{
      ruleId: "AP001",
      title: "Instruction hierarchy override",
      message: "Override detected",
      remediation: "Remove it",
      severity: "high",
      capability: "prompt.control",
      file: "SKILL.md",
      line: 2,
      column: 4,
      fingerprint: "stable",
    }],
  });
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results[0].level, "error");
  assert.equal(sarif.runs[0].results[0].partialFingerprints.agentPermitFingerprint, "stable");
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 2);
});
