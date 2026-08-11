import assert from "node:assert/strict";
import test from "node:test";
import { formatGithub, formatSarif } from "../src/report.js";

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

test("GitHub annotations escape workflow-command injection characters", () => {
  const output = formatGithub({
    findings: [{
      ruleId: "AP001",
      title: "Unsafe, title: value",
      message: "Message with 100% coverage\nand a newline",
      evidence: "::error injected",
      severity: "high",
      capability: "prompt.control",
      file: "docs/unsafe,name.md",
      line: 2,
      column: 4,
    }],
  });
  assert.equal(output.trimEnd().split("\n").length, 1);
  assert.match(output, /file=docs\/unsafe%2Cname\.md/);
  assert.match(output, /100%25 coverage%0Aand a newline/);
  assert.match(output, /title=AgentPermit AP001%3A Unsafe%2C title%3A value/);
  assert.doesNotMatch(output, /\n::error injected/);
});
