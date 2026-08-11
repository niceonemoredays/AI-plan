import assert from "node:assert/strict";
import test from "node:test";
import { DEFAULT_POLICY } from "../src/constants.js";
import { evaluatePolicy, isFindingExcepted } from "../src/policy.js";

function finding(overrides = {}) {
  return {
    fingerprint: "abc",
    ruleId: "AP007",
    severity: "medium",
    capability: "network.outbound",
    file: "SKILL.md",
    line: 4,
    resource: "outside.example",
    ...overrides,
  };
}

test("domain allowlist rejects unexpected endpoints", () => {
  const policy = { ...DEFAULT_POLICY, allowDomains: ["api.example.com", "*.trusted.test"] };
  const violations = evaluatePolicy({ findings: [finding()] }, policy);
  assert.equal(violations[0].type, "domain-not-allowed");
});

test("documented exceptions suppress matching policy findings", () => {
  const exceptions = [{ ruleId: "AP007", file: "SKILL.md", reason: "Required public endpoint" }];
  assert.equal(isFindingExcepted(finding(), exceptions), true);
  const policy = { ...DEFAULT_POLICY, allowDomains: ["api.example.com"], exceptions };
  assert.deepEqual(evaluatePolicy({ findings: [finding()] }, policy), []);
});

test("exceptions require a reason", () => {
  assert.equal(isFindingExcepted(finding(), [{ ruleId: "AP007" }]), false);
});
