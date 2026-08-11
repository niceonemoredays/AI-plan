import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { auditStandards, renderStandards, STANDARD_PROFILE } from "../src/standards.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "testdata", "fixtures", "safe-skill");

test("standards profile is versioned and every check has a unique identifier", async () => {
  const audit = await auditStandards(root);
  assert.equal(STANDARD_PROFILE.id, "oss-agent-v1");
  assert.equal(audit.checks.length, 14);
  assert.equal(new Set(audit.checks.map((check) => check.id)).size, audit.checks.length);
});

test("standards audit reports observable gaps without claiming certification", async () => {
  const audit = await auditStandards(root);
  assert.ok(audit.summary.errors > 0);
  assert.ok(audit.checks.some((check) => check.id === "APS003" && check.status === "error"));
  assert.match(audit.limitations.join(" "), /not a security certification/i);
  assert.match(renderStandards(audit, "pretty"), /FAIL APS003/);
});
