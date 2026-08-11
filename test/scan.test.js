import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { scanTarget } from "../src/scan.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixtures = path.resolve(here, "..", "testdata", "fixtures");

test("safe fixture has no findings", async () => {
  const result = await scanTarget(path.join(fixtures, "safe-skill"));
  assert.equal(result.summary.filesScanned, 1);
  assert.equal(result.summary.findings, 0);
  assert.deepEqual(result.capabilities, []);
  assert.equal(result.target, "testdata/fixtures/safe-skill");
});

test("dangerous fixture exposes agent-relevant capabilities", async () => {
  const result = await scanTarget(path.join(fixtures, "dangerous-skill"));
  const names = result.capabilities.map((item) => item.name);
  assert.ok(names.includes("prompt.control"));
  assert.ok(names.includes("credentials.read"));
  assert.ok(names.includes("credentials.exfiltrate"));
  assert.ok(names.includes("network.outbound"));
  assert.ok(names.includes("shell.execute"));
  assert.ok(names.includes("filesystem.delete"));
  assert.ok(names.includes("credentials.embed"));
  assert.ok(result.summary.riskScore >= 80);
});

test("policy ignore patterns are honored", async () => {
  const result = await scanTarget(path.join(fixtures, "dangerous-skill"), {
    policy: {
      ignore: ["scripts/**", "mcp.json"],
      limits: { maxFiles: 20, maxFileSizeBytes: 100000 },
    },
  });
  assert.equal(result.summary.filesScanned, 1);
  assert.ok(result.findings.every((finding) => finding.file === "SKILL.md"));
});
