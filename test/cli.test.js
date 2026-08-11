import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cli = path.join(root, "bin", "agent-permit.js");

function run(args) {
  return spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: "utf8" });
}

test("CLI prints its version", () => {
  const result = run(["--version"]);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), "0.4.0");
});

test("CLI publishes the complete rule catalog", () => {
  const result = run(["rules", "--format", "json"]);
  assert.equal(result.status, 0, result.stderr);
  const rules = JSON.parse(result.stdout);
  assert.equal(rules.length, 21);
  assert.deepEqual(rules.map((rule) => rule.id),
    Array.from({ length: 21 }, (_, index) => `AP${String(index + 1).padStart(3, "0")}`));
});

test("CLI scans a safe skill", () => {
  const result = run(["scan", "testdata/fixtures/safe-skill", "--format", "json", "--fail-on", "high"]);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.summary.findings, 0);
});

test("CLI fails on a dangerous skill at high severity", () => {
  const result = run(["scan", "testdata/fixtures/dangerous-skill", "--fail-on", "high"]);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /Remote content piped to a shell/);
});

test("CLI emits GitHub workflow annotations", () => {
  const result = run(["scan", "testdata/fixtures/dangerous-skill", "--format", "github", "--fail-on", "high"]);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /^::error file=/m);
  assert.doesNotMatch(result.stdout, /\n::error injected/);
});

test("CLI rejects unknown options with operational exit code", () => {
  const result = run(["scan", ".", "--wat"]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /--wat/);
});

test("CLI distills source-attributed project standards", () => {
  const result = run(["distill", "testdata/fixtures/project-standards", "--format", "json"]);
  assert.equal(result.status, 0, result.stderr);
  const brief = JSON.parse(result.stdout);
  assert.ok(brief.summary.clauses >= 3);
  assert.equal(brief.summary.quarantined, 1);
});

test("CLI audits the repository against the versioned standards profile", () => {
  const result = run(["standards", ".", "--format", "json"]);
  assert.equal(result.status, 0, result.stderr);
  const audit = JSON.parse(result.stdout);
  assert.equal(audit.profile.id, "oss-agent-v1");
  assert.equal(audit.summary.errors, 0);
});

test("CLI lock and check gate newly added capabilities", async () => {
  const temporary = await fs.mkdtemp(path.join(os.tmpdir(), "agent-permit-test-"));
  try {
    await fs.copyFile(
      path.join(root, "testdata", "fixtures", "safe-skill", "SKILL.md"),
      path.join(temporary, "SKILL.md"),
    );
    const locked = run(["lock", temporary]);
    assert.equal(locked.status, 0, locked.stderr);
    const clean = run(["check", temporary]);
    assert.equal(clean.status, 0, clean.stderr);

    await fs.writeFile(
      path.join(temporary, "helper.js"),
      'import { execSync } from "node:child_process";\nexecSync("tool --version");\n',
      "utf8",
    );
    const drift = run(["check", temporary]);
    assert.equal(drift.status, 1, drift.stderr);
    assert.match(drift.stdout, /shell\.execute/);
  } finally {
    await fs.rm(temporary, { recursive: true, force: true });
  }
});
