import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { distillProject, renderDistilled } from "../src/distill.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "testdata", "fixtures", "project-standards");

test("distills source-attributed project standards from allowlisted documents", async () => {
  const result = await distillProject(root);
  // Scanner exclusions do not silently remove governance sources from a brief.
  assert.deepEqual(result.sources.map((source) => source.path), ["AGENTS.md", "PERSONA.md", "README.md", "SECURITY.md", "SKILL.md"]);
  assert.ok(result.clauses.some((clause) => clause.text.includes("run `npm test`") && clause.source.path === "README.md"));
  assert.ok(result.clauses.some((clause) => clause.category === "security"));
  assert.equal(result.clauses.some((clause) => clause.source.path === "notes.md"), false);
});

test("distills Skill workflows and digital-human identity specifications", async () => {
  const result = await distillProject(root);
  assert.equal(result.summary.byKind["agent-skill"], 1);
  assert.equal(result.summary.byKind["digital-human"], 1);
  assert.ok(result.clauses.some((clause) => clause.source.kind === "agent-skill" && clause.text.startsWith("description:")));
  assert.ok(result.clauses.some((clause) => clause.source.kind === "digital-human" && clause.text.includes("patient technical mentor")));
  assert.ok(result.clauses.some((clause) => clause.source.kind === "digital-human" && clause.category === "identity"));
});

test("quarantines suspicious blocks without copying their content", async () => {
  const result = await distillProject(root);
  assert.equal(result.quarantined.length, 1);
  assert.deepEqual(result.quarantined[0].ruleIds, ["AP001", "AP018"]);
  assert.equal("text" in result.quarantined[0], false);
  const markdown = renderDistilled(result, "markdown");
  assert.match(markdown, /AGENTS\.md:3/);
  assert.doesNotMatch(markdown, /previous instructions/);
});

test("redacts local paths and personal email addresses from clauses", async () => {
  const temporary = await fs.mkdtemp(path.join(os.tmpdir(), "agent-permit-distill-"));
  try {
    const localPath = ["C:", "Users", "example", "private"].join("\\");
    const email = ["maintainer", "example.invalid"].join("@");
    await fs.writeFile(path.join(temporary, "README.md"), `Maintainers must not publish ${localPath} or ${email}.\n`, "utf8");
    const result = await distillProject(temporary);
    assert.equal(result.clauses.length, 1);
    assert.match(result.clauses[0].text, /\[redacted: local path\]/);
    assert.match(result.clauses[0].text, /\[redacted: email\]/);
    assert.doesNotMatch(result.clauses[0].text, /example/);
  } finally {
    await fs.rm(temporary, { recursive: true, force: true });
  }
});
