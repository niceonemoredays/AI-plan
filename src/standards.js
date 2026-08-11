import { promises as fs } from "node:fs";
import path from "node:path";
import { VERSION } from "./constants.js";
import { discoverFiles } from "./discover.js";
import { displayPath } from "./util.js";

export const STANDARD_PROFILE = Object.freeze({
  id: "oss-agent-v1",
  version: 1,
  title: "Open-source agent project baseline",
  scope: "Repository-visible maintenance and security controls for open-source AI agent tooling.",
});

async function exists(root, relativePath) {
  try {
    const stat = await fs.stat(path.join(root, relativePath));
    return stat.isFile();
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

function result(id, title, category, level, passed, evidence, remediation) {
  return {
    id,
    title,
    category,
    level,
    status: passed ? "pass" : level,
    evidence,
    remediation: passed ? undefined : remediation,
  };
}

export async function auditStandards(target = ".") {
  const discovery = await discoverFiles(path.resolve(target), { useIgnoreFile: false });
  const files = new Map(discovery.files.map((file) => [file.path.toLowerCase(), file]));
  const paths = [...files.keys()];
  const findPaths = (pattern) => paths.filter((filePath) => pattern.test(filePath)).sort();
  const hasPath = (filePath) => files.has(filePath.toLowerCase());
  const workflows = [...files.values()].filter((file) => /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(file.path));
  const workflowPaths = workflows.map((file) => file.path).sort();
  const hasAutomatedTestCommand = workflows.some((file) =>
    /\b(?:npm\s+(?:test|run\s+(?:check|test|lint))|pnpm\s+(?:test|run)|yarn\s+(?:test|run)|pytest|go\s+test|cargo\s+test|mvn\s+test|gradlew?\s+test)\b/i.test(file.content),
  );
  const explicitWorkflowPermissions = workflows.length > 0 && workflows.every((file) =>
    /^permissions\s*:/m.test(file.content) && !/^permissions\s*:\s*write-all\s*$/mi.test(file.content),
  );
  const hasTests = findPaths(/^(?:test|tests)\//).length > 0 || paths.some((filePath) => /\.(?:test|spec)\.[^.]+$/i.test(filePath));
  const hasLicense = hasPath("license") || hasPath("license.md") || hasPath("copying") || hasPath("copying.md");
  const hasLock = await exists(discovery.root, ".agent-permit.lock.json");

  const checks = [
    result("APS001", "Project purpose is documented", "governance", "error", hasPath("readme.md"), hasPath("readme.md") ? ["README.md"] : [], "Add a root README that states the problem, scope, usage, and limitations."),
    result("APS002", "An open-source license is present", "governance", "error", hasLicense, hasLicense ? findPaths(/^(?:license|copying)(?:\.md)?$/i) : [], "Add an explicit OSI-compatible license file at the repository root."),
    result("APS003", "Security reporting policy is documented", "security", "error", hasPath("security.md") || hasPath(".github/security.md"), findPaths(/^(?:security\.md|\.github\/security\.md)$/i), "Add SECURITY.md with supported versions, a private reporting route, and disclosure expectations."),
    result("APS004", "Contribution workflow is documented", "maintenance", "warning", hasPath("contributing.md") || hasPath(".github/contributing.md"), findPaths(/^(?:contributing\.md|\.github\/contributing\.md)$/i), "Document local checks, review expectations, and security-sensitive change requirements."),
    result("APS005", "Community conduct expectations are documented", "governance", "warning", hasPath("code_of_conduct.md") || hasPath(".github/code_of_conduct.md"), findPaths(/^(?:code_of_conduct\.md|\.github\/code_of_conduct\.md)$/i), "Add a code of conduct with an enforcement and sensitive-reporting process."),
    result("APS006", "Maintainer and decision ownership is documented", "governance", "warning", hasPath("governance.md") || hasPath("maintainers.md"), findPaths(/^(?:governance|maintainers)\.md$/i), "Document who owns releases, vulnerability coordination, and security-sensitive review."),
    result("APS007", "Agent-specific threats and trust boundaries are documented", "security", "error", hasPath("threat_model.md") || hasPath("docs/threat-model.md") || hasPath("docs/threat_model.md"), findPaths(/^(?:threat_model\.md|docs\/threat[-_]model\.md)$/i), "Document assets, untrusted inputs, trust boundaries, addressed attacks, and known limitations."),
    result("APS008", "Continuous integration is configured", "verification", "error", workflows.length > 0, workflowPaths, "Add a pull-request CI workflow that runs deterministic project checks."),
    result("APS009", "CI declares explicit token permissions", "security", "error", explicitWorkflowPermissions, explicitWorkflowPermissions ? workflowPaths : [], "Declare top-level permissions in every workflow and avoid write-all."),
    result("APS010", "Automated tests run in CI", "verification", "error", hasTests && hasAutomatedTestCommand, hasTests && hasAutomatedTestCommand ? [...findPaths(/^(?:test|tests)\//).slice(0, 3), ...workflowPaths] : [], "Add tests and invoke the project's test or check command from CI."),
    result("APS011", "Dependency updates are automated", "supply-chain", "warning", hasPath(".github/dependabot.yml") || paths.some((filePath) => /(^|\/)renovate\.json5?$|(^|\/)\.renovaterc(?:\.json)?$/i.test(filePath)), findPaths(/^(?:\.github\/dependabot\.yml|.*renovate.*)$/i), "Configure Dependabot or Renovate for the package and CI-action ecosystems in use."),
    result("APS012", "Release changes are reviewable", "supply-chain", "warning", hasPath("changelog.md") && workflows.some((file) => /release/i.test(file.path)), [hasPath("changelog.md") ? "CHANGELOG.md" : undefined, ...workflowPaths.filter((item) => /release/i.test(item))].filter(Boolean), "Maintain a changelog and an explicit, reviewable release workflow."),
    result("APS013", "Agent capability policy and reviewed baseline are present", "security", "error", hasPath("agent-permit.policy.json") && hasLock, [hasPath("agent-permit.policy.json") ? "agent-permit.policy.json" : undefined, hasLock ? ".agent-permit.lock.json" : undefined].filter(Boolean), "Commit a reviewed capability policy and lockfile; never regenerate the lock automatically in an untrusted pull request."),
    result("APS014", "Sensitive controls have named reviewers", "maintenance", "warning", hasPath(".github/codeowners") || hasPath("codeowners") || hasPath("docs/codeowners"), findPaths(/(^|\/)codeowners$/i), "Add CODEOWNERS coverage for workflows, policies, lockfiles, release configuration, and scanner logic."),
  ];

  const failures = checks.filter((check) => check.status !== "pass");
  const totalWeight = checks.reduce((sum, check) => sum + (check.level === "error" ? 2 : 1), 0);
  const passedWeight = checks.reduce((sum, check) => sum + (check.status === "pass" ? (check.level === "error" ? 2 : 1) : 0), 0);
  return {
    schemaVersion: 1,
    generator: { name: "agent-permit", version: VERSION },
    profile: STANDARD_PROFILE,
    target: displayPath(discovery.root),
    summary: {
      passed: checks.length - failures.length,
      warnings: failures.filter((check) => check.status === "warning").length,
      errors: failures.filter((check) => check.status === "error").length,
      score: Math.round((passedWeight / totalWeight) * 100),
    },
    checks,
    limitations: [
      "This audit observes repository files only; it does not verify hosting settings, account security, branch protection, or runtime enforcement.",
      "Passing the profile is not a security certification and does not replace human review.",
    ],
  };
}

export function renderStandards(result, format = "pretty") {
  if (format === "json") return `${JSON.stringify(result, null, 2)}\n`;
  if (format === "markdown") {
    const lines = [
      "# AgentPermit standards audit",
      "",
      `Profile: \`${result.profile.id}\` (version ${result.profile.version})`,
      `Score: **${result.summary.score}/100** — ${result.summary.passed} passed, ${result.summary.warnings} warnings, ${result.summary.errors} errors.`,
      "",
      "| Status | Check | Evidence or remediation |",
      "|---|---|---|",
    ];
    for (const check of result.checks) {
      const detail = check.status === "pass" ? check.evidence.join(", ") || "Observed" : check.remediation;
      lines.push(`| ${check.status.toUpperCase()} | ${check.id} ${check.title} | ${detail.replaceAll("|", "\\|")} |`);
    }
    lines.push("", ...result.limitations.map((item) => `> ${item}`));
    return `${lines.join("\n")}\n`;
  }
  if (format !== "pretty") throw new Error("Standards format must be pretty, markdown, or json.");
  const lines = [
    `AgentPermit standards audit — ${result.profile.id} v${result.profile.version}`,
    `Score ${result.summary.score}/100; ${result.summary.passed} passed; ${result.summary.warnings} warnings; ${result.summary.errors} errors.`,
  ];
  for (const check of result.checks) {
    const label = check.status === "pass" ? "PASS" : check.status === "warning" ? "WARN" : "FAIL";
    lines.push(`${label.padEnd(4)} ${check.id} ${check.title}`);
    if (check.status !== "pass") lines.push(`     ${check.remediation}`);
  }
  lines.push("", ...result.limitations.map((item) => `Note: ${item}`));
  return `${lines.join("\n")}\n`;
}
