import { promises as fs } from "node:fs";
import path from "node:path";
import { VERSION } from "./constants.js";
import { RULES } from "./detectors.js";
import { distillProject, renderDistilled } from "./distill.js";
import { compareLocks, compareLockToResult, createLock, readLock } from "./lock.js";
import { evaluatePolicy, isFindingExcepted, loadPolicy, policyTemplate } from "./policy.js";
import { formatDriftPretty, renderScan } from "./report.js";
import { scanTarget } from "./scan.js";
import { auditStandards, renderStandards } from "./standards.js";
import { displayPath, severityAtLeast, validateSeverity } from "./util.js";

const BOOLEAN_OPTIONS = new Set(["force", "help", "strict", "version"]);
const FORMATS = new Set(["pretty", "json", "sarif", "markdown", "github"]);

function parseArguments(argv) {
  const options = {};
  const positionals = [];
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === "-h") {
      options.help = true;
      continue;
    }
    if (token === "-v") {
      options.version = true;
      continue;
    }
    if (!token.startsWith("--")) {
      positionals.push(token);
      continue;
    }
    const equals = token.indexOf("=");
    const key = token.slice(2, equals === -1 ? undefined : equals);
    if (!key) throw new Error(`Invalid option: ${token}`);
    if (BOOLEAN_OPTIONS.has(key)) {
      options[key] = equals === -1 ? true : token.slice(equals + 1) !== "false";
      continue;
    }
    const value = equals === -1 ? argv[++index] : token.slice(equals + 1);
    if (!value || value.startsWith("--")) throw new Error(`Option --${key} requires a value.`);
    options[key] = value;
  }
  return { options, positionals };
}

function helpText() {
  return `AgentPermit ${VERSION} — review capability drift and project standards

Usage:
  agent-permit scan [path] [--format pretty|json|sarif|markdown|github] [--output file]
  agent-permit lock [path] [--output file] [--policy file] [--force]
  agent-permit check [path] [--lock file] [--policy file] [--format pretty|json|sarif|markdown|github]
  agent-permit diff <before-lock> <after-lock> [--format pretty|json]
  agent-permit init [path] [--output file] [--force]
  agent-permit rules [--format pretty|json]
  agent-permit distill [path] [--format markdown|json] [--output file] [--force]
  agent-permit standards [path] [--format pretty|markdown|json] [--strict]

Options:
  --fail-on severity   Exit 1 when scan finds this severity or higher
  --policy file        Use an explicit agent-permit policy
  --lock file          Use an explicit capability lockfile
  --output file        Write the report or generated file
  --force              Replace an existing generated policy or lockfile
  --strict             Make standards warnings fail the command
  -h, --help           Show help
  -v, --version        Show version

Exit codes: 0 passed, 1 security gate failed, 2 usage or operational error.
`;
}

function ensureKnownOptions(options, allowed) {
  for (const key of Object.keys(options)) {
    if (!allowed.includes(key)) throw new Error(`Unknown option --${key}.`);
  }
}

function outputFormat(options, allowed = FORMATS, fallback = "pretty") {
  const format = options.format ?? fallback;
  if (!allowed.has(format)) throw new Error(`--format must be one of: ${[...allowed].join(", ")}`);
  return format;
}

async function writeOrPrint(content, outputPath) {
  if (!outputPath) {
    process.stdout.write(content);
    return;
  }
  const resolved = path.resolve(outputPath);
  await fs.writeFile(resolved, content, "utf8");
  process.stderr.write(`Wrote ${displayPath(resolved)}\n`);
}

async function writeGenerated(filePath, content, force) {
  const resolved = path.resolve(filePath);
  await fs.writeFile(resolved, content, { encoding: "utf8", flag: force ? "w" : "wx" });
  process.stdout.write(`Wrote ${displayPath(resolved)}\n`);
}

function targetDirectory(target) {
  return path.resolve(target);
}

async function runScan(positionals, options) {
  ensureKnownOptions(options, ["format", "output", "policy", "fail-on", "help"]);
  if (positionals.length > 1) throw new Error("scan accepts at most one path.");
  const target = positionals[0] ?? ".";
  const loaded = await loadPolicy(options.policy, targetDirectory(target));
  const result = await scanTarget(target, { policy: loaded.policy });
  const format = outputFormat(options);
  await writeOrPrint(renderScan(result, format), options.output);
  if (options["fail-on"]) {
    const threshold = validateSeverity(options["fail-on"], "--fail-on");
    return result.findings.some((finding) => severityAtLeast(finding.severity, threshold)) ? 1 : 0;
  }
  return 0;
}

async function runLock(positionals, options) {
  ensureKnownOptions(options, ["output", "policy", "force", "help"]);
  if (positionals.length > 1) throw new Error("lock accepts at most one path.");
  const target = positionals[0] ?? ".";
  const loaded = await loadPolicy(options.policy, targetDirectory(target));
  const result = await scanTarget(target, { policy: loaded.policy });
  const output = options.output ?? path.join(targetDirectory(target), ".agent-permit.lock.json");
  await writeGenerated(output, `${JSON.stringify(createLock(result), null, 2)}\n`, options.force);
  process.stdout.write(`Baseline contains ${result.capabilities.length} capabilities and ${result.findings.length} findings. Review it before committing.\n`);
  return 0;
}

function checkText(report) {
  const lines = [formatDriftPretty(report.drift).trimEnd()];
  if (report.policyViolations.length > 0) {
    lines.push("Policy violations:");
    for (const violation of report.policyViolations) {
      lines.push(`  - ${violation.message} (${violation.finding.file}:${violation.finding.line})`);
    }
  }
  lines.push(report.passed ? "PASS: no unapproved capability expansion." : "FAIL: review and approve the reported capability expansion.");
  return `${lines.join("\n")}\n`;
}

async function runCheck(positionals, options) {
  ensureKnownOptions(options, ["lock", "policy", "format", "output", "help"]);
  if (positionals.length > 1) throw new Error("check accepts at most one path.");
  const target = positionals[0] ?? ".";
  const root = targetDirectory(target);
  const loadedPolicy = await loadPolicy(options.policy, root);
  const lockPath = options.lock ?? path.join(root, ".agent-permit.lock.json");
  const { lock } = await readLock(lockPath);
  const result = await scanTarget(target, { policy: loadedPolicy.policy });
  const drift = compareLockToResult(lock, result);
  const policyViolations = evaluatePolicy(result, loadedPolicy.policy);
  const activeNewFindings = drift.newFindings.filter(
    (finding) => !isFindingExcepted(finding, loadedPolicy.policy.exceptions),
  );
  const severeNewFinding = activeNewFindings.some((finding) =>
    severityAtLeast(finding.severity, loadedPolicy.policy.failOnSeverity),
  );
  const capabilityFailure = loadedPolicy.policy.failOnCapabilityDrift && drift.hasCapabilityDrift;
  const passed = !severeNewFinding && !capabilityFailure && policyViolations.length === 0;
  const report = {
    passed,
    policy: loadedPolicy.path ? displayPath(loadedPolicy.path) : undefined,
    lock: displayPath(lockPath),
    drift,
    policyViolations,
    scan: result,
  };
  const format = outputFormat(options);
  let content;
  if (format === "json") content = `${JSON.stringify(report, null, 2)}\n`;
  else if (format === "sarif") content = renderScan({ ...result, findings: activeNewFindings }, "sarif");
  else if (format === "github") {
    const findingKey = (finding) => `${finding.fingerprint}:${finding.file}:${finding.line}`;
    const failingFindings = new Map(activeNewFindings.map((finding) => [findingKey(finding), finding]));
    for (const violation of policyViolations) failingFindings.set(findingKey(violation.finding), violation.finding);
    content = renderScan({ ...result, findings: [...failingFindings.values()] }, "github");
  }
  else if (format === "markdown") {
    content = `# AgentPermit capability check\n\n**${passed ? "PASS" : "FAIL"}**\n\n\`\`\`text\n${checkText(report)}\`\`\`\n`;
  } else content = checkText(report);
  await writeOrPrint(content, options.output);
  return passed ? 0 : 1;
}

async function runDiff(positionals, options) {
  ensureKnownOptions(options, ["format", "output", "help"]);
  if (positionals.length !== 2) throw new Error("diff requires two lockfiles: before and after.");
  const before = await readLock(positionals[0]);
  const after = await readLock(positionals[1]);
  const drift = compareLocks(before.lock, after.lock);
  const format = outputFormat(options, new Set(["pretty", "json"]));
  const content = format === "json" ? `${JSON.stringify(drift, null, 2)}\n` : formatDriftPretty(drift);
  await writeOrPrint(content, options.output);
  return drift.hasCapabilityDrift ? 1 : 0;
}

async function runInit(positionals, options) {
  ensureKnownOptions(options, ["output", "force", "help"]);
  if (positionals.length > 1) throw new Error("init accepts at most one path.");
  const target = path.resolve(positionals[0] ?? ".");
  const output = options.output ?? path.join(target, "agent-permit.policy.json");
  await writeGenerated(output, policyTemplate(), options.force);
  return 0;
}

async function runRules(positionals, options) {
  ensureKnownOptions(options, ["format", "help"]);
  if (positionals.length) throw new Error("rules does not accept positional arguments.");
  const format = outputFormat(options, new Set(["pretty", "json"]));
  if (format === "json") {
    process.stdout.write(`${JSON.stringify(RULES, (key, value) => (value instanceof RegExp ? value.source : value), 2)}\n`);
  } else {
    for (const rule of RULES) {
      process.stdout.write(`${rule.id} ${rule.severity.toUpperCase().padEnd(8)} ${rule.capability.padEnd(27)} ${rule.title}\n`);
    }
  }
  return 0;
}

async function runDistill(positionals, options) {
  ensureKnownOptions(options, ["format", "output", "force", "help"]);
  if (positionals.length > 1) throw new Error("distill accepts at most one path.");
  const result = await distillProject(positionals[0] ?? ".");
  const format = outputFormat(options, new Set(["markdown", "json"]), "markdown");
  const content = renderDistilled(result, format);
  if (options.output) await writeGenerated(options.output, content, options.force);
  else process.stdout.write(content);
  return 0;
}

async function runStandards(positionals, options) {
  ensureKnownOptions(options, ["format", "output", "strict", "help"]);
  if (positionals.length > 1) throw new Error("standards accepts at most one path.");
  const result = await auditStandards(positionals[0] ?? ".");
  const format = outputFormat(options, new Set(["pretty", "markdown", "json"]));
  await writeOrPrint(renderStandards(result, format), options.output);
  return result.summary.errors > 0 || (options.strict && result.summary.warnings > 0) ? 1 : 0;
}

export async function runCli(argv = process.argv.slice(2)) {
  const { options, positionals } = parseArguments(argv);
  if (options.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  const command = positionals.shift();
  if (options.help || !command) {
    process.stdout.write(helpText());
    return 0;
  }
  if (command === "scan") return runScan(positionals, options);
  if (command === "lock") return runLock(positionals, options);
  if (command === "check") return runCheck(positionals, options);
  if (command === "diff") return runDiff(positionals, options);
  if (command === "init") return runInit(positionals, options);
  if (command === "rules") return runRules(positionals, options);
  if (command === "distill") return runDistill(positionals, options);
  if (command === "standards") return runStandards(positionals, options);
  throw new Error(`Unknown command: ${command}`);
}
