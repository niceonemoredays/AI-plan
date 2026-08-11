import path from "node:path";
import { SEVERITIES, SEVERITY_WEIGHT, VERSION } from "./constants.js";
import { discoverFiles } from "./discover.js";
import { scanFile, summarizeCapabilities } from "./detectors.js";
import { displayPath } from "./util.js";

function findingOrder(left, right) {
  const rank = (severity) => SEVERITIES.indexOf(severity);
  return (
    rank(right.severity) - rank(left.severity) ||
    left.file.localeCompare(right.file) ||
    left.line - right.line ||
    left.ruleId.localeCompare(right.ruleId)
  );
}

function buildSummary(findings, files, skipped) {
  const bySeverity = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  for (const finding of findings) bySeverity[finding.severity] += 1;
  const riskScore = Math.min(
    100,
    findings.reduce((total, finding) => total + SEVERITY_WEIGHT[finding.severity], 0),
  );
  return {
    filesScanned: files.length,
    filesSkipped: skipped.length,
    findings: findings.length,
    bySeverity,
    riskScore,
  };
}

export async function scanTarget(target = ".", options = {}) {
  const resolved = path.resolve(target);
  const discovery = await discoverFiles(resolved, {
    exclude: options.policy?.ignore ?? options.exclude,
    maxFiles: options.policy?.limits?.maxFiles ?? options.maxFiles,
    maxFileSizeBytes: options.policy?.limits?.maxFileSizeBytes ?? options.maxFileSizeBytes,
  });
  const findings = discovery.files.flatMap((file) => scanFile(file)).sort(findingOrder);
  const capabilities = summarizeCapabilities(findings);
  return {
    schemaVersion: 1,
    generator: { name: "agent-permit", version: VERSION },
    target: displayPath(resolved),
    summary: buildSummary(findings, discovery.files, discovery.skipped),
    capabilities,
    findings,
    artifacts: discovery.files.map((file) => ({ path: file.path, sha256: file.hash, size: file.size })),
    skipped: discovery.skipped,
  };
}
