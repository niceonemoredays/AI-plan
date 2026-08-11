import { RULES } from "./detectors.js";

function location(finding) {
  return `${finding.file}:${finding.line}:${finding.column ?? 1}`;
}

export function formatPretty(result) {
  const lines = [
    `AgentPermit ${result.generator.version}`,
    `Target: ${result.target}`,
    `Scanned ${result.summary.filesScanned} files; ${result.summary.findings} findings; risk score ${result.summary.riskScore}/100.`,
  ];
  if (result.capabilities.length > 0) {
    lines.push("", "Capabilities:");
    for (const capability of result.capabilities) {
      const resources = capability.resources.length ? ` [${capability.resources.join(", ")}]` : "";
      lines.push(`  ${capability.severity.toUpperCase().padEnd(8)} ${capability.name} (${capability.findings})${resources}`);
    }
  }
  if (result.findings.length > 0) {
    lines.push("", "Findings:");
    for (const finding of result.findings) {
      lines.push(
        `  ${finding.severity.toUpperCase().padEnd(8)} ${finding.ruleId} ${location(finding)} — ${finding.title}`,
        `           ${finding.message}`,
        `           Evidence: ${finding.evidence}`,
      );
    }
  } else {
    lines.push("", "No capability findings detected. This is not a guarantee that the target is safe.");
  }
  if (result.skipped.length > 0) lines.push("", `Skipped ${result.skipped.length} file(s); inspect JSON output for details.`);
  return `${lines.join("\n")}\n`;
}

export function formatMarkdown(result) {
  const lines = [
    "# AgentPermit report",
    "",
    `- Files scanned: ${result.summary.filesScanned}`,
    `- Findings: ${result.summary.findings}`,
    `- Risk score: ${result.summary.riskScore}/100`,
    "",
    "## Findings",
    "",
  ];
  if (result.findings.length === 0) {
    lines.push("No capability findings detected. This is not a guarantee that the target is safe.");
  } else {
    lines.push("| Severity | Rule | Location | Capability | Finding |", "|---|---|---|---|---|");
    for (const finding of result.findings) {
      const message = finding.message.replaceAll("|", "\\|");
      lines.push(`| ${finding.severity} | ${finding.ruleId} | \`${location(finding)}\` | \`${finding.capability}\` | ${message} |`);
    }
  }
  return `${lines.join("\n")}\n`;
}

function githubData(value) {
  return String(value)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/gu,
      (character) => `\\u{${character.codePointAt(0).toString(16).toUpperCase()}}`)
    .replaceAll("%", "%25")
    .replaceAll("\r", "%0D")
    .replaceAll("\n", "%0A");
}

function githubProperty(value) {
  return githubData(value).replaceAll(":", "%3A").replaceAll(",", "%2C");
}

function githubLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "notice";
}

export function formatGithub(result) {
  if (result.findings.length === 0) {
    return "::notice title=AgentPermit::No capability findings require annotation.%0AReview skipped files and known limitations separately.\n";
  }
  const lines = [];
  for (const finding of result.findings) {
    const properties = [
      `file=${githubProperty(finding.file)}`,
      `line=${Number.isInteger(finding.line) ? finding.line : 1}`,
      `col=${Number.isInteger(finding.column) ? finding.column : 1}`,
      `title=${githubProperty(`AgentPermit ${finding.ruleId}: ${finding.title}`)}`,
    ];
    const message = `${finding.message} Capability: ${finding.capability}. Evidence: ${finding.evidence}`;
    lines.push(`::${githubLevel(finding.severity)} ${properties.join(",")}::${githubData(message)}`);
  }
  return `${lines.join("\n")}\n`;
}

export function formatSarif(result) {
  const usedRules = new Map();
  for (const finding of result.findings) {
    const rule = RULES.find((candidate) => candidate.id === finding.ruleId) ?? finding;
    usedRules.set(finding.ruleId, {
      id: finding.ruleId,
      name: finding.title.replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.message },
      help: { text: finding.remediation },
      defaultConfiguration: { level: sarifLevel(finding.severity) },
      properties: { capability: finding.capability, severity: finding.severity, sourceRule: rule.id },
    });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AgentPermit",
            version: result.generator.version,
            informationUri: "https://github.com/niceonemoredays/AI-plan",
            rules: [...usedRules.values()],
          },
        },
        results: result.findings.map((finding) => ({
          ruleId: finding.ruleId,
          level: sarifLevel(finding.severity),
          message: { text: `${finding.message} Capability: ${finding.capability}.` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: finding.file },
                region: { startLine: finding.line, startColumn: finding.column ?? 1 },
              },
            },
          ],
          partialFingerprints: { agentPermitFingerprint: finding.fingerprint },
          properties: { severity: finding.severity, capability: finding.capability },
        })),
      },
    ],
  };
}

function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function formatDriftPretty(drift) {
  const lines = [
    "AgentPermit capability drift",
    `New findings: ${drift.newFindings.length}`,
    `Resolved findings: ${drift.resolvedFindings.length}`,
    `Added capabilities: ${drift.addedCapabilities.length ? drift.addedCapabilities.join(", ") : "none"}`,
    `Removed capabilities: ${drift.removedCapabilities.length ? drift.removedCapabilities.join(", ") : "none"}`,
  ];
  for (const item of drift.addedResources) lines.push(`  + ${item.capability}: ${item.resource}`);
  for (const finding of drift.newFindings) lines.push(`  + ${finding.severity.toUpperCase()} ${finding.ruleId} ${finding.file}:${finding.line}`);
  if (drift.changedFiles.length) lines.push(`Changed files: ${drift.changedFiles.join(", ")}`);
  return `${lines.join("\n")}\n`;
}

export function renderScan(result, format) {
  if (format === "json") return `${JSON.stringify(result, null, 2)}\n`;
  if (format === "sarif") return `${JSON.stringify(formatSarif(result), null, 2)}\n`;
  if (format === "markdown") return formatMarkdown(result);
  if (format === "github") return formatGithub(result);
  if (format === "pretty") return formatPretty(result);
  throw new Error(`Unknown output format: ${format}`);
}
