import { promises as fs } from "node:fs";
import path from "node:path";
import { DEFAULT_POLICY, SCHEMA_VERSION } from "./constants.js";
import { cloneJson, displayPath, globToRegExp, validateSeverity } from "./util.js";

function mergePolicy(input = {}) {
  const policy = {
    ...cloneJson(DEFAULT_POLICY),
    ...input,
    limits: { ...DEFAULT_POLICY.limits, ...(input.limits ?? {}) },
  };
  validatePolicy(policy);
  return policy;
}

export function validatePolicy(policy) {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) {
    throw new Error("Policy must be a JSON object.");
  }
  if (policy.schemaVersion !== SCHEMA_VERSION) {
    throw new Error(`Unsupported policy schemaVersion ${policy.schemaVersion}; expected ${SCHEMA_VERSION}.`);
  }
  validateSeverity(policy.failOnSeverity, "policy.failOnSeverity");
  for (const key of ["denyCapabilities", "allowDomains", "allowEnvironment", "ignore", "exceptions"]) {
    if (!Array.isArray(policy[key])) throw new Error(`policy.${key} must be an array.`);
  }
  if (!Number.isInteger(policy.limits?.maxFiles) || policy.limits.maxFiles < 1) {
    throw new Error("policy.limits.maxFiles must be a positive integer.");
  }
  if (!Number.isInteger(policy.limits?.maxFileSizeBytes) || policy.limits.maxFileSizeBytes < 1) {
    throw new Error("policy.limits.maxFileSizeBytes must be a positive integer.");
  }
  return policy;
}

export async function loadPolicy(explicitPath, targetRoot = process.cwd()) {
  const candidate = explicitPath
    ? path.resolve(explicitPath)
    : path.join(path.resolve(targetRoot), "agent-permit.policy.json");
  try {
    const content = await fs.readFile(candidate, "utf8");
    return { path: candidate, policy: mergePolicy(JSON.parse(content)) };
  } catch (error) {
    if (!explicitPath && error.code === "ENOENT") {
      return { path: undefined, policy: mergePolicy() };
    }
    if (error instanceof SyntaxError) throw new Error(`Invalid JSON in policy ${displayPath(candidate)}: ${error.message}`);
    if (error.code === "ENOENT") throw new Error(`Policy file not found: ${displayPath(candidate)}`);
    throw error;
  }
}

function wildcardMatch(value, patterns) {
  return patterns.some((pattern) => globToRegExp(pattern).test(value));
}

export function isFindingExcepted(finding, exceptions) {
  return exceptions.some((exception) => {
    if (!exception || typeof exception !== "object" || !exception.reason) return false;
    if (exception.fingerprint && exception.fingerprint !== finding.fingerprint) return false;
    if (exception.ruleId && exception.ruleId !== finding.ruleId) return false;
    if (exception.file && !globToRegExp(exception.file).test(finding.file)) return false;
    if (exception.expires && Date.parse(exception.expires) < Date.now()) return false;
    return Boolean(exception.fingerprint || exception.ruleId || exception.file);
  });
}

export function evaluatePolicy(result, policy) {
  const violations = [];
  for (const finding of result.findings) {
    if (isFindingExcepted(finding, policy.exceptions)) continue;
    if (policy.denyCapabilities.includes(finding.capability)) {
      violations.push({
        type: "denied-capability",
        message: `Capability ${finding.capability} is denied by policy.`,
        finding,
      });
    }
    if (
      finding.capability === "network.outbound" &&
      finding.resource &&
      policy.allowDomains.length > 0 &&
      !wildcardMatch(finding.resource, policy.allowDomains)
    ) {
      violations.push({
        type: "domain-not-allowed",
        message: `Domain ${finding.resource} is not in policy.allowDomains.`,
        finding,
      });
    }
    if (
      finding.capability === "credentials.read" &&
      finding.resource &&
      /^[A-Z][A-Z0-9_]*$/.test(finding.resource) &&
      policy.allowEnvironment.length > 0 &&
      !wildcardMatch(finding.resource, policy.allowEnvironment)
    ) {
      violations.push({
        type: "environment-not-allowed",
        message: `Environment variable ${finding.resource} is not in policy.allowEnvironment.`,
        finding,
      });
    }
  }
  const unique = new Map();
  for (const violation of violations) {
    const key = `${violation.type}:${violation.finding.fingerprint}`;
    if (!unique.has(key)) unique.set(key, violation);
  }
  return [...unique.values()];
}

export function policyTemplate() {
  return `${JSON.stringify(cloneJson(DEFAULT_POLICY), null, 2)}\n`;
}
