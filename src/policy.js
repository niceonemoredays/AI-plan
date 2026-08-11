import { promises as fs } from "node:fs";
import path from "node:path";
import { DEFAULT_POLICY, POLICY_SCHEMA_VERSION } from "./constants.js";
import { cloneJson, displayPath, globToRegExp, validateSeverity } from "./util.js";

const POLICY_KEYS = new Set(["schemaVersion", "failOnSeverity", "failOnCapabilityDrift", "denyCapabilities", "allowDomains", "allowEnvironment", "ignore", "exceptions", "limits"]);
const LIMIT_KEYS = new Set(["maxFiles", "maxFileSizeBytes"]);
const EXCEPTION_KEYS = new Set(["fingerprint", "ruleId", "file", "reason", "expires"]);

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function rejectUnknownKeys(value, allowed, label) {
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new Error(`${label} contains unknown field ${key}.`);
  }
}

function validateStringArray(values, label, predicate = () => true) {
  if (!Array.isArray(values)) throw new Error(`${label} must be an array.`);
  const seen = new Set();
  for (const value of values) {
    if (typeof value !== "string" || !value.trim() || value !== value.trim() || !predicate(value)) {
      throw new Error(`${label} must contain valid, non-empty strings.`);
    }
    if (seen.has(value)) throw new Error(`${label} must not contain duplicate values.`);
    seen.add(value);
  }
}

function isSafeRelativePattern(value) {
  const normalized = value.replaceAll("\\", "/");
  return !value.includes("\0") && !path.isAbsolute(value) && !/^[A-Za-z]:\//.test(normalized) && !normalized.split("/").includes("..");
}

function isDomainPattern(value) {
  if (value === "*" || /[\s/\\]/.test(value)) return false;
  const match = value.match(/^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::(\d{1,5}))?$/i);
  return Boolean(match) && (match[1] === undefined || Number(match[1]) <= 65535);
}

function isCalendarDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(parsed.valueOf()) && parsed.toISOString().slice(0, 10) === value;
}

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
  if (!isPlainObject(policy)) {
    throw new Error("Policy must be a JSON object.");
  }
  rejectUnknownKeys(policy, POLICY_KEYS, "Policy");
  if (policy.schemaVersion !== POLICY_SCHEMA_VERSION) {
    throw new Error(`Unsupported policy schemaVersion ${policy.schemaVersion}; expected ${POLICY_SCHEMA_VERSION}.`);
  }
  validateSeverity(policy.failOnSeverity, "policy.failOnSeverity");
  if (typeof policy.failOnCapabilityDrift !== "boolean") {
    throw new Error("policy.failOnCapabilityDrift must be a boolean.");
  }
  validateStringArray(policy.denyCapabilities, "policy.denyCapabilities", (value) => /^[a-z][a-z0-9.-]*$/.test(value));
  validateStringArray(policy.allowDomains, "policy.allowDomains", isDomainPattern);
  validateStringArray(policy.allowEnvironment, "policy.allowEnvironment", (value) =>
    value !== "*" && /^[A-Z][A-Z0-9_*?]*$/.test(value));
  validateStringArray(policy.ignore, "policy.ignore", isSafeRelativePattern);
  if (!Array.isArray(policy.exceptions)) throw new Error("policy.exceptions must be an array.");
  for (const [index, exception] of policy.exceptions.entries()) {
    const label = `policy.exceptions[${index}]`;
    if (!isPlainObject(exception)) throw new Error(`${label} must be an object.`);
    rejectUnknownKeys(exception, EXCEPTION_KEYS, label);
    if (typeof exception.reason !== "string" || !exception.reason.trim()) throw new Error(`${label}.reason is required.`);
    if (!exception.fingerprint && !exception.ruleId && !exception.file) throw new Error(`${label} requires fingerprint, ruleId, or file.`);
    if (exception.fingerprint !== undefined && !/^[a-f0-9]{64}$/.test(exception.fingerprint)) throw new Error(`${label}.fingerprint must be a SHA-256 digest.`);
    if (exception.ruleId !== undefined && !/^AP\d{3}$/.test(exception.ruleId)) throw new Error(`${label}.ruleId must match AP###.`);
    if (exception.file !== undefined && (typeof exception.file !== "string" || !exception.file.trim() || !isSafeRelativePattern(exception.file))) throw new Error(`${label}.file must be a safe relative glob.`);
    if (exception.expires !== undefined && (typeof exception.expires !== "string" || !isCalendarDate(exception.expires))) throw new Error(`${label}.expires must be a valid YYYY-MM-DD date.`);
  }
  if (!isPlainObject(policy.limits)) throw new Error("policy.limits must be an object.");
  rejectUnknownKeys(policy.limits, LIMIT_KEYS, "policy.limits");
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
