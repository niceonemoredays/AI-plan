import { promises as fs } from "node:fs";
import path from "node:path";
import { LOCK_SCHEMA_VERSION, VERSION } from "./constants.js";
import { displayPath, sha256, stableStringify, uniqueSorted, validateSeverity } from "./util.js";

const LOCK_KEYS = new Set(["schemaVersion", "generator", "createdAt", "artifacts", "capabilities", "findings", "integrity"]);
const GENERATOR_KEYS = new Set(["name", "version"]);
const INTEGRITY_KEYS = new Set(["algorithm", "digest"]);
const ARTIFACT_KEYS = new Set(["path", "sha256", "size"]);
const CAPABILITY_KEYS = new Set(["name", "severity", "resources"]);
const FINDING_KEYS = new Set(["fingerprint", "ruleId", "severity", "capability", "file", "line", "resource"]);

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function rejectUnknownKeys(value, allowed, label) {
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new Error(`${label} contains unknown field ${key}.`);
  }
}

function safeRelativePath(value) {
  return typeof value === "string" && Boolean(value) && !value.includes("\0") && !value.includes("\\") && !path.posix.isAbsolute(value) && !value.split("/").includes("..");
}

function ensureUnique(items, key, label) {
  const values = new Set();
  for (const item of items) {
    const value = typeof key === "function" ? key(item) : item[key];
    const keyLabel = typeof key === "function" ? "entry" : key;
    if (values.has(value)) throw new Error(`${label} contains duplicate ${keyLabel} ${value}.`);
    values.add(value);
  }
}

export function createLock(result) {
  const lock = {
    schemaVersion: LOCK_SCHEMA_VERSION,
    generator: { name: "agent-permit", version: VERSION },
    createdAt: new Date().toISOString(),
    artifacts: result.artifacts.map((artifact) => ({ ...artifact })),
    capabilities: result.capabilities.map((capability) => ({
      name: capability.name,
      severity: capability.severity,
      resources: [...capability.resources],
    })),
    findings: result.findings.map((finding) => {
      const entry = {
        fingerprint: finding.fingerprint,
        ruleId: finding.ruleId,
        severity: finding.severity,
        capability: finding.capability,
        file: finding.file,
        line: finding.line,
      };
      if (finding.resource !== undefined) entry.resource = finding.resource;
      return entry;
    }),
  };
  return { ...lock, integrity: { algorithm: "sha256", digest: lockDigest(lock) } };
}

export function lockDigest(lock) {
  const { integrity, ...payload } = lock;
  return sha256(stableStringify(payload));
}

export function validateLock(lock) {
  if (!isPlainObject(lock)) throw new Error("Lockfile must be a JSON object.");
  rejectUnknownKeys(lock, LOCK_KEYS, "Lockfile");
  if (lock.schemaVersion !== LOCK_SCHEMA_VERSION) {
    throw new Error(`Unsupported lockfile schemaVersion ${lock.schemaVersion}; expected ${LOCK_SCHEMA_VERSION}. Regenerate it only after reviewing the current scan.`);
  }
  for (const key of ["artifacts", "capabilities", "findings"]) {
    if (!Array.isArray(lock[key])) throw new Error(`Lockfile field ${key} must be an array.`);
  }
  if (!isPlainObject(lock.generator)) throw new Error("Lockfile generator must be an object.");
  rejectUnknownKeys(lock.generator, GENERATOR_KEYS, "Lockfile generator");
  if (lock.generator.name !== "agent-permit" || typeof lock.generator.version !== "string" || !lock.generator.version) {
    throw new Error("Lockfile generator must identify an AgentPermit version.");
  }
  if (typeof lock.createdAt !== "string" || Number.isNaN(Date.parse(lock.createdAt)) || new Date(lock.createdAt).toISOString() !== lock.createdAt) {
    throw new Error("Lockfile createdAt must be an ISO timestamp.");
  }
  if (!isPlainObject(lock.integrity)) throw new Error("Lockfile integrity must be an object.");
  rejectUnknownKeys(lock.integrity, INTEGRITY_KEYS, "Lockfile integrity");
  if (lock.integrity.algorithm !== "sha256" || !/^[a-f0-9]{64}$/.test(lock.integrity.digest)) {
    throw new Error("Lockfile integrity must contain a SHA-256 digest.");
  }
  for (const [index, artifact] of lock.artifacts.entries()) {
    if (!isPlainObject(artifact)) throw new Error(`Lockfile artifacts[${index}] must be an object.`);
    rejectUnknownKeys(artifact, ARTIFACT_KEYS, `Lockfile artifacts[${index}]`);
    if (!safeRelativePath(artifact.path)) throw new Error(`Lockfile artifacts[${index}].path must be repository-relative.`);
    if (!/^[a-f0-9]{64}$/.test(artifact.sha256)) throw new Error(`Lockfile artifacts[${index}].sha256 must be a SHA-256 digest.`);
    if (!Number.isInteger(artifact.size) || artifact.size < 0) throw new Error(`Lockfile artifacts[${index}].size must be a non-negative integer.`);
  }
  for (const [index, capability] of lock.capabilities.entries()) {
    if (!isPlainObject(capability)) throw new Error(`Lockfile capabilities[${index}] must be an object.`);
    rejectUnknownKeys(capability, CAPABILITY_KEYS, `Lockfile capabilities[${index}]`);
    if (typeof capability.name !== "string" || !/^[a-z][a-z0-9.-]*$/.test(capability.name)) throw new Error(`Lockfile capabilities[${index}].name is invalid.`);
    validateSeverity(capability.severity, `Lockfile capabilities[${index}].severity`);
    if (!Array.isArray(capability.resources) || capability.resources.some((item) => typeof item !== "string" || !item)) throw new Error(`Lockfile capabilities[${index}].resources must contain strings.`);
    if (new Set(capability.resources).size !== capability.resources.length) throw new Error(`Lockfile capabilities[${index}].resources must be unique.`);
  }
  for (const [index, finding] of lock.findings.entries()) {
    if (!isPlainObject(finding)) throw new Error(`Lockfile findings[${index}] must be an object.`);
    rejectUnknownKeys(finding, FINDING_KEYS, `Lockfile findings[${index}]`);
    if (!/^[a-f0-9]{64}$/.test(finding.fingerprint)) throw new Error(`Lockfile findings[${index}].fingerprint must be a SHA-256 digest.`);
    if (!/^AP\d{3}$/.test(finding.ruleId)) throw new Error(`Lockfile findings[${index}].ruleId must match AP###.`);
    validateSeverity(finding.severity, `Lockfile findings[${index}].severity`);
    if (typeof finding.capability !== "string" || !/^[a-z][a-z0-9.-]*$/.test(finding.capability)) throw new Error(`Lockfile findings[${index}].capability is invalid.`);
    if (!safeRelativePath(finding.file)) throw new Error(`Lockfile findings[${index}].file must be repository-relative.`);
    if (!Number.isInteger(finding.line) || finding.line < 1) throw new Error(`Lockfile findings[${index}].line must be a positive integer.`);
    if (finding.resource !== undefined && (typeof finding.resource !== "string" || !finding.resource)) throw new Error(`Lockfile findings[${index}].resource must be a non-empty string when present.`);
  }
  ensureUnique(lock.artifacts, "path", "Lockfile artifacts");
  ensureUnique(lock.capabilities, "name", "Lockfile capabilities");
  ensureUnique(lock.findings, (finding) => `${finding.fingerprint}:${finding.file}:${finding.line}`, "Lockfile findings");
  if (lockDigest(lock) !== lock.integrity.digest) {
    throw new Error("Lockfile integrity mismatch. Review the scan and regenerate the baseline instead of editing approval data directly.");
  }
  return lock;
}

export async function readLock(lockPath) {
  const resolved = path.resolve(lockPath);
  try {
    const content = await fs.readFile(resolved, "utf8");
    return { path: resolved, lock: validateLock(JSON.parse(content)) };
  } catch (error) {
    if (error instanceof SyntaxError) throw new Error(`Invalid JSON in lockfile ${displayPath(resolved)}: ${error.message}`);
    if (error.code === "ENOENT") throw new Error(`Lockfile not found: ${displayPath(resolved)}`);
    throw error;
  }
}

function mapBy(items, key) {
  return new Map(items.map((item) => [item[key], item]));
}

function differenceByCount(items, baseline, key) {
  const remaining = new Map();
  for (const item of baseline) remaining.set(item[key], (remaining.get(item[key]) ?? 0) + 1);
  return items.filter((item) => {
    const count = remaining.get(item[key]) ?? 0;
    if (count < 1) return true;
    remaining.set(item[key], count - 1);
    return false;
  });
}

function capabilityResources(capabilities) {
  const output = new Map();
  for (const capability of capabilities) output.set(capability.name, new Set(capability.resources ?? []));
  return output;
}

export function compareLockToResult(baseline, result) {
  validateLock(baseline);
  const baselineArtifacts = mapBy(baseline.artifacts, "path");
  const currentArtifacts = mapBy(result.artifacts, "path");
  const baselineCapabilities = capabilityResources(baseline.capabilities);
  const currentCapabilities = capabilityResources(result.capabilities);

  const newFindings = differenceByCount(result.findings, baseline.findings, "fingerprint");
  const resolvedFindings = differenceByCount(baseline.findings, result.findings, "fingerprint");
  const addedCapabilities = [...currentCapabilities.keys()].filter((name) => !baselineCapabilities.has(name)).sort();
  const removedCapabilities = [...baselineCapabilities.keys()].filter((name) => !currentCapabilities.has(name)).sort();
  const addedResources = [];
  const removedResources = [];

  for (const [name, resources] of currentCapabilities) {
    const before = baselineCapabilities.get(name) ?? new Set();
    for (const resource of resources) {
      if (!before.has(resource)) addedResources.push({ capability: name, resource });
    }
  }
  for (const [name, resources] of baselineCapabilities) {
    const after = currentCapabilities.get(name) ?? new Set();
    for (const resource of resources) {
      if (!after.has(resource)) removedResources.push({ capability: name, resource });
    }
  }

  const addedArtifacts = result.artifacts.filter((artifact) => !baselineArtifacts.has(artifact.path));
  const removedArtifacts = baseline.artifacts.filter((artifact) => !currentArtifacts.has(artifact.path));
  const modifiedArtifacts = result.artifacts.filter((artifact) => {
    const before = baselineArtifacts.get(artifact.path);
    return before && before.sha256 !== artifact.sha256;
  });

  return {
    newFindings,
    resolvedFindings,
    addedCapabilities,
    removedCapabilities,
    addedResources: addedResources.sort((a, b) => `${a.capability}:${a.resource}`.localeCompare(`${b.capability}:${b.resource}`)),
    removedResources: removedResources.sort((a, b) => `${a.capability}:${a.resource}`.localeCompare(`${b.capability}:${b.resource}`)),
    artifacts: {
      added: addedArtifacts.map((item) => item.path).sort(),
      removed: removedArtifacts.map((item) => item.path).sort(),
      modified: modifiedArtifacts.map((item) => item.path).sort(),
    },
    hasCapabilityDrift: addedCapabilities.length > 0 || addedResources.length > 0,
    changedFiles: uniqueSorted([
      ...addedArtifacts.map((item) => item.path),
      ...removedArtifacts.map((item) => item.path),
      ...modifiedArtifacts.map((item) => item.path),
    ]),
  };
}

function resultFromLock(lock) {
  return {
    artifacts: lock.artifacts,
    capabilities: lock.capabilities.map((capability) => ({ ...capability, findings: 0, files: [] })),
    findings: lock.findings,
  };
}

export function compareLocks(before, after) {
  validateLock(before);
  validateLock(after);
  return compareLockToResult(before, resultFromLock(after));
}
