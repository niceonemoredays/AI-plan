import { promises as fs } from "node:fs";
import path from "node:path";
import { SCHEMA_VERSION, VERSION } from "./constants.js";
import { displayPath, uniqueSorted } from "./util.js";

export function createLock(result) {
  return {
    schemaVersion: SCHEMA_VERSION,
    generator: { name: "agent-permit", version: VERSION },
    createdAt: new Date().toISOString(),
    artifacts: result.artifacts.map((artifact) => ({ ...artifact })),
    capabilities: result.capabilities.map((capability) => ({
      name: capability.name,
      severity: capability.severity,
      resources: capability.resources,
    })),
    findings: result.findings.map((finding) => ({
      fingerprint: finding.fingerprint,
      ruleId: finding.ruleId,
      severity: finding.severity,
      capability: finding.capability,
      file: finding.file,
      line: finding.line,
      resource: finding.resource,
    })),
  };
}

export function validateLock(lock) {
  if (!lock || typeof lock !== "object" || Array.isArray(lock)) throw new Error("Lockfile must be a JSON object.");
  if (lock.schemaVersion !== SCHEMA_VERSION) {
    throw new Error(`Unsupported lockfile schemaVersion ${lock.schemaVersion}; expected ${SCHEMA_VERSION}.`);
  }
  for (const key of ["artifacts", "capabilities", "findings"]) {
    if (!Array.isArray(lock[key])) throw new Error(`Lockfile field ${key} must be an array.`);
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

function capabilityResources(capabilities) {
  const output = new Map();
  for (const capability of capabilities) output.set(capability.name, new Set(capability.resources ?? []));
  return output;
}

export function compareLockToResult(baseline, result) {
  validateLock(baseline);
  const baselineFindings = mapBy(baseline.findings, "fingerprint");
  const currentFindings = mapBy(result.findings, "fingerprint");
  const baselineArtifacts = mapBy(baseline.artifacts, "path");
  const currentArtifacts = mapBy(result.artifacts, "path");
  const baselineCapabilities = capabilityResources(baseline.capabilities);
  const currentCapabilities = capabilityResources(result.capabilities);

  const newFindings = result.findings.filter((finding) => !baselineFindings.has(finding.fingerprint));
  const resolvedFindings = baseline.findings.filter((finding) => !currentFindings.has(finding.fingerprint));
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
