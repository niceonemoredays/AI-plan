import { createHash } from "node:crypto";
import path from "node:path";
import { SEVERITIES } from "./constants.js";

export function normalizePath(value) {
  return value.split(path.sep).join("/");
}

export function displayPath(value, base = process.cwd()) {
  const absolute = path.resolve(value);
  const relative = path.relative(path.resolve(base), absolute);
  if (!relative) return ".";
  if (!relative.startsWith("..") && !path.isAbsolute(relative)) return normalizePath(relative);
  return path.basename(absolute);
}

export function sanitizeErrorMessage(message) {
  let sanitized = String(message);
  const privateRoots = [process.cwd(), process.env.USERPROFILE, process.env.HOME, process.env.TEMP, process.env.TMP]
    .filter(Boolean)
    .sort((left, right) => right.length - left.length);
  for (const privateRoot of privateRoots) {
    sanitized = sanitized.replaceAll(privateRoot, privateRoot === process.cwd() ? "." : "~");
    sanitized = sanitized.replaceAll(privateRoot.replaceAll("\\", "/"), privateRoot === process.cwd() ? "." : "~");
  }
  return sanitized;
}

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

export function severityAtLeast(actual, threshold) {
  const actualIndex = SEVERITIES.indexOf(actual);
  const thresholdIndex = SEVERITIES.indexOf(threshold);
  if (actualIndex === -1 || thresholdIndex === -1) {
    throw new Error(`Unknown severity: ${actualIndex === -1 ? actual : threshold}`);
  }
  return actualIndex >= thresholdIndex;
}

export function validateSeverity(value, label = "severity") {
  if (!SEVERITIES.includes(value)) {
    throw new Error(`${label} must be one of: ${SEVERITIES.join(", ")}`);
  }
  return value;
}

export function globToRegExp(pattern) {
  const normalized = normalizePath(pattern).replace(/^\.\//, "");
  let source = "";
  for (let index = 0; index < normalized.length; index += 1) {
    const char = normalized[index];
    const next = normalized[index + 1];
    if (char === "*" && next === "*") {
      const after = normalized[index + 2];
      source += after === "/" ? "(?:.*/)?" : ".*";
      index += after === "/" ? 2 : 1;
    } else if (char === "*") {
      source += "[^/]*";
    } else if (char === "?") {
      source += "[^/]";
    } else {
      source += char.replace(/[|\\{}()[\]^$+?.]/g, "\\$&");
    }
  }
  return new RegExp(`^${source}$`, "i");
}

export function matchesAnyGlob(relativePath, patterns) {
  const normalized = normalizePath(relativePath).replace(/^\.\//, "");
  return patterns.some((pattern) => globToRegExp(pattern).test(normalized));
}

export function safeEvidence(line, secret = false) {
  if (secret) return "[redacted: possible credential]";
  const visible = String(line)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/gu,
      (character) => `\\u{${character.codePointAt(0).toString(16).toUpperCase()}}`);
  const compact = visible.trim().replace(/\s+/g, " ");
  return compact.length > 180 ? `${compact.slice(0, 177)}...` : compact;
}

export function lineAndColumn(content, offset) {
  const before = content.slice(0, offset);
  const lines = before.split(/\r?\n/);
  return { line: lines.length, column: lines.at(-1).length + 1 };
}

export function stableStringify(value) {
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(",")}]`;
  }
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

export function cloneJson(value) {
  return JSON.parse(JSON.stringify(value));
}

export function uniqueSorted(values) {
  return [...new Set(values.filter(Boolean))].sort((left, right) => left.localeCompare(right));
}
