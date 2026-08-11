import { promises as fs } from "node:fs";
import path from "node:path";
import {
  DEFAULT_EXCLUDES,
  SPECIAL_TEXT_FILES,
  TEXT_EXTENSIONS,
} from "./constants.js";
import { matchesAnyGlob, normalizePath, sha256, uniqueSorted } from "./util.js";

async function readIgnoreFile(root) {
  try {
    const content = await fs.readFile(path.join(root, ".agent-permitignore"), "utf8");
    return content
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith("#"));
  } catch (error) {
    if (error.code === "ENOENT") return [];
    throw error;
  }
}

function isSupportedTextFile(filePath) {
  const basename = path.basename(filePath).toLowerCase();
  return SPECIAL_TEXT_FILES.has(basename) || TEXT_EXTENSIONS.has(path.extname(basename));
}

function looksBinary(buffer) {
  const sample = buffer.subarray(0, Math.min(buffer.length, 8192));
  return sample.includes(0);
}

export async function discoverFiles(target, options = {}) {
  const root = path.resolve(target);
  const stat = await fs.stat(root);
  const maxFiles = options.maxFiles ?? 5000;
  const maxFileSizeBytes = options.maxFileSizeBytes ?? 524288;
  const ignoreFromFile = stat.isDirectory() && options.useIgnoreFile !== false ? await readIgnoreFile(root) : [];
  const exclude = uniqueSorted([
    ...DEFAULT_EXCLUDES,
    ...ignoreFromFile,
    ...(options.exclude ?? []),
  ]);
  const files = [];
  const skipped = [];

  async function visit(absolutePath, relativePath) {
    if (files.length >= maxFiles) {
      throw new Error(`File limit exceeded (${maxFiles}). Narrow the target or raise policy.limits.maxFiles.`);
    }

    const entryStat = await fs.lstat(absolutePath);
    if (entryStat.isSymbolicLink()) {
      skipped.push({ path: normalizePath(relativePath), reason: "symbolic-link" });
      return;
    }

    if (relativePath && matchesAnyGlob(relativePath, exclude)) return;

    if (entryStat.isDirectory()) {
      const entries = await fs.readdir(absolutePath, { withFileTypes: true });
      entries.sort((left, right) => left.name.localeCompare(right.name));
      for (const entry of entries) {
        const childRelative = relativePath ? path.join(relativePath, entry.name) : entry.name;
        await visit(path.join(absolutePath, entry.name), childRelative);
      }
      return;
    }

    if (!entryStat.isFile() || !isSupportedTextFile(absolutePath)) return;
    if (entryStat.size > maxFileSizeBytes) {
      skipped.push({ path: normalizePath(relativePath), reason: "file-too-large", size: entryStat.size });
      return;
    }

    const buffer = await fs.readFile(absolutePath);
    if (looksBinary(buffer)) {
      skipped.push({ path: normalizePath(relativePath), reason: "binary" });
      return;
    }
    const content = buffer.toString("utf8");
    files.push({
      absolutePath,
      path: normalizePath(relativePath || path.basename(absolutePath)),
      size: entryStat.size,
      hash: sha256(buffer),
      content,
    });
  }

  if (stat.isDirectory()) {
    await visit(root, "");
  } else {
    await visit(root, path.basename(root));
  }

  return { root, files, skipped, exclude };
}
