import path from "node:path";
import { VERSION } from "./constants.js";
import { scanFile } from "./detectors.js";
import { discoverFiles } from "./discover.js";
import { displayPath, normalizePath, sha256 } from "./util.js";

const ROOT_STANDARD_FILES = new Set([
  "agents.md",
  "code_of_conduct.md",
  "contributing.md",
  "development.md",
  "governance.md",
  "maintainers.md",
  "readme.md",
  "releasing.md",
  "security.md",
]);

const DOC_STANDARD_NAME = /^(?:agents|architecture|contributing|development|governance|maintainers|policy|readme|release|releasing|security|standards|testing)(?:[-_.].*)?\.md$/i;
const NORMATIVE_LANGUAGE = /\b(?:must(?:\s+not)?|shall(?:\s+not)?|should(?:\s+not)?|required|never|always|do\s+not|don't|only|before|after)\b|(?:必须|不得|禁止|严禁|应当|应该|务必|不要|仅限|之前|之后)/i;
const QUARANTINE_RULES = new Set(["AP001", "AP002", "AP015", "AP017", "AP018"]);
const CATEGORY_ORDER = ["security", "verification", "contribution", "release", "operations", "documentation", "agent", "identity", "general"];
const NON_GOVERNANCE_DIRS = new Set(["examples", "fixtures", "test", "tests", "testdata"]);
const SKILL_HEADINGS = /^(?:metadata|overview|purpose|when to use|triggers?|inputs?|outputs?|workflow|procedure|instructions?|constraints?|boundaries|safety|guardrails?|usage)$/i;
const PERSONA_HEADINGS = /^(?:metadata|overview|identity|persona|character|voice|tone|style|values|behavior|behaviour|boundaries|safety|appearance|background|goals?)$/i;
const DIGITAL_HUMAN_NAME = /^(?:digital[-_]?human|persona|character|identity|voice|soul)(?:[-_.].*)?\.md$/i;

function sourceKind(filePath) {
  const normalized = normalizePath(filePath).toLowerCase();
  const directories = normalized.split("/").slice(0, -1);
  if (directories.some((directory) => NON_GOVERNANCE_DIRS.has(directory))) return undefined;
  const basename = path.posix.basename(normalized);
  if (basename === "skill.md") return "agent-skill";
  if (DIGITAL_HUMAN_NAME.test(basename)) return "digital-human";
  if (basename === "agents.md") return "governance";
  if (!normalized.includes("/") && ROOT_STANDARD_FILES.has(basename)) return "governance";
  if (normalized.startsWith("docs/") && DOC_STANDARD_NAME.test(basename)) return "governance";
  return undefined;
}

function sanitizeClauseText(value) {
  let text = String(value)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/-----BEGIN [^-]+ PRIVATE KEY-----.*$/gi, "[redacted: possible credential]")
    .replace(/\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b/g, "[redacted: possible credential]")
    .replace(/\b[A-Z]:\\[^\s`'\"]+/gi, "[redacted: local path]")
    .replace(/\/(?:Users|home)\/[^\s/`'\"]+(?:\/[^\s`'\"]*)?/gi, "[redacted: local path]")
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, "[redacted: email]")
    .replace(/\s+/g, " ")
    .trim();
  if (text.length > 320) text = `${text.slice(0, 317)}...`;
  return text;
}

function classify(text, heading, kind) {
  const haystack = `${heading} ${text}`.toLowerCase();
  if (/security|secret|credential|token|password|privacy|permission|untrusted|vulnerab/.test(haystack)) return "security";
  if (kind === "digital-human") return "identity";
  if (kind === "agent-skill") return "agent";
  if (/test|lint|build|verify|validation|coverage|check|audit/.test(haystack)) return "verification";
  if (/contribut|pull request|code review|reviewer|branch|commit/.test(haystack)) return "contribution";
  if (/release|publish|version|changelog|tagging/.test(haystack)) return "release";
  if (/deploy|production|database|migration|runtime|operation|incident/.test(haystack)) return "operations";
  if (/document|readme|comment|reference|specification/.test(haystack)) return "documentation";
  if (/agent|prompt|instruction|tool|skill|plugin|mcp/.test(haystack)) return "agent";
  return "general";
}

function strength(text) {
  if (/\b(?:must\s+not|shall\s+not|never|do\s+not|don't)\b|(?:不得|禁止|严禁|不要)/i.test(text)) return "prohibition";
  if (/\b(?:must|required|shall|always)\b|(?:必须|务必)/i.test(text)) return "requirement";
  if (/\bshould(?:\s+not)?\b|(?:应当|应该)/i.test(text)) return "recommendation";
  return "process";
}

function blocksFromMarkdown(file) {
  const lines = file.content.split(/\r?\n/);
  const flaggedLines = new Map();
  for (const finding of scanFile(file)) {
    if (!QUARANTINE_RULES.has(finding.ruleId)) continue;
    const ids = flaggedLines.get(finding.line) ?? new Set();
    ids.add(finding.ruleId);
    flaggedLines.set(finding.line, ids);
  }

  const blocks = [];
  let heading = "General";
  let current;
  let fenced = false;
  let frontmatter = lines[0]?.trim() === "---";

  function flush() {
    if (!current) return;
    blocks.push(current);
    current = undefined;
  }

  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index];
    if (frontmatter) {
      if (index > 0 && raw.trim() === "---") frontmatter = false;
      else {
        const metadata = raw.match(/^\s*(name|description)\s*:\s*(.+?)\s*$/i);
        if (metadata) {
          const ruleIds = flaggedLines.get(index + 1);
          blocks.push({
            line: index + 1,
            heading: "Metadata",
            text: `${metadata[1].toLowerCase()}: ${metadata[2]}`,
            flaggedLine: ruleIds ? index + 1 : undefined,
            ruleIds: new Set(ruleIds ?? []),
          });
        }
      }
      continue;
    }
    if (/^\s*```/.test(raw)) {
      flush();
      fenced = !fenced;
      continue;
    }
    if (fenced) continue;

    const headingMatch = raw.match(/^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$/);
    if (headingMatch) {
      flush();
      heading = sanitizeClauseText(headingMatch[1]) || "General";
      continue;
    }

    const trimmed = raw.trim();
    if (!trimmed) {
      flush();
      continue;
    }

    const listMatch = trimmed.match(/^(?:[-*+] |\d+[.)]\s+)(.+)$/);
    if (listMatch) flush();
    const text = (listMatch?.[1] ?? trimmed).replace(/^>\s?/, "").trim();
    const ruleIds = flaggedLines.get(index + 1);
    if (!current) {
      current = { line: index + 1, heading, text, flaggedLine: ruleIds ? index + 1 : undefined, ruleIds: new Set(ruleIds ?? []) };
    } else {
      current.text += ` ${text}`;
      if (ruleIds) {
        current.flaggedLine ??= index + 1;
        for (const id of ruleIds) current.ruleIds.add(id);
      }
    }
  }
  flush();
  return blocks;
}

function extractFile(file, kind) {
  const clauses = [];
  const quarantined = [];
  for (const block of blocksFromMarkdown(file)) {
    if (block.ruleIds.size > 0) {
      quarantined.push({
        source: { path: file.path, line: block.flaggedLine ?? block.line },
        ruleIds: [...block.ruleIds].sort(),
        reason: "Excluded because the source block triggered an instruction-integrity or credential detector.",
      });
      continue;
    }
    const text = sanitizeClauseText(block.text);
    if (!text) continue;
    const selected = NORMATIVE_LANGUAGE.test(text) ||
      (kind === "agent-skill" && SKILL_HEADINGS.test(block.heading)) ||
      (kind === "digital-human" && PERSONA_HEADINGS.test(block.heading));
    if (!selected || clauses.length >= 24) continue;
    clauses.push({
      id: sha256(`${file.path}\0${block.line}\0${text}`).slice(0, 16),
      category: classify(text, block.heading, kind),
      strength: strength(text),
      text,
      source: { path: file.path, line: block.line, heading: block.heading, kind },
    });
  }
  return { clauses, quarantined };
}

export async function distillProject(target = ".") {
  const discovery = await discoverFiles(path.resolve(target), { useIgnoreFile: false });
  const files = discovery.files
    .map((file) => ({ file, kind: sourceKind(file.path) }))
    .filter((item) => item.kind);
  const clauses = [];
  const quarantined = [];
  const sources = [];

  for (const { file, kind } of files) {
    const extracted = extractFile(file, kind);
    clauses.push(...extracted.clauses);
    quarantined.push(...extracted.quarantined);
    sources.push({ path: file.path, kind, sha256: file.hash, clauses: extracted.clauses.length, quarantined: extracted.quarantined.length });
  }

  const uniqueClauses = new Map();
  for (const clause of clauses) {
    const key = clause.text.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
    if (!uniqueClauses.has(key)) uniqueClauses.set(key, clause);
  }
  const distilledClauses = [...uniqueClauses.values()].sort((left, right) =>
    CATEGORY_ORDER.indexOf(left.category) - CATEGORY_ORDER.indexOf(right.category) ||
    left.source.path.localeCompare(right.source.path) || left.source.line - right.source.line,
  );

  return {
    schemaVersion: 1,
    generator: { name: "agent-permit", version: VERSION },
    target: displayPath(discovery.root),
    summary: {
      sources: sources.length,
      clauses: distilledClauses.length,
      quarantined: quarantined.length,
      byKind: Object.fromEntries(["governance", "agent-skill", "digital-human"].map((kind) => [kind, sources.filter((source) => source.kind === kind).length])),
    },
    sources,
    clauses: distilledClauses,
    quarantined,
  };
}

function markdownInline(value) {
  return String(value).replace(/[`\r\n]/g, "'");
}

export function renderDistilled(result, format = "markdown") {
  if (format === "json") return `${JSON.stringify(result, null, 2)}\n`;
  if (format !== "markdown") throw new Error("Distilled standards format must be markdown or json.");

  const lines = [
    "# Project, Skill, and persona standards brief",
    "",
    "> Generated locally from allowlisted repository documents. Review this candidate brief before giving it to an agent; source selection does not establish author trust.",
    "",
    `- Sources: ${result.summary.sources}`,
    `- Candidate clauses: ${result.summary.clauses}`,
    `- Quarantined source blocks: ${result.summary.quarantined}`,
    `- Source types: ${Object.entries(result.summary.byKind).map(([kind, count]) => `${kind}=${count}`).join(", ")}`,
  ];
  for (const category of CATEGORY_ORDER) {
    const clauses = result.clauses.filter((clause) => clause.category === category);
    if (!clauses.length) continue;
    lines.push("", `## ${category[0].toUpperCase()}${category.slice(1)}`, "");
    for (const clause of clauses) {
      const label = clause.strength === "prohibition" ? "MUST NOT" : clause.strength === "requirement" ? "MUST" : clause.strength === "recommendation" ? "SHOULD" : "PROCESS";
      lines.push(`- **${label}:** ${clause.text} — \`${markdownInline(clause.source.path)}:${clause.source.line}\``);
    }
  }
  if (result.quarantined.length > 0) {
    lines.push("", "## Quarantined source blocks", "", "The following blocks were excluded without copying their contents:", "");
    for (const item of result.quarantined) {
      lines.push(`- \`${markdownInline(item.source.path)}:${item.source.line}\` — ${item.ruleIds.join(", ")}`);
    }
  }
  return `${lines.join("\n")}\n`;
}
