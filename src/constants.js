export const VERSION = "0.4.0";
export const POLICY_SCHEMA_VERSION = 1;
export const LOCK_SCHEMA_VERSION = 2;

export const SEVERITIES = ["info", "low", "medium", "high", "critical"];

export const SEVERITY_WEIGHT = Object.freeze({
  info: 0,
  low: 1,
  medium: 4,
  high: 10,
  critical: 25,
});

export const DEFAULT_EXCLUDES = Object.freeze([
  ".git/**",
  "node_modules/**",
  "vendor/**",
  "dist/**",
  "build/**",
  "coverage/**",
  ".venv/**",
  "venv/**",
  "__pycache__/**",
  ".agent-permit.lock.json",
]);

export const TEXT_EXTENSIONS = new Set([
  ".md",
  ".markdown",
  ".json",
  ".jsonc",
  ".yaml",
  ".yml",
  ".toml",
  ".js",
  ".cjs",
  ".mjs",
  ".jsx",
  ".ts",
  ".tsx",
  ".py",
  ".rb",
  ".go",
  ".rs",
  ".java",
  ".kt",
  ".sh",
  ".bash",
  ".zsh",
  ".fish",
  ".ps1",
  ".bat",
  ".cmd",
]);

export const SPECIAL_TEXT_FILES = new Set([
  "codeowners",
  "copying",
  "dockerfile",
  "license",
  "makefile",
  "justfile",
  "skill.md",
  "agents.md",
  "claude.md",
  "gemini.md",
]);

export const DEFAULT_POLICY = Object.freeze({
  schemaVersion: POLICY_SCHEMA_VERSION,
  failOnSeverity: "high",
  failOnCapabilityDrift: true,
  denyCapabilities: ["persistence.modify", "privilege.escalate"],
  allowDomains: [],
  allowEnvironment: [],
  ignore: [],
  exceptions: [],
  limits: {
    maxFiles: 5000,
    maxFileSizeBytes: 524288,
  },
});
