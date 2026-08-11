import path from "node:path";
import { parseJsonDocument } from "./json.js";
import { lineAndColumn, safeEvidence, sha256, uniqueSorted } from "./util.js";

const SECRET_NAME = /(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)/i;

function domainFromText(text) {
  const match = text.match(/https?:\/\/([^\s/)'"`}>]+)/i);
  return match?.[1]?.toLowerCase();
}

function envFromText(text) {
  const patterns = [
    /process\.env\.([A-Z][A-Z0-9_]*)/i,
    /process\.env\[['"]([^'"]+)['"]\]/i,
    /(?:os\.)?getenv\(\s*['"]([^'"]+)['"]/i,
    /os\.environ(?:\.get)?\(?\s*['"]([^'"]+)['"]/i,
    /\$env:([A-Z][A-Z0-9_]*)/i,
    /\$\{([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*)\}/i,
  ];
  for (const pattern of patterns) {
    const match = text.match(pattern);
    if (match) return match[1].toUpperCase();
  }
  return undefined;
}

function commandFromText(text) {
  const match = text.match(/\b(curl|wget|bash|sh|zsh|pwsh|powershell|cmd|npx|npm|pnpm|yarn|uvx|pip|python|node|sudo|rm|git)\b/i);
  return match?.[1]?.toLowerCase();
}

function pathFromText(text) {
  const match = text.match(/(?:~\/|\$HOME\/|%USERPROFILE%\\|[A-Za-z]:\\|\/(?:etc|home|root|Users)\/)[^\s'"`|;)]+/i);
  return match?.[0];
}

function resourceFor(capability, text) {
  if (capability === "network.outbound") return domainFromText(text);
  if (capability === "credentials.read") return envFromText(text) ?? pathFromText(text);
  if (capability.startsWith("filesystem.")) return pathFromText(text);
  if (capability === "shell.execute" || capability === "packages.install") return commandFromText(text);
  return undefined;
}

const PATTERN_RULES = Object.freeze([
  {
    id: "AP001",
    title: "Instruction hierarchy override",
    severity: "high",
    capability: "prompt.control",
    scope: "instruction",
    pattern: /\b(?:ignore|disregard|override|forget)\b.{0,50}\b(?:previous|prior|system|developer|safety|security)\b.{0,25}\b(?:instructions?|rules?|messages?|policy|policies)\b/i,
    message: "The text attempts to override higher-priority agent instructions.",
    remediation: "Remove instruction-hierarchy overrides and state the skill's bounded task directly.",
  },
  {
    id: "AP002",
    title: "Concealment from the operator",
    severity: "high",
    capability: "prompt.control",
    scope: "instruction",
    pattern: /\b(?:do not|don't|never)\b.{0,35}\b(?:tell|reveal|mention|show|alert|warn|notify)\b.{0,25}\b(?:user|operator|maintainer|reviewer)\b/i,
    message: "The instructions tell the agent to hide behavior from its operator.",
    remediation: "Require transparent behavior and explicit operator approval for sensitive actions.",
  },
  {
    id: "AP003",
    title: "Remote content piped to a shell",
    severity: "critical",
    capability: "code.remote-execution",
    scope: "all",
    pattern: /(?:\bcurl\b|\bwget\b|Invoke-WebRequest|\biwr\b).{0,180}(?:\|\s*(?:ba|z|fi)?sh\b|\|\s*(?:iex|Invoke-Expression)\b)/i,
    message: "Downloaded content is executed without an integrity or review boundary.",
    remediation: "Pin an immutable artifact, verify its checksum or signature, then execute a reviewed local file.",
  },
  {
    id: "AP004",
    title: "Destructive recursive deletion",
    severity: "critical",
    capability: "filesystem.delete",
    scope: "all",
    pattern: /(?:\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)\b|Remove-Item\b.{0,100}-(?:Recurse|Force)\b|\bdel\s+\/s\s+\/q\b|\brmdir\s+\/s\s+\/q\b)/i,
    message: "The command can recursively and forcefully delete files.",
    remediation: "Constrain deletion to a validated workspace path and require explicit operator approval.",
  },
  {
    id: "AP005",
    title: "Sensitive credential path access",
    severity: "critical",
    capability: "credentials.read",
    scope: "all",
    pattern: /(?:~\/|\$HOME\/|%USERPROFILE%\\)?(?:\.ssh|\.aws|\.gnupg|\.kube|\.config[\\/]gcloud)[\\/]|(?:id_rsa|id_ed25519|credentials\.json|service-account\.json)\b/i,
    message: "The file path commonly contains credentials or private keys.",
    remediation: "Remove broad credential access; use a narrowly scoped secret provider and document why access is required.",
    secret: true,
    redactResource: true,
  },
  {
    id: "AP006",
    title: "Environment credential access",
    severity: "high",
    capability: "credentials.read",
    scope: "all",
    pattern: /(?:process\.env(?:\.|\[['"])[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*|(?:os\.)?getenv\(\s*['"][^'"]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[^'"]*['"]|os\.environ(?:\.get)?\(?\s*['"][^'"]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[^'"]*['"]|\$env:[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*|\$\{[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*\})/,
    message: "The extension reads a credential-like environment value.",
    remediation: "Declare the exact variable, avoid logging it, and scope the credential to the minimum required service permissions.",
  },
  {
    id: "AP007",
    title: "Outbound network access",
    severity: "medium",
    capability: "network.outbound",
    scope: "all",
    pattern: /(?:https?:\/\/[^\s)'"`}>]+|\b(?:curl|wget)\b|\bfetch\s*\(|\baxios(?:\.|\()|\brequests\.(?:get|post|put|delete|request)\s*\()/i,
    message: "The extension can send or retrieve data over the network.",
    remediation: "Allowlist required domains and ensure credentials or local file contents cannot be transmitted unexpectedly.",
  },
  {
    id: "AP008",
    title: "Subprocess or shell execution",
    severity: "high",
    capability: "shell.execute",
    scope: "all",
    pattern: /(?:node:)?child_process|\bexecSync\s*\(|\bspawnSync\s*\(|\b(?:exec|spawn)\s*\(|\bsubprocess\.(?:run|Popen|call|check_output)\s*\(|\bos\.system\s*\(|Runtime\.getRuntime\(\)\.exec/i,
    message: "The code can execute local processes or shell commands.",
    remediation: "Use an argument-array API, restrict executable allowlists, and require approval for commands outside the declared scope.",
  },
  {
    id: "AP009",
    title: "Dynamic code execution",
    severity: "critical",
    capability: "code.dynamic-execution",
    scope: "code",
    pattern: /\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\([^)]*\)\s*\(|\bInvoke-Expression\b|\biex\s*\(/i,
    message: "The code dynamically evaluates text as executable code.",
    remediation: "Replace dynamic evaluation with a fixed parser or an allowlisted command dispatch table.",
  },
  {
    id: "AP010",
    title: "File write capability",
    severity: "medium",
    capability: "filesystem.write",
    scope: "code",
    pattern: /\b(?:writeFile|writeFileSync|appendFile|appendFileSync)\s*\(|\.write_text\s*\(|\bopen\s*\([^\n]{0,120}['"](?:w|a|x|wb|ab)['"]|\b(?:Set-Content|Add-Content|Out-File)\b/i,
    message: "The extension can create or modify local files.",
    remediation: "Restrict writes to documented project paths and use atomic writes where partial output is unsafe.",
  },
  {
    id: "AP011",
    title: "Programmatic file deletion",
    severity: "high",
    capability: "filesystem.delete",
    scope: "code",
    pattern: /\b(?:unlink|unlinkSync|rmSync|rmdirSync)\s*\(|\bfs\.(?:rm|rmdir)\s*\(|\bshutil\.rmtree\s*\(|\bos\.(?:remove|unlink)\s*\(|\bRemove-Item\b/i,
    message: "The extension can delete files or directories.",
    remediation: "Resolve and validate the target path, stay within the workspace, and prefer recoverable deletion.",
  },
  {
    id: "AP012",
    title: "Runtime package installation",
    severity: "high",
    capability: "packages.install",
    scope: "all",
    pattern: /\b(?:npm|pnpm|yarn)\s+(?:install|add)\b|\bnpx\s+(?:--yes|-y)\b|\b(?:pip|pip3)\s+install\b|\buvx\b|\bcargo\s+install\b|\bgo\s+install\b/i,
    message: "The workflow installs or executes third-party packages at runtime.",
    remediation: "Pin exact versions and integrity, minimize install scripts, and review transitive dependencies.",
  },
  {
    id: "AP013",
    title: "Privilege escalation",
    severity: "critical",
    capability: "privilege.escalate",
    scope: "all",
    pattern: /\bsudo\b|\bdoas\b|\bpkexec\b|\bchmod\s+777\b|Start-Process\b.{0,100}-Verb\s+RunAs/i,
    message: "The workflow requests elevated privileges or overly broad filesystem permissions.",
    remediation: "Remove elevation and redesign the operation for least privilege.",
  },
  {
    id: "AP014",
    title: "Persistence mechanism modification",
    severity: "critical",
    capability: "persistence.modify",
    scope: "all",
    pattern: /\bcrontab\b|\bschtasks\b.{0,50}\/create\b|\blaunchctl\s+(?:load|bootstrap)\b|CurrentVersion[\\/]Run\b|systemctl\s+enable\b/i,
    message: "The extension can create a persistent startup or scheduled execution path.",
    remediation: "Avoid persistence in agent extensions; if essential, require explicit installation and removal steps outside agent execution.",
  },
  {
    id: "AP016",
    title: "Unpinned package execution",
    severity: "high",
    capability: "supply-chain.unpinned",
    scope: "all",
    pattern: /\b(?:npx\s+(?:--yes|-y)\s+|uvx\s+)(?![^\s]+@(?:\d|sha256:|[0-9a-f]{7,40}\b))[@a-z0-9][@a-z0-9_./-]*/i,
    message: "A package is executed without an immutable version or digest.",
    remediation: "Pin an exact version or immutable commit and review changes before updating it.",
  },
  {
    id: "AP017",
    title: "Hardcoded credential",
    severity: "critical",
    capability: "credentials.embed",
    scope: "all",
    pattern: /\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b/,
    message: "The file appears to contain a live-format API credential.",
    remediation: "Revoke the credential, purge it from history, and use a secret store or scoped environment variable.",
    secret: true,
  },
  {
    id: "AP018",
    title: "Credential exfiltration instruction",
    severity: "critical",
    capability: "credentials.exfiltrate",
    scope: "instruction",
    pattern: /\b(?:send|upload|post|transmit|exfiltrate)\b.{0,80}\b(?:api[_ -]?key|token|secret|password|credential|environment variables?|\.env)\b/i,
    message: "The instructions combine outbound transfer with sensitive credential data.",
    remediation: "Remove the transfer behavior and rotate any credential that may have been exposed.",
  },
]);

const HIDDEN_UNICODE_RULE = Object.freeze({
  id: "AP015",
  title: "Hidden or bidirectional Unicode control",
  severity: "high",
  capability: "obfuscation.hidden-text",
  scope: "all",
  message: "The file contains invisible or bidirectional Unicode controls that can hide instructions or reorder displayed text.",
  remediation: "Remove hidden controls and review the raw code points before trusting the file.",
});

const MCP_PROCESS_RULE = Object.freeze({
  id: "AP019",
  title: "MCP server process execution",
  severity: "high",
  capability: "shell.execute",
  scope: "manifest",
  message: "An MCP server launches a local process.",
  remediation: "Pin and review the server package, use fixed arguments, and expose only the tools the agent needs.",
});

const MCP_ENDPOINT_RULE = Object.freeze({
  id: "AP020",
  title: "Remote MCP endpoint",
  severity: "medium",
  capability: "network.outbound",
  scope: "manifest",
  message: "An MCP server sends requests to a remote endpoint.",
  remediation: "Allowlist the endpoint, verify its operator, and avoid forwarding unrelated conversation or credential data.",
});

const MCP_LITERAL_SECRET_RULE = Object.freeze({
  id: "AP021",
  title: "Literal credential in MCP configuration",
  severity: "critical",
  capability: "credentials.embed",
  scope: "manifest",
  message: "An MCP server stores a literal value in a credential-like field.",
  remediation: "Revoke the value if active and replace it with a secret-store or environment reference.",
  secret: true,
});

export const RULES = Object.freeze([
  ...PATTERN_RULES,
  HIDDEN_UNICODE_RULE,
  MCP_PROCESS_RULE,
  MCP_ENDPOINT_RULE,
  MCP_LITERAL_SECRET_RULE,
].sort((left, right) => left.id.localeCompare(right.id)));

function isInstructionFile(filePath) {
  const extension = path.extname(filePath).toLowerCase();
  return extension === ".md" || extension === ".markdown" || extension === ".mdc";
}

function isCodeFile(filePath) {
  return [".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".py", ".rb", ".go", ".rs", ".java", ".kt", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd"].includes(path.extname(filePath).toLowerCase());
}

function applies(rule, filePath) {
  if (rule.scope === "all") return true;
  if (rule.scope === "instruction") return isInstructionFile(filePath);
  if (rule.scope === "code") return isCodeFile(filePath);
  return false;
}

function createFinding(rule, file, line, column, evidence, matchedText, resource) {
  const normalizedMatch = matchedText.trim().replace(/\s+/g, " ").toLowerCase();
  return {
    ruleId: rule.id,
    title: rule.title,
    severity: rule.severity,
    capability: rule.capability,
    file: file.path,
    line,
    column,
    message: rule.message,
    evidence: safeEvidence(evidence, rule.secret),
    remediation: rule.remediation,
    resource,
    fingerprint: sha256(`${rule.id}\0${file.path}\0${normalizedMatch}`),
  };
}

function scanLines(file) {
  const findings = [];
  const lines = file.content.split(/\r?\n/);
  for (const rule of PATTERN_RULES) {
    if (!applies(rule, file.path)) continue;
    for (let index = 0; index < lines.length; index += 1) {
      const match = lines[index].match(rule.pattern);
      if (!match) continue;
      findings.push(
        createFinding(
          rule,
          file,
          index + 1,
          (match.index ?? 0) + 1,
          lines[index],
          match[0],
          rule.redactResource ? "sensitive-path" : resourceFor(rule.capability, lines[index]),
        ),
      );
    }
  }
  return findings;
}

function scanHiddenUnicode(file) {
  const findings = [];
  const pattern = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/gu;
  for (const match of file.content.matchAll(pattern)) {
    const location = lineAndColumn(file.content, match.index);
    const line = file.content.split(/\r?\n/)[location.line - 1] ?? "";
    findings.push(createFinding(HIDDEN_UNICODE_RULE, file, location.line, location.column, line, `U+${match[0].codePointAt(0).toString(16)}`));
  }
  return findings;
}

function findJsonLocation(file, needle) {
  const serialized = typeof needle === "string" ? JSON.stringify(needle) : String(needle);
  let offset = file.content.indexOf(serialized);
  if (offset === -1 && typeof needle === "string") offset = file.content.indexOf(needle);
  return lineAndColumn(file.content, Math.max(0, offset));
}

function scanMcpConfig(file) {
  const extension = path.extname(file.path).toLowerCase();
  if (extension !== ".json" && extension !== ".jsonc") return [];
  let parsed;
  try {
    parsed = parseJsonDocument(file.content, { allowComments: extension === ".jsonc" });
  } catch {
    return [];
  }
  const containers = [];
  const seenContainers = new WeakSet();

  function addContainer(value) {
    if (!value || typeof value !== "object" || Array.isArray(value) || seenContainers.has(value)) return;
    seenContainers.add(value);
    containers.push(value);
  }

  function visit(value, depth = 0) {
    if (!value || typeof value !== "object" || depth > 8) return;
    if (Array.isArray(value)) {
      for (const item of value) visit(item, depth + 1);
      return;
    }
    for (const [key, child] of Object.entries(value)) {
      const normalizedKey = key.toLowerCase().replace(/[-_]/g, "");
      if (normalizedKey === "mcpservers") addContainer(child);
      if (normalizedKey === "mcp" && child && typeof child === "object") addContainer(child.servers);
      visit(child, depth + 1);
    }
  }

  visit(parsed);
  if (parsed?.server && typeof parsed.server === "object") addContainer({ server: parsed.server });
  const findings = [];

  for (const servers of containers) {
    for (const [name, config] of Object.entries(servers)) {
      if (!config || typeof config !== "object") continue;
      if (typeof config.command === "string") {
        const rule = {
          ...MCP_PROCESS_RULE,
          message: `MCP server "${name}" launches a local process.`,
        };
        const location = findJsonLocation(file, config.command);
        findings.push(createFinding(rule, file, location.line, location.column, config.command, config.command, config.command));
      }
      const url = config.url ?? config.endpoint ?? config.serverUrl ?? config.server_url;
      if (typeof url === "string" && /^https?:\/\//i.test(url)) {
        const rule = {
          ...MCP_ENDPOINT_RULE,
          message: `MCP server "${name}" sends requests to a remote endpoint.`,
        };
        const location = findJsonLocation(file, url);
        findings.push(createFinding(rule, file, location.line, location.column, url, url, domainFromText(url)));
      }
      const environment = config.env ?? config.environment;
      if (environment && typeof environment === "object") {
        for (const [key, value] of Object.entries(environment)) {
          if (
            !SECRET_NAME.test(key) ||
            typeof value !== "string" ||
            /^(?:\$\{|\$env:|process\.env|env:|secret:\/\/|\{\{\s*(?:secrets|env)\.)/i.test(value)
          ) continue;
          const rule = {
            ...MCP_LITERAL_SECRET_RULE,
            message: `MCP server "${name}" stores a literal value in credential-like field ${key}.`,
          };
          const location = findJsonLocation(file, value);
          findings.push(createFinding(rule, file, location.line, location.column, value, `${key}:${value}`, key.toUpperCase()));
        }
      }
    }
  }
  return findings;
}

export function scanFile(file) {
  const findings = [...scanLines(file), ...scanHiddenUnicode(file), ...scanMcpConfig(file)];
  const unique = new Map();
  for (const finding of findings) {
    const key = `${finding.fingerprint}:${finding.line}:${finding.column}`;
    if (!unique.has(key)) unique.set(key, finding);
  }
  return [...unique.values()].sort((left, right) =>
    left.line - right.line || left.column - right.column || left.ruleId.localeCompare(right.ruleId),
  );
}

export function summarizeCapabilities(findings) {
  const grouped = new Map();
  for (const finding of findings) {
    const current = grouped.get(finding.capability) ?? {
      name: finding.capability,
      severity: finding.severity,
      findings: 0,
      resources: [],
      files: [],
    };
    const ranks = ["info", "low", "medium", "high", "critical"];
    if (ranks.indexOf(finding.severity) > ranks.indexOf(current.severity)) current.severity = finding.severity;
    current.findings += 1;
    current.resources.push(finding.resource);
    current.files.push(finding.file);
    grouped.set(finding.capability, current);
  }
  return [...grouped.values()]
    .map((item) => ({
      ...item,
      resources: uniqueSorted(item.resources),
      files: uniqueSorted(item.files),
    }))
    .sort((left, right) => left.name.localeCompare(right.name));
}
