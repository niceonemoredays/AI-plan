function stripCommentsPreservingOffsets(content) {
  const output = [...content];
  let inString = false;
  let escaped = false;
  let lineComment = false;
  let blockComment = false;

  for (let index = 0; index < content.length; index += 1) {
    const char = content[index];
    const next = content[index + 1];
    if (lineComment) {
      if (char === "\n" || char === "\r") lineComment = false;
      else output[index] = " ";
      continue;
    }
    if (blockComment) {
      if (char === "*" && next === "/") {
        output[index] = " ";
        output[index + 1] = " ";
        blockComment = false;
        index += 1;
      } else if (char !== "\n" && char !== "\r") output[index] = " ";
      continue;
    }
    if (inString) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') {
      inString = true;
      continue;
    }
    if (char === "/" && next === "/") {
      output[index] = " ";
      output[index + 1] = " ";
      lineComment = true;
      index += 1;
      continue;
    }
    if (char === "/" && next === "*") {
      output[index] = " ";
      output[index + 1] = " ";
      blockComment = true;
      index += 1;
    }
  }
  return output.join("");
}

function stripTrailingCommasPreservingOffsets(content) {
  const output = [...content];
  let inString = false;
  let escaped = false;
  for (let index = 0; index < content.length; index += 1) {
    const char = content[index];
    if (inString) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') {
      inString = true;
      continue;
    }
    if (char !== ",") continue;
    let cursor = index + 1;
    while (/\s/.test(content[cursor] ?? "")) cursor += 1;
    if (content[cursor] === "}" || content[cursor] === "]") output[index] = " ";
  }
  return output.join("");
}

export function parseJsonDocument(content, options = {}) {
  if (!options.allowComments) return JSON.parse(content);
  return JSON.parse(stripTrailingCommasPreservingOffsets(stripCommentsPreservingOffsets(content)));
}
