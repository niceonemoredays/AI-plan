import { readdirSync, statSync } from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const roots = ["bin", "src", "scripts", "test"];
const files = [];

function collect(relative) {
  const absolute = path.join(root, relative);
  if (statSync(absolute).isDirectory()) {
    for (const entry of readdirSync(absolute).sort()) collect(path.join(relative, entry));
  } else if (absolute.endsWith(".js")) {
    files.push(absolute);
  }
}

for (const directory of roots) collect(directory);
for (const file of files) {
  const result = spawnSync(process.execPath, ["--check", file], { encoding: "utf8" });
  if (result.status !== 0) {
    process.stderr.write(result.stderr || result.stdout);
    process.exitCode = 1;
  }
}
if (!process.exitCode) process.stdout.write(`Syntax checked ${files.length} JavaScript files.\n`);
