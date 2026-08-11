#!/usr/bin/env node
import { runCli } from "../src/cli.js";
import { sanitizeErrorMessage } from "../src/util.js";

try {
  process.exitCode = await runCli();
} catch (error) {
  process.stderr.write(`agent-permit: ${sanitizeErrorMessage(error.message)}\n`);
  process.exitCode = 2;
}
