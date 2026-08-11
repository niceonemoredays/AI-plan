import assert from "node:assert/strict";
import test from "node:test";
import { parseJsonDocument } from "../src/json.js";

test("JSONC parser accepts comments and trailing commas without changing strings", () => {
  const parsed = parseJsonDocument(`{
    // comment
    "url": "https://example.test/a//b",
    "items": [1, 2,],
  }`, { allowComments: true });
  assert.equal(parsed.url, "https://example.test/a//b");
  assert.deepEqual(parsed.items, [1, 2]);
});

test("strict JSON parsing still rejects comments", () => {
  assert.throws(() => parseJsonDocument('{ // comment\n "ok": true }'), SyntaxError);
});
