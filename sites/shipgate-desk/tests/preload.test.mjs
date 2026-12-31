import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";

for (const site of ["shipgate-desk", "spdx-policy-oracle"]) {
  test(`${site} preloads only files that exist, including the agent runner`, () => {
    const root = new URL(`../../${site}/`, import.meta.url);
    const files = [...readFileSync(new URL("index.html", root), "utf8").matchAll(/rel="modulepreload" href="([^"]+)"/g)].map((m) => m[1]);
    for (const file of files) assert.ok(existsSync(new URL(file, root)), file);
    assert.ok(files.includes("./runtime/generated/agent-runner.bundle.js"));
    assert.ok(files.includes("./runtime/ui.js"));
  });
}
