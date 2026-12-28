import test from "node:test";
import assert from "node:assert/strict";
import { evaluateCompatibility, getCatalogSummary } from "../js/spdx-engine.js";

test("catalog returns supported SPDX licenses", () => {
  const cat = getCatalogSummary();
  assert.equal(cat.ok, true);
  assert.ok(cat.licenses.length >= 10);
});

test("blocks AGPL-3.0-only for Proprietary SaaS release", () => {
  const res = evaluateCompatibility("Proprietary", ["MIT", "AGPL-3.0-only"], "saas");
  assert.equal(res.verdict, "BLOCK");
  const agpl = res.evaluations.find((e) => e.license === "AGPL-3.0-only");
  assert.equal(agpl.status, "BLOCK");
});

test("ships cleanly for MIT + Apache-2.0 on Proprietary SaaS", () => {
  const res = evaluateCompatibility("Proprietary", ["MIT", "Apache-2.0", "ISC"], "saas");
  assert.equal(res.verdict, "SHIP");
});

test("blocks GPL-2.0-only when target is Apache-2.0", () => {
  const res = evaluateCompatibility("Apache-2.0", ["MIT", "GPL-2.0-only"], "open-source-library");
  assert.equal(res.verdict, "BLOCK");
});
