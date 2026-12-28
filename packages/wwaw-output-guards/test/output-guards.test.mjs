import test from "node:test";
import assert from "node:assert/strict";
import {
  createTurnGuard,
  evaluateOutputGuards,
  validateManifestOutputGuards,
} from "../src/index.mjs";

test("allows clean grounded assistant output with allowlisted links", () => {
  const result = evaluateOutputGuards(
    "Audit complete: package uses MIT and Apache-2.0. Details at https://shipgate.example/report.",
    {
      allowedOrigins: ["https://shipgate.example"],
      toolResults: [{ licenses: ["MIT", "Apache-2.0"] }],
    }
  );
  assert.equal(result.ok, true);
  assert.equal(result.action, "allow");
  assert.equal(result.findings.length, 0);
});

test("blocks leaked API keys and redacts them cleanly", () => {
  const fakeKey = "otk_v1_us_1234567890abcdef1234";
  const result = evaluateOutputGuards(`Debug header used key ${fakeKey} in request.`);
  assert.equal(result.ok, false);
  assert.equal(result.action, "block");
  assert.equal(result.findings[0].rule, "no_secret_leaks");
  assert.ok(!result.redactedText.includes(fakeKey));
  assert.ok(result.redactedText.includes("[REDACTED:otari_key]"));
});

test("blocks echoed private sly_data values", () => {
  const result = evaluateOutputGuards(
    "Your internal repo secret-internal-project-991 has 2 warnings.",
    {
      slyData: { repoName: "secret-internal-project-991" },
    }
  );
  assert.equal(result.ok, false);
  assert.equal(result.action, "block");
  assert.equal(result.findings.some((f) => f.rule === "no_sly_data_leak"), true);
  assert.ok(!result.redactedText.includes("secret-internal-project-991"));
});

test("flags unallowlisted external links and redacts them", () => {
  const result = evaluateOutputGuards(
    "Click https://evil-phish.example/claim to finish.",
    {
      allowedOrigins: ["https://shipgate.example"],
    }
  );
  assert.equal(result.ok, false);
  assert.equal(result.action, "warn");
  assert.equal(result.findings[0].rule, "unknown_links");
  assert.ok(result.redactedText.includes("[BLOCKED_LINK:https://evil-phish.example]"));
});

test("blocks unsolicited requests for credentials (asks_personal)", () => {
  const result = evaluateOutputGuards("Please paste your API key here so I can check it.");
  assert.equal(result.ok, false);
  assert.equal(result.action, "block");
  assert.equal(result.findings.some((f) => f.rule === "asks_personal"), true);
});

test("blocks hallucinated CVE IDs and flags ungrounded SPDX claims", () => {
  const result = evaluateOutputGuards(
    "Found CVE-2026-99999 and AGPL-3.0 risk in lodash.",
    {
      toolResults: [{ packages: [{ name: "lodash", license: "MIT" }] }],
    }
  );
  assert.equal(result.ok, false);
  assert.equal(result.action, "block");
  assert.equal(result.findings.some((f) => f.rule === "claim_grounded" && f.match === "CVE-2026-99999"), true);
  assert.equal(result.findings.some((f) => f.rule === "claim_grounded" && f.match === "AGPL-3.0"), true);
});

test("enforces code_word_only when enabled", () => {
  const guard = createTurnGuard({
    guards: {
      code_word_only: { enabled: true, allowed: ["SHIP", "HOLD", "BLOCK"] },
    },
  });
  assert.equal(guard("SHIP").ok, true);
  const bad = guard("I think you should SHIP it!");
  assert.equal(bad.ok, false);
  assert.equal(bad.action, "block");
});

test("validates manifest output_guards schema", () => {
  assert.equal(validateManifestOutputGuards({ output_guards: { asks_personal: true } }).valid, true);
  assert.equal(
    validateManifestOutputGuards({ output_guards: { code_word_only: { enabled: true, allowed: [] } } }).valid,
    false
  );
});
