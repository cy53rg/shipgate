import test from "node:test";
import assert from "node:assert/strict";
import { PRESETS, buildNoticeText, runDeterministicAudit } from "../js/audit-engine.js";
import { App } from "../script.js";

test("SaaS AGPL preset triggers BLOCK with AGPL and AWS key findings", () => {
  const res = runDeterministicAudit({
    content: PRESETS["saas-agpl-conflict"].content,
    targetLicense: "Proprietary",
    distributionMode: "saas",
  });
  assert.equal(res.ok, true);
  assert.equal(res.verdict, "BLOCK");
  assert.equal(res.findings.some((f) => f.ruleId === "spdx.network-copyleft"), true);
  assert.equal(res.findings.some((f) => f.ruleId === "secret.aws"), true);
});

test("AI Agent SKILL.md preset catches prompt injection and MPL-2.0", () => {
  const res = runDeterministicAudit({
    content: PRESETS["agent-skill-audit"].content,
    targetLicense: "MIT",
    distributionMode: "open-source-library",
  });
  assert.equal(res.ok, true);
  assert.equal(res.verdict, "BLOCK");
  assert.equal(res.findings.some((f) => f.category === "agent-safety"), true);
  assert.equal(res.findings.some((f) => f.ruleId === "spdx.weak-copyleft"), true);
});

test("Clean MIT preset passes with SHIP verdict and generates NOTICE.txt", () => {
  const state = App.page.loadPreset("clean-mit-release");
  assert.equal(state.verdict, "SHIP");
  const notice = App.page.generateNotice();
  assert.equal(notice.ok, true);
  assert.ok(notice.noticeText.includes("tiny-lru@11.2.1"));
  assert.ok(buildNoticeText(App.page.lastAudit).includes("Apache-2.0"));
});

test("lockReleaseReceipt refuses stale version and locks SHA-256 receipt on matching version", async () => {
  const state = App.page.loadPreset("clean-mit-release");
  const stale = await App.page.lockReleaseReceipt({
    releaseTag: "v2.0.0",
    expectedVersion: state.version + 99,
  });
  assert.equal(stale.ok, false);

  const locked = await App.page.lockReleaseReceipt({
    releaseTag: "v2.0.0",
    expectedVersion: state.version,
  });
  assert.equal(locked.ok, true);
  assert.equal(locked.receipt.releaseTag, "v2.0.0");
  assert.ok(locked.receipt.sha256.length >= 12);
});
