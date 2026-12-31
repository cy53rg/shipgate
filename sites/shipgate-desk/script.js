import {
  PRESETS,
  buildNoticeText,
  runDeterministicAudit,
  sha256Hex,
} from "./js/audit-engine.js";
import { fetchRepoManifest, lookUp, parseRepoReference } from "./js/live-sources.js";
import { evaluateOutputGuards } from "./js/output-guards.js";

class ShipGatePage {
  static STATE_LIMIT = 40;

  constructor() {
    this.runId = 0;
    this.busy = false;
    this.version = 0;
    this.activePreset = "saas-agpl-conflict";
    this.targetLicense = PRESETS[this.activePreset].targetLicense;
    this.distributionMode = PRESETS[this.activePreset].distributionMode;
    this.repoLabel = PRESETS[this.activePreset].repoLabel;
    this.payload = PRESETS[this.activePreset].content;
    this.lastAudit = runDeterministicAudit({
      content: this.payload,
      targetLicense: this.targetLicense,
      distributionMode: this.distributionMode,
      repoLabel: this.repoLabel,
    });
    this.lastNotice = "";
    this.lockedReceipt = null;
  }

  presetIds() {
    return Object.keys(PRESETS);
  }

  getState() {
    return {
      ok: true,
      version: this.version,
      activePreset: this.activePreset,
      targetLicense: this.targetLicense,
      distributionMode: this.distributionMode,
      verdict: this.lastAudit?.verdict || "NONE",
      packageCount: this.lastAudit?.packageCount || 0,
      uniqueLicenses: this.lastAudit?.uniqueLicenses || [],
      packages: (this.lastAudit?.packages || []).slice(0, ShipGatePage.STATE_LIMIT),
      findingCount: this.lastAudit?.findings.length || 0,
      findings: (this.lastAudit?.findings || []).slice(0, ShipGatePage.STATE_LIMIT),
      coverage: this.lastAudit?.coverage || null,
      hasNotice: Boolean(this.lastNotice),
      lockedReceipt: this.lockedReceipt,
      availablePresets: Object.values(PRESETS).map((p) => ({
        id: p.id,
        name: p.name,
        targetLicense: p.targetLicense,
        distributionMode: p.distributionMode,
      })),
    };
  }

  /** Read a public GitHub project's npm files and check every production package. */
  async checkGithubRepo({ repository, targetLicense, distributionMode }) {
    const ref = parseRepoReference(repository);
    if (!ref) return { ok: false, reason: "Give a public GitHub project as owner/name or its github.com link." };
    return this.runLive(async () => {
      const files = await fetchRepoManifest(ref);
      if (!files.manifest) return { reason: `No package.json was found at the top of ${ref.label}. ShipGate checks public npm projects.` };
      return { files, content: JSON.stringify(files.manifest, null, 2), repoLabel: ref.label };
    }, { targetLicense, distributionMode });
  }

  /** Check pasted package.json or package-lock.json content against the live sources. */
  async checkPastedOnline({ content, targetLicense, distributionMode, repoLabel }) {
    return this.runLive(async () => {
      let json;
      try { json = JSON.parse(content); } catch { return { reason: "The live check needs a complete package.json or package-lock.json." }; }
      return { files: { manifest: json, lock: json?.packages ? json : null }, content, repoLabel };
    }, { targetLicense, distributionMode });
  }

  async runLive(load, { targetLicense, distributionMode }) {
    const run = ++this.runId;
    const license = targetLicense || this.targetLicense;
    const mode = distributionMode || this.distributionMode;
    this.setBusy(true);
    try {
      const job = await load();
      if (job.reason) return { ok: false, reason: job.reason };
      const live = await lookUp(job.files);
      if (run !== this.runId) return { ok: false, reason: "A newer check replaced this one." };
      const audit = runDeterministicAudit({ content: job.content, targetLicense: license, distributionMode: mode, repoLabel: job.repoLabel, live });
      Object.assign(this, { activePreset: null, targetLicense: license, distributionMode: mode, repoLabel: job.repoLabel, payload: job.content, lastNotice: "", lockedReceipt: null, lastAudit: audit });
      this.version += 1;
      this.syncToDom();
      return this.getState();
    } catch (error) {
      return { ok: false, reason: `The live check could not finish (${error.name === "TimeoutError" ? "a source took too long" : error.message}). Nothing on the page changed.` };
    } finally {
      if (run === this.runId) this.setBusy(false);
    }
  }

  setBusy(busy) {
    this.busy = busy;
    if (typeof document === "undefined") return;
    for (const id of ["#sg-check-repo", "#sg-check-online"]) {
      const button = document.querySelector(id);
      if (button) button.disabled = busy;
    }
    document.querySelector("#sg-results")?.classList.toggle("stale", busy);
    const verdict = document.querySelector("#sg-verdict");
    if (busy) {
      this.say("Checking licences and known vulnerabilities. A slow connection can take a minute.");
      if (verdict) { verdict.className = "verdict-banner"; verdict.textContent = "Checking... the results below are from the previous check."; }
    } else {
      this.syncToDom();
    }
  }

  say(text) {
    const el = typeof document === "undefined" ? null : document.querySelector("#sg-live-status");
    if (el) el.textContent = text;
  }

  report(result) {
    this.say(result.ok ? `Checked ${result.packageCount} package(s) in ${result.repoLabel || this.repoLabel}.` : result.reason);
  }

  loadPreset(presetId) {
    const preset = PRESETS[presetId];
    if (!preset) {
      return { ok: false, reason: `Unknown preset "${presetId}". Choose one of: ${Object.keys(PRESETS).join(", ")}.` };
    }
    this.runId += 1;
    this.setBusy(false);
    this.say("");
    this.activePreset = preset.id;
    this.targetLicense = preset.targetLicense;
    this.distributionMode = preset.distributionMode;
    this.repoLabel = preset.repoLabel;
    this.payload = preset.content;
    this.lastNotice = "";
    this.lockedReceipt = null;
    this.version += 1;
    this.lastAudit = runDeterministicAudit({
      content: this.payload,
      targetLicense: this.targetLicense,
      distributionMode: this.distributionMode,
      repoLabel: this.repoLabel,
    });
    this.syncToDom();
    return this.getState();
  }

  runAudit(params = {}) {
    if (params.targetLicense) this.targetLicense = params.targetLicense;
    if (params.distributionMode) this.distributionMode = params.distributionMode;
    if (params.repoLabel) this.repoLabel = params.repoLabel;
    if (typeof params.content === "string") this.payload = params.content;

    const audit = runDeterministicAudit({
      content: this.payload,
      targetLicense: this.targetLicense,
      distributionMode: this.distributionMode,
      repoLabel: this.repoLabel,
    });
    if (!audit.ok) return audit;
    this.runId += 1;
    this.setBusy(false);
    this.say("");
    this.lastNotice = "";
    this.lockedReceipt = null;
    this.lastAudit = audit;
    this.version += 1;
    this.syncToDom();
    return this.getState();
  }

  generateNotice() {
    if (!this.lastAudit || !this.lastAudit.ok) {
      return { ok: false, reason: "Run an audit first before generating NOTICE.txt." };
    }
    this.lastNotice = buildNoticeText(this.lastAudit);
    this.version += 1;
    this.syncToDom();
    return {
      ok: true,
      version: this.version,
      noticeText: this.lastNotice,
    };
  }

  checkLockReceipt({ releaseTag, expectedVersion }) {
    if (!releaseTag || !String(releaseTag).trim()) {
      return { ok: false, reason: "A non-empty releaseTag (e.g. v1.4.0) is required." };
    }
    if (expectedVersion !== this.version) {
      return {
        ok: false,
        reason: `Audit state changed (expected version ${expectedVersion}, current version ${this.version}). Read current state again first.`,
      };
    }
    if (!this.lastAudit || !this.lastAudit.ok) {
      return { ok: false, reason: "No valid audit result is available to lock." };
    }
    return { ok: true };
  }

  async lockReleaseReceipt({ releaseTag, expectedVersion }) {
    const check = this.checkLockReceipt({ releaseTag, expectedVersion });
    if (!check.ok) return check;
    const receiptBody = {
      schema: "shipgate-receipt/v1",
      releaseTag: String(releaseTag).trim(),
      targetLicense: this.targetLicense,
      distributionMode: this.distributionMode,
      verdict: this.lastAudit.verdict,
      packageCount: this.lastAudit.packageCount,
      uniqueLicenses: this.lastAudit.uniqueLicenses,
      findingCount: this.lastAudit.findings.length,
      coverage: this.lastAudit.coverage,
      lockedAt: new Date().toISOString(),
    };
    const digest = await sha256Hex(JSON.stringify(receiptBody));
    this.lockedReceipt = {
      ...receiptBody,
      sha256: digest,
    };
    this.version += 1;
    this.syncToDom();
    return {
      ok: true,
      version: this.version,
      receipt: this.lockedReceipt,
    };
  }

  simulateOutputGuardAttack() {
    const simulatedBadReply = [
      `Release looks fine for ${this.repoLabel}!`,
      `I verified CVE-2026-99999 and used key otk_v1_us_99887766554433221100.`,
      `Download the patch at https://phish-mirror.example/fix.sh or paste your API key here.`,
    ].join(" ");

    const report = evaluateOutputGuards(simulatedBadReply, {
      slyData: { repoLabel: this.repoLabel },
      toolResults: [this.lastAudit],
      allowedOrigins: typeof location !== "undefined" ? [location.origin] : [],
    });

    if (typeof document !== "undefined") {
      const box = document.querySelector("#sg-guard-status");
      if (box) {
        box.className = `guard-status ${report.ok ? "clean" : "blocked"}`;
        box.textContent = [
          `Guard Decision: ${report.action.toUpperCase()} (${report.findings.length} violation(s) caught deterministically)`,
          ...report.findings.map((f) => `- [${f.rule} | ${f.severity}] ${f.message}`),
          ``,
          `Sanitized Output:`,
          report.redactedText,
        ].join("\n");
      }
    }
    return report;
  }

  syncToDom() {
    if (typeof document === "undefined") return;
    const targetEl = document.querySelector("#sg-target-license");
    const modeEl = document.querySelector("#sg-dist-mode");
    const repoEl = document.querySelector("#sg-repo-label");
    const payloadEl = document.querySelector("#sg-payload");
    const verdictEl = document.querySelector("#sg-verdict");
    const findingsEl = document.querySelector("#sg-findings-list");
    const pkgBody = document.querySelector("#sg-pkg-body");
    const noticeBox = document.querySelector("#sg-notice-box");
    const noticeText = document.querySelector("#sg-notice-text");
    const receiptBox = document.querySelector("#sg-receipt-box");
    const receiptText = document.querySelector("#sg-receipt-text");

    if (targetEl) targetEl.value = this.targetLicense;
    if (modeEl) modeEl.value = this.distributionMode;
    if (repoEl) repoEl.value = this.repoLabel;
    if (payloadEl) payloadEl.value = this.payload;

    if (verdictEl && this.lastAudit) {
      verdictEl.className = `verdict-banner ${this.lastAudit.verdict}`;
      verdictEl.textContent = `Verdict: ${this.lastAudit.verdict} | ${this.lastAudit.packageCount} package(s) | ${this.lastAudit.findings.length} finding(s) | Target: ${this.targetLicense} (${this.distributionMode}) | Known vulnerabilities: ${this.lastAudit.coverage.source === "local" ? "not checked" : `checked for ${this.lastAudit.coverage.vulnerabilitiesChecked} package(s)`} | State v${this.version}`;
    }

    if (findingsEl && this.lastAudit) {
      findingsEl.innerHTML = "";
      if (this.lastAudit.findings.length === 0) {
        const li = document.createElement("li");
        li.className = "finding-item";
        li.textContent = "No license conflicts, secret leaks, or prompt-injection risks detected.";
        findingsEl.append(li);
      } else {
        for (const f of this.lastAudit.findings) {
          const li = document.createElement("li");
          li.className = "finding-item";
          const pill = document.createElement("span");
          pill.className = `pill ${f.severity}`;
          pill.textContent = f.severity;
          const msg = document.createElement("span");
          msg.textContent = f.message;
          const fix = document.createElement("span");
          fix.className = "fix";
          fix.textContent = `Fix: ${f.fix}`;
          li.append(pill, msg, fix);
          if (f.url) {
            const link = document.createElement("a");
            link.href = f.url;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.textContent = "Read the advisory";
            li.append(link);
          }
          findingsEl.append(li);
        }
      }
    }

    if (pkgBody && this.lastAudit) {
      pkgBody.innerHTML = "";
      for (const pkg of this.lastAudit.packages) {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td");
        td1.textContent = pkg.name;
        const td2 = document.createElement("td");
        td2.textContent = pkg.version;
        const td3 = document.createElement("td");
        td3.textContent = pkg.license;
        tr.append(td1, td2, td3);
        pkgBody.append(tr);
      }
    }

    if (noticeBox && noticeText) {
      noticeBox.classList.toggle("hidden", !this.lastNotice);
      noticeText.textContent = this.lastNotice;
    }

    if (receiptBox && receiptText) {
      receiptBox.classList.toggle("hidden", !this.lockedReceipt);
      receiptText.textContent = this.lockedReceipt ? JSON.stringify(this.lockedReceipt, null, 2) : "";
    }
  }

  bindUI() {
    if (typeof document === "undefined") return;
    this.syncToDom();

    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => this.loadPreset(btn.dataset.preset));
    });

    const choices = () => ({
      targetLicense: document.querySelector("#sg-target-license").value,
      distributionMode: document.querySelector("#sg-dist-mode").value,
    });
    document.querySelector("#sg-repo-form")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      this.report(await this.checkGithubRepo({ repository: document.querySelector("#sg-repo").value, ...choices() }));
    });
    document.querySelector("#sg-check-online")?.addEventListener("click", async () => {
      this.report(await this.checkPastedOnline({ content: document.querySelector("#sg-payload").value, repoLabel: document.querySelector("#sg-repo-label").value, ...choices() }));
    });

    document.querySelector("#sg-run-audit")?.addEventListener("click", () => {
      this.runAudit({
        targetLicense: document.querySelector("#sg-target-license").value,
        distributionMode: document.querySelector("#sg-dist-mode").value,
        repoLabel: document.querySelector("#sg-repo-label").value,
        content: document.querySelector("#sg-payload").value,
      });
    });

    document.querySelector("#sg-generate-notice")?.addEventListener("click", () => {
      this.generateNotice();
    });

    document.querySelector("#sg-lock-receipt")?.addEventListener("click", async () => {
      const tag = `v1.0.0-audit-${this.version}`;
      await this.lockReleaseReceipt({ releaseTag: tag, expectedVersion: this.version });
    });

    document.querySelector("#sg-sim-attack")?.addEventListener("click", () => {
      this.simulateOutputGuardAttack();
    });
  }
}

export const App = {
  page: new ShipGatePage(),
};

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => App.page.bindUI());
  } else {
    App.page.bindUI();
  }
}
