import { App } from "./script.js";
import { evaluateOutputGuards } from "./js/output-guards.js";

export class AssistantMount {
  static GREETING = "Name a public GitHub npm project and I will check its licences and known vulnerabilities. I can also explain findings, generate NOTICE.txt, and lock a SHA-256 compliance receipt.";

  static DIALOGS = {
    lock_release_receipt: {
      title: "Lock SHA-256 compliance receipt?",
      sentence: "This will generate and lock a SHA-256 receipt for the release tag and current audit state below.",
      confirm: "Lock receipt",
      decline: "Keep editing",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;

      const needsKey = !booted.engine.mockLLM
        && !booted.engine.publisherFundedLLM
        && (!booted.engine.byokKey || booted.engine.byokKey === "demo");
      status.textContent = needsKey
        ? "Assistant needs your AI provider key. Add it in AI model settings below."
        : "Assistant connected to ShipGate Desk (output guards active).";
      if (!needsKey) {
        const first = document.querySelector("#ns-msgs .ns-msg.bot");
        if (first) first.textContent = AssistantMount.GREETING;
      }

      AssistantMount.watchAssistantOutputs();
      return booted.engine;
    } catch (error) {
      status.textContent = "The assistant could not load. You can still use the local compliance workbench directly.";
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  /**
   * Post-turn output_guards observer (Issue #322 + Idea #134).
   * Inspects rendered bot messages deterministically and surfaces guard status.
   */
  static watchAssistantOutputs() {
    const msgs = document.querySelector("#ns-msgs");
    const guardBox = document.querySelector("#sg-guard-status");
    if (!msgs || !guardBox || typeof MutationObserver === "undefined") return;

    const observer = new MutationObserver(() => {
      const botMsgs = msgs.querySelectorAll(".ns-msg.bot");
      const latest = botMsgs[botMsgs.length - 1];
      if (!latest || latest.dataset.guardChecked === "1") return;
      const text = latest.textContent || "";
      if (!text.trim() || text === AssistantMount.GREETING) return;
      latest.dataset.guardChecked = "1";

      const report = evaluateOutputGuards(text, {
        slyData: { repoLabel: App.page.repoLabel },
        toolResults: [App.page.getState()],
        allowedOrigins: [location.origin, "https://osv.dev"],
      });
      guardBox.className = `guard-status ${report.ok ? "clean" : "blocked"}`;
      guardBox.textContent = report.ok
        ? `Post-Turn Guard: ALLOW (0 violations on latest assistant reply at ${report.checkedAt}).`
        : [
          `Post-Turn Guard: ${report.action.toUpperCase()} (${report.findings.length} violation(s) flagged)`,
          ...report.findings.map((f) => `- [${f.rule} | ${f.severity}] ${f.message}`),
        ].join("\n");
    });

    observer.observe(msgs, { childList: true, subtree: true });
  }

  static async review(items) {
    const pageOrigin = new URL(document.URL).origin;
    if (items.length === 1 && items[0].origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const args = items[0].arguments || {};
      const check = App.page.checkLockReceipt(args);
      if (!check.ok) {
        throw new Error(check.reason);
      }
      const cfg = AssistantMount.DIALOGS[items[0].action];
      const state = App.page.getState();
      return AssistantMount.openDialog({
        ...cfg,
        details: [
          `Release tag: ${args.releaseTag}`,
          `Verdict: ${state.verdict}`,
          `Target license: ${state.targetLicense} (${state.distributionMode})`,
          `Packages: ${state.packageCount}, Findings: ${state.findings.length}`,
        ],
      });
    }
    return AssistantMount.defaultReview(items);
  }

  static openDialog(content) {
    return new Promise((resolve) => {
      const dialog = document.createElement("dialog");
      dialog.className = "sg-dialog";
      const h3 = document.createElement("h3");
      h3.textContent = content.title;
      const p = document.createElement("p");
      p.textContent = content.sentence;
      const ul = document.createElement("ul");
      for (const line of content.details) {
        const li = document.createElement("li");
        li.textContent = line;
        ul.append(li);
      }
      const actions = document.createElement("div");
      actions.className = "sg-dialog-actions";
      const declineBtn = document.createElement("button");
      declineBtn.type = "button";
      declineBtn.className = "btn-secondary";
      declineBtn.textContent = content.decline;
      const confirmBtn = document.createElement("button");
      confirmBtn.type = "button";
      confirmBtn.className = "btn-primary";
      confirmBtn.textContent = content.confirm;

      const finish = (val) => {
        dialog.close();
        dialog.remove();
        resolve(val);
      };
      declineBtn.addEventListener("click", () => finish(false));
      confirmBtn.addEventListener("click", () => finish(true));
      dialog.addEventListener("cancel", (e) => {
        e.preventDefault();
        finish(false);
      });

      actions.append(declineBtn, confirmBtn);
      dialog.append(h3, p, ul, actions);
      document.body.append(dialog);
      dialog.showModal();
    });
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => AssistantMount.start());
  } else {
    AssistantMount.start();
  }
}
