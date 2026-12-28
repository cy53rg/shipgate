export class AssistantMount {
  static GREETING = "I can list supported SPDX licenses and run deterministic compatibility checks for Proprietary, MIT, Apache-2.0, MPL-2.0, or GPL releases.";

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
      const needsKey = !booted.engine.mockLLM
        && !booted.engine.publisherFundedLLM
        && (!booted.engine.byokKey || booted.engine.byokKey === "demo");
      status.textContent = needsKey
        ? "Assistant needs your AI provider key. Add it in AI model settings below."
        : "Assistant connected to SPDX Policy Oracle.";
      if (!needsKey) {
        const first = document.querySelector("#ns-msgs .ns-msg.bot");
        if (first) first.textContent = AssistantMount.GREETING;
      }
      return booted.engine;
    } catch (error) {
      status.textContent = "The assistant could not load. You can still use the compatibility checker directly.";
      console.error("Assistant startup failed", error);
      return null;
    }
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => AssistantMount.start());
  } else {
    AssistantMount.start();
  }
}
