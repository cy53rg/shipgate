import { evaluateCompatibility, getCatalogSummary } from "./js/spdx-engine.js";

class OraclePage {
  constructor() {
    this.lastEvaluation = null;
  }

  getState() {
    return {
      ...getCatalogSummary(),
      lastEvaluation: this.lastEvaluation,
    };
  }

  checkCompatibility(targetLicense, dependencyLicenses, distributionMode = "saas") {
    if (!Array.isArray(dependencyLicenses) || dependencyLicenses.length === 0) {
      return { ok: false, reason: "Provide at least one SPDX license identifier to evaluate." };
    }
    const result = evaluateCompatibility(targetLicense, dependencyLicenses, distributionMode);
    this.lastEvaluation = result;
    this.renderEvaluation(result);
    return result;
  }

  renderCatalog() {
    const grid = typeof document !== "undefined" ? document.querySelector("#catalog-grid") : null;
    if (!grid) return;
    const { licenses } = getCatalogSummary();
    grid.innerHTML = "";
    for (const item of licenses) {
      const card = document.createElement("div");
      card.className = "catalog-item";
      const title = document.createElement("strong");
      title.textContent = `${item.spdx} (${item.family})`;
      const desc = document.createElement("p");
      desc.textContent = item.summary;
      card.append(title, desc);
      grid.append(card);
    }
  }

  renderEvaluation(result) {
    if (typeof document === "undefined") return;
    const banner = document.querySelector("#verdict-banner");
    const tbody = document.querySelector("#results-body");
    if (!banner || !tbody) return;

    banner.className = `verdict-banner ${result.verdict}`;
    banner.textContent = `Verdict: ${result.verdict} for ${result.targetLicense} (${result.distributionMode}) across ${result.evaluations.length} unique license(s).`;

    tbody.innerHTML = "";
    for (const ev of result.evaluations) {
      const tr = document.createElement("tr");
      const tdLic = document.createElement("td");
      tdLic.textContent = ev.license;
      const tdFam = document.createElement("td");
      tdFam.textContent = ev.family || "unknown";
      const tdStatus = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = `pill ${ev.status}`;
      pill.textContent = ev.status;
      tdStatus.append(pill);
      const tdRule = document.createElement("td");
      tdRule.textContent = `${ev.reason} Obligation: ${ev.obligation}`;
      tr.append(tdLic, tdFam, tdStatus, tdRule);
      tbody.append(tr);
    }
  }

  bindUI() {
    if (typeof document === "undefined") return;
    this.renderCatalog();
    const runBtn = document.querySelector("#run-check");
    const runFromInputs = () => {
      const target = document.querySelector("#target-license").value;
      const mode = document.querySelector("#dist-mode").value;
      const raw = document.querySelector("#dep-licenses").value;
      const list = raw.split(",").map((s) => s.trim()).filter(Boolean);
      this.checkCompatibility(target, list, mode);
    };
    if (runBtn) {
      runBtn.addEventListener("click", runFromInputs);
      runFromInputs();
    }
  }
}

export const App = {
  page: new OraclePage(),
};

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => App.page.bindUI());
  } else {
    App.page.bindUI();
  }
}
