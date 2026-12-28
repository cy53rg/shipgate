/**
 * Deterministic SPDX License Compatibility & Obligation Engine.
 * Runs in browser page, action-bridge frame, and Node.js tests with zero dependencies.
 */

export const LICENSE_DB = {
  "MIT": {
    spdx: "MIT",
    family: "permissive",
    copyleft: "none",
    commercialAllowed: true,
    noticeRequired: true,
    sourceDisclosure: "none",
    patentGrant: false,
    summary: "Permissive license allowing commercial and closed-source use with copyright and license notice preservation.",
  },
  "ISC": {
    spdx: "ISC",
    family: "permissive",
    copyleft: "none",
    commercialAllowed: true,
    noticeRequired: true,
    sourceDisclosure: "none",
    patentGrant: false,
    summary: "Functionally equivalent to MIT/BSD-2-Clause; requires preserving the copyright and permission notice.",
  },
  "BSD-2-Clause": {
    spdx: "BSD-2-Clause",
    family: "permissive",
    copyleft: "none",
    commercialAllowed: true,
    noticeRequired: true,
    sourceDisclosure: "none",
    patentGrant: false,
    summary: "Permissive 2-clause BSD license requiring copyright notice and disclaimer in source and binary distributions.",
  },
  "BSD-3-Clause": {
    spdx: "BSD-3-Clause",
    family: "permissive",
    copyleft: "none",
    commercialAllowed: true,
    noticeRequired: true,
    sourceDisclosure: "none",
    patentGrant: false,
    summary: "Permissive 3-clause BSD license adding a non-endorsement clause alongside notice preservation.",
  },
  "Apache-2.0": {
    spdx: "Apache-2.0",
    family: "permissive",
    copyleft: "none",
    commercialAllowed: true,
    noticeRequired: true,
    sourceDisclosure: "none",
    patentGrant: true,
    summary: "Permissive license with explicit patent grant; requires preserving LICENSE, NOTICE files, and change notices.",
  },
  "Unlicense": {
    spdx: "Unlicense",
    family: "public-domain",
    copyleft: "none",
    commercialAllowed: true,
    noticeRequired: false,
    sourceDisclosure: "none",
    patentGrant: false,
    summary: "Public domain dedication with no attribution or copyleft obligations.",
  },
  "CC0-1.0": {
    spdx: "CC0-1.0",
    family: "public-domain",
    copyleft: "none",
    commercialAllowed: true,
    noticeRequired: false,
    sourceDisclosure: "none",
    patentGrant: false,
    summary: "Public domain waiver for data and code; note that CC0 explicitly excludes patent rights.",
  },
  "MPL-2.0": {
    spdx: "MPL-2.0",
    family: "weak-copyleft",
    copyleft: "file-level",
    commercialAllowed: true,
    noticeRequired: true,
    sourceDisclosure: "modified-files-only",
    patentGrant: true,
    summary: "File-level weak copyleft: modified MPL files must remain open under MPL-2.0, while larger proprietary works are allowed.",
  },
  "LGPL-3.0-only": {
    spdx: "LGPL-3.0-only",
    family: "weak-copyleft",
    copyleft: "library-level",
    commercialAllowed: true,
    noticeRequired: true,
    sourceDisclosure: "library-relinking",
    patentGrant: true,
    summary: "Library-level weak copyleft: commercial use permitted if users can relink or replace the LGPL library.",
  },
  "GPL-2.0-only": {
    spdx: "GPL-2.0-only",
    family: "strong-copyleft",
    copyleft: "strong",
    commercialAllowed: true,
    noticeRequired: true,
    sourceDisclosure: "full-derivative-source",
    patentGrant: false,
    summary: "Strong copyleft; incompatible with Apache-2.0 and closed-source distribution.",
  },
  "GPL-3.0-only": {
    spdx: "GPL-3.0-only",
    family: "strong-copyleft",
    copyleft: "strong",
    commercialAllowed: true,
    noticeRequired: true,
    sourceDisclosure: "full-derivative-source",
    patentGrant: true,
    summary: "Strong copyleft requiring distributed derivative works to be licensed under GPL-3.0.",
  },
  "AGPL-3.0-only": {
    spdx: "AGPL-3.0-only",
    family: "network-copyleft",
    copyleft: "network-strong",
    commercialAllowed: true,
    noticeRequired: true,
    sourceDisclosure: "network-saas-source",
    patentGrant: true,
    summary: "Network strong copyleft: even SaaS/hosted network interaction triggers full source disclosure obligations.",
  },
  "SSPL-1.0": {
    spdx: "SSPL-1.0",
    family: "source-available",
    copyleft: "service-stack",
    commercialAllowed: false,
    noticeRequired: true,
    sourceDisclosure: "entire-service-stack",
    patentGrant: false,
    summary: "Non-OSI source-available license requiring full service-stack source disclosure if offered as a service.",
  },
};

const ALIASES = {
  "GPL-3.0": "GPL-3.0-only",
  "GPL-3.0-or-later": "GPL-3.0-only",
  "GPL-2.0": "GPL-2.0-only",
  "AGPL-3.0": "AGPL-3.0-only",
  "AGPL-3.0-or-later": "AGPL-3.0-only",
  "LGPL-3.0": "LGPL-3.0-only",
  "Apache 2.0": "Apache-2.0",
  "BSD": "BSD-3-Clause",
};

export function normalizeSpdx(raw) {
  if (!raw || typeof raw !== "string") return "UNKNOWN";
  const trimmed = raw.trim();
  if (LICENSE_DB[trimmed]) return trimmed;
  if (ALIASES[trimmed]) return ALIASES[trimmed];
  const upper = trimmed.toUpperCase();
  for (const key of Object.keys(LICENSE_DB)) {
    if (key.toUpperCase() === upper) return key;
  }
  for (const [alias, canonical] of Object.entries(ALIASES)) {
    if (alias.toUpperCase() === upper) return canonical;
  }
  return trimmed;
}

/**
 * Evaluate compatibility between a target release license and a list of dependency licenses.
 *
 * @param {string} targetLicense - e.g. "Proprietary", "MIT", "Apache-2.0", "GPL-3.0-only"
 * @param {string[]} dependencyLicenses - List of SPDX identifiers
 * @param {"saas"|"distributed-binary"|"open-source-library"} [distributionMode]
 */
export function evaluateCompatibility(targetLicense, dependencyLicenses, distributionMode = "saas") {
  const target = targetLicense === "Proprietary" ? "Proprietary" : normalizeSpdx(targetLicense);
  const mode = distributionMode || "saas";
  const uniqueDeps = [...new Set((dependencyLicenses || []).map(normalizeSpdx))];
  const evaluations = [];

  for (const dep of uniqueDeps) {
    const info = LICENSE_DB[dep];
    if (!info) {
      evaluations.push({
        license: dep,
        status: "HOLD",
        risk: "medium",
        reason: `Unrecognized or custom SPDX identifier "${dep}". Manual legal review required.`,
        obligation: "Inspect upstream LICENSE file manually.",
      });
      continue;
    }

    let status = "ALLOW";
    let risk = "low";
    let reason = `${dep} is compatible with ${target} under ${mode} distribution.`;
    let obligation = info.noticeRequired
      ? `Include ${dep} copyright and license text in NOTICE / third-party attributions.`
      : "No attribution required.";

    if (dep === "SSPL-1.0") {
      status = "BLOCK";
      risk = "high";
      reason = "SSPL-1.0 is source-available (non-OSI) and incompatible with commercial SaaS or permissive releases.";
      obligation = "Replace dependency or obtain a commercial license from the upstream vendor.";
    } else if (dep === "AGPL-3.0-only" && target !== "AGPL-3.0-only") {
      status = "BLOCK";
      risk = "high";
      reason = `AGPL-3.0-only triggers network copyleft source disclosure even for hosted SaaS, conflicting with ${target}.`;
      obligation = "Replace with a permissive alternative or isolate behind a separate legal boundary.";
    } else if ((dep === "GPL-3.0-only" || dep === "GPL-2.0-only") && target !== dep) {
      if (target === "Apache-2.0" && dep === "GPL-2.0-only") {
        status = "BLOCK";
        risk = "high";
        reason = "GPL-2.0-only is legally incompatible with Apache-2.0 due to patent termination clauses.";
        obligation = "Remove GPL-2.0-only dependency or change project licensing.";
      } else if (mode === "distributed-binary" || target === "MIT" || target === "Apache-2.0") {
        status = "BLOCK";
        risk = "high";
        reason = `${dep} strong copyleft conflicts with ${target} release target (${mode}).`;
        obligation = "Replace dependency with a permissive equivalent or dual-license under GPL.";
      } else {
        status = "HOLD";
        risk = "medium";
        reason = `${dep} strong copyleft in a ${mode} deployment requires confirming zero client-side bundle distribution.`;
        obligation = "Verify package is never shipped in client JS/binaries; replace if distributed.";
      }
    } else if (dep === "MPL-2.0" || dep === "LGPL-3.0-only") {
      status = "HOLD";
      risk = "low";
      reason = `${dep} weak copyleft is allowed if modified files or dynamic relinking obligations are honored.`;
      obligation = dep === "MPL-2.0"
        ? "Keep any modified MPL-2.0 source files publicly available under MPL-2.0."
        : "Allow dynamic relinking or provide object files for LGPL-3.0-only libraries.";
    }

    evaluations.push({
      license: dep,
      family: info.family,
      status,
      risk,
      reason,
      obligation,
    });
  }

  const hasBlock = evaluations.some((e) => e.status === "BLOCK");
  const hasHold = evaluations.some((e) => e.status === "HOLD");
  const verdict = hasBlock ? "BLOCK" : (hasHold ? "HOLD" : "SHIP");

  return {
    ok: true,
    oracle: "SPDX Policy Oracle (MeshFrontLab)",
    policyVersion: "2026.12",
    targetLicense: target,
    distributionMode: mode,
    verdict,
    evaluations,
  };
}

export function getCatalogSummary() {
  return {
    ok: true,
    oracle: "SPDX Policy Oracle (MeshFrontLab)",
    policyVersion: "2026.12",
    supportedTargets: ["Proprietary", "MIT", "Apache-2.0", "MPL-2.0", "GPL-3.0-only", "AGPL-3.0-only"],
    supportedModes: ["saas", "distributed-binary", "open-source-library"],
    licenses: Object.values(LICENSE_DB),
  };
}
