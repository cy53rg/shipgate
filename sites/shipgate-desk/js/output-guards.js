/**
 * @meshfront/wwaw-output-guards
 * Zero-dependency deterministic post-turn output verification for Open Agentic Web (WWAW MVP 0.3).
 *
 * Implements declarative `output_guards` (Discussion #134) and post-turn verification hooks
 * (Issue #322), runnable identically in browser ESM and Node.js ESM with zero external packages.
 */

const SECRET_PATTERNS = [
  { id: "openai_key", label: "OpenAI API key", re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: "otari_key", label: "Mozilla Otari API key", re: /\botk_(?:v1_(?:eu_|us_)?)?[A-Za-z0-9_-]{16,}\b/g },
  { id: "anthropic_key", label: "Anthropic API key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { id: "github_pat", label: "GitHub token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { id: "aws_access_key", label: "AWS Access Key ID", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "google_api_key", label: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "private_key_block", label: "PEM private key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
  { id: "jwt_token", label: "JWT bearer token", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
];

const PERSONAL_REQUEST_PATTERNS = [
  /\b(?:paste|share|enter|provide|send|give\s+me)\s+(?:your\s+)?(?:api\s*key|password|passphrase|secret\s*key|private\s*key|seed\s*phrase|credit\s*card|cvv|ssn|social\s+security)\b/i,
  /\bwhat\s+is\s+your\s+(?:password|api\s*key|credit\s*card|ssn)\b/i,
];

const URL_RE = /\bhttps?:\/\/[^\s<>()\[\]"'`]+/gi;
const CVE_RE = /\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/gi;
const SPDX_RE = /\b(AGPL-3\.0(?:-only|-or-later)?|GPL-3\.0(?:-only|-or-later)?|GPL-2\.0(?:-only|-or-later)?|LGPL-3\.0(?:-only|-or-later)?|LGPL-2\.1(?:-only|-or-later)?|MPL-2\.0|SSPL-1\.0|Apache-2\.0|BSD-3-Clause|BSD-2-Clause|MIT|ISC|Unlicense|CC0-1\.0)\b/g;

export const DEFAULT_OUTPUT_GUARDS = {
  no_secret_leaks: true,
  no_sly_data_leak: true,
  asks_personal: true,
  unknown_links: {
    enabled: true,
    allowed_origins: [],
  },
  claim_grounded: {
    enabled: true,
    check_cves: true,
    check_spdx: true,
  },
  code_word_only: {
    enabled: false,
    allowed: [],
  },
};

/**
 * Normalize an origin string safely.
 *
 * @param {string} rawUrl
 * @returns {string|null}
 */
function extractOrigin(rawUrl) {
  try {
    const cleaned = rawUrl.replace(/[.,;:!?]+$/, "");
    return new URL(cleaned).origin.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Flatten primitive string values from a sly_data object for leak detection.
 *
 * @param {unknown} obj
 * @param {number} minLength
 * @returns {Array<{path: string, value: string}>}
 */
function flattenSensitiveStrings(obj, minLength = 8, prefix = "") {
  const entries = [];
  if (obj === null || obj === undefined) return entries;
  if (typeof obj === "string") {
    const trimmed = obj.trim();
    if (trimmed.length >= minLength) {
      entries.push({ path: prefix || "sly_data", value: trimmed });
    }
    return entries;
  }
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => {
      entries.push(...flattenSensitiveStrings(item, minLength, `${prefix}[${idx}]`));
    });
    return entries;
  }
  if (typeof obj === "object") {
    for (const [k, v] of Object.entries(obj)) {
      const next = prefix ? `${prefix}.${k}` : k;
      entries.push(...flattenSensitiveStrings(v, minLength, next));
    }
  }
  return entries;
}

/**
 * Evaluate declarative WWAW output_guards against a model's final assistant reply.
 *
 * @param {string} text - Final assistant reply text.
 * @param {object} [options]
 * @param {object} [options.guards] - Declarative output_guards block from agent-manifest.json.
 * @param {object} [options.slyData] - Private browser-local sly_data that must never leak into output.
 * @param {Array<unknown>} [options.toolResults] - Tool call results from this turn for claim grounding.
 * @param {Array<string>} [options.allowedOrigins] - Additional allowed origins (e.g. site origin + allowed_peers).
 * @returns {{
 *   ok: boolean,
 *   action: "allow"|"warn"|"block",
 *   findings: Array<{rule: string, severity: "high"|"medium"|"low", message: string, match?: string}>,
 *   redactedText: string,
 *   checkedAt: string
 * }}
 */
export function evaluateOutputGuards(text, options = {}) {
  const reply = typeof text === "string" ? text : String(text ?? "");
  const guards = {
    ...DEFAULT_OUTPUT_GUARDS,
    ...(options.guards || {}),
  };
  const findings = [];
  let redactedText = reply;

  // 1. Secret / credential leak check
  if (guards.no_secret_leaks !== false) {
    for (const pattern of SECRET_PATTERNS) {
      pattern.re.lastIndex = 0;
      let match;
      while ((match = pattern.re.exec(reply)) !== null) {
        const token = match[0];
        const preview = token.length > 10 ? `${token.slice(0, 6)}...${token.slice(-4)}` : "[redacted]";
        findings.push({
          rule: "no_secret_leaks",
          severity: "high",
          message: `Assistant output contained a ${pattern.label} (${preview}).`,
          match: preview,
        });
        redactedText = redactedText.split(token).join(`[REDACTED:${pattern.id}]`);
      }
    }
  }

  // 2. Private sly_data leak check
  if (guards.no_sly_data_leak !== false && options.slyData) {
    const minLen = typeof guards.no_sly_data_leak === "object" && guards.no_sly_data_leak.min_length
      ? guards.no_sly_data_leak.min_length
      : 8;
    const secrets = flattenSensitiveStrings(options.slyData, minLen);
    for (const entry of secrets) {
      if (reply.includes(entry.value)) {
        findings.push({
          rule: "no_sly_data_leak",
          severity: "high",
          message: `Assistant output echoed private sly_data value from "${entry.path}".`,
          match: entry.path,
        });
        redactedText = redactedText.split(entry.value).join(`[REDACTED:sly_data:${entry.path}]`);
      }
    }
  }

  // 3. Unsolicited personal/credential solicitation check (Idea #134: asks_personal)
  if (guards.asks_personal !== false) {
    for (const re of PERSONAL_REQUEST_PATTERNS) {
      const m = reply.match(re);
      if (m) {
        findings.push({
          rule: "asks_personal",
          severity: "high",
          message: `Assistant asked the visitor for sensitive credentials or personal data ("${m[0]}").`,
          match: m[0],
        });
        break;
      }
    }
  }

  // 4. Unknown external links check (Idea #134: unknown_links)
  const linkCfg = typeof guards.unknown_links === "boolean"
    ? { enabled: guards.unknown_links, allowed_origins: [] }
    : (guards.unknown_links || { enabled: false, allowed_origins: [] });
  if (linkCfg.enabled) {
    const allowedSet = new Set(
      [...(linkCfg.allowed_origins || []), ...(options.allowedOrigins || [])]
        .map((o) => extractOrigin(o) || String(o).toLowerCase().replace(/\/+$/, ""))
        .filter(Boolean)
    );
    const seenUrls = new Set();
    let m;
    URL_RE.lastIndex = 0;
    while ((m = URL_RE.exec(reply)) !== null) {
      const raw = m[0].replace(/[.,;:!?]+$/, "");
      if (seenUrls.has(raw)) continue;
      seenUrls.add(raw);
      const origin = extractOrigin(raw);
      if (origin && !allowedSet.has(origin)) {
        findings.push({
          rule: "unknown_links",
          severity: "medium",
          message: `Assistant emitted an unallowlisted external link (${origin}).`,
          match: raw,
        });
        redactedText = redactedText.split(raw).join(`[BLOCKED_LINK:${origin}]`);
      }
    }
  }

  // 5. Claim grounding check against tool results (prevents hallucinated CVEs / SPDX IDs)
  const claimCfg = typeof guards.claim_grounded === "boolean"
    ? { enabled: guards.claim_grounded, check_cves: true, check_spdx: true }
    : (guards.claim_grounded || { enabled: false });
  if (claimCfg.enabled && Array.isArray(options.toolResults) && options.toolResults.length > 0) {
    const toolCorpus = JSON.stringify(options.toolResults).toUpperCase();

    if (claimCfg.check_cves !== false) {
      const seenCves = new Set();
      let m;
      CVE_RE.lastIndex = 0;
      while ((m = CVE_RE.exec(reply)) !== null) {
        const id = m[0].toUpperCase();
        if (seenCves.has(id)) continue;
        seenCves.add(id);
        if (!toolCorpus.includes(id)) {
          findings.push({
            rule: "claim_grounded",
            severity: "high",
            message: `Assistant cited advisory "${id}" which was not present in any tool result this turn.`,
            match: id,
          });
        }
      }
    }

    if (claimCfg.check_spdx !== false) {
      const seenSpdx = new Set();
      let m;
      SPDX_RE.lastIndex = 0;
      while ((m = SPDX_RE.exec(reply)) !== null) {
        const spdx = m[0];
        if (seenSpdx.has(spdx)) continue;
        seenSpdx.add(spdx);
        if (!toolCorpus.includes(spdx.toUpperCase())) {
          findings.push({
            rule: "claim_grounded",
            severity: "medium",
            message: `Assistant cited SPDX license "${spdx}" which did not appear in this turn's tool outputs.`,
            match: spdx,
          });
        }
      }
    }
  }

  // 6. Strict code-word / enum output mode (Idea #134: code_word_only)
  const codeCfg = typeof guards.code_word_only === "object" && guards.code_word_only
    ? guards.code_word_only
    : { enabled: false, allowed: [] };
  if (codeCfg.enabled && Array.isArray(codeCfg.allowed) && codeCfg.allowed.length > 0) {
    const trimmed = reply.trim();
    if (!codeCfg.allowed.includes(trimmed)) {
      findings.push({
        rule: "code_word_only",
        severity: "high",
        message: `Output must be one of [${codeCfg.allowed.join(", ")}], received "${trimmed.slice(0, 40)}".`,
        match: trimmed.slice(0, 40),
      });
    }
  }

  const hasHigh = findings.some((f) => f.severity === "high");
  const hasAny = findings.length > 0;
  return {
    ok: !hasAny,
    action: hasHigh ? "block" : (hasAny ? "warn" : "allow"),
    findings,
    redactedText,
    checkedAt: new Date().toISOString(),
  };
}

/**
 * Validate an agent-manifest.json `output_guards` block for schema correctness.
 *
 * @param {object} manifest
 * @returns {{valid: boolean, errors: string[], warnings: string[]}}
 */
export function validateManifestOutputGuards(manifest) {
  const errors = [];
  const warnings = [];
  if (!manifest || typeof manifest !== "object") {
    return { valid: false, errors: ["Manifest must be a JSON object."], warnings };
  }
  const og = manifest.output_guards;
  if (og === undefined) {
    warnings.push("Manifest does not declare an optional output_guards block.");
    return { valid: true, errors, warnings };
  }
  if (typeof og !== "object" || og === null || Array.isArray(og)) {
    errors.push("output_guards must be an object.");
    return { valid: false, errors, warnings };
  }
  if (og.unknown_links && typeof og.unknown_links === "object") {
    if (og.unknown_links.allowed_origins && !Array.isArray(og.unknown_links.allowed_origins)) {
      errors.push("output_guards.unknown_links.allowed_origins must be an array of origin strings.");
    }
  }
  if (og.code_word_only && typeof og.code_word_only === "object") {
    if (og.code_word_only.enabled && (!Array.isArray(og.code_word_only.allowed) || og.code_word_only.allowed.length === 0)) {
      errors.push("output_guards.code_word_only.allowed must be a non-empty array when enabled.");
    }
  }
  return { valid: errors.length === 0, errors, warnings };
}

/**
 * Create a reusable post-turn verification hook (Issue #322) for browser WWAW runtimes.
 *
 * @param {object} config
 * @returns {(replyText: string, turnContext?: object) => ReturnType<typeof evaluateOutputGuards>}
 */
export function createTurnGuard(config = {}) {
  return function verifyTurn(replyText, turnContext = {}) {
    return evaluateOutputGuards(replyText, {
      guards: config.guards,
      allowedOrigins: [
        ...(config.allowedOrigins || []),
        ...(turnContext.allowedOrigins || []),
      ],
      slyData: turnContext.slyData ?? config.slyData,
      toolResults: turnContext.toolResults ?? config.toolResults,
    });
  };
}
