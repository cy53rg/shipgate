/**
 * Live, read-only lookups for ShipGate. Every source is public, needs no key,
 * and is called straight from the visitor's browser:
 *   - raw.githubusercontent.com : package.json and package-lock.json
 *   - registry.npmjs.org        : declared licences
 *   - api.osv.dev               : known vulnerabilities
 * Nothing here guesses. A lookup that fails is reported as "not checked".
 */

export const LIMITS = { packages: 1000, registryLookups: 60, vulnBatch: 100, vulnDetails: 40, concurrency: 8, timeoutMs: 15000 };

const NAME_RE = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/i;
const EXACT_VERSION_RE = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/;

export function parseRepoReference(input) {
  const text = String(input ?? "").trim();
  const match = /^(?:https?:\/\/(?:www\.)?github\.com\/)?([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?:[/?#].*)?$/.exec(text);
  if (!match || match[2] === "." || match[2] === "..") return null;
  return { owner: match[1], repo: match[2], label: `${match[1]}/${match[2]}` };
}

export function normalizeLicense(value) {
  if (Array.isArray(value)) {
    const parts = value.map(normalizeLicense).filter((v) => v !== "UNKNOWN");
    return parts.length ? parts.join(" OR ") : "UNKNOWN";
  }
  if (value && typeof value === "object") return normalizeLicense(value.type);
  const text = typeof value === "string" ? value.trim() : "";
  if (!text || /^see licen[cs]e/i.test(text)) return "UNKNOWN";
  return text.replace(/^\((.*)\)$/, "$1");
}

/** Production packages from a parsed package.json or package-lock.json. */
export function collectPackages(json) {
  const found = new Map();
  const add = (name, version, license, direct) => {
    if (!NAME_RE.test(name) || typeof version !== "string") return;
    const key = `${name}@${version}`;
    if (!found.has(key)) found.set(key, { name, version, license: normalizeLicense(license), direct });
  };
  if (json?.packages && typeof json.packages === "object") {
    const root = json.packages[""] || {};
    const direct = new Set(Object.keys({ ...root.dependencies, ...root.optionalDependencies }));
    for (const [path, meta] of Object.entries(json.packages)) {
      if (!path.includes("node_modules/") || !meta || meta.dev || meta.link) continue;
      const name = meta.name || path.slice(path.lastIndexOf("node_modules/") + 13);
      add(name, meta.version, meta.license, path === `node_modules/${name}` && direct.has(name));
    }
    return { packages: [...found.values()], source: "lockfile" };
  }
  for (const [name, version] of Object.entries({ ...json?.dependencies, ...json?.optionalDependencies })) {
    if (typeof version === "string") add(name, version, null, true);
    else if (version && typeof version === "object") add(name, version.version || "0.0.0", version.license, true);
  }
  return { packages: [...found.values()], source: "manifest" };
}

async function request(fetchImpl, url, init = {}, retries = 1) {
  let response;
  try {
    response = await fetchImpl(url, { credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(LIMITS.timeoutMs), ...init });
    if (response.status === 404) return null;
    if (response.ok) return await response.json();
  } catch (error) {
    if (retries > 0) return request(fetchImpl, url, init, retries - 1);
    throw error;
  }
  if (retries > 0 && (response.status === 429 || response.status >= 500)) return request(fetchImpl, url, init, retries - 1);
  throw new Error(`${new URL(url).host} answered ${response.status}`);
}

async function eachLimited(items, worker) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(LIMITS.concurrency, queue.length) }, async () => {
    while (queue.length) await worker(queue.shift());
  }));
}

export async function fetchRepoManifest(ref, fetchImpl = fetch) {
  const base = `https://raw.githubusercontent.com/${ref.owner}/${ref.repo}/HEAD/`;
  const [manifest, lock] = await Promise.all([
    request(fetchImpl, `${base}package.json`),
    request(fetchImpl, `${base}package-lock.json`).catch(() => null),
  ]);
  return { manifest, lock };
}

const parseVersion = (v) => {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(v);
  return m ? m.slice(1).map(Number) : null;
};
const compare = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];

/** Newest stable version allowed by a simple npm range, or null when we cannot tell. */
export function pickVersion(range, versions) {
  const alternatives = String(range).trim().split("||").map((part) => part.trim());
  const tests = alternatives.map((part) => {
    if (part === "*" || part === "" || part === "latest") return () => true;
    const m = /^(\^|~|>=|=|v)?\s*(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$/i.exec(part);
    if (!m) return null;
    const known = [m[2], m[3], m[4]].map((n) => (n === undefined || /[x*]/i.test(n) ? null : Number(n)));
    const floor = known.map((n) => n ?? 0);
    let fixed;
    if (m[1] === ">=") fixed = 0;
    else if (m[1] === "^") fixed = floor[0] > 0 || known[1] === null ? 1 : floor[1] > 0 || known[2] === null ? 2 : 3;
    else if (m[1] === "~") fixed = known[1] === null ? 1 : 2;
    else fixed = known[1] === null ? 1 : known[2] === null ? 2 : 3;
    return (v) => compare(v, floor) >= 0 && floor.slice(0, fixed).every((n, i) => v[i] === n);
  });
  if (tests.some((t) => t === null)) return null;
  return versions
    .filter((v) => { const parsed = parseVersion(v); return parsed && tests.some((t) => t(parsed)); })
    .sort((a, b) => compare(parseVersion(b), parseVersion(a)))[0] || null;
}

/** Fill in missing licences, and exact versions for ranges, from the npm registry. */
export async function resolveFromRegistry(packages, fetchImpl = fetch) {
  const todo = packages.filter((p) => p.license === "UNKNOWN" || !EXACT_VERSION_RE.test(p.version));
  const unchecked = todo.slice(LIMITS.registryLookups).map((p) => p.name);
  await eachLimited(todo.slice(0, LIMITS.registryLookups), async (pkg) => {
    const base = `https://registry.npmjs.org/${pkg.name.replace("/", "%2F")}`;
    try {
      let version = pkg.version;
      if (!EXACT_VERSION_RE.test(version)) {
        const index = await request(fetchImpl, base, { headers: { accept: "application/vnd.npm.install-v1+json" } });
        version = pickVersion(pkg.version, Object.keys(index?.versions || {}));
        if (!version) { unchecked.push(pkg.name); return; }
      }
      const meta = await request(fetchImpl, `${base}/${encodeURIComponent(version)}`);
      if (!meta) { unchecked.push(pkg.name); return; }
      if (version !== pkg.version) { pkg.requested = pkg.version; pkg.version = version; }
      if (pkg.license === "UNKNOWN") pkg.license = normalizeLicense(meta.license ?? meta.licenses);
    } catch { unchecked.push(pkg.name); }
  });
  return { unchecked };
}

const SEVERITY = { CRITICAL: "BLOCK", HIGH: "BLOCK", MODERATE: "HOLD", LOW: "HOLD" };

export async function findVulnerabilities(packages, fetchImpl = fetch) {
  const exact = packages.filter((p) => EXACT_VERSION_RE.test(p.version));
  if (!exact.length) return { vulnerabilities: [], checked: 0, error: null };
  const batches = [];
  for (let i = 0; i < exact.length; i += LIMITS.vulnBatch) batches.push({ packages: exact.slice(i, i + LIMITS.vulnBatch), results: null });
  let error = null;
  await eachLimited(batches, async (batch) => {
    try {
      const answer = await request(fetchImpl, "https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ queries: batch.packages.map((p) => ({ package: { name: p.name, ecosystem: "npm" }, version: p.version })) }),
      });
      if (!Array.isArray(answer?.results) || answer.results.length !== batch.packages.length) throw new Error("api.osv.dev sent an unexpected answer");
      batch.results = answer.results;
    } catch (failure) { error = failure.name === "TimeoutError" ? "api.osv.dev took too long" : failure.message; }
  });
  const done = batches.filter((batch) => batch.results);
  const hits = done.flatMap((batch) => batch.results.flatMap((r, i) => (r?.vulns || []).map((v) => ({ id: v.id, pkg: batch.packages[i] }))));
  const vulnerabilities = [];
  await eachLimited(hits.slice(0, LIMITS.vulnDetails), async ({ id, pkg }) => {
    let detail = null;
    try { detail = await request(fetchImpl, `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`); } catch { /* reported without details */ }
    if (detail?.withdrawn) return;
    const level = String(detail?.database_specific?.severity || "UNRATED").toUpperCase();
    const fixed = (detail?.affected || [])
      .filter((a) => a.package?.name === pkg.name)
      .flatMap((a) => a.ranges || []).flatMap((r) => r.events || []).map((e) => e.fixed).filter(Boolean);
    vulnerabilities.push({
      id,
      cve: (detail?.aliases || []).find((a) => a.startsWith("CVE-")) || null,
      name: pkg.name, version: pkg.version, direct: pkg.direct, level,
      severity: SEVERITY[level] || "HOLD",
      summary: detail?.summary || "Details could not be loaded.",
      fixedIn: [...new Set(fixed)],
      url: `https://osv.dev/vulnerability/${id}`,
    });
  });
  vulnerabilities.sort((a, b) => (a.severity === b.severity ? a.name.localeCompare(b.name) : a.severity === "BLOCK" ? -1 : 1));
  return { vulnerabilities, checked: done.reduce((n, batch) => n + batch.packages.length, 0), error, notDetailed: Math.max(0, hits.length - LIMITS.vulnDetails) };
}

/** Full read-only check of parsed JSON files. */
export async function lookUp({ manifest, lock }, fetchImpl = fetch) {
  const { packages: all, source } = collectPackages(lock?.packages ? lock : manifest);
  const packages = all.slice(0, LIMITS.packages);
  const { unchecked } = await resolveFromRegistry(packages, fetchImpl);
  const vulns = await findVulnerabilities(packages, fetchImpl);
  return {
    packages, source, unchecked,
    totalPackages: all.length,
    truncated: all.length > packages.length,
    vulnerabilities: vulns.vulnerabilities,
    vulnerabilityCheck: { checked: vulns.checked, error: vulns.error, notDetailed: vulns.notDetailed || 0 },
  };
}
