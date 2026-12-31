import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { classifyLicense } from "../js/license-rules.js";
import { collectPackages, lookUp, parseRepoReference, pickVersion } from "../js/live-sources.js";
import { runDeterministicAudit } from "../js/audit-engine.js";
import { App } from "../script.js";

const json = (body, status = 200) => ({ ok: status < 400, status, json: async () => body });

/** A stand-in for GitHub, npm and OSV. Any other address fails the test. */
function sources({ files = {}, npm = {}, vulns = {}, osvDown = false } = {}) {
  return async (url, init) => {
    const { host, pathname } = new URL(url);
    if (host === "raw.githubusercontent.com") { const f = files[pathname.split("/HEAD/")[1]]; return f ? json(f) : json({}, 404); }
    if (host === "registry.npmjs.org") {
      const [name, version] = pathname.slice(1).split("/").map(decodeURIComponent);
      if (!npm[name]) return json({}, 404);
      return version ? json({ version, license: npm[name][version] }) : json({ versions: npm[name] });
    }
    if (host === "api.osv.dev" && osvDown) return json({}, 503);
    if (host === "api.osv.dev" && pathname === "/v1/querybatch") return json({ results: JSON.parse(init.body).queries.map((q) => (vulns[q.package.name] ? { vulns: [{ id: "GHSA-test" }] } : {})) });
    if (host === "api.osv.dev") return json({ aliases: ["CVE-2026-0001"], summary: "Bad parsing", database_specific: { severity: "HIGH" }, affected: [{ package: { name: Object.keys(vulns)[0] }, ranges: [{ events: [{ introduced: "0" }, { fixed: "1.2.4" }] }] }] });
    throw new Error(`Unexpected request to ${url}`);
  };
}
const audit = (live) => runDeterministicAudit({ content: "{}", live });

test("repository input accepts GitHub forms and refuses everything else", () => {
  for (const good of ["expressjs/express", "https://github.com/expressjs/express", "https://github.com/expressjs/express.git", "github.com/expressjs/express".replace("github.com/", "https://github.com/") + "/tree/master"]) {
    assert.equal(parseRepoReference(good)?.label, "expressjs/express", good);
  }
  for (const bad of ["", "express", "javascript:alert(1)", "https://evil.example/a/b", "a/..", "../../x", "a b/c", null]) {
    assert.equal(parseRepoReference(bad), null, String(bad));
  }
});

test("licence expressions follow OR, AND and unknown rules", () => {
  assert.equal(classifyLicense("MIT OR GPL-3.0-only"), "permissive");
  assert.equal(classifyLicense("MIT AND AGPL-3.0-or-later"), "network");
  assert.equal(classifyLicense("(MIT OR GPL-2.0-only) AND LGPL-2.1-or-later"), "weak");
  assert.equal(classifyLicense("GPL-2.0-only WITH Classpath-exception-2.0"), "weak");
  for (const odd of ["Apache2", "MIT OR", "(MIT", "", "UNLICENSED"]) assert.equal(classifyLicense(odd), "unknown", odd);
});

test("version ranges resolve to the newest stable match, or to nothing", () => {
  const v = ["0.2.1", "0.2.9", "0.3.0", "1.2.0", "1.9.9", "2.0.0", "2.1.0-beta.1"];
  assert.equal(pickVersion("^1.2.0", v), "1.9.9");
  assert.equal(pickVersion("^0.2.1", v), "0.2.9");
  assert.equal(pickVersion("~1.2.0", v), "1.2.0");
  assert.equal(pickVersion("1.x", v), "1.9.9");
  assert.equal(pickVersion("*", v), "2.0.0");
  assert.equal(pickVersion("^1.0.0 || ^2.0.0", v), "2.0.0");
  for (const odd of ["github:a/b", ">1 <2", "file:../x", "^9.0.0"]) assert.equal(pickVersion(odd, v), null, odd);
});

test("lockfile collection skips dev and linked packages and finds nested ones", () => {
  const { packages } = collectPackages({ packages: {
    "": { dependencies: { a: "^1.0.0" } },
    "node_modules/a": { version: "1.0.0", license: "MIT" },
    "node_modules/a/node_modules/@s/b": { version: "2.0.0", license: "ISC" },
    "node_modules/dev": { version: "1.0.0", dev: true },
    "node_modules/local": { link: true },
  } });
  assert.deepEqual(packages.map((p) => [p.name, p.direct]), [["a", true], ["@s/b", false]]);
});

test("a real package.json gets licences and known vulnerabilities", async () => {
  const live = await lookUp({ manifest: { dependencies: { good: "^1.0.0", weak: "1.0.0", bad: "1.2.3" } } }, sources({ npm: { good: { "1.5.0": "MIT" }, weak: { "1.0.0": "MPL-2.0" }, bad: { "1.2.3": "AGPL-3.0-only" } }, vulns: { bad: true } }));
  const result = audit(live);
  assert.equal(result.verdict, "BLOCK");
  assert.deepEqual(result.findings.map((f) => f.severity), ["BLOCK", "BLOCK", "HOLD"]);
  assert.ok(result.findings.some((f) => f.ruleId === "spdx.network-copyleft"));
  const vuln = result.findings.find((f) => f.category === "known-vulnerability");
  assert.match(vuln.message, /CVE-2026-0001/);
  assert.match(vuln.fix, /1\.2\.4/);
});

test("a clean, fully checked project gets SHIP", async () => {
  const live = await lookUp({ manifest: { dependencies: { good: "^1.0.0" } } }, sources({ npm: { good: { "1.5.0": "MIT" } } }));
  assert.equal(audit(live).verdict, "SHIP");
});

test("anything not checked stops a SHIP verdict", async () => {
  const npm = { good: { "1.5.0": "MIT" } };
  const osvDown = await lookUp({ manifest: { dependencies: { good: "1.5.0" } } }, sources({ npm, osvDown: true }));
  const missing = await lookUp({ manifest: { dependencies: { gone: "1.0.0" } } }, sources({ npm }));
  const empty = await lookUp({ manifest: {} }, sources());
  const big = await lookUp({ manifest: null, lock: { packages: Object.fromEntries(Array.from({ length: 1001 }, (_, i) => [`node_modules/p${i}`, { version: "1.0.0", license: "MIT" }])) } }, sources());
  for (const [name, live] of Object.entries({ osvDown, missing, empty, big })) {
    const result = audit(live);
    assert.equal(result.verdict, "HOLD", name);
    assert.ok(result.findings.some((f) => f.category === "coverage"), name);
  }
});

test("a failed or replaced check leaves the page as it was", async (t) => {
  t.mock.method(globalThis, "fetch", sources());
  const before = App.page.loadPreset("clean-mit-release");
  const missing = await App.page.checkGithubRepo({ repository: "no/such" });
  assert.equal(missing.ok, false);
  assert.equal(App.page.getState().version, before.version);
  globalThis.fetch.mock.mockImplementation(sources({ files: { "package.json": { dependencies: { good: "1.5.0" } } }, npm: { good: { "1.5.0": "MIT" } } }));
  const slow = App.page.checkGithubRepo({ repository: "a/b" });
  App.page.loadPreset("agent-skill-audit");
  assert.equal((await slow).ok, false);
  assert.equal(App.page.getState().activePreset, "agent-skill-audit");
  const done = await App.page.checkGithubRepo({ repository: "a/b", targetLicense: "MIT" });
  assert.equal(done.verdict, "SHIP");
  assert.equal(App.page.repoLabel, "a/b");
});

test("the published network really calls the oracle site", () => {
  const read = (f) => JSON.parse(readFileSync(new URL(`../${f}`, import.meta.url), "utf8"));
  const network = read("shipgate_desk.network.json");
  const peer = network.tools[0].tools.find((t) => t.startsWith("https://"));
  assert.equal(peer, "https://cy53rg.github.io/shipgate/spdx-policy-oracle/spdx_policy_oracle");
  assert.ok(network.link_labels[peer]);
  const manifest = read("agent-manifest.json");
  assert.ok(manifest.allowed_peers.includes(new URL(peer).origin));
  assert.ok(manifest.actions.agentTools.includes("check_github_repo"));
});
