# ShipGate: Federated Supply-Chain, SPDX Compliance & Output Guards for the Open Agentic Web

[![CI](https://github.com/cy53rg/shipgate/actions/workflows/ci.yml/badge.svg)](https://github.com/cy53rg/shipgate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**ShipGate** is a post-quantum hardened, local-first, MIT-licensed supply-chain, SPDX license compatibility, and release compliance federation built for the **Open Agentic Web (WWAW MVP 0.3)** and **Mozilla Otari** (`https://api.otari.ai/api/v1`), paired with a reusable deterministic output-guard library, NIST FIPS 203/204 Post-Quantum receipt/HNDL module, CycloneDX 1.6 `cbom.json`, and GitHub Action (`@meshfront/wwaw-output-guards`).

- **Live Federated Portal (GitHub Pages):** `https://cy53rg.github.io/shipgate/`
  - **ShipGate Desk:** `https://cy53rg.github.io/shipgate/shipgate-desk/`
  - **SPDX Policy Oracle:** `https://cy53rg.github.io/shipgate/spdx-policy-oracle/`

## Architecture

1. **`sites/shipgate-desk` (release check):**
   - Give it a public GitHub npm project. It reads `package.json` and `package-lock.json`, looks up declared licences on npm and known vulnerabilities on OSV, and returns `SHIP`, `HOLD` or `BLOCK` with fixes. No key or account is needed.
   - It never calls a project clean when part of it was not checked. Missing data, a failed source or too many packages always gives at least `HOLD`, and the page says what was missed.
   - The assistant has 5 tools: `get_audit_state`, `check_github_repo`, `load_preset`, `generate_notice` and `lock_release_receipt`.
   - It also flags leaked keys and prompt injection in `SKILL.md`, and writes a dependency list for `NOTICE.txt`.
2. **`sites/spdx-policy-oracle` (Federated SPDX License Peer):**
   - Independent read-only WWAW peer exporting `get_policy_catalog` and `check_license_compatibility`. The ShipGate Desk assistant calls it by its published network URL for questions about what a licence requires. Both sites are currently hosted on the same domain, so the browser does not ask the visitor before that call. On separate domains it does.
3. **`packages/wwaw-output-guards` (Deterministic Output Guardrails, Post-Quantum Security Module & GitHub Action):**
   - Zero-dependency ESM package & GitHub Action (`action.yml`) enforcing `no_secret_leaks`, `no_sly_data_leak`, `asks_personal`, `unknown_links` origin allowlists, `claim_grounded` (blocking hallucinated CVE IDs and ungrounded SPDX claims), and `code_word_only`.
   - **Post-Quantum Security Layer (`src/pq-security.mjs`, [`cbom.json`](cbom.json)):** Native Node.js 24+ NIST FIPS 203 (`X25519+ML-KEM-768` + `AES-256-GCM`) HNDL-resistant envelope encryption for private compliance archives, hybrid NIST FIPS 204 (`Ed25519+ML-DSA-65`) + zero-dependency `Ed25519+WOTS+-SHA256` release receipt co-signing with 32-byte `SHA3-256` `pqCommitment` anchors, deterministic `PASS / WARN / FAIL` PQ readiness scoring, and CI-verified tamper, downgrade, and payload-budget tests.

## Quick Start & Verification

```bash
npm test
```

All 3 test suites (33 tests) run with zero external dependencies on Node.js 22+ (native NIST FIPS 203/204 `ML-KEM-768` and `ML-DSA-65` active on Node.js 24.7+):
- `npm run test:guards`: 14 tests covering secret leak redaction, `sly_data` protection, unallowlisted link redaction, credential-solicitation blocking, hallucinated CVE/SPDX detection, manifest schema validation, plus Post-Quantum HNDL encryption, hybrid `ML-DSA-65` / `WOTS+-SHA256` receipt tamper/downgrade rejection, payload budgets, and `cbom.json` validation.
- `npm run test:oracle`: 4 tests covering SPDX catalog lookup and Proprietary SaaS / Apache-2.0 copyleft conflict rules.
- `npm run test:desk`: 15 tests covering live lookups with stand-in sources, licence expressions, version ranges, incomplete checks, the partner link, AGPL/AWS key blocking, `SKILL.md` prompt injection detection, clean MIT `NOTICE.txt` generation, and version-pinned SHA-256 release receipt locking.

## Limits

- npm projects only, up to 1,000 production packages.
- Without a lockfile, ShipGate checks the newest version each range allows, for direct dependencies only.
- Licences are the ones packages declare. This is not legal advice.

## License

MIT License (MeshFrontLab / `cy53rg`).
