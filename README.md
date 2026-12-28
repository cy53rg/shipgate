# ShipGate: Federated Supply-Chain, SPDX Compliance & Output Guards for the Open Agentic Web

[![CI](https://github.com/cy53rg/shipgate/actions/workflows/ci.yml/badge.svg)](https://github.com/cy53rg/shipgate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**ShipGate** is a local-first, MIT-licensed supply-chain, SPDX license compatibility, and release compliance federation built for the **Open Agentic Web (WWAW MVP 0.3)** and **Mozilla Otari** (`https://api.otari.ai/api/v1`), paired with a reusable deterministic output-guard library and GitHub Action (`@meshfront/wwaw-output-guards`).

- **Live Federated Portal (GitHub Pages):** `https://cy53rg.github.io/shipgate/`
  - **ShipGate Desk:** `https://cy53rg.github.io/shipgate/shipgate-desk/`
  - **SPDX Policy Oracle:** `https://cy53rg.github.io/shipgate/spdx-policy-oracle/`

## Architecture

1. **`sites/shipgate-desk` (Release Compliance Coordinator):**
   - Self-contained WWAW MVP 0.3 agentified website (`agent-manifest.json`, `.well-known/nsdeploy-agent.json`, `shipgate_desk.hocon`, action bridge).
   - Exposes 4 deterministic agent tools: `get_audit_state`, `load_preset`, `generate_notice`, and `lock_release_receipt` (version-locked SHA-256 compliance receipts).
   - Catches AGPL-3.0 copyleft conflicts in proprietary SaaS releases, leaked AWS keys, `SKILL.md` prompt injections, and generates clean `NOTICE.txt` attributions.
2. **`sites/spdx-policy-oracle` (Federated SPDX License Peer):**
   - Independent read-only WWAW peer exporting `get_policy_catalog` and `check_license_compatibility` (`nsdeploy-link/v1`).
3. **`packages/wwaw-output-guards` (Deterministic Output Guardrails + GitHub Action):**
   - Zero-dependency ESM package & GitHub Action (`action.yml`) enforcing `no_secret_leaks`, `no_sly_data_leak`, `asks_personal`, `unknown_links` origin allowlists, `claim_grounded` (blocking hallucinated CVE IDs and ungrounded SPDX claims), and `code_word_only`.

## Quick Start & Verification

```bash
npm test
```

All 3 test suites (`16/16` Node built-in test runner assertions) run with zero external dependencies on Node.js 22+:
- `npm run test:guards`: 8 tests covering secret leak redaction, `sly_data` protection, unallowlisted link redaction, credential-solicitation blocking, hallucinated CVE/SPDX detection, and manifest schema validation.
- `npm run test:oracle`: 4 tests covering SPDX catalog lookup and Proprietary SaaS / Apache-2.0 copyleft conflict rules.
- `npm run test:desk`: 4 tests covering AGPL/AWS key blocking, `SKILL.md` prompt injection detection, clean MIT `NOTICE.txt` generation, and version-pinned SHA-256 release receipt locking.

## License

MIT License (MeshFrontLab / `cy53rg`).
