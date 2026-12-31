# Devpost Submission Pack: Open Agentic Web Challenge (ShipGate)

## Target Challenge
- **Challenge:** Open Agentic Web Challenge (Cognizant AI Labs / WWAW MVP 0.3 / Mozilla Otari)
- **Prize Pool:** $10,000 USD + Otari Credits
- **Deadline:** January 11, 2027 @ 8:00 AM PT (16:00 UTC)
- **Submission Portal:** `https://devpost.com/submit-to/32026-open-agentic-web-challenge/manage/submissions`

## Required Links & Conforming WWAW Artifacts
- **Public Open Agentic Website URL:** `https://cy53rg.github.io/shipgate/`
- **Site 1 (ShipGate Desk Coordinator):** `https://cy53rg.github.io/shipgate/shipgate-desk/`
  - Conforming Agent Manifest JSON: `https://cy53rg.github.io/shipgate/shipgate-desk/agent-manifest.json`
  - Discovery Endpoint: `https://cy53rg.github.io/shipgate/shipgate-desk/.well-known/nsdeploy-agent.json`
- **Site 2 (Federated SPDX Policy Oracle Peer):** `https://cy53rg.github.io/shipgate/spdx-policy-oracle/`
  - Conforming Agent Manifest JSON: `https://cy53rg.github.io/shipgate/spdx-policy-oracle/agent-manifest.json`
- **GitHub Repository (MIT):** `https://github.com/cy53rg/shipgate`
- **Reusable Community Tool & GitHub Action:** `@meshfront/wwaw-output-guards` (`packages/wwaw-output-guards`, `action.yml`)
- **Post-Quantum CBOM 1.6:** `https://github.com/cy53rg/shipgate/blob/main/cbom.json`

## Project Description (Copy-Paste for Devpost)
**ShipGate** is a local-first, MIT-licensed federated supply-chain, SPDX license compatibility, and release compliance network built for the Open Agentic Web (WWAW MVP 0.3) and Mozilla Otari, paired with a zero-dependency deterministic output-guard package (`@meshfront/wwaw-output-guards`) and NIST FIPS 203/204 post-quantum compliance receipts.

### What It Does
1. **Two Federated WWAW MVP 0.3 Agentified Websites:**
   - **ShipGate Desk (`sites/shipgate-desk`):** Checks any public GitHub npm project for licence conflicts and known vulnerabilities, using live npm and OSV data, and says plainly when something could not be checked. Its 5 tools (`get_audit_state`, `check_github_repo`, `load_preset`, `generate_notice`, `lock_release_receipt`) also catch AGPL-3.0 copyleft conflicts in proprietary SaaS releases, leaked AWS credentials, and `SKILL.md` prompt injections, while generating clean `NOTICE.txt` attributions and SHA-256 release receipts.
   - **SPDX Policy Oracle (`sites/spdx-policy-oracle`):** Independent read-only federated peer exporting `get_policy_catalog` and `check_license_compatibility` over `nsdeploy-link/v1`.
2. **Deterministic Output Guards & GitHub Action (`@meshfront/wwaw-output-guards`):**
   - Zero-dependency ESM guard library and `action.yml` enforcing `no_secret_leaks`, `no_sly_data_leak`, `asks_personal`, `unknown_links` origin allowlisting, `claim_grounded` (blocking hallucinated CVE IDs and ungrounded SPDX assertions), and `code_word_only`.
3. **Post-Quantum Security & Cryptographic Agility (`src/pq-security.mjs`, `cbom.json`):**
   - Native Node.js 24+ NIST FIPS 203 (`X25519+ML-KEM-768` + `AES-256-GCM`) HNDL-resistant archive encryption, hybrid NIST FIPS 204 (`Ed25519+ML-DSA-65`) + zero-dependency `WOTS+-SHA256` release receipt co-signing with 32-byte `SHA3-256` commitments, and `31/31` green Node 24 CI tests.

## 90-Second Human-Narrated YouTube Video Script (Required by Devpost Rules: < 2 min, NO AI Narration)
*Devpost Official Rules require a public YouTube video under 2 minutes showing the project running in a browser with you explaining the project in your own voice (not AI generated).*

1. **0:00-0:15 (Intro & Portal):** Open `https://cy53rg.github.io/shipgate/`. Say: "Hi, I'm Genesis Solomon, and this is ShipGate, a federated Open Agentic Web network for software supply-chain security and SPDX license compliance."
2. **0:15-0:40 (ShipGate Desk Live Demo):** Click **ShipGate Desk**. Type a real public GitHub project and press **Check project**. Show the verdict, one real vulnerability and its fix. Then load the sample with the AGPL-3.0 conflict and leaked key to show a blocked release.
3. **0:40-1:05 (Federated SPDX Policy Oracle + WWAW Manifest):** Open **SPDX Policy Oracle** (`spdx-policy-oracle/`) and open `agent-manifest.json` in a tab. Ask the assistant what a licence requires. Show the reply naming the SPDX Policy Oracle, and explain that a second site's assistant answered. No approval card appears, because both sites share one address; on separate domains the browser asks first.
4. **1:05-1:30 (Output Guards, PQ Receipts & CI Proof):** Briefly show `npm test` passing `31/31` tests in terminal (blocking hallucinated CVEs, leaked secrets, and verifying native `X25519+ML-KEM-768` + `Ed25519+ML-DSA-65` compliance receipts). Close with the live URL and MIT repo link.
