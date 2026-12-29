import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import {
  checkPqPayloadBudget,
  decryptHybridHndl,
  detectPqCapabilities,
  encryptHybridHndl,
  evaluatePqReadiness,
  generateHybridSigningKeys,
  generateWotsKeyPair,
  signHybridMlDsaReceipt,
  signHybridWotsReceipt,
  signWots,
  verifyHybridMlDsaReceipt,
  verifyHybridWotsReceipt,
  verifyWots,
} from "../src/pq-security.mjs";

test("shipgate PQ capability detection reports WOTS+ support", () => {
  const caps = detectPqCapabilities();
  assert.equal(caps.wotsSha256, true);
  assert.equal(typeof caps.nativeMlKem768, "boolean");
  assert.equal(typeof caps.nativeMlDsa65, "boolean");
});

test("WOTS+-SHA256 round-trips and rejects 1-bit tamper", () => {
  const kp = generateWotsKeyPair();
  const msg = Buffer.from("shipgate-release-attestation");
  const sig = signWots(msg, kp);
  assert.equal(verifyWots(msg, sig), true);
  assert.equal(verifyWots(Buffer.from("shipgate-release-attestatioN"), sig), false);

  const sigBuf = Buffer.from(sig.signature, "base64");
  sigBuf[0] ^= 0x01;
  assert.equal(verifyWots(msg, { ...sig, signature: sigBuf.toString("base64") }), false);
});

test("Hybrid Ed25519+WOTS+-SHA256 receipt verifies and rejects tamper and downgrade", () => {
  const keys = generateHybridSigningKeys();
  const signed = signHybridWotsReceipt({ service: "shipgate", decision: "ALLOW" }, keys.ed25519.privateKey, keys.wots);
  assert.equal(verifyHybridWotsReceipt(signed, keys.ed25519.publicKey, keys.wots.publicKey), true);
  assert.equal(checkPqPayloadBudget(signed, 8192).withinBudget, true);

  const badEd = structuredClone(signed);
  const edBuf = Buffer.from(badEd.signatures.ed25519, "base64");
  edBuf[0] ^= 0x01;
  badEd.signatures.ed25519 = edBuf.toString("base64");
  assert.equal(verifyHybridWotsReceipt(badEd, keys.ed25519.publicKey), false);

  const badPq = structuredClone(signed);
  const pqBuf = Buffer.from(badPq.signatures.wotsSha256, "base64");
  pqBuf[0] ^= 0x01;
  badPq.signatures.wotsSha256 = pqBuf.toString("base64");
  assert.equal(verifyHybridWotsReceipt(badPq, keys.ed25519.publicKey), false);

  assert.equal(verifyHybridWotsReceipt({ ...signed, sigAlg: "Ed25519" }, keys.ed25519.publicKey), false);
});

test("Native ML-KEM-768 and ML-DSA-65 hybrid patterns pass when supported by runtime", () => {
  const caps = detectPqCapabilities();
  assert.equal(caps.nativeMlKem768, true, "Node 24.7+ with OpenSSL 3.5+ native ML-KEM-768 is required");
  assert.equal(caps.nativeMlDsa65, true, "Node 24.7+ with OpenSSL 3.5+ native ML-DSA-65 is required");

  const rx = crypto.generateKeyPairSync("x25519");
  const rm = crypto.generateKeyPairSync("ml-kem-768");
  const pt = Buffer.from("shipgate-hndl-archive");
  const enc = encryptHybridHndl(pt, rx.publicKey, rm.publicKey);
  assert.deepEqual(decryptHybridHndl(enc, rx.privateKey, rm.privateKey), pt);

  const badCt = structuredClone(enc);
  const ctBuf = Buffer.from(badCt.ciphertext, "base64");
  ctBuf[0] ^= 0x01;
  badCt.ciphertext = ctBuf.toString("base64");
  assert.throws(() => decryptHybridHndl(badCt, rx.privateKey, rm.privateKey));

  const downgraded = structuredClone(enc);
  downgraded.header.kemAlg = "X25519";
  assert.throws(() => decryptHybridHndl(downgraded, rx.privateKey, rm.privateKey));

  const keys = generateHybridSigningKeys();
  const signed = signHybridMlDsaReceipt({ service: "shipgate", verdict: "PASS" }, keys.ed25519.privateKey, keys.mlDsa65.privateKey);
  assert.equal(verifyHybridMlDsaReceipt(signed, keys.ed25519.publicKey, keys.mlDsa65.publicKey), true);
  assert.equal(checkPqPayloadBudget(signed, 8192).withinBudget, true);
  assert.equal(checkPqPayloadBudget(signed, 8192).fitsCookie, false);

  const badPq = structuredClone(signed);
  const sigBuf = Buffer.from(badPq.signatures.mlDsa65, "base64");
  sigBuf[0] ^= 0x01;
  badPq.signatures.mlDsa65 = sigBuf.toString("base64");
  assert.equal(verifyHybridMlDsaReceipt(badPq, keys.ed25519.publicKey, keys.mlDsa65.publicKey), false);
});

test("evaluatePqReadiness returns deterministic PASS, WARN, and FAIL verdicts", () => {
  assert.equal(evaluatePqReadiness({ isSmartAccount: true, hasHybridReceipts: true, hasCbom: true, tlsHybridKex: true }).pqReadiness, "PASS");
  assert.equal(evaluatePqReadiness({ outboundTxCount: 0, hasCbom: true, tlsHybridKex: true }).pqReadiness, "WARN");
  assert.equal(evaluatePqReadiness({ outboundTxCount: 3, staticUpgradeAdmin: true }).pqReadiness, "FAIL");
});

test("root cbom.json is valid CycloneDX 1.6 without weak algorithms", () => {
  const cbom = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), "cbom.json"), "utf8"));
  assert.equal(cbom.bomFormat, "CycloneDX");
  assert.equal(cbom.specVersion, "1.6");
  assert.ok(Array.isArray(cbom.components) && cbom.components.length >= 5);
  assert.equal(/SHA-1|MD5|RSA-1024|RSA-2048/i.test(JSON.stringify(cbom)), false);
});