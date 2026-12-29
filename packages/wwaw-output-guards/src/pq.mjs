// Zero-dependency Post-Quantum Cryptography (PQC) module for ShipGate and @meshfront/wwaw-output-guards.
// Uses native Node.js >= 24.7 (OpenSSL 3.5+) NIST FIPS 203 (ML-KEM-768) and FIPS 204 (ML-DSA-65),
// with deterministic zero-dependency WOTS+-SHA256 fallback across Node 22/24/26.

import crypto from "node:crypto";

const WOTS_W = 16;
const WOTS_N = 32;
const WOTS_L1 = 64;
const WOTS_L2 = 3;
const WOTS_L = WOTS_L1 + WOTS_L2;

const MIGRATION_MILESTONES = {
  euPqcRoadmap: {
    inventoryAndPilots: "2026-12-31",
    highRiskCutover: "2030-12-31",
    fullTransition: "2035-12-31",
  },
  cloudflareTarget: "2027",
  usCnsa2: "accelerated pure-PQ federal and high-assurance transition",
};

function canGenerateKeyPair(alg) {
  try {
    crypto.generateKeyPairSync(alg);
    return true;
  } catch {
    return false;
  }
}

export function detectPqCapabilities() {
  const nativeMlKem768 =
    typeof crypto.encapsulate === "function" &&
    typeof crypto.decapsulate === "function" &&
    canGenerateKeyPair("ml-kem-768");
  const nativeMlDsa65 = canGenerateKeyPair("ml-dsa-65");
  const nativeSlhDsa = canGenerateKeyPair("slh-dsa-sha2-128s");

  return {
    nodeVersion: process.version,
    opensslVersion: process.versions.openssl || "unknown",
    nativeMlKem768,
    nativeMlDsa65,
    nativeSlhDsa,
    wotsSha256: true,
  };
}

function wotsChain(value, startStep, steps, chainIndex, pubSeed) {
  let acc = Buffer.from(value);
  const idxBuf = Buffer.alloc(4);
  idxBuf.writeUInt32BE(chainIndex, 0);
  const stepBuf = Buffer.alloc(1);
  const prefix = Buffer.from("wots+");

  for (let s = startStep; s < startStep + steps; s += 1) {
    stepBuf.writeUInt8(s, 0);
    acc = crypto
      .createHash("sha256")
      .update(prefix)
      .update(pubSeed)
      .update(idxBuf)
      .update(stepBuf)
      .update(acc)
      .digest();
  }
  return acc;
}

function messageToWotsNibbles(message) {
  const digest = crypto.createHash("sha256").update(message).digest();
  const digits = [];
  let checksum = 0;
  for (const byte of digest) {
    const hi = (byte >> 4) & 0x0f;
    const lo = byte & 0x0f;
    digits.push(hi, lo);
    checksum += (WOTS_W - 1 - hi) + (WOTS_W - 1 - lo);
  }
  digits.push((checksum >> 8) & 0x0f, (checksum >> 4) & 0x0f, checksum & 0x0f);
  return digits;
}

function compressWotsPublicKey(elements, pubSeed) {
  const h = crypto.createHash("sha256").update("wots-pk").update(pubSeed);
  for (const el of elements) {
    h.update(el);
  }
  return h.digest("hex");
}

export function generateWotsKeyPair(seed = crypto.randomBytes(32)) {
  const pubSeed = crypto.createHash("sha256").update("wots-pubseed").update(seed).digest();
  const skElements = [];
  const pkElements = [];
  for (let i = 0; i < WOTS_L; i += 1) {
    const idxBuf = Buffer.alloc(4);
    idxBuf.writeUInt32BE(i, 0);
    const sk = crypto.createHash("sha256").update("wots-sk").update(seed).update(idxBuf).digest();
    skElements.push(sk);
    pkElements.push(wotsChain(sk, 0, WOTS_W - 1, i, pubSeed));
  }
  return {
    alg: "WOTS+-SHA256",
    pubSeed: pubSeed.toString("hex"),
    publicKey: compressWotsPublicKey(pkElements, pubSeed),
    skElements,
  };
}

export function signWots(message, keyPair) {
  const pubSeed = Buffer.from(keyPair.pubSeed, "hex");
  const digits = messageToWotsNibbles(message);
  const chunks = [];
  for (let i = 0; i < WOTS_L; i += 1) {
    chunks.push(wotsChain(keyPair.skElements[i], 0, digits[i], i, pubSeed));
  }
  return {
    alg: "WOTS+-SHA256",
    pubSeed: keyPair.pubSeed,
    publicKey: keyPair.publicKey,
    signature: Buffer.concat(chunks).toString("base64"),
  };
}

export function verifyWots(message, sigObj) {
  try {
    if (!sigObj || sigObj.alg !== "WOTS+-SHA256") return false;
    const pubSeed = Buffer.from(sigObj.pubSeed, "hex");
    const sigBytes = Buffer.from(sigObj.signature, "base64");
    if (pubSeed.length !== WOTS_N || sigBytes.length !== WOTS_L * WOTS_N) return false;
    if (!/^[0-9a-f]{64}$/i.test(sigObj.publicKey)) return false;

    const digits = messageToWotsNibbles(message);
    const reconstructed = [];
    for (let i = 0; i < WOTS_L; i += 1) {
      const start = digits[i];
      const chunk = sigBytes.subarray(i * WOTS_N, (i + 1) * WOTS_N);
      reconstructed.push(wotsChain(chunk, start, WOTS_W - 1 - start, i, pubSeed));
    }
    const candidateHex = compressWotsPublicKey(reconstructed, pubSeed);
    const a = Buffer.from(candidateHex, "hex");
    const b = Buffer.from(sigObj.publicKey, "hex");
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

function sha3Commitment(bytes) {
  return "0x" + crypto.createHash("sha3-256").update(bytes).digest("hex");
}

export function generateHybridSigningKeys() {
  const caps = detectPqCapabilities();
  const ed25519 = crypto.generateKeyPairSync("ed25519");
  const mlDsa65 = caps.nativeMlDsa65 ? crypto.generateKeyPairSync("ml-dsa-65") : null;
  const wots = generateWotsKeyPair();
  return { ed25519, mlDsa65, wots };
}

export function signHybridWotsReceipt(payload, edPrivateKey, wotsKeyPair) {
  const canonicalPayload = canonicalJson(payload);
  const envelope = {
    cryptoVersion: "1",
    sigAlg: "Ed25519+WOTS+-SHA256",
    payload: canonicalPayload,
  };
  const message = Buffer.from(JSON.stringify(envelope));
  const edSig = crypto.sign(null, message, edPrivateKey);
  const wotsSig = signWots(message, wotsKeyPair);
  const wotsSigBytes = Buffer.from(wotsSig.signature, "base64");

  return {
    ...envelope,
    wotsPubSeed: wotsSig.pubSeed,
    wotsPublicKey: wotsSig.publicKey,
    signatures: {
      ed25519: edSig.toString("base64"),
      wotsSha256: wotsSig.signature,
    },
    pqCommitment: sha3Commitment(wotsSigBytes),
  };
}

export function verifyHybridWotsReceipt(signed, edPublicKey, expectedWotsPubKey) {
  try {
    if (!signed || signed.cryptoVersion !== "1" || signed.sigAlg !== "Ed25519+WOTS+-SHA256") {
      return false;
    }
    if (!signed.signatures?.ed25519 || !signed.signatures?.wotsSha256) return false;
    if (expectedWotsPubKey && signed.wotsPublicKey !== expectedWotsPubKey) return false;

    const message = Buffer.from(
      JSON.stringify({
        cryptoVersion: signed.cryptoVersion,
        sigAlg: signed.sigAlg,
        payload: signed.payload,
      })
    );
    const edOk = crypto.verify(
      null,
      message,
      edPublicKey,
      Buffer.from(signed.signatures.ed25519, "base64")
    );
    const wotsOk = verifyWots(message, {
      alg: "WOTS+-SHA256",
      pubSeed: signed.wotsPubSeed,
      publicKey: signed.wotsPublicKey,
      signature: signed.signatures.wotsSha256,
    });
    const commitOk =
      signed.pqCommitment === sha3Commitment(Buffer.from(signed.signatures.wotsSha256, "base64"));
    return edOk && wotsOk && commitOk;
  } catch {
    return false;
  }
}

export function signHybridMlDsaReceipt(payload, edPrivateKey, mlDsaPrivateKey) {
  const canonicalPayload = canonicalJson(payload);
  const envelope = {
    cryptoVersion: "1",
    sigAlg: "Ed25519+ML-DSA-65",
    payload: canonicalPayload,
  };
  const message = Buffer.from(JSON.stringify(envelope));
  const edSig = crypto.sign(null, message, edPrivateKey);
  const mlDsaSig = crypto.sign(null, message, mlDsaPrivateKey);

  return {
    ...envelope,
    signatures: {
      ed25519: edSig.toString("base64"),
      mlDsa65: mlDsaSig.toString("base64"),
    },
    pqCommitment: sha3Commitment(mlDsaSig),
  };
}

export function verifyHybridMlDsaReceipt(signed, edPublicKey, mlDsaPublicKey) {
  try {
    if (!signed || signed.cryptoVersion !== "1" || signed.sigAlg !== "Ed25519+ML-DSA-65") {
      return false;
    }
    if (!signed.signatures?.ed25519 || !signed.signatures?.mlDsa65) return false;

    const message = Buffer.from(
      JSON.stringify({
        cryptoVersion: signed.cryptoVersion,
        sigAlg: signed.sigAlg,
        payload: signed.payload,
      })
    );
    const edOk = crypto.verify(
      null,
      message,
      edPublicKey,
      Buffer.from(signed.signatures.ed25519, "base64")
    );
    const pqBuf = Buffer.from(signed.signatures.mlDsa65, "base64");
    const pqOk = crypto.verify(null, message, mlDsaPublicKey, pqBuf);
    const commitOk = signed.pqCommitment === sha3Commitment(pqBuf);
    return edOk && pqOk && commitOk;
  } catch {
    return false;
  }
}

export function encryptHybridHndl(plaintext, recipientX25519Pub, recipientMlKemPub) {
  const plainBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), "utf8");
  const ephX = crypto.generateKeyPairSync("x25519");
  const classicalSecret = crypto.diffieHellman({
    privateKey: ephX.privateKey,
    publicKey: recipientX25519Pub,
  });
  const { ciphertext: kemCt, sharedKey: pqSecret } = crypto.encapsulate(recipientMlKemPub);
  const header = {
    cryptoVersion: "1",
    kemAlg: "X25519+ML-KEM-768",
    aead: "AES-256-GCM",
    kdf: "HKDF-SHA-256",
  };
  const aad = Buffer.from(JSON.stringify(header));
  const salt = crypto.randomBytes(32);
  const ikm = Buffer.concat([classicalSecret, pqSecret]);
  const info = Buffer.concat([Buffer.from("meshfront-shipgate-hybrid-kem-v1:"), aad]);
  const key = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, info, 32));
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    header,
    ephemeralX25519Pub: ephX.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    mlKemCiphertext: kemCt.toString("base64"),
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

export function decryptHybridHndl(envelope, recipientX25519Priv, recipientMlKemPriv) {
  if (
    !envelope?.header ||
    envelope.header.cryptoVersion !== "1" ||
    envelope.header.kemAlg !== "X25519+ML-KEM-768" ||
    envelope.header.aead !== "AES-256-GCM" ||
    envelope.header.kdf !== "HKDF-SHA-256"
  ) {
    throw new Error("Unsupported or downgraded crypto suite");
  }
  const aad = Buffer.from(JSON.stringify(envelope.header));
  const ephPub = crypto.createPublicKey({
    key: Buffer.from(envelope.ephemeralX25519Pub, "base64"),
    format: "der",
    type: "spki",
  });
  const classicalSecret = crypto.diffieHellman({
    privateKey: recipientX25519Priv,
    publicKey: ephPub,
  });
  const pqSecret = crypto.decapsulate(
    recipientMlKemPriv,
    Buffer.from(envelope.mlKemCiphertext, "base64")
  );
  const ikm = Buffer.concat([classicalSecret, pqSecret]);
  const info = Buffer.concat([Buffer.from("meshfront-shipgate-hybrid-kem-v1:"), aad]);
  const key = Buffer.from(
    crypto.hkdfSync("sha256", ikm, Buffer.from(envelope.salt, "base64"), info, 32)
  );
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.iv, "base64"));
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
  return Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, "base64")),
    decipher.final(),
  ]);
}

export function evaluatePqReadiness(input = {}) {
  const hasHybridReceipts = Boolean(input.hasHybridReceipts);
  const hasHndlEncryption = Boolean(input.hasHndlEncryption);
  const hasCbom = Boolean(input.hasCbom);
  const tlsHybridKex = Boolean(input.tlsHybridKex);
  const weakPrimitives = Array.isArray(input.weakPrimitives) ? input.weakPrimitives : [];

  const findings = [];
  const recommendations = [];
  let score = 40;

  if (weakPrimitives.length > 0) {
    score -= 40;
    findings.push({
      severity: "error",
      code: "WEAK_LEGACY_CRYPTO",
      message: `Disallowed weak primitives detected: ${weakPrimitives.join(", ")}.`,
    });
  }
  if (hasHndlEncryption) {
    score += 20;
  } else {
    findings.push({
      severity: "error",
      code: "UNMITIGATED_HNDL",
      message: "Private compliance archive lacks hybrid X25519+ML-KEM-768 HNDL envelope encryption.",
    });
    recommendations.push("Encrypt persisted release audit bundles with encryptHybridHndl (X25519+ML-KEM-768 + AES-256-GCM).");
  }
  if (hasHybridReceipts) {
    score += 20;
  } else {
    findings.push({
      severity: "warn",
      code: "MISSING_HYBRID_RECEIPTS",
      message: "Release compliance receipts are not dual-signed with Ed25519+ML-DSA-65 or Ed25519+WOTS+-SHA256.",
    });
    recommendations.push("Attach hybrid Ed25519+ML-DSA-65 release receipt envelopes and 32-byte SHA3-256 pqCommitment.");
  }
  if (hasCbom) {
    score += 10;
  } else {
    findings.push({
      severity: "warn",
      code: "MISSING_CBOM",
      message: "CycloneDX 1.6 cbom.json inventory missing.",
    });
  }
  if (tlsHybridKex) {
    score += 10;
  } else {
    findings.push({
      severity: "warn",
      code: "TLS_CLASSICAL_ONLY",
      message: "Federated peer transport does not confirm TLS 1.3 X25519MLKEM768.",
    });
  }

  score = Math.max(0, Math.min(100, score));
  const hasErrors = findings.some((f) => f.severity === "error");
  const pqReadiness = hasErrors ? "FAIL" : score >= 80 ? "PASS" : "WARN";

  return {
    scope: input.scope || "shipgate-federation",
    score,
    pqReadiness,
    findings,
    recommendations,
    milestones: MIGRATION_MILESTONES,
  };
}

export function checkPqPayloadBudget(envelope, maxBytes = 8192) {
  const bytes = Buffer.byteLength(JSON.stringify(envelope), "utf8");
  return {
    bytes,
    fitsCookie: bytes <= 4096,
    fitsHttpHeader: bytes <= 8192,
    withinBudget: bytes <= maxBytes,
  };
}
