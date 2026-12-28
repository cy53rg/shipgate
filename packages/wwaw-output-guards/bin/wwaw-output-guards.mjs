#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { evaluateOutputGuards, validateManifestOutputGuards } from "../src/index.mjs";

const args = process.argv.slice(2);
const cmd = args[0];

function usage() {
  console.log([
    "Usage:",
    "  wwaw-output-guards check-manifest <path/to/agent-manifest.json>",
    "  wwaw-output-guards check-reply --text <reply> [--manifest <path>] [--allowed-origin <origin>]",
  ].join("\n"));
}

if (!cmd || cmd === "--help" || cmd === "-h") {
  usage();
  process.exit(0);
}

if (cmd === "check-manifest") {
  const filePath = args[1];
  if (!filePath) {
    console.error("Error: check-manifest requires a path to agent-manifest.json.");
    process.exit(2);
  }
  const manifest = JSON.parse(readFileSync(filePath, "utf8"));
  const result = validateManifestOutputGuards(manifest);
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.valid ? 0 : 1);
}

if (cmd === "check-reply") {
  let text = "";
  let manifestPath = null;
  const allowedOrigins = [];
  for (let i = 1; i < args.length; i += 1) {
    if (args[i] === "--text") text = args[++i] || "";
    else if (args[i] === "--manifest") manifestPath = args[++i];
    else if (args[i] === "--allowed-origin") allowedOrigins.push(args[++i]);
  }
  let guards;
  if (manifestPath) {
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    guards = manifest.output_guards;
    if (Array.isArray(manifest.allowed_peers)) {
      allowedOrigins.push(...manifest.allowed_peers);
    }
  }
  const report = evaluateOutputGuards(text, { guards, allowedOrigins });
  console.log(JSON.stringify(report, null, 2));
  process.exit(report.action === "block" ? 1 : 0);
}

console.error(`Unknown command: ${cmd}`);
usage();
process.exit(2);
