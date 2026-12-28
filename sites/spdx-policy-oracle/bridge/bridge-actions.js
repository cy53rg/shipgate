import { evaluateCompatibility, getCatalogSummary } from "../js/spdx-engine.js";

class BridgeActions {
  // Public read-only SPDX policy rules; safe for any calling agentic website.
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_policy_catalog",
      description: "Read the public SPDX Policy Oracle catalog of supported licenses, targets, and distribution modes.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => getCatalogSummary(),
    });

    actions.register({
      name: "check_license_compatibility",
      description: "Deterministically evaluate dependency SPDX licenses against a target release license and distribution mode.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["targetLicense", "dependencyLicenses"],
        properties: {
          targetLicense: {
            type: "string",
            enum: ["Proprietary", "MIT", "Apache-2.0", "MPL-2.0", "GPL-3.0-only", "AGPL-3.0-only"],
          },
          dependencyLicenses: {
            type: "array",
            minItems: 1,
            maxItems: 50,
            items: { type: "string" },
          },
          distributionMode: {
            type: "string",
            enum: ["saas", "distributed-binary", "open-source-library"],
          },
        },
      },
      execute: (args) => evaluateCompatibility(
        args.targetLicense,
        args.dependencyLicenses,
        args.distributionMode || "saas"
      ),
    });
  }
}

export function registerActions(actions) {
  BridgeActions.registerActions(actions);
}
