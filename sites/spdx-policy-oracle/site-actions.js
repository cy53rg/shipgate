import { App } from "./script.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getPolicyCatalogAction());
    actions.register(SiteActions.checkLicenseCompatibilityAction());
  }

  static getPolicyCatalogAction() {
    return {
      name: "get_policy_catalog",
      description: "Read the SPDX Policy Oracle license catalog, supported target release licenses, distribution modes, and the latest compatibility evaluation on the page.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static checkLicenseCompatibilityAction() {
    return {
      name: "check_license_compatibility",
      description: "Evaluate SPDX license compatibility for a list of dependency licenses against a target release license and distribution mode. Returns SHIP, HOLD, or BLOCK with per-license rules and attribution obligations.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["targetLicense", "dependencyLicenses"],
        properties: {
          targetLicense: {
            type: "string",
            enum: ["Proprietary", "MIT", "Apache-2.0", "MPL-2.0", "GPL-3.0-only", "AGPL-3.0-only"],
            description: "The license of the product being shipped.",
          },
          dependencyLicenses: {
            type: "array",
            minItems: 1,
            maxItems: 50,
            items: { type: "string" },
            description: "List of SPDX license identifiers found in dependencies.",
          },
          distributionMode: {
            type: "string",
            enum: ["saas", "distributed-binary", "open-source-library"],
            description: "How the product is delivered to users.",
          },
        },
      },
      execute: (args) => App.page.checkCompatibility(
        args.targetLicense,
        args.dependencyLicenses,
        args.distributionMode || "saas"
      ),
    };
  }
}

export function registerActions(actions) {
  SiteActions.registerActions(actions);
}
