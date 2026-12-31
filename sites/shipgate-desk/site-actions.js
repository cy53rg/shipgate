import { App } from "./script.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getAuditStateAction());
    actions.register(SiteActions.checkGithubRepoAction());
    actions.register(SiteActions.loadPresetAction());
    actions.register(SiteActions.generateNoticeAction());
    actions.register(SiteActions.lockReleaseReceiptAction());
  }

  static getAuditStateAction() {
    return {
      name: "get_audit_state",
      description: "Read the current local audit state, target license, distribution mode, detected packages, SPDX licenses, findings, current version, and any locked receipt. Call before answering about the current workspace or before locking a receipt.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static checkGithubRepoAction() {
    return {
      name: "check_github_repo",
      description: "Check a real public GitHub npm project. Reads its package files, looks up declared licences on npm and known vulnerabilities on OSV, and shows the result on the page. Findings of category coverage name anything that was not checked.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["repository"],
        properties: {
          repository: { type: "string", minLength: 3, maxLength: 200, description: "owner/name or a github.com link." },
          targetLicense: { type: "string", enum: ["Proprietary", "MIT", "Apache-2.0", "MPL-2.0", "GPL-3.0-only"], description: "Licence of the product being shipped. Leave out to keep the page's choice." },
          distributionMode: { type: "string", enum: ["saas", "distributed-binary", "open-source-library"], description: "How the product is delivered. Leave out to keep the page's choice." },
        },
      },
      execute: async (args) => {
        const result = await App.page.checkGithubRepo(args);
        App.page.report(result);
        return result;
      },
    };
  }

  static loadPresetAction() {
    return {
      name: "load_preset",
      description: "Load one of the built-in sample workspaces on the page and run the deterministic local compliance audit immediately.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["presetId"],
        properties: {
          presetId: {
            type: "string",
            enum: App.page.presetIds(),
            description: "The sample workspace preset ID to load.",
          },
        },
      },
      execute: (args) => App.page.loadPreset(args.presetId),
    };
  }

  static generateNoticeAction() {
    return {
      name: "generate_notice",
      description: "Generate a third-party NOTICE.txt attribution file from the currently audited dependencies and display it on the page.",
      effect: "write",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.generateNotice(),
    };
  }

  static lockReleaseReceiptAction() {
    return {
      name: "lock_release_receipt",
      description: "Finalize and lock a SHA-256 compliance receipt for a release tag based on the current audit state. First call website_get_audit_state in the same turn to obtain the latest expectedVersion. The browser asks the visitor to confirm before locking.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["releaseTag", "expectedVersion"],
        properties: {
          releaseTag: {
            type: "string",
            minLength: 1,
            maxLength: 60,
            description: "Release version tag such as v1.4.0.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 0,
            description: "Current state version from website_get_audit_state.",
          },
        },
      },
      execute: (args) => App.page.lockReleaseReceipt(args),
    };
  }
}

export function registerActions(actions) {
  SiteActions.registerActions(actions);
}
