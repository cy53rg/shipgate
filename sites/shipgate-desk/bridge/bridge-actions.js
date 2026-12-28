import { PRESETS } from "../js/audit-engine.js";

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_audit_state",
      description: "Read ShipGate Desk's public preset catalog and supported release compliance checks.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => ({
        ok: true,
        service: "ShipGate Desk (MeshFrontLab)",
        note: "Private visitor lockfiles remain browser-local and are never exposed across origins.",
        availablePresets: Object.values(PRESETS).map((p) => ({
          id: p.id,
          name: p.name,
          targetLicense: p.targetLicense,
          distributionMode: p.distributionMode,
        })),
      }),
    });
  }
}

export function registerActions(actions) {
  BridgeActions.registerActions(actions);
}
