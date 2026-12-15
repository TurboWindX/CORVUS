import type { Shot } from "../shot.ts";
import { labNetwork } from "./network.ts";
import { labEngagement, labEngagements } from "./scope.ts";

/** Scope, Egress & VPN: the uploaded profile, the hop that uses it, and the gate's live state under them. */
export const shot: Shot = {
  file: "scope-egress.png",
  title: "Scope: egress and VPN",
  caption:
    "The VPN profiles of the engagement, the chain built from them, and the gate's state.",
  view: "Scope",
  steps: ['.scope-editor-nav [role="tab"]:has-text("Egress")'],
  ready: [".scope-editor .hop-card", ".scope-editor .vpn-file-row", ".gate-live-strip.ok", ".gate-chain-row"],
  answers: { "/engagement": labEngagement, "/engagements": labEngagements, "/network": labNetwork },
};
