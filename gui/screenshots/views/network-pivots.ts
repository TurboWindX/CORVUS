import type { Shot } from "../shot.ts";
import { networkAnswers } from "./network.ts";

/** Network, Pivots: the tunnel through FILE01 into the storage segment, and a second hop waiting for approval. */
export const shot: Shot = {
  file: "network-pivots.png",
  title: "Network: pivots (Perches)",
  caption:
    "A ligolo tunnel through a dual-homed host, limited to the ranges it may carry, and a second hop that waits for the operator.",
  view: "Network",
  steps: ['.network .tab-subnav [role="tab"]:has-text("Pivots")'],
  ready: [".network .command code", '.network input[type="radio"]', ".network .pivot-form-grid"],
  answers: networkAnswers,
};
