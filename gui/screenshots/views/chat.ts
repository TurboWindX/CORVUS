import type { Shot } from "../shot.ts";

/** The Chat page: threads, the raven's turn, the crows' events and the approval bar. */
export const shot: Shot = {
  file: "chat.png",
  title: "Multi-thread chat and the Murder of Crows",
  caption:
    "Threads, the assistant's turn with its tool calls, the workers it sent out, and the approval bar.",
  view: "Chat",
  ready: [".chat-bubble.assistant", ".crow-filter-pill.running", ".chat-approval-bar", ".chat-thread-item.active"],
};
