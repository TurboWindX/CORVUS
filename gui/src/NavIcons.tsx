/**
 * Crisp 15x15 stroke-based inline SVG icons for the navigation rail and brand header.
 * Zero external dependencies; inherits `currentColor` cleanly in all themes and states.
 */

import type { ReactElement } from "react";

const base = {
  width: 15,
  height: 15,
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.85,
  strokeLinecap: "round" as const,
  strokeLinejoin: "round" as const,
  "aria-hidden": true as const,
};

export function BrandMark() {
  return (
    <svg width={20} height={20} viewBox="0 0 24 24" fill="none" aria-hidden="true" className="brand-mark">
      <path
        d="M3.5 18.5 9.2 6.8 14.4 4.5 21 6.2 16.4 8.6 15.2 13.4 9.5 18.5H3.5Z"
        stroke="currentColor"
        strokeWidth="1.7"
        strokeLinejoin="round"
        fill="rgba(77, 163, 255, 0.15)"
      />
      <path d="M9.2 6.8 15.2 13.4M6.8 14.5h6.2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
      <circle cx="14.6" cy="7.1" r="1" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function CollapseIcon({ collapsed }: { collapsed: boolean }) {
  return (
    <svg {...base}>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="M9 4v16" />
      {collapsed ? <path d="m13 9 3 3-3 3" /> : <path d="m15 9-3 3 3 3" />}
    </svg>
  );
}

const ICONS: Record<string, () => ReactElement> = {
  Workspace: () => (
    <svg {...base}>
      <rect x="3" y="3" width="8" height="8" rx="1.5" />
      <rect x="13" y="3" width="8" height="8" rx="1.5" />
      <rect x="3" y="13" width="8" height="8" rx="1.5" />
      <rect x="13" y="13" width="8" height="8" rx="1.5" />
    </svg>
  ),
  Plans: () => (
    <svg {...base}>
      <path d="M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2" />
      <rect x="9" y="3" width="6" height="4" rx="1" />
      <path d="m9 13 2 2 4-4" />
    </svg>
  ),
  Relay: () => (
    <svg {...base}>
      <path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9" />
      <path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.4" />
      <circle cx="12" cy="12" r="2" />
      <path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.4" />
      <path d="M19.1 4.9c3.9 3.9 3.9 10.3 0 14.2" />
    </svg>
  ),
  "Left open": () => (
    <svg {...base}>
      <rect x="4" y="11" width="16" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 7.6-1.7" />
    </svg>
  ),
  Paths: () => (
    <svg {...base}>
      <circle cx="5" cy="18" r="2.5" />
      <circle cx="19" cy="6" r="2.5" />
      <circle cx="19" cy="18" r="2.5" />
      <path d="M7.5 18H16.5" />
      <path d="M7 16.5 17 7.5" />
    </svg>
  ),
  Depot: () => (
    <svg {...base}>
      <circle cx="8" cy="15" r="4" />
      <path d="m11 12 9-9" />
      <path d="m16 7 2 2" />
      <path d="m19 4 2 2" />
    </svg>
  ),
  Cracking: () => (
    <svg {...base}>
      <rect x="4" y="4" width="16" height="16" rx="2" />
      <rect x="9" y="9" width="6" height="6" />
      <path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 15h3M1 9h3M1 15h3" />
    </svg>
  ),
  Coverage: () => (
    <svg {...base}>
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="5" />
      <circle cx="12" cy="12" r="1.5" />
    </svg>
  ),
  Advisories: () => (
    <svg {...base}>
      <path d="M12 3 4 7v5c0 4.8 3.4 8.2 8 9.5 4.6-1.3 8-4.7 8-9.5V7l-8-4Z" />
      <path d="M12 8.5v4.5" />
      <circle cx="12" cy="16" r="0.8" fill="currentColor" stroke="none" />
    </svg>
  ),
  Findings: () => (
    <svg {...base}>
      <path d="M5 3v18" />
      <path d="M5 4h12l-2.5 4.5L17 13H5" />
    </svg>
  ),
  Evidence: () => (
    <svg {...base}>
      <path d="M10 13a4 4 0 0 0 5.7 0l2.8-2.8a4 4 0 0 0-5.7-5.7L11.2 6" />
      <path d="M14 11a4 4 0 0 0-5.7 0l-2.8 2.8a4 4 0 1 0 5.7 5.7L12.8 18" />
    </svg>
  ),
  Network: () => (
    <svg {...base}>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18" />
      <path d="M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18Z" />
    </svg>
  ),
  Autonomy: () => (
    <svg {...base}>
      <path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3" />
      <path d="M2 14h4M10 8h4M18 16h4" />
    </svg>
  ),
  Assistant: () => (
    <svg {...base}>
      <path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3Z" />
      <path d="M19 15l.9 2.1L22 18l-2.1.9L19 21l-.9-2.1L16 18l2.1-.9L19 15Z" />
    </svg>
  ),
  Scope: () => (
    <svg {...base}>
      <path d="M12 3 4 7v5c0 4.8 3.4 8.2 8 9.5 4.6-1.3 8-4.7 8-9.5V7l-8-4Z" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  ),
};

export function NavIcon({ name }: { name: string }) {
  const Icon = ICONS[name];
  return Icon ? <Icon /> : null;
}
